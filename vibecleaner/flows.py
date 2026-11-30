"""Money-path / critical-flow verification runner (``.vibecleaner/flows.json``)."""

from __future__ import annotations

import ipaddress
import json
import math
import socket
import time
import urllib.parse
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from vibecleaner.agents.transport import Unreachable, body_text, fetch
from vibecleaner.fix_contract import CheckResult, Evidence, EvidenceKind, ProviderError, Sandbox, Verdict
from vibecleaner.verify.sandbox import HostSandbox

FLOWS_VERSION = 1
DEFAULT_FLOWS_REL = ".vibecleaner/flows.json"
DEFAULT_TIMEOUT_S = 20.0
_ALLOWED_HTTP_METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"})
_BLOCKED_METADATA_HOSTS = frozenset({"metadata.google.internal", "metadata.goog", "instance-data"})
_BLOCKED_METADATA_IPS = frozenset(
    {
        ipaddress.ip_address("100.100.100.200"),
        ipaddress.ip_address("fd00:ec2::254"),
    }
)


class FlowsError(ValueError):
    """Raised when ``.vibecleaner/flows.json`` is invalid."""


@dataclass(frozen=True)
class FlowSpec:
    name: str
    kind: str  # "command" | "http"
    command: tuple[str, ...] = ()
    url: str = ""
    method: str = "GET"
    expect_exit: int = 0
    expect_status: int = 200
    expect_output: tuple[str, ...] = ()
    forbid_output: tuple[str, ...] = ()
    timeout_s: float = DEFAULT_TIMEOUT_S


@dataclass(frozen=True)
class FlowResult:
    name: str
    kind: str
    ok: bool
    duration_s: float
    detail: str
    output: str = ""
    command: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "kind": self.kind,
            "ok": self.ok,
            "duration_s": round(self.duration_s, 3),
            "detail": self.detail,
        }


@dataclass(frozen=True)
class FlowReport:
    root: Path
    results: tuple[FlowResult, ...]

    @property
    def passed(self) -> int:
        return sum(1 for r in self.results if r.ok)

    @property
    def failed(self) -> int:
        return sum(1 for r in self.results if not r.ok)

    @property
    def ok(self) -> bool:
        return self.failed == 0

    def to_dict(self) -> dict[str, object]:
        return {
            "root": str(self.root),
            "ok": self.ok,
            "passed": self.passed,
            "failed": self.failed,
            "results": [r.to_dict() for r in self.results],
        }


def load_flows(root: Path, path: Path | None = None) -> tuple[FlowSpec, ...]:
    """Load and validate ``.vibecleaner/flows.json``. Returns ``()`` when absent."""
    resolved = Path(path) if path is not None else Path(root) / DEFAULT_FLOWS_REL
    if not resolved.is_file():
        if path is not None:
            raise FlowsError(f"flows file not found: {resolved}")
        return ()
    try:
        raw = json.loads(
            resolved.read_text(encoding="utf-8"),
            parse_constant=lambda bad: (_ for _ in ()).throw(ValueError(f"invalid JSON constant: {bad}")),
        )
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise FlowsError(f"invalid flows file {resolved}: {exc}") from exc
    version = raw.get("version") if isinstance(raw, dict) else None
    if not isinstance(raw, dict) or isinstance(version, bool) or version != FLOWS_VERSION:
        raise FlowsError(f"invalid flows version in {resolved}: expected {FLOWS_VERSION}")
    items = raw.get("flows")
    if not isinstance(items, list):
        raise FlowsError(f"'flows' must be a list in {resolved}")
    specs: list[FlowSpec] = []
    for idx, item in enumerate(items):
        specs.append(_parse_flow(item, idx, resolved))
    return tuple(specs)


def _parse_flow(item: object, idx: int, source: Path) -> FlowSpec:
    if not isinstance(item, dict):
        raise FlowsError(f"flow[{idx}] in {source} must be an object")
    name = item.get("name")
    kind = item.get("kind")
    if not isinstance(name, str) or not name.strip():
        raise FlowsError(f"flow[{idx}] in {source} missing non-empty 'name'")
    if kind not in {"command", "http"}:
        raise FlowsError(f"flow '{name}' in {source} has unsupported kind {kind!r} (expected 'command' or 'http')")
    timeout = item.get("timeout_s", DEFAULT_TIMEOUT_S)
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(timeout)
        or timeout <= 0
        or timeout > 300
    ):
        raise FlowsError(f"flow '{name}' has invalid timeout_s (must be 0 < t <= 300)")

    expect_out = _str_tuple(item.get("expect_stdout", item.get("expect_body", [])), "expect", name)
    forbid_out = _str_tuple(item.get("forbid_stdout", item.get("forbid_body", [])), "forbid", name)

    if kind == "command":
        cmd = item.get("command")
        if not isinstance(cmd, list) or not cmd or not all(isinstance(part, str) and part for part in cmd):
            raise FlowsError(f"command flow '{name}' requires non-empty string list 'command'")
        expect_exit = item.get("expect_exit", 0)
        if isinstance(expect_exit, bool) or not isinstance(expect_exit, int):
            raise FlowsError(f"command flow '{name}' requires integer 'expect_exit'")
        return FlowSpec(
            name=name.strip(),
            kind="command",
            command=tuple(cmd),
            expect_exit=expect_exit,
            expect_output=expect_out,
            forbid_output=forbid_out,
            timeout_s=float(timeout),
        )

    url = item.get("url")
    if not isinstance(url, str) or not url.startswith(("http://", "https://")):
        raise FlowsError(f"http flow '{name}' requires http(s) 'url'")
    _validate_http_url(url, name)
    raw_method = item.get("method", "GET")
    if not isinstance(raw_method, str):
        raise FlowsError(f"http flow '{name}' requires string 'method'")
    method = raw_method.strip().upper()
    if method not in _ALLOWED_HTTP_METHODS:
        raise FlowsError(f"http flow '{name}' has unsupported HTTP method {method!r}")
    expect_status = item.get("expect_status", 200)
    if isinstance(expect_status, bool) or not isinstance(expect_status, int):
        raise FlowsError(f"http flow '{name}' requires integer 'expect_status'")
    return FlowSpec(
        name=name.strip(),
        kind="http",
        url=url,
        method=method,
        expect_status=expect_status,
        expect_output=expect_out,
        forbid_output=forbid_out,
        timeout_s=float(timeout),
    )


def _is_blocked_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return _is_blocked_ip(addr.ipv4_mapped)
    return (
        addr in _BLOCKED_METADATA_IPS
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_unspecified
    )


def _parse_literal_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pass
    # Catch alternate IPv4 notations (decimal, hex, octal) such as 2852039166 or 0xa9fea9fe.
    try:
        packed = socket.inet_aton(host)
    except OSError:
        return None
    return ipaddress.IPv4Address(packed)


def _validate_http_url(url: str, flow_name: str, *, resolve_dns: bool = False) -> None:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in {"http", "https"}:
        raise FlowsError(f"http flow '{flow_name}' requires http(s) 'url'")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise FlowsError(f"http flow '{flow_name}' url is missing a hostname")
    if host in _BLOCKED_METADATA_HOSTS:
        raise FlowsError(f"http flow '{flow_name}' target host {host!r} is blocked")
    literal = _parse_literal_ip(host)
    if literal is not None:
        if _is_blocked_ip(literal):
            raise FlowsError(f"http flow '{flow_name}' target address {host!r} is blocked")
        return
    if not resolve_dns:
        return
    try:
        infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)
    except OSError:
        return
    for info in infos:
        ip_str = info[4][0]
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        if _is_blocked_ip(addr):
            raise FlowsError(f"http flow '{flow_name}' host {host!r} resolves to blocked address {ip_str!r}")


def _str_tuple(value: object, field: str, flow_name: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list) or not all(isinstance(x, str) for x in value):
        raise FlowsError(f"flow '{flow_name}' field '{field}' must be a list of strings")
    return tuple(value)


def run_flows(root: Path, flows: Sequence[FlowSpec], *, sandbox: Sandbox | None = None) -> FlowReport:
    """Execute each money-path flow and verify its expected exit/status and output invariants."""
    resolved = Path(root).expanduser().resolve()
    runner: Sandbox = sandbox if sandbox is not None else HostSandbox(resolved)
    results = [_run_one(runner, resolved, flow) for flow in flows]
    return FlowReport(root=resolved, results=tuple(results))


def _run_one(sandbox: Sandbox, root: Path, flow: FlowSpec) -> FlowResult:
    if flow.kind == "command":
        res = sandbox.run(flow.command, cwd=root, timeout_s=flow.timeout_s)
        combined = "\n".join(p for p in (res.stdout, res.stderr) if p).strip()
        if res.timed_out:
            return FlowResult(flow.name, "command", False, res.duration_s, f"timed out after {flow.timeout_s}s", combined, flow.command)
        if res.returncode != flow.expect_exit:
            return FlowResult(
                flow.name,
                "command",
                False,
                res.duration_s,
                f"expected exit {flow.expect_exit}, got {res.returncode}",
                combined,
                flow.command,
            )
        mismatch = _check_output(combined, flow.expect_output, flow.forbid_output)
        if mismatch:
            return FlowResult(flow.name, "command", False, res.duration_s, mismatch, combined, flow.command)
        return FlowResult(flow.name, "command", True, res.duration_s, f"exit {res.returncode} matched", combined, flow.command)

    curl_cmd = ("curl", "-sS", "-X", flow.method, flow.url)
    if not isinstance(sandbox, HostSandbox):
        return FlowResult(
            flow.name,
            "http",
            False,
            0.0,
            "http flows are disabled when running under an isolated sandbox",
            "",
            curl_cmd,
        )
    started = time.perf_counter()

    def _check_target(target_url: str) -> None:
        try:
            _validate_http_url(target_url, flow.name, resolve_dns=True)
        except FlowsError as exc:
            raise ProviderError(str(exc)) from exc

    try:
        status, raw_body = fetch(
            flow.method,
            flow.url,
            timeout_s=flow.timeout_s,
            local=False,
            url_validator=_check_target,
        )
    except (Unreachable, ProviderError) as exc:
        return FlowResult(flow.name, "http", False, time.perf_counter() - started, str(exc), "", curl_cmd)
    elapsed = time.perf_counter() - started
    text = body_text(raw_body, limit=4000)
    if status != flow.expect_status:
        return FlowResult(flow.name, "http", False, elapsed, f"expected HTTP {flow.expect_status}, got {status}", text, curl_cmd)
    mismatch = _check_output(text, flow.expect_output, flow.forbid_output)
    if mismatch:
        return FlowResult(flow.name, "http", False, elapsed, mismatch, text, curl_cmd)
    return FlowResult(flow.name, "http", True, elapsed, f"HTTP {status} matched", text, curl_cmd)


def _check_output(text: str, expected: tuple[str, ...], forbidden: tuple[str, ...]) -> str | None:
    for needle in expected:
        if needle not in text:
            return f"missing expected output {needle!r}"
    for needle in forbidden:
        if needle in text:
            return f"found forbidden output {needle!r}"
    return None


def to_check_result(report: FlowReport) -> CheckResult:
    """Adapt a ``FlowReport`` into a ``CheckResult`` gate for ``vibecleaner start``."""
    if report.ok:
        return CheckResult("flows", Verdict.PASS)
    evidence = tuple(
        Evidence(
            kind=EvidenceKind.TEST_FAILURE,
            summary=f"flow '{item.name}' failed: {item.detail}",
            command=item.command or ("vibecleaner", "flows"),
            output=item.output or item.detail,
        )
        for item in report.results
        if not item.ok
    )
    return CheckResult("flows", Verdict.REVISE, evidence=evidence)
