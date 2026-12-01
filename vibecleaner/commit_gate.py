"""Pre-commit verification gate: blocks commits when static checks or project tests fail."""

from __future__ import annotations

import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from vibecleaner.collector import CollectorError
from vibecleaner.fix_contract import EvidenceKind, ExecResult, FixContext, Team, Verdict
from vibecleaner.models import Severity
from vibecleaner.pipeline import run_scan
from vibecleaner.redact import redact_secrets
from vibecleaner.repo_health import executable_exists, missing_tool_module
from vibecleaner.verify.failures import parse_failures
from vibecleaner.verify.files import has_code
from vibecleaner.verify.gate import Gate
from vibecleaner.verify.gates import detect_gates, run_gates, tool_env
from vibecleaner.verify.sandbox import HostSandbox, make_sandbox

_GATE_TIMEOUT_S = 300


@dataclass(frozen=True)
class CommitGateReport:
    """Result of running the pre-commit static and test gates."""

    root: Path
    passed: bool
    scan_ok: bool
    tests_ok: bool
    tests_ran: bool
    gates_checked: tuple[str, ...]
    failures: tuple[str, ...]
    exit_code: int

    def to_dict(self) -> dict[str, object]:
        return {
            "root": str(self.root),
            "passed": self.passed,
            "scan_ok": self.scan_ok,
            "tests_ok": self.tests_ok,
            "tests_ran": self.tests_ran,
            "gates_checked": list(self.gates_checked),
            "failures": list(self.failures),
            "exit_code": self.exit_code,
        }


def run_commit_gate(
    root: Path,
    *,
    staged: bool = False,
    tests_only: bool = False,
    require_tests: bool = False,
    fail_on: str = "high",
    sandbox_mode: str = "host",
) -> CommitGateReport:
    """Verify static scan (Layer 1) and full project test/lint/type gates before committing."""
    resolved = Path(root).expanduser().resolve()
    if not resolved.is_dir():
        raise CollectorError(f"{resolved} is not a directory")

    failures: list[str] = []
    scan_ok = True if tests_only else _check_static_scan(resolved, staged=staged, fail_on=fail_on, failures=failures)
    gates = detect_gates(resolved, full_suite=True)
    if not gates:
        tests_ok = not (require_tests and has_code(resolved))
        if not tests_ok:
            failures.append(
                "No test command detected; refusing commit (--require-tests). "
                "Add a test command under \"test\" in .vibecleaner/config.json."
            )
        checked_names: tuple[str, ...] = ()
        tests_ran = False
    elif sandbox_mode == "docker":
        tests_ok, tests_ran, checked_names = _check_docker_gates(resolved, gates, failures)
    else:
        tests_ok, tests_ran, checked_names = _check_host_gates(resolved, gates, require_tests=require_tests, failures=failures)

    passed = scan_ok and tests_ok
    return CommitGateReport(
        root=resolved,
        passed=passed,
        scan_ok=scan_ok,
        tests_ok=tests_ok,
        tests_ran=tests_ran,
        gates_checked=checked_names,
        failures=tuple(failures),
        exit_code=0 if passed else 1,
    )


def render_commit_gate_text(report: CommitGateReport, *, quiet: bool = False) -> str:
    """Format a commit gate result for terminal output."""
    if report.passed:
        if quiet:
            return "VIBECLEANER GATE: PASS"
        gates_label = ", ".join(report.gates_checked) if report.gates_checked else "none"
        return f"VIBECLEANER GATE: PASS (scan_ok={report.scan_ok}, gates={gates_label})"
    lines = list(report.failures)
    lines.append("VIBECLEANER GATE: BLOCKED (fix failing checks/tests before committing)")
    return "\n".join(lines)


def _check_static_scan(root: Path, *, staged: bool, fail_on: str, failures: list[str]) -> bool:
    diff_base = "HEAD" if staged and _has_head(root) else None
    scan_result, _ctx = run_scan(root, diff_base=diff_base, mode="off", use_cache=False, fix=False)
    if not _fails_on(scan_result.findings, fail_on):
        return True
    for finding in scan_result.findings:
        msg = redact_secrets(finding.message)
        failures.append(f"[{finding.severity.value.upper()} {finding.rule_id}] {finding.file}:{finding.line}: {msg}")
    return False


def _check_docker_gates(root: Path, gates: list[Gate], failures: list[str]) -> tuple[bool, bool, tuple[str, ...]]:
    sandbox = make_sandbox(root, "docker")
    ctx = FixContext(root=root, sandbox=sandbox, team=Team(host=None))
    result = run_gates(ctx, root, gates, full_suite=True)
    checked = tuple(gate.name for gate in gates)
    tests_ran = result.verdict is not Verdict.ESCALATE
    if result.verdict is Verdict.REVISE:
        for ev in result.evidence:
            failures.append(f"[test] {ev.summary}")
        return False, tests_ran, checked
    return True, tests_ran, checked


def _check_host_gates(
    root: Path,
    gates: list[Gate],
    *,
    require_tests: bool,
    failures: list[str],
) -> tuple[bool, bool, tuple[str, ...]]:
    sandbox = HostSandbox(root)
    env = tool_env("host", root)
    search_path = env.get("PATH")
    checked: list[str] = []
    tests_ok = True
    tests_ran = False
    any_test_gate_ran = False
    for gate in gates:
        exec_res = _run_host_gate(sandbox, root, gate, env, search_path)
        if exec_res is None:
            if gate.language == "config":
                tests_ok = False
                failures.append(f"[{gate.name}] configured command not found: {' '.join(gate.command)}")
            continue
        checked.append(gate.name)
        tests_ran = True
        if gate.kind is EvidenceKind.TEST_FAILURE:
            any_test_gate_ran = True
        if not exec_res.ok:
            tests_ok = False
            _append_gate_failures(gate, exec_res, failures)
    if require_tests and has_code(root) and not any_test_gate_ran:
        tests_ok = False
        failures.append("No runnable test command succeeded in probing; refusing commit (--require-tests).")
    return tests_ok, tests_ran, tuple(checked)


def _append_gate_failures(gate: Gate, exec_res: ExecResult, failures: list[str]) -> None:
    parsed = parse_failures(gate, exec_res)
    if parsed:
        for item in parsed[:8]:
            loc = f"{item.file}:{item.line} " if item.file and item.line else (f"{item.file} " if item.file else "")
            failures.append(f"[{gate.name}] {loc}{item.summary}")
        return
    line = next(
        (ln.strip() for ln in (exec_res.stderr or exec_res.stdout).splitlines() if ln.strip()),
        f"{gate.name} exited with code {exec_res.returncode}",
    )
    failures.append(f"[{gate.name}] {line[:240]}")


def _has_head(root: Path) -> bool:
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--verify", "--quiet", "HEAD"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return proc.returncode == 0


def _fails_on(findings, fail_on: str) -> bool:
    if fail_on == "none":
        return False
    cutoff = Severity(fail_on).rank
    return any(item.severity.rank >= cutoff for item in findings)


def _run_host_gate(
    sandbox: HostSandbox,
    root: Path,
    gate: Gate,
    env: dict[str, str],
    search_path: str | None,
) -> ExecResult | None:
    attempts = list(gate.attempts())
    if gate.language == "python":
        for command in list(attempts):
            if command and command[0] in {"python", "python3"}:
                alt = (sys.executable, *command[1:])
                if alt not in attempts:
                    attempts.append(alt)
    for command in attempts:
        if not executable_exists(command[0], search_path):
            continue
        result = sandbox.run(
            command,
            cwd=root,
            timeout_s=_GATE_TIMEOUT_S,
            network=False,
            env=env or None,
        )
        if result.ok:
            return result
        if not result.timed_out and result.returncode == 127:
            continue
        if missing_tool_module(gate.name, result):
            continue
        return result
    return None
