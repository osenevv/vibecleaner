"""Regression and behavior tests for all 5 upgrades in plan.md."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
from pathlib import Path

from vibecleaner.cache import ChunkVerdict, DecisionCache
from vibecleaner.cleanup import revert_rule
from vibecleaner.decision_judge import DecisionNetworkError, _is_network_error, judge
from vibecleaner.models import CodeUnit, Language, ScanContext, Severity, SourceFile
from vibecleaner.pipeline import run_scan
from vibecleaner.reporter import to_markdown
from vibecleaner.ts_parse import parse_python_ast_with_warnings

ROOT = Path(__file__).resolve().parents[1]


def _unused_loopback_url() -> str:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    return f"http://127.0.0.1:{port}"


# --- Item 1: Embedded code-fence extraction in Markdown ---


def test_markdown_embedded_code_fence_reports_true_lines_and_skips_prose(tmp_path: Path) -> None:
    note = tmp_path / "dashboard.md"
    note.write_text(
        "# Ops Dashboard\n\n"
        "Inline `.innerHTML = userInput` and prose mentions are skipped.\n\n"
        "```text\n"
        "el.innerHTML = ignoredText;\n"
        "try { x(); } catch (e) {}\n"
        "```\n\n"
        "```dataviewjs\n"
        "const card = dv.container;\n"
        "card.innerHTML = payload.html;\n"
        "try { refresh(); } catch (e) {}\n"
        "```\n",
        encoding="utf-8",
    )

    result, ctx = run_scan(tmp_path, mode="offline", use_cache=False)
    assert result.files_scanned == 1
    assert len(ctx.embedded_files) == 1

    unsafe = [f for f in result.findings if f.rule_id == "D5.unsafe_sink"]
    silent = [f for f in result.findings if f.rule_id == "D6a.silent_exception"]
    assert len(unsafe) == 1
    assert unsafe[0].file == "dashboard.md"
    assert unsafe[0].line == 12
    # dv.container (Obsidian/Dataview runtime) elevates DOM sink severity.
    assert unsafe[0].severity is Severity.CRITICAL

    assert len(silent) == 1
    assert silent[0].file == "dashboard.md"
    assert silent[0].line == 13

    # Clean lookalike: prose + diff/text fences only -> zero code findings.
    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()
    (clean_dir / "README.md").write_text(
        "# Docs\n\n"
        "Use `element.innerHTML = sanitized` only after sanitization.\n\n"
        "```diff\n"
        "- el.innerHTML = raw;\n"
        "+ el.textContent = raw;\n"
        "```\n",
        encoding="utf-8",
    )
    clean_res, _ = run_scan(clean_dir, mode="offline", use_cache=False)
    assert [f for f in clean_res.findings if f.rule_id in {"D5.unsafe_sink", "D6a.silent_exception"}] == []


# --- Item 2: Offline fallback in --mode auto when Decision API network fails ---


def test_mode_auto_falls_back_to_offline_on_network_error_while_live_stays_strict(tmp_path: Path) -> None:
    app = tmp_path / "app.py"
    app.write_text(
        "from fastapi import FastAPI\n\n"
        "app = FastAPI()\n\n"
        "@app.post('/refund')\n"
        "def refund(payload: dict):\n"
        "    return {'ok': True, 'refunded': payload['amount']}\n",
        encoding="utf-8",
    )
    bad_url = _unused_loopback_url()
    env = {
        k: v
        for k, v in os.environ.items()
        if k.upper() not in {"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"}
    }
    env.update(
        {
            "LAYA_BASE_URL": bad_url,
            "LAYA_API_KEY": "test-key",
            "VIBECLEANER_JUDGE": "laya",
        }
    )

    auto_proc = subprocess.run(
        [sys.executable, "-m", "vibecleaner.cli", "scan", str(tmp_path), "--mode", "auto", "--no-cache", "--json"],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
        check=False,
    )
    assert auto_proc.returncode == 1, auto_proc.stderr
    auto_data = json.loads(auto_proc.stdout)
    assert auto_data["judge"]["mode"] == "offline"
    assert auto_data["judge"]["errors"] == []
    assert auto_data["judge"]["fallback_reason"] is not None
    assert "offline" in auto_data["judge"]["fallback_reason"].lower()
    assert any(f["rule_id"] == "D3.missing_auth" for f in auto_data["findings"])
    # Verify Markdown report generation succeeds (no NameError) when fallback_reason is set.
    report_md = (tmp_path / "VIBECLEANER_REPORT.md").read_text(encoding="utf-8")
    assert "Layer 2 fallback:" in report_md

    live_proc = subprocess.run(
        [sys.executable, "-m", "vibecleaner.cli", "scan", str(tmp_path), "--mode", "live", "--no-report", "--no-cache", "--json"],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
        check=False,
    )
    assert live_proc.returncode == 2
    live_data = json.loads(live_proc.stdout)
    assert live_data["judge"]["errors"]
    assert live_data["judge"]["fallback_reason"] is None
    assert _is_network_error(FileNotFoundError("missing cert")) is False

    # Unit check for chunk network error fallback via real DecisionBackend subclass.
    class _FailingBackend:
        name = "test-live"

        async def judge_chunk(self, auth_context: str, units: list[CodeUnit]) -> ChunkVerdict:
            del auth_context, units
            raise DecisionNetworkError("dial tcp: nodename nor servname provided")

    unit = CodeUnit(
        file="app.py",
        language=Language.PYTHON,
        name="refund",
        kind="route",
        start_line=5,
        end_line=7,
        source=app.read_text(encoding="utf-8"),
        http_method="POST",
        route_path="/refund",
    )
    ctx = ScanContext(
        root=tmp_path,
        files=[SourceFile(path="app.py", abs_path=app, language=Language.PYTHON, text=app.read_text(encoding="utf-8"))],
        units=[unit],
        auth_context="",
    )
    findings, stats = judge(
        ctx,
        _FailingBackend(),
        DecisionCache(tmp_path / ".cache.json", enabled=False),
        allow_offline_fallback=True,
    )
    assert stats.mode == "offline"
    assert stats.errors == []
    assert stats.fallback_reason is not None
    assert findings


# --- Item 3: Centralize Python AST parsing & suppress SyntaxWarning ---


def test_parse_python_ast_suppresses_syntax_warning_and_keeps_json_quiet_clean(tmp_path: Path) -> None:
    bad_escape_py = tmp_path / "regexes.py"
    bad_escape_py.write_text('PATTERN = "\\[test\\]"\n', encoding="utf-8")

    tree, warnings_list = parse_python_ast_with_warnings(bad_escape_py.read_text(encoding="utf-8"), "regexes.py")
    assert tree is not None
    # Invalid escape sequences emit SyntaxWarning in Python 3.12+ (DeprecationWarning in 3.11).
    if sys.version_info >= (3, 12):
        assert len(warnings_list) == 1
        assert "regexes.py" in str(warnings_list[0].filename)
    else:
        assert warnings_list == []

    for flag in ("--json", "--quiet"):
        proc = subprocess.run(
            [sys.executable, "-m", "vibecleaner.cli", "scan", str(tmp_path), "--mode", "off", "--no-report", flag],
            cwd=ROOT,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        assert "<unknown>" not in proc.stderr
        assert "SyntaxWarning" not in proc.stderr
        if flag == "--json":
            parsed = json.loads(proc.stdout)
            assert parsed["files_scanned"] == 1


# --- Item 4: Distinguish [auto-fixed] vs [needs-host] in vibecleaner fix --no-host ---


def test_fix_no_host_distinguishes_auto_fixed_and_needs_host_and_cleans_identical_bak(tmp_path: Path) -> None:
    live = tmp_path / "widget.js"
    live.write_text(
        "export function render(el, data) {\n"
        "  debugger;\n"
        "  try { work(); } catch (e) {}\n"
        "  el.innerHTML = data;\n"
        "}\n",
        encoding="utf-8",
    )
    identical_bak = tmp_path / "widget.js.bak"
    identical_bak.write_bytes(live.read_bytes())

    divergent_bak = tmp_path / "keep.js.bak"
    divergent_bak.write_text("// old version\n", encoding="utf-8")
    (tmp_path / "keep.js").write_text("// new version\n", encoding="utf-8")

    proc = subprocess.run(
        [sys.executable, "-m", "vibecleaner.cli", "fix", str(tmp_path), "--no-host"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
        check=False,
    )
    assert proc.returncode == 1
    assert "[auto-fixed]" in proc.stdout
    assert "[needs-host]" in proc.stdout
    assert "D5.unsafe_sink" in proc.stdout
    assert "D6a.silent_exception" in proc.stdout

    # Identical .bak removed deterministically, divergent .bak preserved, debugger removed.
    assert not identical_bak.exists()
    assert divergent_bak.exists()
    assert "debugger;" not in live.read_text(encoding="utf-8")

    # Reverting D9.legacy_fallback restores the removed identical .bak cleanly.
    revert_rule(tmp_path, "D9.legacy_fallback")
    assert identical_bak.exists()

    # Verify JSON fields are structured cleanly too.
    json_proc = subprocess.run(
        [sys.executable, "-m", "vibecleaner.cli", "fix", str(tmp_path), "--no-host", "--json"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
        check=False,
    )
    data = json.loads(json_proc.stdout)
    assert "auto_fixed" in data and "needs_host" in data
    assert any("D5.unsafe_sink" in row for row in data["needs_host"])


# --- Item 5: Sanitizer & runtime-context calibration for D5.unsafe_sink ---


def test_unsafe_sink_sanitizer_and_electron_context_calibration(tmp_path: Path) -> None:
    web_app = tmp_path / "web.ts"
    web_app.write_text(
        "import DOMPurify from 'dompurify';\n"
        "export function render(node: HTMLElement, rawHtml: string, count: number) {\n"
        "  node.innerHTML = DOMPurify.sanitize(rawHtml);\n"
        "  node.innerHTML = Number(count);\n"
        "  node.innerHTML = DOMPurify.sanitize(rawHtml) + rawHtml;\n"
        "  node.innerHTML = rawHtml;\n"
        "  node.innerHTML = String(rawHtml);\n"
        "}\n",
        encoding="utf-8",
    )
    jsx_app = tmp_path / "Card.tsx"
    jsx_app.write_text(
        "import DOMPurify from 'dompurify';\n"
        "export function Card({ html }: { html: string }) {\n"
        "  return (\n"
        "    <div dangerouslySetInnerHTML={{\n"
        "      __html: DOMPurify.sanitize(html, { USE_PROFILES: { html: true } })\n"
        "    }} />\n"
        "  );\n"
        "}\n",
        encoding="utf-8",
    )

    electron_dir = tmp_path / "desktop"
    electron_dir.mkdir()
    (electron_dir / "card.ts").write_text(
        "const { exec } = require('child_process');\n"
        "export function showCard(el: HTMLElement, title: string) {\n"
        "  el.innerHTML = title;\n"
        "  return exec;\n"
        "}\n",
        encoding="utf-8",
    )

    web_res, _ = run_scan(web_app.parent, diff_base=None, mode="offline", use_cache=False)
    web_sinks = [f for f in web_res.findings if f.rule_id == "D5.unsafe_sink" and f.file == "web.ts"]
    lines = {f.line for f in web_sinks}
    assert lines == {5, 6, 7}, f"expected lines 5, 6, 7 only, got {lines}"
    assert all(f.severity is Severity.HIGH for f in web_sinks)
    assert [f for f in web_res.findings if f.rule_id == "D5.unsafe_sink" and f.file == "Card.tsx"] == []

    elec_sinks = [f for f in web_res.findings if f.rule_id == "D5.unsafe_sink" and f.file == "desktop/card.ts"]
    assert len(elec_sinks) == 1
    assert elec_sinks[0].severity is Severity.CRITICAL
    assert to_markdown(web_res)
