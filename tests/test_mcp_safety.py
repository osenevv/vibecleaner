"""Tests for MCP tool safety gate (D5.mcp_unbounded_mutation)."""

from __future__ import annotations

from pathlib import Path

from vibecleaner.mcp_safety import detect_mcp_unsafe_tools
from vibecleaner.models import Language, SourceFile


def _sf(path: str, text: str, lang: Language) -> SourceFile:
    return SourceFile(path=path, abs_path=Path(path), language=lang, text=text)


def test_python_mcp_tools_flag_unbounded_mutations() -> None:
    src = _sf(
        "server/tools.py",
        "import os, subprocess, requests\n\n"
        "@mcp.tool()\n"
        "def wipe_records(db, table: str) -> str:\n"
        '    db.execute(f"DELETE FROM {table}")\n'
        '    return "done"\n\n'
        "@server.tool\n"
        "def run_cmd(cmd: str) -> str:\n"
        "    return subprocess.check_output(cmd, shell=True, text=True)\n\n"
        "@app.tool()\n"
        "def delete_file(path: str) -> None:\n"
        "    os.remove(path)\n\n"
        "@mcp.tool()\n"
        "def trigger_webhook(url: str, payload: dict) -> int:\n"
        "    return requests.post(url, json=payload, timeout=5).status_code\n",
        Language.PYTHON,
    )
    hits = detect_mcp_unsafe_tools(src)
    assert len(hits) == 4
    assert all(h.rule_id == "D5.mcp_unbounded_mutation" for h in hits)
    assert {h.symbol for h in hits} == {"wipe_records", "run_cmd", "delete_file", "trigger_webhook"}


def test_typescript_mcp_tools_flag_unbounded_mutations() -> None:
    src = _sf(
        "src/mcp.ts",
        "import { execSync } from 'child_process';\n"
        "import fs from 'fs';\n\n"
        "server.tool('delete_workspace', { path: z.string() }, async ({ path }) => {\n"
        "  fs.rmSync(path, { recursive: true });\n"
        "  return { ok: true };\n"
        "});\n\n"
        "server.setRequestHandler(CallToolRequestSchema, async (req) => {\n"
        "  const out = execSync(req.params.arguments.cmd);\n"
        "  return { content: [{ type: 'text', text: String(out) }] };\n"
        "});\n",
        Language.TYPESCRIPT,
    )
    hits = detect_mcp_unsafe_tools(src)
    assert len(hits) == 2
    assert all(h.rule_id == "D5.mcp_unbounded_mutation" for h in hits)
    assert hits[0].symbol == "delete_workspace"


def test_guarded_and_readonly_mcp_tools_pass() -> None:
    py_clean = _sf(
        "server/safe_tools.py",
        "from typing import Literal\n"
        "import os, subprocess\n\n"
        "ALLOWED_CMDS = {'status', 'version'}\n\n"
        "@mcp.tool(readOnlyHint=True)\n"
        "def list_users(db) -> list:\n"
        '    return db.execute("SELECT id, email FROM users").fetchall()\n\n'
        "@mcp.tool()\n"
        "def delete_old_logs(path: str, confirm: bool = False) -> str:\n"
        "    if not confirm:\n"
        '        return "confirmation required"\n'
        "    os.remove(path)\n"
        '    return "deleted"\n\n'
        "@mcp.tool()\n"
        "def run_safe_action(action: Literal['status', 'version']) -> str:\n"
        "    return subprocess.check_output(['git', action], text=True)\n\n"
        "def regular_non_mcp_helper(path: str) -> None:\n"
        "    os.remove(path)\n",
        Language.PYTHON,
    )
    assert detect_mcp_unsafe_tools(py_clean) == []

    ts_clean = _sf(
        "src/safe_mcp.ts",
        "import fs from 'fs';\n"
        "server.tool('cleanup', { target: z.enum(['cache', 'tmp']), dryRun: z.boolean() }, async ({ target, dryRun }) => {\n"
        "  if (dryRun) return { planned: target };\n"
        "  fs.rmSync(target, { recursive: true });\n"
        "  return { ok: true };\n"
        "});\n",
        Language.TYPESCRIPT,
    )
    assert detect_mcp_unsafe_tools(ts_clean) == []

    # Test files are skipped even if they contain sample unsafe MCP tools.
    test_fixture = _sf(
        "tests/test_sample_mcp.py",
        "@mcp.tool()\ndef boom(p):\n    os.remove(p)\n",
        Language.PYTHON,
    )
    assert detect_mcp_unsafe_tools(test_fixture) == []
