"""Tests for `vibecleaner explain`, `states --mermaid`, evidence bundles, and rule presets."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from gitutil import init_git
from vibecleaner.cli import main
from vibecleaner.fix_contract import RunOutcome
from vibecleaner.run import RunOptions, start


def test_explain_reports_functions_edge_cases_and_deletion_candidates(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "auth.py").write_text(
        "def login(items):\n"
        "    first = items[0]\n"
        "    for item in items:\n"
        "        open(item)\n"
        "    return first\n\n"
        "def _dead_helper(x):\n"
        "    return x + 1\n",
        encoding="utf-8",
    )

    assert main(["explain", str(repo)]) == 0
    out = capsys.readouterr().out
    assert "2 function(s)" in out
    assert "1 deletion candidate(s)" in out
    md = (repo / "VIBECLEANER_EXPLAIN.md").read_text(encoding="utf-8")
    assert "Edge-case checklist" in md
    assert "Deletion candidate" in md

    assert main(["explain", str(repo), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["review_tier"] >= 3
    assert any("auth.py:7:_dead_helper" == c for c in payload["deletion_candidates"])

    assert main(["explain", str(repo), "--prompt"]) == 0
    prompt_out = capsys.readouterr().out
    assert "Explain each function below line by line" in prompt_out
    assert "[DELETION CANDIDATE]" in prompt_out


def test_states_mermaid_flag_and_default_compatibility(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "flow.py").write_text(
        "from enum import Enum\n\n"
        "class JobState(Enum):\n"
        "    PENDING = 'pending'\n"
        "    DONE = 'done'\n",
        encoding="utf-8",
    )

    assert main(["states", str(repo)]) == 0
    capsys.readouterr()
    plain = (repo / "VIBECLEANER_STATES.md").read_text(encoding="utf-8")
    assert "```mermaid" not in plain

    assert main(["states", str(repo), "--mermaid"]) == 0
    capsys.readouterr()
    with_mermaid = (repo / "VIBECLEANER_STATES.md").read_text(encoding="utf-8")
    assert "```mermaid" in with_mermaid
    assert "stateDiagram-v2" in with_mermaid


def test_start_writes_evidence_bundle_without_dirtying_git(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    init_git(repo)
    (repo / "README.md").write_text("Demo library.\n", encoding="utf-8")
    subprocess.run(["git", "add", "README.md"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-qm", "docs"], cwd=repo, check=True)

    result = start(repo, RunOptions(local=False, sandbox="host"), lambda _line: None)
    assert result.outcome is RunOutcome.READY
    summary = repo / ".vibecleaner" / "evidence" / "SUMMARY.md"
    assert summary.is_file()
    assert "Outcome:** `ready`" in summary.read_text(encoding="utf-8")


def test_presets_via_init_and_rule_command(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo = tmp_path / "web"
    repo.mkdir()
    (repo / "components").mkdir()
    (repo / "components" / "Widget.tsx").write_text(
        "import { useEffect } from 'react';\n"
        "export function Widget() { useEffect(() => {}, []); return null; }\n",
        encoding="utf-8",
    )
    (repo / "framework").mkdir()
    (repo / "framework" / "effect.ts").write_text(
        "export function runEffect(fn: () => void) { useEffect(fn, []); }\n",
        encoding="utf-8",
    )

    assert main(["init", str(repo), "--no-hook", "--preset", "react", "--json"]) == 0
    actions = {item["target"]: item["status"] for item in json.loads(capsys.readouterr().out)["actions"]}
    assert actions[".vibecleaner/rules.json"] == "created"

    # Idempotent second run.
    assert main(["init", str(repo), "--no-hook", "--preset", "react", "--json"]) == 0
    actions2 = {item["target"]: item["status"] for item in json.loads(capsys.readouterr().out)["actions"]}
    assert actions2[".vibecleaner/rules.json"] == "up_to_date"

    # Flags Widget.tsx and leaves framework/effect.ts clean.
    assert main(["scan", str(repo), "--mode", "off", "--no-report", "--no-cache", "--json"]) == 1
    findings = json.loads(capsys.readouterr().out)["findings"]
    assert [f["file"] for f in findings if f["rule_id"] == "P.useeffect-internal"] == ["components/Widget.tsx"]

    # FastAPI preset via `vibecleaner rule add-preset`.
    py_repo = tmp_path / "api"
    py_repo.mkdir()
    (py_repo / "routes").mkdir()
    (py_repo / "routes" / "users.py").write_text(
        'def get_users(db, uid):\n    return db.execute(text(f"SELECT * FROM users WHERE id={uid}"))\n',
        encoding="utf-8",
    )
    assert main(["rule", "add-preset", "fastapi", "--path", str(py_repo)]) == 0
    capsys.readouterr()
    assert main(["scan", str(py_repo), "--mode", "off", "--no-report", "--no-cache", "--json"]) == 1
    py_findings = json.loads(capsys.readouterr().out)["findings"]
    assert any(f["rule_id"] == "P.routes-no-raw-sql" for f in py_findings)
