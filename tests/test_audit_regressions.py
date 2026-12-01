"""Consolidated regression checks for scan, fix, imports, and interface workflow."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from pathcmd import install_path_command

from vibecleaner.cleanup import fix_tree
from vibecleaner.deslop import detect_repo_deslop
from vibecleaner.fix_contract import Verdict
from vibecleaner.imports import _toml_deps
from vibecleaner.models import Language, SourceFile
from vibecleaner.runtime.browser import check_html_file_in_browser
from vibecleaner.workflow.interface import MANDATORY_AGENT_RULES


def test_legacy_fallback_and_toml_metadata_false_positive_guards() -> None:
    a = SourceFile("pkg/deslop.py", Path("pkg/deslop.py"), Language.PYTHON, "def _python_unused():\n    return 1\n")
    b = SourceFile("pkg/det.py", Path("pkg/det.py"), Language.PYTHON, "def _deprecated_python():\n    return 2\n")
    c = SourceFile("pkg/struct.py", Path("pkg/struct.py"), Language.PYTHON, "def _python():\n    return 3\n")
    assert detect_repo_deslop([a, b, c]) == []

    toml = (
        '[project]\n'
        'name = "vibecleaner"\n'
        'authors = [{ name = "Vladimir Osenev" }]\n'
        'dependencies = ["rich>=13.7", "pathspec>=0.12"]\n'
        '[project.optional-dependencies]\n'
        'dev = ["pytest>=8"]\n'
    )
    deps = _toml_deps(toml)
    assert deps == {"rich", "pathspec", "pytest"}
    assert "vladimir" not in deps
    assert "Keep documentation concise and factual. Do not use punchy slogans or promotional language." in MANDATORY_AGENT_RULES


def test_fix_writes_interface_instruction_once_and_browser_fallback_is_clean(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    page = tmp_path / "index.html"
    page.write_text(
        "<!DOCTYPE html><html><head><meta name='viewport' content='width=device-width, initial-scale=1'></head>"
        "<body><h1>Invoice</h1><button>Pay $10</button></body></html>\n",
        encoding="utf-8",
    )
    assert check_html_file_in_browser(page).verdict in {Verdict.PASS, Verdict.ESCALATE}

    outside = tmp_path.parent / "host-bin"
    log = outside / "argv.log"
    install_path_command(
        outside,
        "claude",
        "import pathlib, sys\n"
        f"path = pathlib.Path({str(log)!r})\n"
        "prior = path.read_text(encoding='utf-8') if path.exists() else ''\n"
        "path.write_text(prior + '\\n'.join(sys.argv) + '\\n---\\n', encoding='utf-8')\n",
    )
    monkeypatch.setenv("VIBECLEANER_HOST", "claude-code")
    monkeypatch.setenv("PATH", f"{outside}{os.pathsep}{os.environ.get('PATH', '')}")
    report = fix_tree(tmp_path, use_host=True)
    assert report.host == "ran"
    recorded = log.read_text(encoding="utf-8")
    assert recorded.count("\n---\n") == 1
    assert "Follow the instruction at " in recorded
    assert len(recorded) < 2000
