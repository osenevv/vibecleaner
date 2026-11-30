"""Tests for git file-thrash / churn-without-convergence detector (D9.file_thrash)."""

from __future__ import annotations

import subprocess
from pathlib import Path

from gitutil import init_git
from vibecleaner.churn import detect_file_thrash
from vibecleaner.triage import run_triage


def _commit(repo: Path, message: str) -> None:
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", message], check=True, capture_output=True)


def test_repeated_rewrites_without_tests_trigger_file_thrash(tmp_path: Path) -> None:
    init_git(tmp_path)
    target = tmp_path / "service.py"
    for i in range(7):
        body = "\n".join(f"def step_{i}_{j}(x: int) -> int:\n    return x + {i + j}\n" for j in range(10))
        target.write_text(body + "\n", encoding="utf-8")
        _commit(tmp_path, f"rewrite service v{i}")

    hits = detect_file_thrash(tmp_path)
    assert len(hits) == 1
    assert hits[0].rule_id == "D9.file_thrash"
    assert hits[0].file == "service.py"
    assert "thrashing without converging" in hits[0].message

    # Triage escalates thrashing file out of keep -> fix/rebuild.
    triage = run_triage(tmp_path)
    by_path = {m.path: m for m in triage.modules}
    assert by_path["service.py"].decision in {"fix", "rebuild"}


def test_repeated_edits_with_test_updates_do_not_flag_thrash(tmp_path: Path) -> None:
    init_git(tmp_path)
    target = tmp_path / "service.py"
    tests_dir = tmp_path / "tests"
    tests_dir.mkdir()
    test_file = tests_dir / "test_service.py"
    for i in range(7):
        body = "\n".join(f"def step_{i}_{j}(x: int) -> int:\n    return x + {i + j}\n" for j in range(10))
        target.write_text(body + "\n", encoding="utf-8")
        test_file.write_text(f"def test_v{i}():\n    assert {i} == {i}\n", encoding="utf-8")
        _commit(tmp_path, f"update service and tests v{i}")

    assert detect_file_thrash(tmp_path) == []


def test_pure_additive_feature_growth_does_not_flag_thrash(tmp_path: Path) -> None:
    init_git(tmp_path)
    target = tmp_path / "feature.py"
    lines: list[str] = []
    for i in range(7):
        lines.append(f"def handler_{i}(x: int) -> int:\n    return x + {i}\n")
        target.write_text("\n".join(lines), encoding="utf-8")
        _commit(tmp_path, f"add handler {i}")

    assert detect_file_thrash(tmp_path) == []
