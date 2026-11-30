"""Tests for PR description wall-of-text / AI slop gate (D6c.pr_prose_slop)."""

from __future__ import annotations

from pathlib import Path

from vibecleaner.cli import main
from vibecleaner.prose import check_pr_description


def test_short_human_pr_description_passes() -> None:
    body = (
        "## Why\n\n"
        "Fix a null-pointer crash when webhook signatures arrive with an empty header.\n\n"
        "## Verification\n\n"
        "- Added unit test `test_empty_webhook_signature`.\n"
        "- Ran `pytest -q` (all 120 tests pass).\n"
    )
    assert check_pr_description(body) == []


def test_ai_wall_of_text_pr_description_is_flagged() -> None:
    filler_para = (
        "In today's fast-paced landscape, this comprehensive update seamlessly unlocks a "
        "next-level paradigm shift for our engineering architecture. It is important to note that "
        "this change plays a vital role and serves as a testament to our commitment. "
    )
    long_body = "\n\n".join(filler_para * 5 for _ in range(5))
    hits = check_pr_description(long_body, max_words=400)
    assert len(hits) == 1
    assert hits[0].rule_id == "D6c.pr_prose_slop"
    assert "exceeds 400-word" in hits[0].message
    assert "LLM prose tic" in hits[0].message


def test_boilerplate_checklist_and_file_dump_pr_are_flagged() -> None:
    checklist = "## Checklist\n" + "\n".join(f"- [ ] Verified item {i}" for i in range(12))
    hits = check_pr_description(checklist)
    assert len(hits) == 1
    assert "boilerplate checklist" in hits[0].message

    file_dump = "## Changed files\n" + "\n".join(f"- `src/mod_{i}.py`: updated function" for i in range(10))
    hits_dump = check_pr_description(file_dump)
    assert len(hits_dump) == 1
    assert "file-by-file diff restatement" in hits_dump[0].message


def test_cli_pr_body_integration(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
    good_pr = tmp_path / "good_pr.md"
    good_pr.write_text("Fixes off-by-one in pagination cursor.\nVerified with pytest.\n", encoding="utf-8")
    bad_pr = tmp_path / "bad_pr.md"
    bad_pr.write_text(("word " * 450).strip() + "\n", encoding="utf-8")

    assert main(["scan", str(tmp_path), "--mode", "offline", "--no-cache", "--no-report", "--quiet", "--fail-on", "medium", "--pr-body", str(good_pr)]) == 0
    assert main(["scan", str(tmp_path), "--mode", "offline", "--no-cache", "--no-report", "--quiet", "--fail-on", "medium", "--pr-body", str(bad_pr)]) == 1
    assert main(["scan", str(tmp_path), "--mode", "offline", "--no-cache", "--no-report", "--quiet", "--pr-body", str(tmp_path / "missing.md")]) == 2
