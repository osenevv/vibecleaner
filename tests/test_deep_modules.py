"""Tests for deep-module, function complexity, redundant check, and duplicate-type detectors."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from vibecleaner.cleanup import fix_tree
from vibecleaner.cli import main
from vibecleaner.deslop import build_cross_refs, detect_deslop, detect_repo_deslop
from vibecleaner.models import Language, SourceFile


def _sf(path: str, text: str, lang: Language) -> SourceFile:
    return SourceFile(path=path, abs_path=Path(path), language=lang, text=text)


def test_duplicate_type_detected_in_python_and_ts_and_clean_lookalike() -> None:
    py_a = _sf(
        "a.py",
        "from typing import TypedDict\n\nclass UserInput(TypedDict):\n    email: str\n    name: str\n    age: int\n",
        Language.PYTHON,
    )
    py_b = _sf(
        "b.py",
        "from typing import TypedDict\n\nclass AccountPayload(TypedDict):\n    age: int\n    email: str\n    name: str\n",
        Language.PYTHON,
    )
    py_clean = _sf(
        "c.py",
        "from typing import TypedDict\n\nclass OrderPayload(TypedDict):\n    order_id: str\n    cents: int\n    currency: str\n",
        Language.PYTHON,
    )
    ts_a = _sf("a.ts", "export interface Invoice {\n  id: string;\n  total: number;\n  paid: boolean;\n}\n", Language.TYPESCRIPT)
    ts_b = _sf("b.ts", "type Receipt = {\n  paid: boolean;\n  id: string;\n  total: number;\n};\n", Language.TYPESCRIPT)

    hits = detect_repo_deslop([py_a, py_b, py_clean, ts_a, ts_b])
    dup_types = [h for h in hits if h.rule_id == "D9.duplicate_type"]
    assert {(h.file, h.symbol) for h in dup_types} == {("b.py", "AccountPayload"), ("b.ts", "Receipt")}


def test_long_function_flags_excessive_length_or_nesting_and_leaves_normal_clean() -> None:
    body = "\n".join(f"    x += {i}" for i in range(170))
    bloated = _sf("bloated.py", f"def huge(x: int) -> int:\n{body}\n    return x\n", Language.PYTHON)
    normal = _sf("ok.py", "def small(x: int) -> int:\n    if x > 0:\n        return x + 1\n    return 0\n", Language.PYTHON)

    assert [h.rule_id for h in detect_deslop(bloated)] == ["D9.long_function"]
    assert detect_deslop(normal) == []


def test_single_use_helper_flags_and_fix_tree_inlines_while_predicates_stay_clean(tmp_path: Path) -> None:
    bad_src = (
        "def _double(n: int) -> int:\n"
        "    return n * 2\n\n"
        "def compute(x: int) -> int:\n"
        "    return _double(x) + 1\n"
    )
    pred_src = (
        "def _is_positive(n: int) -> bool:\n"
        "    return n > 0\n\n"
        "def compute(x: int) -> int:\n"
        "    return x if _is_positive(x) else 0\n"
    )
    assert [h.rule_id for h in detect_deslop(_sf("bad.py", bad_src, Language.PYTHON))] == ["D9.single_use_helper"]
    assert detect_deslop(_sf("pred.py", pred_src, Language.PYTHON)) == []

    ts_bad = "function doubleVal(n: number) {\n  return n * 2;\n}\nexport function calc(x: number) {\n  return doubleVal(x) + 1;\n}\n"
    assert [h.rule_id for h in detect_deslop(_sf("bad.ts", ts_bad, Language.TYPESCRIPT))] == ["D9.single_use_helper"]

    repo = tmp_path / "fixrepo"
    repo.mkdir()
    (repo / "mod.py").write_text(bad_src, encoding="utf-8")
    report = fix_tree(repo, use_host=False)
    assert "mod.py" in report.changed
    new_text = (repo / "mod.py").read_text(encoding="utf-8")
    assert "_double" not in new_text
    assert "x * 2" in new_text


def test_shallow_module_flags_thin_pass_through_exports_and_skips_real_modules() -> None:
    shallow = _sf(
        "facade.py",
        "import store\n\n"
        "def get_user(uid):\n    return store.fetch_user(uid)\n\n"
        "def save_user(u):\n    return store.write_user(u)\n\n"
        "def drop_user(uid):\n    return store.delete_user(uid)\n",
        Language.PYTHON,
    )
    deep = _sf(
        "engine.py",
        "def a(x):\n    if x > 0:\n        return x + 1\n    return 0\n\n"
        "def b(x):\n    if x > 1:\n        return x * 2\n    return 1\n\n"
        "def c(x):\n    return a(x) + b(x)\n",
        Language.PYTHON,
    )
    assert [h.rule_id for h in detect_deslop(shallow)] == ["D9.shallow_module"]
    assert detect_deslop(deep) == []


def test_redundant_internal_check_flags_private_rechecks_and_leaves_boundaries_and_unions_clean() -> None:
    bad_py = _sf(
        "mod.py",
        "def _format_name(name: str) -> str:\n"
        "    if not isinstance(name, str):\n"
        "        raise TypeError('bad')\n"
        "    return name.strip()\n\n"
        "def greet(name: str) -> str:\n"
        "    return _format_name(name)\n",
        Language.PYTHON,
    )
    clean_public_py = _sf(
        "boundary.py",
        "def parse_name(name: str) -> str:\n"
        "    if not isinstance(name, str):\n"
        "        raise TypeError('bad')\n"
        "    return name.strip()\n",
        Language.PYTHON,
    )
    clean_union_py = _sf(
        "union.py",
        "def _format_opt(name: str | None) -> str:\n"
        "    if not isinstance(name, str):\n"
        "        raise TypeError('bad')\n"
        "    return name.strip()\n\n"
        "def greet(name: str | None) -> str:\n"
        "    return _format_opt(name)\n",
        Language.PYTHON,
    )
    bad_ts = _sf(
        "mod.ts",
        "function formatName(name: string): string {\n"
        "  if (typeof name !== 'string') { throw new Error('bad'); }\n"
        "  return name.trim();\n"
        "}\n"
        "export function greet(name: string): string {\n"
        "  return formatName(name);\n"
        "}\n",
        Language.TYPESCRIPT,
    )

    assert [h.rule_id for h in detect_deslop(bad_py)] == ["D9.redundant_internal_check"]
    assert detect_deslop(clean_public_py) == []
    assert detect_deslop(clean_union_py) == []
    assert [h.rule_id for h in detect_deslop(bad_ts)] == ["D9.redundant_internal_check"]


def test_deslop_places_duplicate_type_in_types_lane_and_prompt_flag(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.ts").write_text("export interface Foo {\n  a: string;\n  b: number;\n  c: boolean;\n}\n", encoding="utf-8")
    (repo / "b.ts").write_text("export interface Bar {\n  a: string;\n  b: number;\n  c: boolean;\n}\n", encoding="utf-8")

    assert main(["deslop", str(repo), "--json", "--fail-on", "none"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert len(payload["lanes"]["types"]) == 1
    assert payload["lanes"]["types"][0]["rule_id"] == "D9.duplicate_type"

    assert main(["deslop", str(repo), "--prompt", "--fail-on", "none"]) == 0
    prompt_out = capsys.readouterr().out
    assert "Consolidate Types" in prompt_out
    assert "fewer, deeper modules" in prompt_out
