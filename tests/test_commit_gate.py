"""Tests for green-test commit gate, pre-commit hooks, start ESCALATE guard, and agent PreToolUse hooks."""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from gitutil import hook_file, init_git
from pathcmd import assert_user_executable, find_bash, install_path_command
from vibecleaner.cli import main
from vibecleaner.fix_contract import RunOutcome
from vibecleaner.run import RunOptions, start
from vibecleaner.verify.gates import detect_gates

_ROOT = Path(__file__).resolve().parents[1]
_CLAUDE_HOOK = _ROOT / "integrations" / "claude-code" / "vibecleaner" / "hooks" / "vibecleaner-hook.sh"
_AGY_HOOK = _ROOT / "integrations" / "antigravity" / "vibecleaner" / "scripts" / "vibecleaner-hook.sh"


def _write_py_project(repo: Path, *, passing: bool, two_failures: bool = False) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    (repo / "pyproject.toml").write_text(
        "[project]\nname = 'demo'\nversion = '0.1.0'\ndependencies = []\n\n"
        "[tool.pytest.ini_options]\npythonpath = ['.']\n",
        encoding="utf-8",
    )
    (repo / "calc.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
    (repo / "tests").mkdir(exist_ok=True)
    if passing:
        body = "from calc import add\n\ndef test_one() -> None:\n    assert add(1, 2) == 3\n"
    elif two_failures:
        body = (
            "from calc import add\n\n"
            "def test_one() -> None:\n    assert add(1, 2) == 99\n\n"
            "def test_two() -> None:\n    assert add(2, 2) == 99\n"
        )
    else:
        body = "from calc import add\n\ndef test_one() -> None:\n    assert add(1, 2) == 99\n"
    (repo / "tests" / "test_calc.py").write_text(body, encoding="utf-8")


def _install_real_vibecleaner_bin(bin_dir: Path) -> None:
    bin_dir.mkdir(parents=True, exist_ok=True)
    script = bin_dir / "vibecleaner"
    script.write_text(
        f'#!/bin/sh\nexec "{Path(sys.executable).as_posix()}" -m vibecleaner "$@"\n',
        encoding="utf-8",
        newline="\n",
    )
    script.chmod(script.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _install_tool(bin_dir: Path, name: str, source: str) -> None:
    if os.name == "nt":
        wrapper = bin_dir / name
        if not wrapper.exists():
            target = Path(source).as_posix()
            wrapper.write_text(f'#!/bin/sh\nexec "{target}" "$@"\n', encoding="utf-8", newline="\n")
            wrapper.chmod(wrapper.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        return
    dst = bin_dir / name
    if not dst.exists():
        dst.symlink_to(source)


def _tool_bin(bin_dir: Path) -> None:
    python = shutil.which("python3") or shutil.which("python")
    assert python is not None
    for name in ("git", "mktemp", "rm", "cat", "tr", "dirname"):
        src = shutil.which(name)
        assert src is not None
        _install_tool(bin_dir, name, src)
    for name in ("python3", "python"):
        _install_tool(bin_dir, name, python)


def _fake_vibecleaner(bin_dir: Path, *, code: int, stdout: str = "") -> None:
    script = bin_dir / "vibecleaner"
    script.write_text(
        f'#!/bin/sh\nprintf "%s" {stdout!r}\nexit {code}\n',
        encoding="utf-8",
        newline="\n",
    )
    script.chmod(script.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def test_gate_passes_and_blocks_on_test_or_static_failure(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo = tmp_path / "repo"
    _write_py_project(repo, passing=True)

    assert main(["gate", str(repo), "--quiet"]) == 0
    assert capsys.readouterr().out.strip() == "VIBECLEANER GATE: PASS"

    _write_py_project(repo, passing=False, two_failures=True)
    assert main(["gate", str(repo), "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["passed"] is False
    assert payload["tests_ok"] is False
    assert "pytest" in payload["gates_checked"]
    assert len(payload["failures"]) >= 2

    # Static finding blocks gate even when tests pass, unless --tests-only is passed.
    _write_py_project(repo, passing=True)
    secret = "sk_" + "live_" + "a1b2c3d4e5f6g7h8i9j0"
    (repo / "leak.py").write_text(f'KEY = "{secret}"\n', encoding="utf-8")
    assert main(["gate", str(repo), "--quiet"]) == 1
    assert "VIBECLEANER GATE: BLOCKED" in capsys.readouterr().out
    assert main(["gate", str(repo), "--tests-only", "--quiet"]) == 0
    assert capsys.readouterr().out.strip() == "VIBECLEANER GATE: PASS"


def test_gate_require_tests_and_full_suite_detection(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    bare = tmp_path / "bare"
    bare.mkdir()
    (bare / "app.py").write_text("def greet() -> str:\n    return 'hi'\n", encoding="utf-8")

    assert main(["gate", str(bare), "--quiet"]) == 0
    capsys.readouterr()
    assert main(["gate", str(bare), "--require-tests", "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["passed"] is False
    assert payload["tests_ok"] is False

    node = tmp_path / "node_pkg"
    node.mkdir()
    (node / "package.json").write_text(json.dumps({"name": "demo", "scripts": {"test": "node --test"}}), encoding="utf-8")
    assert any(g.name == "npm-test" for g in detect_gates(node, full_suite=True))


def test_init_installs_pre_commit_hook_and_real_git_commit_is_blocked_until_green(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo = tmp_path / "gitrepo"
    init_git(repo)
    _write_py_project(repo, passing=False)

    assert main(["init", str(repo), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    statuses = {item["target"]: item["status"] for item in payload["actions"]}
    assert statuses[".git/hooks/pre-commit"] == "created"
    assert statuses[".git/hooks/pre-push"] == "created"

    pre_commit = hook_file(repo, "pre-commit")
    assert_user_executable(pre_commit)
    assert "gate . --staged --quiet" in pre_commit.read_text(encoding="utf-8")

    bin_dir = tmp_path / "bin"
    _install_real_vibecleaner_bin(bin_dir)
    env = os.environ.copy()
    env["PATH"] = f"{bin_dir}{os.pathsep}{env.get('PATH', '')}"
    env["PYTHONPATH"] = str(_ROOT)

    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    blocked = subprocess.run(
        ["git", "commit", "-m", "should fail"],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert blocked.returncode != 0

    _write_py_project(repo, passing=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    passed = subprocess.run(
        ["git", "commit", "-m", "all tests green"],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert passed.returncode == 0, passed.stderr


def test_init_preserves_custom_pre_commit_unless_forced(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo = tmp_path / "custom"
    init_git(repo)
    hook = hook_file(repo, "pre-commit")
    hook.parent.mkdir(parents=True, exist_ok=True)
    hook.write_text("#!/usr/bin/env bash\necho user-hook\n", encoding="utf-8")

    assert main(["init", str(repo), "--json"]) == 0
    statuses = {item["target"]: item["status"] for item in json.loads(capsys.readouterr().out)["actions"]}
    assert statuses[".git/hooks/pre-commit"] == "skipped"
    assert "user-hook" in hook.read_text(encoding="utf-8")

    assert main(["init", str(repo), "--force", "--json"]) == 0
    statuses = {item["target"]: item["status"] for item in json.loads(capsys.readouterr().out)["actions"]}
    assert statuses[".git/hooks/pre-commit"] == "updated"
    assert "gate . --staged --quiet" in hook.read_text(encoding="utf-8")


def test_start_refuses_to_commit_when_no_tests_ran(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo = tmp_path / "no_tests"
    init_git(repo)
    secret = "sk_" + "live_" + "a1b2c3d4e5f6g7h8i9j0"
    (repo / "app.py").write_text(f'KEY = "{secret}"\n', encoding="utf-8")
    subprocess.run(["git", "add", "app.py"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-qm", "init"], cwd=repo, check=True)

    bin_dir = tmp_path / "bin"
    install_path_command(
        bin_dir,
        "claude",
        "from pathlib import Path\n"
        "Path('app.py').write_text('import os\\nKEY = os.environ[\"KEY\"]\\n', encoding='utf-8')\n",
    )
    monkeypatch.setenv("VIBECLEANER_HOST", "claude-code")
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")

    result = start(repo, RunOptions(local=False, sandbox="host"), lambda _line: None)
    assert result.outcome is RunOutcome.NEEDS_YOU
    assert "no test suite ran" in result.summary.lower()
    assert not result.commits


@pytest.mark.parametrize(
    ("hook_path", "payload_fn", "expected_block_rc", "expected_decision"),
    [
        (_CLAUDE_HOOK, lambda cmd: json.dumps({"tool_input": {"command": cmd}}), 2, "block"),
        (_AGY_HOOK, lambda cmd: json.dumps({"toolCall": {"name": "run_command", "args": {"CommandLine": cmd}}}), 0, "deny"),
    ],
)
def test_agent_pre_commit_hooks_block_untested_commits_and_noverify(
    tmp_path: Path,
    hook_path: Path,
    payload_fn,
    expected_block_rc: int,
    expected_decision: str,
) -> None:
    repo = tmp_path / "repo"
    init_git(repo)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    _tool_bin(bin_dir)

    env = os.environ.copy()
    env["PATH"] = str(bin_dir)
    bash = find_bash()

    # Non-commit command passes through immediately.
    _fake_vibecleaner(bin_dir, code=1)
    non_commit = subprocess.run(
        [bash, str(hook_path), "pre-commit"],
        cwd=repo,
        input=payload_fn("pytest -q"),
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert non_commit.returncode == 0
    assert non_commit.stdout.strip() == "{}"

    # --no-verify is always blocked even if gate would pass.
    _fake_vibecleaner(bin_dir, code=0, stdout="VIBECLEANER GATE: PASS\n")
    noverify = subprocess.run(
        [bash, str(hook_path), "pre-commit"],
        cwd=repo,
        input=payload_fn("git commit --no-verify -m nope"),
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert noverify.returncode == expected_block_rc
    assert json.loads(noverify.stdout)["decision"] == expected_decision

    # Failing gate blocks git commit.
    _fake_vibecleaner(bin_dir, code=1, stdout="FAILED test_one\n")
    blocked = subprocess.run(
        [bash, str(hook_path), "pre-commit"],
        cwd=repo,
        input=payload_fn("git commit -m wip"),
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert blocked.returncode == expected_block_rc
    assert json.loads(blocked.stdout)["decision"] == expected_decision

    # Passing gate allows git commit.
    _fake_vibecleaner(bin_dir, code=0, stdout="VIBECLEANER GATE: PASS\n")
    allowed = subprocess.run(
        [bash, str(hook_path), "pre-commit"],
        cwd=repo,
        input=payload_fn("git commit -m ok"),
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert allowed.returncode == 0
    assert allowed.stdout.strip() == "{}"
