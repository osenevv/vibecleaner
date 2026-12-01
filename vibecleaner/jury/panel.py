"""Specialist judges. A finding blocks only after its probe fails on the current code."""

from __future__ import annotations

import asyncio
import logging
import re
import sys
from collections.abc import Mapping, Sequence

from vibecleaner.fix_contract import (
    CheckResult,
    Evidence,
    EvidenceKind,
    FixContext,
    ProviderError,
    Verdict,
)
from vibecleaner.jury.asking import DEFAULT_JUDGE_TIMEOUT_S, complete_judge_async, iter_judges
from vibecleaner.jury.parsing import parse_model_json
from vibecleaner.jury.slices import slice_changed

log = logging.getLogger("vibecleaner.jury")

SPECIALISTS: tuple[tuple[str, str, str], ...] = (
    ("races", "concurrency and races", "Looking for races"),
    ("edge_cases", "edge cases", "Looking for edge cases"),
    ("error_handling", "error handling", "Checking error handling"),
    ("abstraction", "leaky abstractions and overcomplication", "Checking for needless complexity"),
)
NAMING_SPECIALIST: tuple[str, str, str] = (
    "naming",
    "vague or misleading identifier names",
    "Checking identifier clarity",
)
EXTENDED_SPECIALISTS: tuple[tuple[str, str, str], ...] = (*SPECIALISTS, NAMING_SPECIALIST)

DEFAULT_CONCURRENCY = 4
_SAFE_NAME = re.compile(r"[^A-Za-z0-9_]+")

_SYSTEM = (
    "You are a specialist reviewer for {title}. "
    "Look only at the changed functions and their callers. "
    'Return JSON {{"findings": [{{"file", "line", "function", "problem", "why", "change", "probe"}}]}}. '
    "probe is an optional pytest or vitest test that fails on the current code. "
    "Return an empty findings list when nothing is wrong."
)


def run_specialist(
    ctx: FixContext,
    name: str,
    title: str,
    changed: Mapping[str, frozenset[int]],
    *,
    timeout_s: float = DEFAULT_JUDGE_TIMEOUT_S,
) -> CheckResult:
    """Run one specialist reviewer synchronously."""
    return asyncio.run(run_specialist_async(ctx, name, title, changed, timeout_s=timeout_s))


async def run_specialist_async(
    ctx: FixContext,
    name: str,
    title: str,
    changed: Mapping[str, frozenset[int]],
    *,
    semaphore: asyncio.Semaphore | None = None,
    probe_lock: asyncio.Lock | None = None,
    prompt: str | None = None,
    timeout_s: float = DEFAULT_JUDGE_TIMEOUT_S,
) -> CheckResult:
    """Run one specialist reviewer asynchronously without blocking the event loop."""
    judges = iter_judges(ctx.team)
    if not judges:
        return CheckResult(name, Verdict.PASS)
    system = _SYSTEM.format(title=title)
    body = prompt if prompt is not None else (slice_changed(ctx.root, changed) or "No changed functions.")
    evidence: list[Evidence] = []
    notes: list[Evidence] = []
    for index, judge in enumerate(judges):
        try:
            if semaphore is not None:
                async with semaphore:
                    raw = await complete_judge_async(judge, system, body, json_mode=True, timeout_s=timeout_s)
            else:
                raw = await complete_judge_async(judge, system, body, json_mode=True, timeout_s=timeout_s)
        except ProviderError as exc:
            log.warning("judge %s failed for %s: %s", judge.name, name, exc)
            continue
        payload = parse_model_json(raw)
        findings = _findings(payload)
        for offset, finding in enumerate(findings):
            await _classify_async(ctx, name, finding, index * 100 + offset, evidence, notes, probe_lock=probe_lock)
    if evidence:
        return CheckResult(name, Verdict.REVISE, evidence=tuple(evidence), notes=tuple(notes))
    return CheckResult(name, Verdict.PASS, notes=tuple(notes))


async def run_panel_async(
    ctx: FixContext,
    changed: Mapping[str, frozenset[int]],
    *,
    specialists: Sequence[tuple[str, str, str]] = SPECIALISTS,
    max_concurrency: int = DEFAULT_CONCURRENCY,
    timeout_s: float = DEFAULT_JUDGE_TIMEOUT_S,
) -> CheckResult:
    """Run all specialist reviewers concurrently under an asyncio.Semaphore."""
    if not iter_judges(ctx.team) or not specialists:
        return CheckResult("jury", Verdict.PASS)
    prompt = slice_changed(ctx.root, changed) or "No changed functions."
    semaphore = asyncio.Semaphore(max(1, max_concurrency))
    probe_lock = asyncio.Lock()
    tasks = [
        run_specialist_async(
            ctx,
            name,
            title,
            changed,
            semaphore=semaphore,
            probe_lock=probe_lock,
            prompt=prompt,
            timeout_s=timeout_s,
        )
        for name, title, _status in specialists
    ]
    results = await asyncio.gather(*tasks)
    evidence: list[Evidence] = []
    notes: list[Evidence] = []
    for result in results:
        evidence.extend(result.evidence)
        notes.extend(result.notes)
    if evidence:
        return CheckResult("jury", Verdict.REVISE, evidence=tuple(evidence), notes=tuple(notes))
    return CheckResult("jury", Verdict.PASS, notes=tuple(notes))


def run_panel(
    ctx: FixContext,
    changed: Mapping[str, frozenset[int]],
    *,
    specialists: Sequence[tuple[str, str, str]] = SPECIALISTS,
    max_concurrency: int = DEFAULT_CONCURRENCY,
    timeout_s: float = DEFAULT_JUDGE_TIMEOUT_S,
) -> CheckResult:
    """Sync boundary wrapper around ``run_panel_async`` for CLI callers."""
    return asyncio.run(
        run_panel_async(
            ctx,
            changed,
            specialists=specialists,
            max_concurrency=max_concurrency,
            timeout_s=timeout_s,
        )
    )


async def _classify_async(
    ctx: FixContext,
    node: str,
    finding: dict[str, object],
    index: int,
    evidence: list[Evidence],
    notes: list[Evidence],
    *,
    probe_lock: asyncio.Lock | None = None,
) -> None:
    problem = str(finding.get("problem") or "a specialist raised a concern")
    probe = finding.get("probe")
    file = finding.get("file")
    line = finding.get("line")
    file_text = file if isinstance(file, str) else None
    line_no = line if isinstance(line, int) else None
    if not isinstance(probe, str) or not probe.strip():
        notes.append(Evidence(EvidenceKind.JUDGE_NOTE, problem, file=file_text, line=line_no))
        return
    if probe_lock is not None:
        async with probe_lock:
            command, result, suffix = await asyncio.to_thread(_run_probe, ctx, node, probe, index)
    else:
        command, result, suffix = await asyncio.to_thread(_run_probe, ctx, node, probe, index)
    if result.ok or not _real_failure(result.returncode, result.stdout + result.stderr, suffix, timed_out=result.timed_out):
        notes.append(Evidence(EvidenceKind.JUDGE_NOTE, problem, file=file_text, line=line_no))
        return
    output = f"{result.stdout}\n{result.stderr}".strip()
    evidence.append(
        Evidence(
            EvidenceKind.TEST_FAILURE,
            problem,
            file=file_text,
            line=line_no,
            command=command,
            output=output or problem,
        )
    )


def _probe_python(ctx: FixContext) -> str:
    if getattr(ctx.sandbox, "name", "") == "docker":
        return "python"
    for rel in (".venv/bin/python", "venv/bin/python", ".venv/Scripts/python.exe", "venv/Scripts/python.exe"):
        candidate = ctx.root / rel
        if candidate.is_file():
            return str(candidate)
    return sys.executable


def _run_probe(ctx: FixContext, node: str, probe: str, index: int):
    scratch = ctx.root / ".vibecleaner" / "jury"
    scratch.mkdir(parents=True, exist_ok=True)
    suffix = ".ts" if "vitest" in probe or "from 'vitest'" in probe else ".py"
    safe_node = _SAFE_NAME.sub("_", node).strip("_") or "jury"
    path = scratch / f"probe_{safe_node}_{index}{suffix}"
    path.write_text(_body(probe, suffix), encoding="utf-8")
    relative = path.relative_to(ctx.root).as_posix()
    if suffix == ".py":
        command = (
            _probe_python(ctx),
            "-m",
            "pytest",
            "-q",
            "--tb=line",
            "-p",
            "no:cacheprovider",
            "--noconftest",
            "--rootdir",
            str(ctx.root),
            relative,
        )
    else:
        command = ("npx", "vitest", "run", relative)
    result = ctx.sandbox.run(command, cwd=ctx.root, timeout_s=30)
    if result.ok or not _real_failure(result.returncode, result.stdout + result.stderr, suffix, timed_out=result.timed_out):
        path.unlink(missing_ok=True)
    return command, result, suffix


def _body(probe: str, suffix: str) -> str:
    if "def test_" in probe or "it(" in probe or "test(" in probe:
        return probe if probe.endswith("\n") else probe + "\n"
    if suffix == ".py":
        return f"def test_probe():\n    {probe.strip()}\n"
    return probe


def _findings(payload: object) -> list[dict[str, object]]:
    if isinstance(payload, dict):
        rows = payload.get("findings", [])
    elif isinstance(payload, list):
        rows = payload
    else:
        return []
    if not isinstance(rows, list):
        return []
    return [row for row in rows if isinstance(row, dict)]


def _real_failure(returncode: int, output: str, suffix: str = ".py", *, timed_out: bool = False) -> bool:
    if timed_out or returncode in {126, 127}:
        return False
    if suffix == ".py" and returncode in {2, 3, 4, 5}:
        return False
    if "No module named pytest" in output or "No module named vitest" in output:
        return False
    if "not found" in output.lower() and "vitest" in output.lower():
        return False
    return True
