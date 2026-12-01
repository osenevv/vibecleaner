"""Starter project-rule presets for React, Next.js, and FastAPI repositories."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from vibecleaner.project_rules import (
    ProjectRulesError,
    add_boundary_rule,
    add_pattern_rule,
    load_project_rules,
)

PRESET_NAMES: tuple[str, ...] = ("react", "nextjs", "fastapi")

_PATTERN_PRESETS: dict[str, tuple[dict[str, object], ...]] = {
    "react": (
        {
            "rule_id": "useeffect-internal",
            "pattern": r"useEffect\s*\(",
            "include": ["**/*.ts", "**/*.tsx", "**/*.js", "**/*.jsx"],
            "exclude": ["framework/**", "hooks/**"],
            "severity": "high",
            "category": "slop",
            "message": "useEffect is restricted to framework internals and custom hooks",
            "learned_from": "Preset react: components used ad-hoc useEffect for data fetching or derived state.",
            "lane": "ai-slop",
        },
        {
            "rule_id": "no-raw-fetch-in-ui",
            "pattern": r"\bfetch\s*\(",
            "include": ["components/**/*.ts", "components/**/*.tsx"],
            "exclude": [],
            "severity": "medium",
            "category": "slop",
            "message": "UI components must use the typed API client instead of raw HTTP calls",
            "learned_from": "Preset react: UI components made direct HTTP calls.",
            "lane": "ai-slop",
        },
    ),
    "fastapi": (
        {
            "rule_id": "api-no-print",
            "pattern": r"\bprint\s*\(",
            "include": ["app/**/*.py", "api/**/*.py", "routes/**/*.py"],
            "exclude": [],
            "severity": "medium",
            "category": "slop",
            "message": "Use the structured logger instead of print() in API modules",
            "learned_from": "Preset fastapi: route handlers used print() instead of structured logging.",
            "lane": "ai-slop",
        },
        {
            "rule_id": "routes-no-raw-sql",
            "pattern": r"""\btext\s*\(\s*f["']""",
            "include": ["**/*.py"],
            "exclude": ["tests/**"],
            "severity": "high",
            "category": "security",
            "message": "Never interpolate f-strings into SQLAlchemy text(); use bound parameters",
            "learned_from": "Preset fastapi: raw f-string SQL passed to text().",
            "lane": "ai-slop",
        },
    ),
}

_BOUNDARY_PRESETS: dict[str, tuple[dict[str, object], ...]] = {
    "nextjs": (
        {
            "rule_id": "ui-no-db",
            "from_globs": ["components/**"],
            "forbid": ["lib/db", "../lib/db", "@prisma/client"],
            "severity": "high",
            "message": "UI components may not import the database layer directly",
            "learned_from": "Preset nextjs: a UI component imported database internals.",
        },
    ),
}


def apply_presets(root: Path, presets: Iterable[str]) -> list[tuple[str, str]]:
    """Idempotently install starter rules for ``presets`` into ``.vibecleaner/rules.json``."""
    resolved = Path(root).expanduser().resolve()
    chosen: list[str] = []
    for name in presets:
        if name not in PRESET_NAMES:
            raise ProjectRulesError(f"unknown preset {name!r}; expected one of {', '.join(PRESET_NAMES)}")
        if name == "nextjs" and "react" not in chosen:
            chosen.append("react")
        if name not in chosen:
            chosen.append(name)

    existing = {rule.id for rule in load_project_rules(resolved).rules}
    outcomes: list[tuple[str, str]] = []
    for preset in chosen:
        for spec in _PATTERN_PRESETS.get(preset, ()):
            _ensure_pattern(resolved, existing, outcomes, **spec)  # type: ignore[arg-type]
        for spec in _BOUNDARY_PRESETS.get(preset, ()):
            _ensure_boundary(resolved, existing, outcomes, **spec)  # type: ignore[arg-type]

    load_project_rules(resolved)
    return outcomes


def _ensure_pattern(
    root: Path,
    existing: set[str],
    outcomes: list[tuple[str, str]],
    *,
    rule_id: str,
    pattern: str,
    include: list[str],
    exclude: list[str],
    severity: str,
    category: str,
    message: str,
    learned_from: str,
    lane: str,
) -> None:
    if rule_id in existing:
        outcomes.append((rule_id, "exists"))
        return
    add_pattern_rule(
        root,
        rule_id,
        pattern,
        message,
        include=include,
        exclude=exclude,
        severity=severity,
        category=category,
        learned_from=learned_from,
        lane=lane,
    )
    existing.add(rule_id)
    outcomes.append((rule_id, "added"))


def _ensure_boundary(
    root: Path,
    existing: set[str],
    outcomes: list[tuple[str, str]],
    *,
    rule_id: str,
    from_globs: list[str],
    forbid: list[str],
    severity: str,
    message: str,
    learned_from: str,
) -> None:
    if rule_id in existing:
        outcomes.append((rule_id, "exists"))
        return
    add_boundary_rule(
        root,
        rule_id,
        from_globs,
        forbid,
        message,
        severity=severity,
        learned_from=learned_from,
    )
    existing.add(rule_id)
    outcomes.append((rule_id, "added"))
