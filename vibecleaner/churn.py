"""Git file-thrash / churn-without-convergence detector (D9.file_thrash)."""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from vibecleaner.collector import _is_test_unit_path
from vibecleaner.models import Finding
from vibecleaner.risk import PROD_CODE_SUFFIXES

_CODE_SUFFIXES = PROD_CODE_SUFFIXES
_GENERIC_STEMS = frozenset({"index", "route", "page", "layout", "views", "models", "main", "app", "init"})
_DEFAULT_DAYS = 14
_DEFAULT_MIN_COMMITS = 6
_DEFAULT_MIN_REWRITE_RATIO = 0.6
_MAX_CLEANUP_RATIO = 4.0
_MIN_REWRITE_LINES = 10
_TOKEN_SPLIT = re.compile(r"[^a-z0-9]+")


def git_scan_prefix(root: Path) -> str:
    """Return the normalized git subdir prefix (e.g. ``'vibecleaner/'`` or ``''``)."""
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "--show-prefix"],
            cwd=root,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return ""
    if proc.returncode != 0:
        return ""
    prefix = proc.stdout.strip().replace("\\", "/")
    if prefix and not prefix.endswith("/"):
        prefix += "/"
    return prefix


def strip_git_prefix(rel: str, prefix: str) -> str | None:
    """Convert a git-root-relative path to a scan-root-relative path, or ``None`` if outside."""
    norm = PurePosixPath(rel).as_posix()
    if not prefix:
        return norm
    if norm.startswith(prefix):
        stripped = norm[len(prefix) :]
        return stripped if stripped else None
    return None


@dataclass(frozen=True)
class FileThrashStat:
    path: str
    commits: int
    added: int
    deleted: int
    test_commits: int
    add_commits: int = 0
    del_commits: int = 0

    @property
    def rewrite_ratio(self) -> float:
        return self.deleted / max(self.added, 1)


def analyze_git_thrash(
    root: Path,
    *,
    days: int = _DEFAULT_DAYS,
) -> dict[str, FileThrashStat]:
    """Parse recent git history in a single subprocess call to measure rewrite churn per file."""
    if days < 1:
        raise ValueError("days must be at least 1")
    resolved = Path(root).expanduser().resolve()
    prefix = git_scan_prefix(resolved)
    cmd = ["git", "-c", "core.quotepath=false", "log", "--numstat", f"--since={days} days ago", "--pretty=format:COMMIT:%H"]
    try:
        proc = subprocess.run(
            cmd,
            cwd=resolved,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return {}
    if proc.returncode != 0 or not proc.stdout.strip():
        return {}

    commits: list[list[tuple[str, str | None, int, int]]] = []
    current: list[tuple[str, str | None, int, int]] = []
    for raw_line in proc.stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("COMMIT:"):
            if current:
                commits.append(current)
                current = []
            continue
        parts = raw_line.split("\t", 2)
        if len(parts) < 3:
            continue
        add_s, del_s, raw_path = parts[0], parts[1], parts[2]
        if add_s == "-" or del_s == "-":
            continue
        try:
            added = int(add_s)
            deleted = int(del_s)
        except ValueError:
            continue
        cleaned = _clean_git_path(raw_path)
        local_path = strip_git_prefix(cleaned, prefix)
        current.append((cleaned, local_path, added, deleted))
    if current:
        commits.append(current)

    commit_counts: dict[str, int] = {}
    added_totals: dict[str, int] = {}
    deleted_totals: dict[str, int] = {}
    add_commits: dict[str, int] = {}
    del_commits: dict[str, int] = {}
    test_counts: dict[str, int] = {}

    touched_test_paths: set[str] = set()
    for entries in commits:
        commit_tests = {full_p for full_p, _lp, _a, _d in entries if _is_test_unit_path(full_p)}
        touched_test_paths.update(commit_tests)
        prod_in_commit = sum(
            1
            for full_p, _lp, _a, _d in entries
            if not _is_test_unit_path(full_p) and PurePosixPath(full_p).suffix.lower() in _CODE_SUFFIXES
        )
        for full_path, local_path, added, deleted in entries:
            if local_path is None or _is_test_unit_path(full_path):
                continue
            if PurePosixPath(local_path).suffix.lower() not in _CODE_SUFFIXES:
                continue
            commit_counts[local_path] = commit_counts.get(local_path, 0) + 1
            added_totals[local_path] = added_totals.get(local_path, 0) + added
            deleted_totals[local_path] = deleted_totals.get(local_path, 0) + deleted
            if added > 0:
                add_commits[local_path] = add_commits.get(local_path, 0) + 1
            if deleted > 0:
                del_commits[local_path] = del_commits.get(local_path, 0) + 1
            if commit_tests and (_matching_test_touched(local_path, commit_tests) or prod_in_commit == 1):
                test_counts[local_path] = test_counts.get(local_path, 0) + 1

    stats: dict[str, FileThrashStat] = {}
    for path, count in commit_counts.items():
        if PurePosixPath(path).is_absolute():
            continue
        candidate = (resolved / path).resolve()
        if not candidate.is_relative_to(resolved) or not candidate.is_file():
            continue
        t_count = test_counts.get(path, 0)
        if t_count == 0 and _matching_test_touched(path, touched_test_paths):
            t_count = 1
        stats[path] = FileThrashStat(
            path=path,
            commits=count,
            added=added_totals[path],
            deleted=deleted_totals[path],
            test_commits=t_count,
            add_commits=add_commits.get(path, 0),
            del_commits=del_commits.get(path, 0),
        )
    return stats


def detect_file_thrash(
    root: Path,
    *,
    days: int = _DEFAULT_DAYS,
    min_commits: int = _DEFAULT_MIN_COMMITS,
    min_rewrite_ratio: float = _DEFAULT_MIN_REWRITE_RATIO,
    allowed_paths: set[str] | None = None,
) -> list[Finding]:
    """Flag production files rewritten repeatedly with no corresponding test commits."""
    stats = analyze_git_thrash(root, days=days)
    findings: list[Finding] = []
    for path in sorted(stats):
        if allowed_paths is not None and path not in allowed_paths:
            continue
        stat = stats[path]
        if stat.commits < min_commits:
            continue
        if stat.add_commits < 2 or stat.del_commits < 2:
            continue
        if stat.added < _MIN_REWRITE_LINES or stat.deleted < _MIN_REWRITE_LINES:
            continue
        if stat.rewrite_ratio < min_rewrite_ratio or stat.rewrite_ratio > _MAX_CLEANUP_RATIO:
            continue
        if stat.test_commits > 0:
            continue
        findings.append(
            Finding(
                rule_id="D9.file_thrash",
                file=path,
                line=1,
                message=(
                    f"`{path}` was modified in {stat.commits} commits over {days}d "
                    f"(+{stat.added}/-{stat.deleted}, rewrite ratio {stat.rewrite_ratio:.2f}) "
                    "with zero test updates — thrashing without converging"
                ),
            )
        )
    return findings


def _matching_test_touched(prod_path: str, test_paths: set[str]) -> bool:
    pure = PurePosixPath(prod_path)
    stem = pure.stem.lower()
    if len(stem) < 3:
        return False
    stem_tokens = [tok for tok in _TOKEN_SPLIT.split(stem) if tok]
    if not stem_tokens:
        return False
    if stem in _GENERIC_STEMS:
        parent = pure.parent.name.lower()
        parent_tokens = [tok for tok in _TOKEN_SPLIT.split(parent) if tok and len(tok) >= 3]
        if not parent_tokens:
            return False
        stem_tokens = parent_tokens
    for tp in test_paths:
        tp_stem = PurePosixPath(tp).stem.lower()
        tp_tokens = [tok for tok in _TOKEN_SPLIT.split(tp_stem) if tok]
        if len(stem_tokens) == 1:
            if stem_tokens[0] in tp_tokens:
                return True
        else:
            if all(tok in tp_tokens for tok in stem_tokens):
                return True
    return False


def _clean_git_path(raw: str) -> str:
    cleaned = raw.strip().strip('"').replace("\\", "/")
    if "=>" in cleaned:
        # Handle git rename notation: dir/{old.py => new.py} or {sub => }/foo.py or old.py => new.py
        if "{" in cleaned and "}" in cleaned:
            prefix, rest = cleaned.split("{", 1)
            inner, suffix = rest.split("}", 1)
            new_part = inner.split("=>", 1)[1].strip()
            cleaned = f"{prefix}{new_part}{suffix}"
        else:
            cleaned = cleaned.split("=>", 1)[1].strip()
    cleaned = cleaned.lstrip("/")
    return PurePosixPath(cleaned).as_posix() if cleaned else ""
