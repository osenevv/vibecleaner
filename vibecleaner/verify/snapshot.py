"""Snapshot of tests, config, and public signatures taken before a fix."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType

from vibecleaner.verify.files import is_code_path, is_config_path, is_test_path, iter_files, read_text
from vibecleaner.verify.signatures import signature_index


EXACT_POLICY_PATHS: frozenset[str] = frozenset(
    {
        ".vibecleanerignore",
        ".vibecleaner/config.json",
        ".vibecleaner/flows.json",
        ".vibecleaner/rules.json",
    }
)


def _inside_root(root: Path, path: Path) -> bool:
    try:
        path.resolve().relative_to(root)
        return True
    except (OSError, ValueError):
        return False


@dataclass(frozen=True)
class TamperSnapshot:
    tests: Mapping[str, str]
    configs: Mapping[str, str]
    sources: Mapping[str, str]
    signatures: Mapping[str, str]


def snapshot(tree: Path) -> TamperSnapshot:
    root = Path(tree)
    tests: dict[str, str] = {}
    configs: dict[str, str] = {}
    sources: dict[str, str] = {}
    signatures: dict[str, str] = {}
    if not root.is_dir():
        return _freeze(tests, configs, sources, signatures)
    for rel, path in iter_files(root):
        text = read_text(path)
        if text is None:
            continue
        if is_test_path(rel):
            tests[rel] = text
            continue
        if is_config_path(rel):
            configs[rel] = text
            continue
        if not is_code_path(rel):
            continue
        sources[rel] = text
        for key, (encoded, _line) in signature_index(rel, text).items():
            signatures[key] = encoded
    resolved_root = root.resolve()
    for rel in sorted(EXACT_POLICY_PATHS):
        policy_path = resolved_root / rel
        if policy_path.is_symlink() or not policy_path.is_file() or not _inside_root(resolved_root, policy_path):
            continue
        text = read_text(policy_path)
        if text is not None:
            configs[rel] = text
    return _freeze(tests, configs, sources, signatures)


def restore_snapshot(before: TamperSnapshot, tree: Path) -> None:
    """Restore tracked tests, configs, and sources in ``tree`` to ``before``."""
    root = Path(tree).resolve()
    after = snapshot(root)
    tracked_before = {**before.tests, **before.configs, **before.sources}
    tracked_after = {**after.tests, **after.configs, **after.sources}
    for rel, old_text in tracked_before.items():
        if tracked_after.get(rel) != old_text:
            target = root / rel
            if target.is_symlink():
                target.unlink(missing_ok=True)
            if not _inside_root(root, target.parent):
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            if not _inside_root(root, target):
                continue
            target.write_text(old_text, encoding="utf-8", newline="")
    for rel in tracked_after:
        if rel not in tracked_before:
            target = root / rel
            if target.is_symlink() or _inside_root(root, target):
                target.unlink(missing_ok=True)


def _freeze(
    tests: dict[str, str],
    configs: dict[str, str],
    sources: dict[str, str],
    signatures: dict[str, str],
) -> TamperSnapshot:
    return TamperSnapshot(
        tests=MappingProxyType(tests),
        configs=MappingProxyType(configs),
        sources=MappingProxyType(sources),
        signatures=MappingProxyType(signatures),
    )
