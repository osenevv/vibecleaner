---
name: converge
description: >-
  Systematically reduce architectural entropy across a codebase: single source
  of truth, canonical implementations, fewer deeper modules, smaller interfaces,
  and incremental green-test commits. Pair with /goal for multi-pass cleanup.
compatibility: >-
  Requires the vibecleaner CLI on PATH.
---

# Converge

Reduce architectural entropy step by step without breaking behavior or public contracts.

## Core Principles

1. **Single Source of Truth & Canonical Implementation:** Merge duplicated functions (`D9.duplicate_function`, `D6a.shotgun_surgery`), duplicated types (`D9.duplicate_type`), and repeated string contracts (`D6a.implicit_coupling`).
2. **Fewer, Deeper Modules, Smaller Interfaces:** Inline single-use one-off helpers (`D9.single_use_helper`), delete pass-through wrappers (`D6a.passthrough_wrapper`), and consolidate shallow modules (`D9.shallow_module`).
3. **Validate Once at Boundaries:** Keep schema checks at entrypoints (`D7b`, `D9.boundary_schema`) and strip redundant internal type checks (`D9.redundant_internal_check`) and rethrow/swallow-only `try/catch` (`D9.pointless_catch`, `D6a.silent_exception`).
4. **Extract Overlong Functions:** Split long or deeply nested functions (`D9.long_function`) with Extract Function.

## Loop

1. Triage the codebase to locate high-churn / rebuild modules:
   ```bash
   vibecleaner triage .
   ```
2. Generate the smell-named refactor prompt and deterministic cleanups:
   ```bash
   vibecleaner fix . --no-host
   vibecleaner deslop . --prompt
   ```
3. Plan one concern per commit. Before each edit, write a short equivalence note (same inputs, outputs, errors, side effects, order). Keep public function names and signatures intact.
4. After each refactor, verify both static checks and the **entire test suite** pass before committing:
   ```bash
   vibecleaner gate .
   ```
   Never run `git commit` while any test fails, and never pass `--no-verify`.
5. Repeat until `vibecleaner deslop .` reports `slop score 0` and `vibecleaner gate .` exits `0`.
