---
name: defend
description: >-
  Human-in-the-loop line-by-line code comprehension and edge-case defense. Use
  after AI writes working code (or on Tier 3/4 diffs) to explain every function,
  check empty/huge/malformed inputs, and delete indefensible code.
compatibility: >-
  Requires the vibecleaner CLI on PATH.
---

# Defend

Treating AI output as final creates permanent slop. Interrogate what the code does, verify what breaks on bad inputs, and delete anything you cannot defend.

## Loop

1. Generate the scoped walkthrough and edge-case checklist:
   ```bash
   vibecleaner explain --diff main
   ```
   (Or `vibecleaner explain .` for Tier 3/4 high-risk files, or `vibecleaner explain --prompt` for a ready-to-run audit prompt.)
2. For each audited function in `VIBECLEANER_EXPLAIN.md`:
   - Explain the logic line-by-line in execution order.
   - Answer the four failure-mode checks:
     1. **Empty / null input** (empty strings, empty arrays, missing keys, `None`/`null`).
     2. **Huge input** (unbounded queries, unpaginated loops, multi-MB payloads).
     3. **Wrong / malformed input** (invalid types, schema drift, malformed JSON).
     4. **State / concurrency** (D8 retry termination, lock/resource release, races).
3. Remove every line, fallback branch, redundant internal check, or zero-caller private helper flagged as a deletion candidate that cannot be defended.
4. Run the full test + static gate before committing:
   ```bash
   vibecleaner gate .
   ```
