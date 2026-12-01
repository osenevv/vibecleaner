"""Human-in-the-loop line-by-line explanation, edge-case audit, and deletion candidates."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from pathlib import Path

from tree_sitter import Node

from vibecleaner.collector import _is_test_unit_path, collect
from vibecleaner.deslop import build_cross_refs
from vibecleaner.deterministic import run_deterministic
from vibecleaner.models import Finding, Language, RiskTier, SourceFile
from vibecleaner.risk import classify_file, route_review
from vibecleaner.ts_parse import node_text, parse_python_ast, parse_root, walk_tree

_CODE_LANGS = frozenset({Language.PYTHON, Language.TYPESCRIPT, Language.TSX, Language.JAVASCRIPT})
_DELETION_RULES = frozenset({"D9.unused_private", "D9.single_use_helper", "D6a.passthrough_wrapper"})
_IO_PAT = re.compile(r"\b(?:fetch|axios|requests\.|httpx\.|subprocess|execute|executemany|query|open)\s*\(")
_EMPTY_RISK_RE = re.compile(r"\[\s*0\s*\]|\.split\s*\(|\bnext\s*\(")
_UNBOUNDED_LOOP_RE = re.compile(r"\b(?:while\s*\(?\s*(?:True|true)|for\s+|for\s*\()")


@dataclass(frozen=True)
class FunctionAudit:
    """Line-by-line review card and edge-case checklist for one function."""

    file: str
    name: str
    start_line: int
    end_line: int
    signature: str
    risk_tier: str
    caller_count: int
    io_sinks: tuple[str, ...]
    catches: int
    findings: tuple[str, ...]
    edge_cases: tuple[str, ...]
    deletion_candidate: bool
    deletion_reason: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "file": self.file,
            "name": self.name,
            "start_line": self.start_line,
            "end_line": self.end_line,
            "signature": self.signature,
            "risk_tier": self.risk_tier,
            "caller_count": self.caller_count,
            "io_sinks": list(self.io_sinks),
            "catches": self.catches,
            "findings": list(self.findings),
            "edge_cases": list(self.edge_cases),
            "deletion_candidate": self.deletion_candidate,
            "deletion_reason": self.deletion_reason,
        }


@dataclass(frozen=True)
class ExplainReport:
    """Scoped human-comprehension report for Tier 3/4 files or diffs."""

    root: Path
    scope: str
    review_tier: int
    review_reason: str
    files: tuple[str, ...]
    functions: tuple[FunctionAudit, ...]

    @property
    def deletion_candidates(self) -> tuple[FunctionAudit, ...]:
        return tuple(fn for fn in self.functions if fn.deletion_candidate)

    def to_dict(self) -> dict[str, object]:
        return {
            "root": str(self.root),
            "scope": self.scope,
            "review_tier": self.review_tier,
            "review_reason": self.review_reason,
            "files": list(self.files),
            "deletion_candidates": [f"{fn.file}:{fn.start_line}:{fn.name}" for fn in self.deletion_candidates],
            "functions": [fn.to_dict() for fn in self.functions],
        }


def build_explain_report(
    root: Path,
    *,
    diff_base: str | None = None,
    files: list[str] | None = None,
) -> ExplainReport:
    """Build a human-review walkthrough and edge-case audit for high-risk or changed functions."""
    resolved = Path(root).expanduser().resolve()
    ctx = collect(resolved, diff_base=diff_base)
    findings = run_deterministic(ctx)
    review = route_review(ctx.files, findings, ctx.changed_files)
    by_path = {sf.path: sf for sf in ctx.files if sf.language in _CODE_LANGS and not _is_test_unit_path(sf.path)}

    target_paths, scope = _select_target_paths(resolved, by_path, review.human_review, diff_base=diff_base, files=files, changed=ctx.changed_files)
    cross_refs = build_cross_refs(ctx.files)
    findings_by_file: dict[str, list[Finding]] = {}
    for item in findings:
        findings_by_file.setdefault(item.file, []).append(item)

    audits: list[FunctionAudit] = []
    for rel in target_paths:
        sf = by_path.get(rel)
        if sf is None:
            continue
        audits.extend(_audit_source_file(sf, findings_by_file.get(rel, []), cross_refs))

    return ExplainReport(
        root=resolved,
        scope=scope,
        review_tier=review.tier,
        review_reason=review.reason,
        files=tuple(target_paths),
        functions=tuple(audits),
    )


def build_explain_prompt(report: ExplainReport) -> str:
    """Render a copy-paste prompt forcing line-by-line explanation and edge-case defense."""
    if not report.functions:
        return "No target functions found in scope."
    lines = [
        "Explain each function below line by line. For each one, state what breaks if input is empty, huge, or malformed, and delete any lines or helpers you cannot defend.",
        "",
        f"Review tier: {report.review_tier} ({report.review_reason})",
        "Targets:",
    ]
    for fn in report.functions:
        tag = " [DELETION CANDIDATE]" if fn.deletion_candidate else ""
        lines.append(f"- {fn.file}:{fn.start_line}-{fn.end_line} `{fn.name}` (risk={fn.risk_tier}, callers~{fn.caller_count}){tag}")
        for q in fn.edge_cases[:3]:
            lines.append(f"  - {q}")
    lines.extend(
        [
            "",
            "Rules:",
            "- Walk the code in execution order and cite exact lines.",
            "- State assumptions for empty/null, oversized, and wrong-type inputs.",
            "- Remove dead branches, redundant internal checks, or undefended helpers, then run `vibecleaner gate .`.",
        ]
    )
    return "\n".join(lines)


def render_explain_markdown(report: ExplainReport) -> str:
    """Render ``ExplainReport`` to Markdown for human review."""
    lines = [
        "# VibeCleaner Line-by-Line & Edge-Case Audit",
        "",
        f"- **Scope:** {report.scope}",
        f"- **Review tier:** {report.review_tier} ({report.review_reason})",
        f"- **Files in scope:** {len(report.files)}",
        f"- **Functions audited:** {len(report.functions)}",
        f"- **Deletion candidates:** {len(report.deletion_candidates)}",
        "",
    ]
    if not report.functions:
        lines.append("No code functions in scope.")
        lines.append("")
        return "\n".join(lines)

    for fn in report.functions:
        flag = f" — **Deletion candidate** ({fn.deletion_reason})" if fn.deletion_candidate else ""
        lines.append(f"## `{fn.file}:{fn.start_line}-{fn.end_line}` `{fn.name}`{flag}")
        lines.append("")
        lines.append(f"- **Signature:** `{fn.signature}`")
        lines.append(f"- **File risk:** `{fn.risk_tier}` | **Observed callers/refs:** ~{fn.caller_count} | **Try/catch blocks:** {fn.catches}")
        if fn.io_sinks:
            lines.append(f"- **I/O & side-effect sinks:** {', '.join(f'`{s}`' for s in fn.io_sinks)}")
        if fn.findings:
            lines.append("- **Static findings:**")
            for f in fn.findings:
                lines.append(f"  - {f}")
        lines.append("- **Edge-case checklist:**")
        for item in fn.edge_cases:
            lines.append(f"  - {item}")
        lines.append("")

    lines.extend(["## Audit Prompt", "", "```text", build_explain_prompt(report), "```", ""])
    return "\n".join(lines)


def _select_target_paths(
    root: Path,
    by_path: dict[str, SourceFile],
    human_review: list[str],
    *,
    diff_base: str | None,
    files: list[str] | None,
    changed: list[str] | None,
) -> tuple[list[str], str]:
    if files:
        chosen: list[str] = []
        for raw in files:
            candidate = Path(raw)
            rel = (
                candidate.resolve().relative_to(root).as_posix()
                if candidate.is_absolute()
                else raw.replace("\\", "/").lstrip("./")
            )
            if rel in by_path and rel not in chosen:
                chosen.append(rel)
        return chosen, f"explicit files ({len(chosen)})"
    if diff_base and changed is not None:
        chosen = sorted(p for p in changed if p in by_path)
        return chosen, f"diff against `{diff_base}`"
    if human_review:
        chosen = [p for p in human_review if p in by_path]
        if chosen:
            return chosen, "Tier 3/4 human-review files"
    ranked = sorted(
        by_path.values(),
        key=lambda sf: (
            0 if classify_file(sf.path, sf.text) is RiskTier.HIGH else 1 if classify_file(sf.path, sf.text) is RiskTier.MEDIUM else 2,
            -sf.line_count,
            sf.path,
        ),
    )
    return [sf.path for sf in ranked[:10]], "highest-risk modules (top 10)"


def _audit_source_file(
    source: SourceFile,
    file_findings: list[Finding],
    cross_refs,
) -> list[FunctionAudit]:
    risk = classify_file(source.path, source.text).value
    if source.language == Language.PYTHON:
        spans = _python_fn_spans(source)
    else:
        spans = _ts_fn_spans(source)
    ident_counts = _ident_counts(source.text)
    audits: list[FunctionAudit] = []
    for name, start, end, signature, body_text, catches, is_private in spans:
        overlapping = [f for f in file_findings if start <= f.line <= end]
        local_refs = max(0, ident_counts.get(name, 1) - 1)
        external_mention = cross_refs.mentioned(source.path, name)
        caller_count = local_refs + (1 if external_mention else 0)
        sinks = tuple(sorted(set(_IO_PAT.findall(body_text))))
        del_reason = ""
        for item in overlapping:
            if item.rule_id in _DELETION_RULES:
                del_reason = item.rule_id
                break
        if not del_reason and is_private and caller_count == 0:
            del_reason = "private function with 0 observed callers"
        edge_cases = _edge_case_questions(body_text, signature, overlapping, sinks)
        audits.append(
            FunctionAudit(
                file=source.path,
                name=name,
                start_line=start,
                end_line=end,
                signature=signature,
                risk_tier=risk,
                caller_count=caller_count,
                io_sinks=sinks,
                catches=catches,
                findings=tuple(f"`{f.rule_id}` (line {f.line}): {f.message}" for f in overlapping),
                edge_cases=edge_cases,
                deletion_candidate=bool(del_reason),
                deletion_reason=del_reason,
            )
        )
    return audits


def _edge_case_questions(
    body_text: str,
    signature: str,
    overlapping: list[Finding],
    sinks: tuple[str, ...],
) -> tuple[str, ...]:
    questions: list[str] = []
    if _EMPTY_RISK_RE.search(body_text):
        questions.append("Empty/null input: direct indexing/splitting (`[0]`/`.split`/`next`) — what happens on empty input?")
    else:
        questions.append(f"Empty/null input: verify behavior when parameters in `{signature}` are empty or None/null.")
    if _UNBOUNDED_LOOP_RE.search(body_text) or any(f.rule_id in {"D7a.n_plus_one_loop", "D9.loop_io"} for f in overlapping):
        questions.append("Huge input: contains iteration or unpaginated work — what happens at 10,000+ items or multi-MB payloads?")
    else:
        questions.append("Huge input: confirm memory/time stays bounded on oversized inputs.")
    if sinks or any(f.rule_id in {"D7b.missing_boundary_schema", "D9.boundary_schema"} for f in overlapping):
        questions.append("Wrong/malformed input: verify schema validation and error status before reaching I/O sinks.")
    else:
        questions.append("Wrong/malformed input: verify unexpected types or malformed values fail loudly without silent corruption.")
    if any(f.rule_id.startswith("D8.") for f in overlapping):
        questions.append("State/concurrency: D8 state transition/resource finding present — prove retry exits and locks release on all paths.")
    return tuple(questions)


def _python_fn_spans(source: SourceFile) -> list[tuple[str, int, int, str, str, int, bool]]:
    try:
        tree = parse_python_ast(source.text, source.path)
    except SyntaxError:
        return []
    lines = source.text.splitlines()
    out: list[tuple[str, int, int, str, str, int, bool]] = []
    for node in tree.body:
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        start = node.lineno
        end = node.end_lineno or start
        sig = lines[start - 1].strip() if 1 <= start <= len(lines) else f"def {node.name}(...)"
        body_text = "\n".join(lines[start - 1 : end])
        catches = sum(1 for sub in ast.walk(node) if isinstance(sub, ast.ExceptHandler))
        is_private = node.name.startswith("_") and not (node.name.startswith("__") and node.name.endswith("__")) and not node.decorator_list
        out.append((node.name, start, end, sig, body_text, catches, is_private))
    return out


def _ts_fn_spans(source: SourceFile) -> list[tuple[str, int, int, str, str, int, bool]]:
    root = parse_root(source)
    if root is None:
        return []
    lines = source.text.splitlines()
    out: list[tuple[str, int, int, str, str, int, bool]] = []
    for node in root.named_children:
        exported = node.type == "export_statement"
        target = node.child_by_field_name("declaration") if exported else node
        if target is None or target.type != "function_declaration":
            continue
        name_node = target.child_by_field_name("name")
        if name_node is None:
            continue
        name = node_text(name_node)
        start = target.start_point[0] + 1
        end = target.end_point[0] + 1
        sig = lines[start - 1].strip() if 1 <= start <= len(lines) else f"function {name}(...)"
        body_text = node_text(target)
        catches = sum(1 for sub in walk_tree(target) if sub.type == "catch_clause")
        out.append((name, start, end, sig, body_text, catches, not exported))
    return out


def _ident_counts(text: str) -> dict[str, int]:
    counts: dict[str, int] = {}
    for tok in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", text):
        counts[tok] = counts.get(tok, 0) + 1
    return counts
