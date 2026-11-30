"""MCP tool safety gate (D5.mcp_unbounded_mutation).

Flags Python and TypeScript/JavaScript MCP tool handlers that execute
destructive or state-mutating sinks without explicit human approval,
confirmation, dry-run gating, or strict allowlist/enum bounds.
"""

from __future__ import annotations

import re

from tree_sitter import Node

from vibecleaner.collector import _is_test_unit_path
from vibecleaner.models import Finding, Language, SourceFile
from vibecleaner.preflight.code_text import code_only_text, comments_blanked
from vibecleaner.ts_parse import attr_leaf, decorator_leaf, node_text, parse_root, walk_tree

_TS_LANGS = frozenset({Language.TYPESCRIPT, Language.TSX, Language.JAVASCRIPT})
_MCP_DECORATOR_LEAVES = frozenset({"tool", "mcp_tool"})
_TS_TOOL_REGISTRARS = frozenset({"tool", "registerTool", "addTool", "add_tool"})

# String-sensitive sinks (matched on comment/docstring-stripped text).
_STRING_MUTATION_SINKS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "SQL mutation",
        re.compile(
            r"\b(?:DELETE\s+FROM|INSERT\s+INTO|DROP\s+(?:TABLE|DATABASE|SCHEMA|INDEX)|TRUNCATE\s+(?:TABLE\s+)?[^\s;]+|ALTER\s+TABLE|UPDATE\s+[^\s;]+\s+SET)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "filesystem mutation",
        re.compile(
            r"\bopen\s*\([^)\n]+,\s*(?:mode\s*=\s*)?['\"][^'\"]*[wax+][^'\"]*['\"]"
        ),
    ),
    (
        "mutating HTTP request",
        re.compile(
            r"method\s*[:=]\s*['\"](?:POST|PUT|PATCH|DELETE)['\"]",
            re.IGNORECASE,
        ),
    ),
)
# Code-API sinks (matched on code-only text with strings blanked so help/error messages don't FP).
_CODE_MUTATION_SINKS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "shell execution",
        re.compile(
            r"\b(?:subprocess\.(?:run|Popen|call|check_output|check_call)|asyncio\.create_subprocess_(?:exec|shell)|os\.(?:system|popen)|child_process\.(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)|(?<!\.)(?:execSync|spawnSync|execFileSync)\s*\()"
        ),
    ),
    (
        "filesystem mutation",
        re.compile(
            r"\b(?:os\.(?:remove|unlink|rmdir)|shutil\.(?:rmtree|move)|fs\.(?:rmSync|unlinkSync|writeFileSync|writeFile|rm|unlink)|fs\.promises\.(?:rm|unlink|writeFile)|(?<!\.)(?:rmSync|unlinkSync|writeFileSync)\s*\()|\.(?:unlink|write_text|write_bytes)\s*\("
        ),
    ),
    (
        "mutating HTTP request",
        re.compile(
            r"\b(?:requests|httpx|axios|session)\.(?:post|put|patch|delete)\s*\(",
            re.IGNORECASE,
        ),
    ),
)
_BARE_SHELL_IMPORT = re.compile(r"""from\s+['"](?:node:)?child_process['"]|require\(\s*['"](?:node:)?child_process['"]\s*\)""")
_BARE_SHELL_CALL = re.compile(r"(?<!\.)\b(?:exec|spawn|execFile)\s*\(")
_BARE_FS_IMPORT = re.compile(r"""from\s+['"](?:node:)?fs(?:/promises)?['"]|require\(\s*['"](?:node:)?fs(?:/promises)?['"]\s*\)""")
_BARE_FS_CALL = re.compile(r"(?<!\.)\b(?:rm|unlink|writeFile|rmdir)\s*\(")

# Explicit oversight / bounding signals checked against code-only text (comments & strings blanked).
_CODE_GUARD_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\b(?:confirm(?:ed|ation)?|require_approval|human_approval|approval_token|dry_run|dryRun|elicit(?:ation)?)\b",
        re.IGNORECASE,
    ),
    re.compile(r"\b(?:ALLOWLIST|ALLOWED_[A-Z0-9_]+|SAFE_[A-Z0-9_]+)\b"),
)
# Bounded Literal / z.enum guard on an action/target/command parameter (not output format/locale/theme).
_NON_GUARD_ENUM_PARAMS = frozenset({"format", "fmt", "output", "encoding", "locale", "lang", "language", "theme", "sort", "order"})
_ENUM_PARAM_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(?:Literal\s*\[|z\.enum\s*\()")
_UNBOUNDED_STR_PARAM_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(?:str\b|z\.string\s*\()")
_READONLY_HINT = re.compile(r"['\"]?readOnlyHint['\"]?\s*[:=]\s*(?:True|true)\b")


def detect_mcp_unsafe_tools(source: SourceFile) -> list[Finding]:
    """Detect MCP tool handlers that perform unbounded state mutation."""
    if _is_test_unit_path(source.path):
        return []
    if source.language is Language.PYTHON:
        return _python_mcp_tools(source)
    if source.language in _TS_LANGS:
        return _script_mcp_tools(source)
    return []


def _slice_span(text_bytes: bytes, node: Node) -> str:
    return text_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _python_mcp_tools(source: SourceFile) -> list[Finding]:
    root = parse_root(source)
    if root is None:
        return []
    stripped_bytes = comments_blanked(source).encode("utf-8")
    code_bytes = code_only_text(source).encode("utf-8")
    func_defs: dict[str, Node] = {}
    for child in root.named_children:
        target = child.child_by_field_name("definition") if child.type == "decorated_definition" else child
        if target is not None and target.type == "function_definition":
            name_node = target.child_by_field_name("name")
            if name_node is not None:
                func_defs[node_text(name_node)] = target

    findings: list[Finding] = []
    seen: set[tuple[int, str]] = set()

    for node in walk_tree(root):
        if node.type == "decorated_definition":
            decs = [child for child in node.named_children if child.type == "decorator"]
            tool_dec = next((dec for dec in decs if _is_py_mcp_decorator(dec)), None)
            if tool_dec is None:
                continue
            defn = node.child_by_field_name("definition")
            if defn is None or defn.type != "function_definition":
                continue
            name_node = defn.child_by_field_name("name")
            tool_name = node_text(name_node) if name_node is not None else "tool"
            dec_text = "\n".join(_slice_span(stripped_bytes, dec) for dec in decs)
            dec_code = "\n".join(_slice_span(code_bytes, dec) for dec in decs)
            body_stripped = _slice_span(stripped_bytes, defn)
            body_code = _slice_span(code_bytes, defn)
            line = defn.start_point[0] + 1
            finding = _evaluate_tool(source.path, line, tool_name, dec_text, dec_code, body_stripped, body_code)
            if finding is not None and (line, tool_name) not in seen:
                seen.add((line, tool_name))
                findings.append(finding)
        elif node.type == "call":
            func = node.child_by_field_name("function")
            if func is None or attr_leaf(func) != "add_tool":
                continue
            call_stripped = _slice_span(stripped_bytes, node)
            call_code = _slice_span(code_bytes, node)
            body_stripped = call_stripped
            body_code = call_code
            tool_name = "add_tool"
            args = node.child_by_field_name("arguments")
            if args is not None:
                for arg in args.named_children:
                    candidate = arg
                    if arg.type == "keyword_argument":
                        val = arg.child_by_field_name("value")
                        if val is not None:
                            candidate = val
                    if candidate.type == "identifier":
                        ref_name = node_text(candidate)
                        if ref_name in func_defs:
                            target = func_defs[ref_name]
                            tool_name = ref_name
                            body_stripped = call_stripped + "\n" + _slice_span(stripped_bytes, target)
                            body_code = call_code + "\n" + _slice_span(code_bytes, target)
                            break
            line = node.start_point[0] + 1
            finding = _evaluate_tool(source.path, line, tool_name, call_stripped, call_code, body_stripped, body_code)
            if finding is not None and (line, tool_name) not in seen:
                seen.add((line, tool_name))
                findings.append(finding)
    return findings


def _is_py_mcp_decorator(decorator: Node) -> bool:
    return decorator_leaf(decorator) in _MCP_DECORATOR_LEAVES


def _script_top_func_defs(root: Node) -> dict[str, Node]:
    func_defs: dict[str, Node] = {}
    for child in root.named_children:
        target = child.child_by_field_name("declaration") if child.type == "export_statement" else child
        if target is None:
            continue
        if target.type == "function_declaration":
            name_node = target.child_by_field_name("name")
            if name_node is not None:
                func_defs[node_text(name_node)] = target
        elif target.type in {"lexical_declaration", "variable_declaration"}:
            for decl in target.named_children:
                if decl.type != "variable_declarator":
                    continue
                name_node = decl.child_by_field_name("name")
                value_node = decl.child_by_field_name("value")
                if name_node is not None and value_node is not None and value_node.type in {"arrow_function", "function_expression"}:
                    func_defs[node_text(name_node)] = value_node
    return func_defs


def _find_top_switch(handler_node: Node) -> Node | None:
    for child in walk_tree(handler_node):
        if child.type == "switch_statement":
            return child
    return None


def _inline_called_helpers(
    node: Node,
    func_defs: dict[str, Node],
    stripped_bytes: bytes,
    code_bytes: bytes,
) -> tuple[str, str]:
    extra_stripped: list[str] = []
    extra_code: list[str] = []
    seen_names: set[str] = set()
    for child in walk_tree(node):
        if child.type == "call_expression":
            callee = child.child_by_field_name("function")
            if callee is not None and callee.type == "identifier":
                name = node_text(callee)
                if name in func_defs and name not in seen_names:
                    seen_names.add(name)
                    extra_stripped.append(_slice_span(stripped_bytes, func_defs[name]))
                    extra_code.append(_slice_span(code_bytes, func_defs[name]))
    return "\n".join(extra_stripped), "\n".join(extra_code)


def _script_mcp_tools(source: SourceFile) -> list[Finding]:
    root = parse_root(source)
    if root is None:
        return []
    stripped_text = comments_blanked(source)
    stripped_bytes = stripped_text.encode("utf-8")
    code_bytes = code_only_text(source).encode("utf-8")
    has_shell_import = bool(_BARE_SHELL_IMPORT.search(stripped_text))
    has_fs_import = bool(_BARE_FS_IMPORT.search(stripped_text))
    func_defs = _script_top_func_defs(root)

    findings: list[Finding] = []
    seen: set[tuple[int, str]] = set()

    for node in walk_tree(root):
        if node.type != "call_expression":
            continue
        func = node.child_by_field_name("function")
        args = node.child_by_field_name("arguments")
        if func is None or args is None:
            continue
        leaf = attr_leaf(func)
        call_stripped = _slice_span(stripped_bytes, node)
        call_code = _slice_span(code_bytes, node)
        is_call_tool_handler = leaf == "setRequestHandler" and "CallToolRequestSchema" in call_stripped
        is_tool_reg = leaf in _TS_TOOL_REGISTRARS and _looks_like_mcp_call(func, args)
        if not (is_call_tool_handler or is_tool_reg):
            continue

        if is_call_tool_handler:
            switch_node = _find_top_switch(node)
            switch_body = switch_node.child_by_field_name("body") if switch_node is not None else None
            cases = (
                [c for c in switch_body.named_children if c.type in {"switch_case", "switch_default"}]
                if switch_body is not None
                else []
            )
            if cases and switch_node is not None:
                pre_switch_code = code_bytes[node.start_byte : switch_node.start_byte].decode("utf-8", errors="replace")
                pre_switch_stripped = stripped_bytes[node.start_byte : switch_node.start_byte].decode("utf-8", errors="replace")
                for case_node in cases:
                    case_stripped = _slice_span(stripped_bytes, case_node)
                    case_code = _slice_span(code_bytes, case_node)
                    helper_stripped, helper_code = _inline_called_helpers(case_node, func_defs, stripped_bytes, code_bytes)
                    if helper_stripped:
                        case_stripped = case_stripped + "\n" + helper_stripped
                        case_code = case_code + "\n" + helper_code
                    val_node = case_node.child_by_field_name("value")
                    case_name = node_text(val_node).strip("\"'`") if val_node is not None else "default"
                    line = case_node.start_point[0] + 1
                    finding = _evaluate_tool(
                        source.path,
                        line,
                        case_name,
                        pre_switch_stripped + "\n" + case_stripped,
                        pre_switch_code,
                        case_stripped,
                        case_code,
                        has_shell_import=has_shell_import,
                        has_fs_import=has_fs_import,
                    )
                    if finding is not None and (line, case_name) not in seen:
                        seen.add((line, case_name))
                        findings.append(finding)
                continue

        body_stripped = call_stripped
        body_code = call_code
        for arg in args.named_children:
            if arg.type == "identifier":
                ref_name = node_text(arg)
                if ref_name in func_defs:
                    target = func_defs[ref_name]
                    body_stripped = call_stripped + "\n" + _slice_span(stripped_bytes, target)
                    body_code = call_code + "\n" + _slice_span(code_bytes, target)
                    break

        tool_name = _script_tool_name(args, leaf)
        line = node.start_point[0] + 1
        finding = _evaluate_tool(
            source.path,
            line,
            tool_name,
            call_stripped,
            call_code,
            body_stripped,
            body_code,
            has_shell_import=has_shell_import,
            has_fs_import=has_fs_import,
        )
        if finding is not None and (line, tool_name) not in seen:
            seen.add((line, tool_name))
            findings.append(finding)
    return findings


def _looks_like_mcp_call(func: Node, args: Node) -> bool:
    func_text = node_text(func)
    if "." in func_text:
        receiver = func_text.rsplit(".", 1)[0].lower()
        if any(token in receiver for token in ("mcp", "server", "agent", "client", "registry")):
            return True
    named_args = [c for c in args.named_children]
    has_string = any(c.type in {"string", "template_string"} for c in named_args[:1])
    has_handler = any(c.type in {"arrow_function", "function_expression", "identifier"} for c in named_args[1:])
    return has_string and has_handler


def _script_tool_name(args: Node, fallback: str) -> str:
    for child in args.named_children:
        if child.type == "string":
            raw = node_text(child).strip("\"'`")
            if raw:
                return raw
            break
    return fallback


def _evaluate_tool(
    rel_path: str,
    line: int,
    tool_name: str,
    header_text: str,
    header_code: str,
    body_stripped: str,
    body_code: str,
    *,
    has_shell_import: bool = False,
    has_fs_import: bool = False,
) -> Finding | None:
    sinks = _find_sinks(body_stripped, body_code, has_shell_import=has_shell_import, has_fs_import=has_fs_import)
    if not sinks:
        return None
    sink_summary = ", ".join(sinks)
    snippet = next((ln.strip() for ln in header_text.splitlines() if ln.strip()), tool_name)[:160]
    if _READONLY_HINT.search(header_text):
        return Finding(
            rule_id="D5.mcp_unbounded_mutation",
            file=rel_path,
            line=line,
            symbol=tool_name,
            message=(
                f"MCP tool `{tool_name}` declares readOnlyHint=True yet executes {sink_summary}"
            ),
            snippet=snippet,
        )
    if _is_guarded(f"{header_code}\n{body_code}", f"{header_text}\n{body_stripped}"):
        return None
    return Finding(
        rule_id="D5.mcp_unbounded_mutation",
        file=rel_path,
        line=line,
        symbol=tool_name,
        message=(
            f"MCP tool `{tool_name}` executes {sink_summary} without human confirmation, "
            "dry-run gate, or allowlist bounds"
        ),
        snippet=snippet,
    )


def _find_sinks(
    body_stripped: str,
    body_code: str,
    *,
    has_shell_import: bool = False,
    has_fs_import: bool = False,
) -> list[str]:
    found: list[str] = []
    for label, pattern in _STRING_MUTATION_SINKS:
        if label not in found and pattern.search(body_stripped):
            found.append(label)
    for label, pattern in _CODE_MUTATION_SINKS:
        if label not in found and pattern.search(body_code):
            found.append(label)
    if has_shell_import and "shell execution" not in found and _BARE_SHELL_CALL.search(body_code):
        found.append("shell execution")
    if has_fs_import and "filesystem mutation" not in found and _BARE_FS_CALL.search(body_code):
        found.append("filesystem mutation")
    return found


def _is_guarded(code_text: str, stripped_text: str) -> bool:
    if any(pattern.search(code_text) for pattern in _CODE_GUARD_PATTERNS):
        return True
    has_guard_enum = any(
        match.group(1).lower() not in _NON_GUARD_ENUM_PARAMS
        for match in _ENUM_PARAM_RE.finditer(stripped_text)
    )
    if not has_guard_enum:
        return False
    has_unbounded_str = any(
        match.group(1).lower() not in _NON_GUARD_ENUM_PARAMS
        for match in _UNBOUNDED_STR_PARAM_RE.finditer(stripped_text)
    )
    return not has_unbounded_str
