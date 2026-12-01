"""Deep-module, function complexity, redundant internal check, and duplicate-type detectors."""

from __future__ import annotations

import ast
import re
from collections import Counter
from pathlib import PurePosixPath

from tree_sitter import Node

from vibecleaner.models import Finding, Language, SourceFile
from vibecleaner.ts_parse import line_text, node_text, parse_python_ast, parse_root, walk_tree

_CODE = frozenset({Language.PYTHON, Language.TYPESCRIPT, Language.TSX, Language.JAVASCRIPT})
_TEST_PARTS = frozenset({"tests", "__tests__", "fixtures"})
_VENDOR_PARTS = frozenset(
    {
        "vendor",
        "third_party",
        "third-party",
        "thirdparty",
        "Pods",
        "Carthage",
        "bower_components",
        "jspm_packages",
        "Godeps",
        ".bundle",
    }
)
_PY_PRIMITIVES = frozenset({"str", "int", "float", "bool"})
_TS_PRIMITIVES = {"string": "string", "number": "number", "boolean": "boolean"}
_SHALLOW_SKIP_NAMES = frozenset(
    {
        "__init__.py",
        "__main__.py",
        "index.ts",
        "index.tsx",
        "index.js",
        "index.jsx",
        "models.py",
        "types.py",
        "types.ts",
        "constants.py",
        "consts.py",
    }
)
_PY_BRANCH_TYPES = frozenset({"if_statement", "for_statement", "while_statement", "try_statement", "match_statement"})
_TS_BRANCH_TYPES = frozenset({"if_statement", "for_statement", "for_in_statement", "while_statement", "try_statement", "switch_statement"})
_TS_FN_TYPES = frozenset({"function_declaration", "method_definition", "arrow_function"})
_WS_RE = re.compile(r"\s+")


def detect_deep_module_smells(
    source: SourceFile,
    root: Node,
    all_text: str | None = None,
    cross_refs: object | None = None,
) -> list[Finding]:
    """Run per-file deep-module and function-level slop detectors."""
    if not _in_scope(source):
        return []
    findings: list[Finding] = []
    findings.extend(_long_functions(source, root))
    findings.extend(_single_use_helpers(source, root, all_text, cross_refs))
    findings.extend(_shallow_module(source, root))
    findings.extend(_redundant_internal_checks(source, root))
    return findings


def detect_duplicate_types(files: list[SourceFile]) -> list[Finding]:
    """Detect structurally identical multi-field type aliases, interfaces, TypedDicts, and dataclasses."""
    buckets: dict[tuple[str, tuple[tuple[str, str], ...]], list[tuple[str, int, str, str]]] = {}
    for source in sorted(files, key=lambda item: item.path):
        if not _in_scope(source):
            continue
        if source.language == Language.PYTHON:
            for line, name, shape in _python_data_shapes(source):
                buckets.setdefault(("python", shape), []).append((source.path, line, name, _line_snippet(source.text, line)))
        elif source.language in {Language.TYPESCRIPT, Language.TSX}:
            root = parse_root(source)
            if root is None:
                continue
            for line, name, shape in _ts_object_types(root):
                buckets.setdefault(("ts", shape), []).append((source.path, line, name, _line_snippet(source.text, line)))

    findings: list[Finding] = []
    for (_lang, _shape), entries in buckets.items():
        if len(entries) < 2:
            continue
        canonical_path, canonical_line, canonical_name, _ = entries[0]
        for path, line, name, snippet in entries[1:]:
            if path == canonical_path and name == canonical_name:
                continue
            findings.append(
                Finding(
                    rule_id="D9.duplicate_type",
                    file=path,
                    line=line,
                    message=f"Type {name} duplicates shape of {canonical_name} at {canonical_path}:{canonical_line}",
                    symbol=name,
                    snippet=snippet,
                )
            )
    return findings


def _long_functions(source: SourceFile, root: Node) -> list[Finding]:
    findings: list[Finding] = []
    if source.language == Language.PYTHON:
        branch_types = _PY_BRANCH_TYPES
        candidates = [
            (node, _fn_name(node, python=True))
            for node in walk_tree(root)
            if node.type == "function_definition"
        ]
    else:
        branch_types = _TS_BRANCH_TYPES
        candidates = _ts_functions_with_names(root)

    for node, name in candidates:
        loc = _code_line_count(node_text(node), python=(source.language == Language.PYTHON))
        nesting = _max_nesting(node, branch_types, nested_fn_types=_nested_fn_set(source.language))
        if loc >= 165 or (loc >= 80 and nesting >= 7):
            label = name or "<anonymous>"
            findings.append(
                Finding(
                    rule_id="D9.long_function",
                    file=source.path,
                    line=node.start_point[0] + 1,
                    message=f"Function {label} is {loc} code lines (max nesting {nesting}); split with Extract Function",
                    symbol=name or None,
                    snippet=_line_snippet(source.text, node.start_point[0] + 1),
                )
            )
    return findings


def _single_use_helpers(
    source: SourceFile,
    root: Node,
    all_text: str | None,
    cross_refs: object | None,
) -> list[Finding]:
    if source.language == Language.PYTHON:
        return _python_single_use_helpers(source, root, all_text, cross_refs)
    return _script_single_use_helpers(source, root, all_text, cross_refs)


def _python_single_use_helpers(
    source: SourceFile,
    root: Node,
    all_text: str | None,
    cross_refs: object | None,
) -> list[Finding]:
    try:
        tree = parse_python_ast(source.text, source.path)
    except SyntaxError:
        return []
    dunder_all = _py_dunder_all(tree)
    if dunder_all is not None and "*" in dunder_all:
        return []
    name_counts, string_tokens = _code_ident_counts(root, python=True)
    call_sites = _python_direct_call_counts(tree)
    findings: list[Finding] = []
    for node in tree.body:
        if not isinstance(node, ast.FunctionDef) or node.decorator_list:
            continue
        name = node.name
        if not name.startswith("_") or (name.startswith("__") and name.endswith("__")):
            continue
        if dunder_all is not None and name in dunder_all:
            continue
        if name in string_tokens or _mentioned_externally(name, source.path, all_text, cross_refs):
            continue
        if not py_is_simple_one_liner(node):
            continue
        if name_counts.get(name, 0) != 2 or call_sites.get(name, 0) != 1:
            continue
        findings.append(
            Finding(
                rule_id="D9.single_use_helper",
                file=source.path,
                line=node.lineno,
                message=f"Private helper {name} is a single-expression wrapper called once; inline it at the call site",
                symbol=name,
                snippet=_line_snippet(source.text, node.lineno),
            )
        )
    return findings


def _script_single_use_helpers(
    source: SourceFile,
    root: Node,
    all_text: str | None,
    cross_refs: object | None,
) -> list[Finding]:
    name_counts, string_tokens = _code_ident_counts(root, python=False)
    call_sites = _ts_direct_call_counts(root)
    findings: list[Finding] = []
    for node in root.named_children:
        if node.type == "function_declaration":
            name_node = node.child_by_field_name("name")
            body = node.child_by_field_name("body")
            if name_node is None or body is None:
                continue
            name = node_text(name_node)
            if name[:1].isupper():
                continue
            if not _ts_is_simple_one_liner(body, name, return_type=node.child_by_field_name("return_type")):
                continue
            line = node.start_point[0] + 1
        elif node.type == "lexical_declaration":
            decl_info = _ts_arrow_one_liner(node)
            if decl_info is None:
                continue
            name, line = decl_info
        else:
            continue
        if name in string_tokens or _mentioned_externally(name, source.path, all_text, cross_refs):
            continue
        if name_counts.get(name, 0) != 2 or call_sites.get(name, 0) != 1:
            continue
        findings.append(
            Finding(
                rule_id="D9.single_use_helper",
                file=source.path,
                line=line,
                message=f"Unexported helper {name} is a single-expression wrapper called once; inline it at the call site",
                symbol=name,
                snippet=_line_snippet(source.text, line),
            )
        )
    return findings


def _shallow_module(source: SourceFile, root: Node) -> list[Finding]:
    name = PurePosixPath(source.path).name
    if name in _SHALLOW_SKIP_NAMES:
        return []
    loc = _code_line_count(source.text, python=(source.language == Language.PYTHON))
    if loc > 40:
        return []
    if source.language == Language.PYTHON:
        return _python_shallow_module(source, loc)
    return _ts_shallow_module(source, root, loc)


def _python_shallow_module(source: SourceFile, loc: int) -> list[Finding]:
    try:
        tree = parse_python_ast(source.text, source.path)
    except SyntaxError:
        return []
    if any(isinstance(node, ast.ClassDef) for node in tree.body):
        return []
    public_fns = [
        node
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and not node.name.startswith("_")
    ]
    if len(public_fns) < 3:
        return []
    if all(_py_is_thin_delegation(fn) for fn in public_fns):
        return [
            Finding(
                rule_id="D9.shallow_module",
                file=source.path,
                line=public_fns[0].lineno,
                message=f"Shallow module ({len(public_fns)} thin pass-through functions in {loc} LOC); deepen or merge into caller",
                snippet=_line_snippet(source.text, public_fns[0].lineno),
            )
        ]
    return []


def _ts_shallow_module(source: SourceFile, root: Node, loc: int) -> list[Finding]:
    if any(node.type in {"class_declaration", "export_statement"} and _contains_class(node) for node in root.named_children):
        return []
    exported_fns: list[Node] = []
    for node in root.named_children:
        if node.type != "export_statement":
            continue
        decl = node.child_by_field_name("declaration")
        if decl is not None and decl.type == "function_declaration":
            exported_fns.append(decl)
    if len(exported_fns) < 3:
        return []
    if all(_ts_is_thin_delegation(fn) for fn in exported_fns):
        line = exported_fns[0].start_point[0] + 1
        return [
            Finding(
                rule_id="D9.shallow_module",
                file=source.path,
                line=line,
                message=f"Shallow module ({len(exported_fns)} thin pass-through exports in {loc} LOC); deepen or merge into caller",
                snippet=_line_snippet(source.text, line),
            )
        ]
    return []


def _redundant_internal_checks(source: SourceFile, root: Node) -> list[Finding]:
    if source.language == Language.PYTHON:
        return _python_redundant_checks(source)
    if source.language in {Language.TYPESCRIPT, Language.TSX}:
        return _ts_redundant_checks(source, root)
    return []


def _python_redundant_checks(source: SourceFile) -> list[Finding]:
    try:
        tree = parse_python_ast(source.text, source.path)
    except SyntaxError:
        return []
    findings: list[Finding] = []
    for node in tree.body:
        if not isinstance(node, ast.FunctionDef) or node.decorator_list:
            continue
        if not node.name.startswith("_") or node.name.startswith("__"):
            continue
        typed_params: dict[str, str] = {}
        for arg in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs):
            if isinstance(arg.annotation, ast.Name) and arg.annotation.id in _PY_PRIMITIVES:
                typed_params[arg.arg] = arg.annotation.id
        if not typed_params:
            continue
        for stmt in ast.walk(node):
            if not isinstance(stmt, ast.If):
                continue
            checked = _py_not_isinstance(stmt.test)
            if checked is None:
                continue
            param, runtime_type = checked
            if typed_params.get(param) == runtime_type and any(isinstance(sub, ast.Raise) for sub in stmt.body):
                findings.append(
                    Finding(
                        rule_id="D9.redundant_internal_check",
                        file=source.path,
                        line=stmt.lineno,
                        message=f"Redundant isinstance({param}, {runtime_type}) inside private helper {node.name}; trust the boundary validation",
                        symbol=node.name,
                        snippet=_line_snippet(source.text, stmt.lineno),
                    )
                )
    return findings


def _ts_redundant_checks(source: SourceFile, root: Node) -> list[Finding]:
    findings: list[Finding] = []
    for node in root.named_children:
        if node.type != "function_declaration":
            continue
        name_node = node.child_by_field_name("name")
        params_node = node.child_by_field_name("parameters")
        body = node.child_by_field_name("body")
        if name_node is None or params_node is None or body is None:
            continue
        typed = _ts_primitive_params(params_node)
        if not typed:
            continue
        fn_name = node_text(name_node)
        for sub in walk_tree(body):
            if sub.type != "if_statement":
                continue
            cond = sub.child_by_field_name("condition")
            consequence = sub.child_by_field_name("consequence")
            if cond is None or consequence is None:
                continue
            if not any(child.type == "throw_statement" for child in walk_tree(consequence)):
                continue
            checked = _ts_typeof_mismatch(cond)
            if checked is None:
                continue
            param, runtime_type = checked
            if typed.get(param) == runtime_type:
                line = sub.start_point[0] + 1
                findings.append(
                    Finding(
                        rule_id="D9.redundant_internal_check",
                        file=source.path,
                        line=line,
                        message=f"Redundant typeof {param} !== {runtime_type!r} inside unexported helper {fn_name}; validate once at boundary",
                        symbol=fn_name,
                        snippet=_line_snippet(source.text, line),
                    )
                )
    return findings


def _python_data_shapes(source: SourceFile) -> list[tuple[int, str, tuple[tuple[str, str], ...]]]:
    try:
        tree = parse_python_ast(source.text, source.path)
    except SyntaxError:
        return []
    shapes: list[tuple[int, str, tuple[tuple[str, str], ...]]] = []
    for node in tree.body:
        if not isinstance(node, ast.ClassDef):
            continue
        is_td = any(isinstance(b, ast.Name) and b.id == "TypedDict" for b in node.bases)
        is_dc = any(
            (isinstance(d, ast.Name) and d.id == "dataclass")
            or (isinstance(d, ast.Call) and isinstance(d.func, ast.Name) and d.func.id == "dataclass")
            or (isinstance(d, ast.Attribute) and d.attr == "dataclass")
            for d in node.decorator_list
        )
        if not (is_td or is_dc):
            continue
        if is_td and len(node.bases) > 1:
            continue
        if is_dc and node.bases:
            continue
        if any(isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) for item in node.body):
            continue
        fields: list[tuple[str, str]] = []
        for item in node.body:
            if isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name):
                fields.append((item.target.id, _norm_ws(ast.unparse(item.annotation))))
        if len(fields) >= 3:
            shapes.append((node.lineno, node.name, tuple(sorted(fields))))
    return shapes


def _ts_object_types(root: Node) -> list[tuple[int, str, tuple[tuple[str, str], ...]]]:
    shapes: list[tuple[int, str, tuple[tuple[str, str], ...]]] = []
    for node in walk_tree(root):
        if node.type == "interface_declaration":
            if any(child.type == "extends_type_clause" for child in node.named_children):
                continue
            name_node = node.child_by_field_name("name")
            body = node.child_by_field_name("body")
            if name_node is None or body is None or body.type != "interface_body":
                continue
            fields = _ts_extract_object_fields(body)
            if len(fields) >= 3:
                shapes.append((node.start_point[0] + 1, node_text(name_node), fields))
        elif node.type == "type_alias_declaration":
            name_node = node.child_by_field_name("name")
            value = node.child_by_field_name("value")
            if name_node is None or value is None or value.type != "object_type":
                continue
            fields = _ts_extract_object_fields(value)
            if len(fields) >= 3:
                shapes.append((node.start_point[0] + 1, node_text(name_node), fields))
    return shapes


def _ts_extract_object_fields(body: Node) -> tuple[tuple[str, str], ...]:
    fields: list[tuple[str, str]] = []
    for child in body.named_children:
        if child.type != "property_signature":
            continue
        prop_name = child.child_by_field_name("name")
        type_node = child.child_by_field_name("type")
        if prop_name is None or type_node is None:
            continue
        raw_type = node_text(type_node).lstrip(":").strip()
        optional = "?" if any(raw == "?" for raw in (node_text(c) for c in child.children)) else ""
        fields.append((node_text(prop_name) + optional, _norm_ws(raw_type)))
    return tuple(sorted(fields))


_PY_PREDICATE_PREFIXES = ("_is_", "_has_", "_can_", "_should_", "_looks_")
_TS_PREDICATE_RE = re.compile(r"^(?:is|has|can|should)[A-Z]")
_CONST_IDENT_RE = re.compile(r"\b_?[A-Z][A-Z0-9_]{2,}\b")


def py_is_simple_one_liner(fn: ast.FunctionDef) -> bool:
    """Return True when ``fn`` is a trivial non-predicate single-return helper."""
    if fn.name.startswith(_PY_PREDICATE_PREFIXES):
        return False
    if isinstance(fn.returns, ast.Name) and fn.returns.id == "bool":
        return False
    stmts = [
        s
        for s in fn.body
        if not (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant) and isinstance(s.value.value, str))
    ]
    if len(stmts) != 1 or not isinstance(stmts[0], ast.Return) or stmts[0].value is None:
        return False
    val = stmts[0].value
    if any(isinstance(sub, (ast.Yield, ast.YieldFrom, ast.Await, ast.Lambda)) for sub in ast.walk(val)):
        return False
    # Exclude direct pass-through wrappers `return other(a, b)` already owned by D6a.passthrough_wrapper.
    if isinstance(val, ast.Call) and isinstance(val.func, ast.Name):
        params = [arg.arg for arg in fn.args.args]
        if [a.id if isinstance(a, ast.Name) else "" for a in val.args] == params and not val.keywords:
            return False
    # Exclude nested-call compositions (more than 1 call).
    if sum(1 for sub in ast.walk(val) if isinstance(sub, ast.Call)) > 1:
        return False
    # Exclude recursive calls.
    if any(isinstance(sub, ast.Name) and sub.id == fn.name for sub in ast.walk(val)):
        return False
    rendered = ast.unparse(val)
    if len(rendered) > 28 or _CONST_IDENT_RE.search(rendered):
        return False
    return True


def _ts_is_simple_one_liner(body: Node, name: str, *, return_type: Node | None = None) -> bool:
    if _TS_PREDICATE_RE.match(name):
        return False
    if return_type is not None and "boolean" in node_text(return_type):
        return False
    stmts = [c for c in body.named_children if c.type not in {"comment", "empty_statement"}]
    if len(stmts) != 1 or stmts[0].type != "return_statement":
        return False
    expr_nodes = [c for c in stmts[0].named_children if c.type != "comment"]
    if len(expr_nodes) != 1:
        return False
    expr_node = expr_nodes[0]
    expr = node_text(expr_node).strip()
    if len(expr) > 28 or _CONST_IDENT_RE.search(expr) or re.search(rf"\b{re.escape(name)}\b", expr):
        return False
    if "await " in expr or "=>" in expr:
        return False
    return sum(1 for sub in walk_tree(expr_node) if sub.type == "call_expression") <= 1


def _ts_arrow_one_liner(decl: Node) -> tuple[str, int] | None:
    for child in decl.named_children:
        if child.type != "variable_declarator":
            continue
        name_node = child.child_by_field_name("name")
        value = child.child_by_field_name("value")
        if name_node is None or value is None or value.type != "arrow_function":
            continue
        name = node_text(name_node)
        if name[:1].isupper() or _TS_PREDICATE_RE.match(name):
            continue
        ret_type = value.child_by_field_name("return_type")
        if ret_type is not None and "boolean" in node_text(ret_type):
            continue
        body = value.child_by_field_name("body")
        if body is None:
            continue
        if body.type == "statement_block":
            if _ts_is_simple_one_liner(body, name, return_type=ret_type):
                return name, child.start_point[0] + 1
        else:
            expr = node_text(body).strip()
            if (
                len(expr) <= 28
                and not _CONST_IDENT_RE.search(expr)
                and "await " not in expr
                and "=>" not in expr
                and not re.search(rf"\b{re.escape(name)}\b", expr)
                and sum(1 for sub in walk_tree(body) if sub.type == "call_expression") <= 1
            ):
                return name, child.start_point[0] + 1
    return None


def _py_is_thin_delegation(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    stmts = [
        s
        for s in fn.body
        if not (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant) and isinstance(s.value.value, str))
    ]
    if not 1 <= len(stmts) <= 3:
        return False
    if any(isinstance(s, (ast.If, ast.For, ast.While, ast.Try, ast.With)) for s in stmts):
        return False
    last = stmts[-1]
    if isinstance(last, ast.Return) and isinstance(last.value, (ast.Call, ast.Await)):
        return True
    if isinstance(last, ast.Expr) and isinstance(last.value, (ast.Call, ast.Await)):
        return True
    return False


def _ts_is_thin_delegation(fn: Node) -> bool:
    body = fn.child_by_field_name("body")
    if body is None:
        return False
    stmts = [c for c in body.named_children if c.type not in {"comment", "empty_statement"}]
    if not 1 <= len(stmts) <= 3:
        return False
    if any(c.type in {"if_statement", "for_statement", "while_statement", "try_statement"} for c in stmts):
        return False
    last = stmts[-1]
    return any(sub.type == "call_expression" for sub in walk_tree(last))


def _py_not_isinstance(test: ast.expr) -> tuple[str, str] | None:
    if not isinstance(test, ast.UnaryOp) or not isinstance(test.op, ast.Not):
        return None
    call = test.operand
    if not isinstance(call, ast.Call) or not isinstance(call.func, ast.Name) or call.func.id != "isinstance":
        return None
    if len(call.args) != 2:
        return None
    target, kind = call.args
    if isinstance(target, ast.Name) and isinstance(kind, ast.Name) and kind.id in _PY_PRIMITIVES:
        return target.id, kind.id
    return None


def _ts_primitive_params(params_node: Node) -> dict[str, str]:
    found: dict[str, str] = {}
    for child in params_node.named_children:
        if child.type not in {"required_parameter", "optional_parameter"}:
            continue
        pattern = child.child_by_field_name("pattern")
        type_node = child.child_by_field_name("type")
        if pattern is None or pattern.type != "identifier" or type_node is None:
            continue
        type_text = node_text(type_node).lstrip(":").strip()
        mapped = _TS_PRIMITIVES.get(type_text)
        if mapped is not None:
            found[node_text(pattern)] = mapped
    return found


def _ts_typeof_mismatch(cond: Node) -> tuple[str, str] | None:
    text = _norm_ws(node_text(cond))
    match = re.fullmatch(
        r"""\(\s*typeof\s+([A-Za-z_][A-Za-z0-9_]*)\s*!==?\s*['"](string|number|boolean)['"]\s*\)""",
        text,
    )
    if match is None:
        return None
    return match.group(1), match.group(2)


def _python_direct_call_counts(tree: ast.Module) -> Counter[str]:
    counts: Counter[str] = Counter()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            counts[node.func.id] += 1
    return counts


def _ts_direct_call_counts(root: Node) -> Counter[str]:
    counts: Counter[str] = Counter()
    for node in walk_tree(root):
        if node.type == "call_expression":
            func = node.child_by_field_name("function")
            if func is not None and func.type == "identifier":
                counts[node_text(func)] += 1
    return counts


def _code_ident_counts(root: Node, *, python: bool) -> tuple[Counter[str], set[str]]:
    counts: Counter[str] = Counter()
    strings: set[str] = set()
    ident_re = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
    stack = [root]
    while stack:
        node = stack.pop()
        if node.type == "comment":
            continue
        if node.type in {"string", "template_string"}:
            raw = node_text(node)
            strings.update(ident_re.findall(raw))
            if python and node.type == "string":
                stack.extend(child for child in node.children if child.type == "interpolation")
            elif node.type == "template_string":
                stack.extend(child for child in node.children if child.type == "template_substitution")
            continue
        if node.type in {"identifier", "type_identifier"}:
            counts[node_text(node)] += 1
        stack.extend(node.children)
    return counts, strings


def _py_dunder_all(tree: ast.Module) -> set[str] | None:
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            if node.targets[0].id != "__all__":
                continue
            if isinstance(node.value, (ast.List, ast.Tuple, ast.Set)):
                out: set[str] = set()
                for elt in node.value.elts:
                    if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                        out.add(elt.value)
                    else:
                        return {"*"}
                return out
            return {"*"}
    return None


def _mentioned_externally(name: str, path: str, all_text: str | None, cross_refs: object | None) -> bool:
    if cross_refs is not None and hasattr(cross_refs, "mentioned") and cross_refs.mentioned(path, name):
        return True
    if all_text:
        return re.search(rf"\b{re.escape(name)}\b", all_text) is not None
    return False


def _code_line_count(text: str, *, python: bool) -> int:
    count = 0
    prefix = "#" if python else "//"
    for raw in text.splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith(prefix):
            continue
        count += 1
    return count


def _max_nesting(node: Node, branch_types: frozenset[str], *, nested_fn_types: frozenset[str], depth: int = 0) -> int:
    best = depth
    for child in node.named_children:
        if child.type in nested_fn_types:
            continue
        next_depth = depth + 1 if child.type in branch_types else depth
        sub = _max_nesting(child, branch_types, nested_fn_types=nested_fn_types, depth=next_depth)
        if sub > best:
            best = sub
    return best


def _nested_fn_set(language: Language) -> frozenset[str]:
    if language == Language.PYTHON:
        return frozenset({"function_definition", "class_definition", "lambda"})
    return _TS_FN_TYPES | {"class_declaration"}


def _ts_functions_with_names(root: Node) -> list[tuple[Node, str]]:
    out: list[tuple[Node, str]] = []
    for node in walk_tree(root):
        if node.type in {"function_declaration", "method_definition"}:
            name_node = node.child_by_field_name("name")
            out.append((node, node_text(name_node) if name_node is not None else ""))
        elif node.type == "variable_declarator":
            name_node = node.child_by_field_name("name")
            val = node.child_by_field_name("value")
            if name_node is not None and val is not None and val.type == "arrow_function":
                out.append((val, node_text(name_node)))
    return out


def _fn_name(node: Node, *, python: bool) -> str:
    del python
    name_node = node.child_by_field_name("name")
    return node_text(name_node) if name_node is not None else ""


def _contains_class(node: Node) -> bool:
    return any(sub.type == "class_declaration" for sub in walk_tree(node))


def _norm_ws(text: str) -> str:
    return _WS_RE.sub(" ", text.strip())


def _line_snippet(text: str, line: int) -> str:
    return line_text(text, line)


def _in_scope(source: SourceFile) -> bool:
    if source.language not in _CODE:
        return False
    pure = PurePosixPath(source.path)
    if any(part in _TEST_PARTS or part in _VENDOR_PARTS for part in pure.parts):
        return False
    name = pure.name
    if name == "conftest.py" or name.startswith("test_") or name.endswith("_test.py"):
        return False
    if ".test." in name or ".spec." in name or name.endswith(".d.ts") or name.endswith(".min.js"):
        return False
    return "migrations" not in pure.parts
