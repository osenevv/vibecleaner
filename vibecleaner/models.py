"""Shared schema contract for every VibeCleaner layer.

Layer 1 (collector + deterministic), Layer 2 (decision_judge + cache) and
Layer 3 (reporter + patcher) only exchange the types defined here.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    @property
    def rank(self) -> int:
        return {"critical": 4, "high": 3, "medium": 2, "low": 1}[self.value]


class Category(str, Enum):
    SECURITY = "security"
    SLOP = "slop"


class Language(str, Enum):
    PYTHON = "python"
    TYPESCRIPT = "typescript"
    TSX = "tsx"
    JAVASCRIPT = "javascript"
    CSHARP = "csharp"
    SQL = "sql"
    ENV = "env"
    OTHER = "other"


@dataclass(frozen=True)
class RuleSpec:
    rule_id: str
    detector: str
    title: str
    category: Category
    severity: Severity
    layer: int
    remediation: str
    question: str | None = None
    true_description: str | None = None
    false_description: str | None = None


# Layer 2 questions are formatted with `module=<unit label>` (e.g. "MOD_07").
# The Decisions API never shows question keys to the model, so every question
# must name the module it is about inside its own instructions.
RULES: dict[str, RuleSpec] = {
    spec.rule_id: spec
    for spec in [
        RuleSpec(
            "D1.env_file_committed", "D1", "Committed .env file", Category.SECURITY, Severity.CRITICAL, 1,
            "Remove the file from git, rotate every credential in it, and add `.env*` to .gitignore (keep `.env.example`).",
        ),
        RuleSpec(
            "D1.next_public_secret", "D1", "Private key exposed via NEXT_PUBLIC_ variable", Category.SECURITY, Severity.CRITICAL, 1,
            "NEXT_PUBLIC_* values are inlined into the browser bundle. Rename the variable without the prefix and read it only in server code; rotate the key.",
        ),
        RuleSpec(
            "D1.hardcoded_secret", "D1", "Hardcoded secret literal", Category.SECURITY, Severity.CRITICAL, 1,
            "Move the value to an environment variable or secret manager and rotate it.",
        ),
        RuleSpec(
            "D2.supabase_missing_rls", "D2", "Supabase table without row level security", Category.SECURITY, Severity.CRITICAL, 1,
            "Add `ALTER TABLE <t> ENABLE ROW LEVEL SECURITY;` in the same migration.",
        ),
        RuleSpec(
            "D2.supabase_missing_policy", "D2", "Supabase table with RLS but no policy", Category.SECURITY, Severity.HIGH, 1,
            "Add explicit `CREATE POLICY` statements scoped to `auth.uid()` for each operation the app needs.",
        ),
        RuleSpec(
            "D2.cors_wildcard_credentials", "D2", "Wildcard CORS with credentials", Category.SECURITY, Severity.HIGH, 1,
            "List explicit trusted origins; browsers must never receive `*` together with credentials.",
        ),
        RuleSpec(
            "D6a.silent_exception", "D6a", "Silently swallowed exception", Category.SLOP, Severity.MEDIUM, 1,
            "Catch the narrowest exception type and log, re-raise, or handle it explicitly.",
        ),
        RuleSpec(
            "D6a.god_file", "D6a", "God file mixing DB, HTTP and business logic", Category.SLOP, Severity.MEDIUM, 1,
            "Split routing, persistence and domain logic into separate modules.",
        ),
        RuleSpec(
            "D6a.deprecated_sdk", "D6a", "Deprecated or hallucinated SDK call", Category.SLOP, Severity.HIGH, 1,
            "Use the current SDK API (e.g. `client.chat.completions.create`, Pydantic v2 `model_dump()` / `field_validator`).",
        ),
        RuleSpec(
            "D6a.passthrough_wrapper", "D6a", "Pass-through wrapper", Category.SLOP, Severity.LOW, 1,
            "Call the wrapped function directly or give the wrapper a real responsibility.",
        ),
        RuleSpec(
            "D6a.implicit_coupling", "D6a", "Shared string key with no named constant", Category.SLOP, Severity.MEDIUM, 1,
            "Name the shared key once and import that name. A repeated string is a contract with no owner.",
        ),
        RuleSpec(
            "D6a.layer_folder", "D6a", "Module filed by layer instead of feature", Category.SLOP, Severity.MEDIUM, 1,
            "Move a layer-folder module next to the one feature that uses it, and update the imports.",
        ),
        RuleSpec(
            "D6a.illegal_state", "D6a", "String status that can represent a value the code rejects", Category.SLOP, Severity.MEDIUM, 1,
            "Annotate the parameter with the literals the function accepts.",
        ),
        RuleSpec(
            "D6a.shotgun_surgery", "D6a", "Same logic copied across three or more modules", Category.SLOP, Severity.MEDIUM, 1,
            "Keep one implementation and import it. A rule that lives in three files changes in three files.",
        ),
        RuleSpec(
            "D6a.layering_violation", "D6a", "Inner layer imports an outer layer", Category.SLOP, Severity.MEDIUM, 1,
            "Move the shared function inward so the outer layer imports the inner one.",
        ),
        RuleSpec(
            "D6c.llm_prose", "D6c", "LLM prose tic", Category.SLOP, Severity.LOW, 1,
            "State the fact in plain technical prose. A hit is a candidate: quoted specimens and the author's own voice are not tics.",
        ),
        RuleSpec(
            "D8.unbounded_retry", "D8", "Retry cannot reach a terminal state", Category.SLOP, Severity.HIGH, 1,
            "Bound the attempts and raise, return, or break on the last failure so a caught error cannot spin forever.",
        ),
        RuleSpec(
            "D8.retry_falls_through", "D8", "Retry ends as success after every attempt failed", Category.SLOP, Severity.HIGH, 1,
            "After the last caught failure, raise or return an error. Do not fall out of the loop into the caller's success path.",
        ),
        RuleSpec(
            "D8.lock_not_released", "D8", "Lock acquired without a release path", Category.SLOP, Severity.HIGH, 1,
            "Acquire inside a with-statement, or release in a finally that runs on every exit after the acquire.",
        ),
        RuleSpec(
            "D9.weak_type", "D9", "Weak type that silences the checker", Category.SLOP, Severity.MEDIUM, 1,
            "Replace `any` / `as any` / `as unknown as` / bare `# type: ignore` with the real type; fix the type error instead of hiding it.",
        ),
        RuleSpec(
            "D9.debug_leftover", "D9", "Debug leftover in production code", Category.SLOP, Severity.LOW, 1,
            "Remove `debugger`, `breakpoint()`, `pdb.set_trace()` and stray `console.log` from shipped code; use the project logger.",
        ),
        RuleSpec(
            "D9.larp_comment", "D9", "AI comment slop, placeholder, or in-motion narration", Category.SLOP, Severity.LOW, 1,
            "Delete comments that narrate changes, add banner dividers, number trivial steps, use empty labels, or mark block ends; state only the constraint the code hides.",
        ),
        RuleSpec(
            "D9.legacy_fallback", "D9", "Legacy, backup, or parallel-version code path", Category.SLOP, Severity.LOW, 1,
            "Keep one code path: delete `_old` / `_legacy` / `_v1` copies and backup files once callers use the current one.",
        ),
        RuleSpec(
            "D9.pointless_catch", "D9", "Catch block that only rethrows", Category.SLOP, Severity.LOW, 1,
            "Remove the try/catch; it adds a stack frame and hides nothing. Handle the error where there is something to do.",
        ),
        RuleSpec(
            "D9.unused_private", "D9", "Private helper never referenced", Category.SLOP, Severity.LOW, 1,
            "Delete the unreferenced private function or class; agents copy dead code as if it were a pattern.",
        ),
        RuleSpec(
            "D9.duplicate_function", "D9", "Duplicated function body", Category.SLOP, Severity.MEDIUM, 1,
            "Keep one implementation and call it from both places, unless the copies are meant to diverge.",
        ),
        RuleSpec(
            "D9.circular_import", "D9", "Circular import between modules", Category.SLOP, Severity.MEDIUM, 1,
            "Break the cycle: move the shared piece into a module both sides import, or invert the dependency.",
        ),
        RuleSpec(
            "D9.mocked_production", "D9", "Test mocks production code", Category.SLOP, Severity.HIGH, 1,
            "Assert the real function. A mock may stand in for the network or the clock, not for the module this test claims to cover.",
        ),
        RuleSpec(
            "D9.missing_dependency", "D9", "Import is not in the project manifest", Category.SLOP, Severity.HIGH, 1,
            "Add the distribution to the manifest, or delete the import. A name the manifest does not list was not installed on purpose.",
        ),
        RuleSpec(
            "D1.weak_crypto", "D1", "Weak hash or weak randomness", Category.SECURITY, Severity.MEDIUM, 1,
            "Use SHA-256 or stronger for a fingerprint, and secrets.SystemRandom or crypto.randomBytes for a secret.",
        ),
        RuleSpec(
            "D5.unsafe_sink", "D5", "Unsafe deserialization or injection sink", Category.SECURITY, Severity.HIGH, 1,
            "Use a safe loader, a parameterised query, and a shell argument list. Sanitize HTML with DOMPurify.sanitize(...) or use textContent.",
        ),
        RuleSpec(
            "D9.slopsquat", "D9", "Dependency name is one edit from a popular package", Category.SLOP, Severity.HIGH, 1,
            "Confirm the distribution on the registry. A one-character miss of a popular package is how a slopsquat is installed.",
        ),
        RuleSpec(
            "D8.resource_leak", "D8", "Resource opened without a close on every path", Category.SLOP, Severity.MEDIUM, 1,
            "Open the file, socket, or timer in a construct that closes it on every exit.",
        ),
        RuleSpec(
            "D8.shared_state_race", "D8", "Check-then-act on shared state", Category.SLOP, Severity.MEDIUM, 1,
            "Hold the lock across the check and the write, or use one atomic operation.",
        ),
        RuleSpec(
            "D8.missing_timeout", "D8", "Outbound call without a timeout", Category.SLOP, Severity.MEDIUM, 1,
            "Pass a timeout. A call with no deadline can stall the process.",
        ),
        RuleSpec(
            "D9.contract_drift", "D9", "Route and OpenAPI spec disagree", Category.SLOP, Severity.MEDIUM, 1,
            "Update the spec or the route so every path the server serves is the path the spec names.",
        ),
        RuleSpec(
            "D9.migration_hazard", "D9", "Migration can lock or destroy data", Category.SLOP, Severity.HIGH, 1,
            "Build the index concurrently, and expand or contract a column in two deploys instead of dropping it beside the code change.",
        ),
        RuleSpec(
            "D9.env_parity", "D9", "Config key missing from the example env", Category.SLOP, Severity.MEDIUM, 1,
            "Add the key to .env.example. A new variable the example does not name will be missing in deploy.",
        ),
        RuleSpec(
            "D9.assertion_gap", "D9", "Test does not assert behavior", Category.SLOP, Severity.MEDIUM, 1,
            "Assert the value the production function returns. assert True and a mock of the result do not count.",
        ),
        RuleSpec(
            "D9.flaky_test", "D9", "Test depends on time, chance, or the network", Category.SLOP, Severity.MEDIUM, 1,
            "Seed the clock and the random source, and stub the network at the boundary.",
        ),
        RuleSpec(
            "D9.prompt_leak", "D9", "Pasted model prompt or disclaimer", Category.SLOP, Severity.LOW, 1,
            "Delete the pasted prompt. A comment should state a constraint, not the chat that produced the edit.",
        ),
        RuleSpec(
            "D9.missing_telemetry", "D9", "Mutating route has no log or trace", Category.SLOP, Severity.LOW, 1,
            "Keep a structured log, a span, a metric, or a correlation id on the route.",
        ),
        RuleSpec(
            "D9.loop_io", "D9", "I/O call inside a loop", Category.SLOP, Severity.MEDIUM, 1,
            "Move the query or request out of the loop, or batch it. One call per item is an N+1.",
        ),
        RuleSpec(
            "D9.boundary_schema", "D9", "Route reads a raw body with no schema", Category.SLOP, Severity.MEDIUM, 1,
            "Validate the body with a schema before using the fields.",
        ),
        RuleSpec(
            "D9.graphql_drift", "D9", "GraphQL field has no resolver", Category.SLOP, Severity.MEDIUM, 1,
            "Add the resolver, or remove the field from the schema.",
        ),
        RuleSpec(
            "D9.registry_missing", "D9", "Dependency is not on the public registry", Category.SLOP, Severity.HIGH, 1,
            "Confirm the name on PyPI or npm. A 404 is a guess, a private registry, or a slopsquat.",
        ),
        RuleSpec(
            "D9.expired_ttl", "D9", "Expired temporary shim (vibecleaner-ttl)", Category.SLOP, Severity.HIGH, 1,
            "Remove the expired temporary shim or promote it to permanent, tested architecture and delete the TTL marker.",
        ),
        RuleSpec(
            "D9.file_thrash", "D9", "High-churn file thrashing without test convergence", Category.SLOP, Severity.MEDIUM, 1,
            "Stop patching the same file repeatedly without tests: write characterization tests first and redesign the seam.",
        ),
        RuleSpec(
            "D5.mcp_unbounded_mutation", "D5", "MCP tool performs unbounded mutation without human approval or allowlist", Category.SECURITY, Severity.HIGH, 1,
            "Guard mutating or destructive MCP tools with explicit human approval/confirmation, a strict allowlist/enum, or dry-run enforcement.",
        ),
        RuleSpec(
            "D6c.pr_prose_slop", "D6c", "Unreadable AI-generated wall-of-text PR description", Category.SLOP, Severity.MEDIUM, 1,
            "Replace the auto-generated wall of text with a concise human summary explaining why the change exists, key risks, and how it was verified.",
        ),
        RuleSpec(
            "D9.duplicate_type", "D9", "Duplicated type alias, interface, or data-shape declaration", Category.SLOP, Severity.MEDIUM, 1,
            "Merge identical type aliases, interfaces, TypedDicts, or dataclasses into one shared declaration.",
        ),
        RuleSpec(
            "D9.long_function", "D9", "Overlong or deeply nested function", Category.SLOP, Severity.LOW, 1,
            "Split long or deeply nested functions using Extract Function so each helper has a single responsibility.",
        ),
        RuleSpec(
            "D9.single_use_helper", "D9", "Trivial single-use private helper", Category.SLOP, Severity.LOW, 1,
            "Inline one-off single-expression helpers directly at their single call site instead of fragmenting linear logic.",
        ),
        RuleSpec(
            "D9.shallow_module", "D9", "Shallow pass-through module with minimal abstraction", Category.SLOP, Severity.LOW, 1,
            "Deepen the module or merge trivial pass-through wrappers into the owning module so interfaces stay smaller than implementations.",
        ),
        RuleSpec(
            "D9.redundant_internal_check", "D9", "Redundant runtime type check on statically typed internal helper", Category.SLOP, Severity.LOW, 1,
            "Validate untrusted data once at entry boundaries and trust static primitive types inside internal helpers.",
        ),
        RuleSpec(
            "D3.missing_auth", "D3", "Missing authentication on mutating route", Category.SECURITY, Severity.CRITICAL, 2,
            "Require an authenticated session (route dependency, middleware matcher, or explicit session check) before the mutation.",
            question=(
                "Considering GLOBAL_AUTH_CONTEXT (middleware matchers and router-level dependencies) and any auth check inside "
                "{module}, can an unauthenticated caller trigger a database write, state mutation, or paid external API call in {module}?"
            ),
            true_description="No effective auth check applies to the mutating code path in this module.",
            false_description="The module is read-only, or an upstream/global or local auth check protects every mutation.",
        ),
        RuleSpec(
            "D4.idor_or_price_trust", "D4", "Client-side trust (IDOR / price tampering)", Category.SECURITY, Severity.CRITICAL, 2,
            "Derive user/org identity from the verified session and prices from the server-side catalogue, never from the request body.",
            question=(
                "In {module}, does the handler trust user_id, org_id, role, is_admin, or price/amount values taken directly from "
                "the client request (body, query, or params) instead of deriving identity or pricing on the server?"
            ),
            true_description="Identity, role, or price comes from client-controlled input and is used for authorization, ownership, or charging.",
            false_description="Identity comes from the verified session/token and prices from server-side data, or the module has no such values.",
        ),
        RuleSpec(
            "D5.prompt_injection", "D5", "Prompt injection / unbounded tool call", Category.SECURITY, Severity.CRITICAL, 2,
            "Keep user text in the user role, validate tool arguments against a schema, and gate state-mutating tools behind an allow-list or approval step.",
            question=(
                "In {module}, is raw untrusted user input concatenated into LLM system instructions, or passed to state-mutating "
                "tool calls (SQL, shell, file write, webhook) without schema validation or an approval gate?"
            ),
            true_description="Untrusted text reaches the system prompt or an unvalidated mutating tool/exec/SQL call.",
            false_description="User text stays in the user role and tool calls are validated, allow-listed, or read-only; or no LLM is used.",
        ),
        RuleSpec(
            "D6b.hardcoded_mock_stub", "D6b", "Fake or stubbed production logic", Category.SLOP, Severity.HIGH, 2,
            "Implement the real logic or fail loudly (raise / 501) instead of returning placeholder data.",
            question=(
                "In {module} (a non-test production code path), does the function return hardcoded mock or placeholder data, "
                "or leave its core logic unimplemented (TODO stub, NotImplemented, fake success)?"
            ),
            true_description="The production path returns fake/static data or a stub instead of doing its job.",
            false_description="The code performs its real work (static constants such as config or enums are fine).",
        ),
        RuleSpec(
            "D7a.n_plus_one_loop", "D7a", "N+1 queries or unbounded query", Category.SLOP, Severity.MEDIUM, 2,
            "Batch the lookups (IN query, join, Promise.all with a bounded pool) and paginate or LIMIT unbounded selects.",
            question=(
                "In {module}, does the code execute database queries or external HTTP/network calls sequentially inside a "
                "for/while loop or .map()/.forEach() callback, or query an entire table without pagination or LIMIT?"
            ),
            true_description="There is a per-item query/fetch inside a loop, or an unbounded full-table select.",
            false_description="Queries are batched, joined, paginated, or there are no loops over I/O.",
        ),
        RuleSpec(
            "D7b.missing_boundary_schema", "D7b", "Missing boundary validation", Category.SLOP, Severity.MEDIUM, 2,
            "Validate the request at the boundary with a typed schema (Pydantic model / Zod schema) before using it.",
            question=(
                "In {module}, does an HTTP or tool entrypoint accept a raw unvalidated payload (dict, Any, request.json(), "
                "req.body) and use its fields without enforcing a typed schema such as a Pydantic model or Zod schema?"
            ),
            true_description="Request data is consumed as an untyped dict/any without schema validation.",
            false_description="The entrypoint validates input with Pydantic/Zod/typed models, or the module has no external entrypoint.",
        ),
    ]
}

LAYER2_RULE_IDS: tuple[str, ...] = tuple(r.rule_id for r in RULES.values() if r.layer == 2)

# Project rules from `.vibecleaner/rules.json` use this prefix so they can never
# shadow a built-in rule id.
PROJECT_RULE_PREFIX = "P."


def register_project_rule(spec: RuleSpec) -> None:
    """Add a project-defined Layer 1 rule. Built-in ids cannot be replaced."""
    if not spec.rule_id.startswith(PROJECT_RULE_PREFIX):
        raise ValueError(f"project rule id must start with {PROJECT_RULE_PREFIX!r}: {spec.rule_id!r}")
    if spec.layer != 1:
        raise ValueError(f"project rules are Layer 1 only: {spec.rule_id!r}")
    RULES[spec.rule_id] = spec


def unregister_project_rules(rule_ids: Iterable[str] | None = None) -> None:
    """Drop project rules from ``RULES``.

    ``None`` removes every ``P.*`` id. A built-in id raises ``ValueError``.
    Ids that are already absent are ignored.
    """
    if rule_ids is None:
        targets = [rule_id for rule_id in RULES if rule_id.startswith(PROJECT_RULE_PREFIX)]
    else:
        targets: list[str] = []
        for rule_id in rule_ids:
            if not rule_id.startswith(PROJECT_RULE_PREFIX):
                raise ValueError(
                    f"project rule id must start with {PROJECT_RULE_PREFIX!r}: {rule_id!r}"
                )
            targets.append(rule_id)
    for rule_id in targets:
        RULES.pop(rule_id, None)

# Short question-key suffixes for the Decisions API (keys must match [A-Za-z0-9_-]+).
LAYER2_KEY_SUFFIX: dict[str, str] = {
    "D3.missing_auth": "missing_auth",
    "D4.idor_or_price_trust": "idor_or_price_trust",
    "D5.prompt_injection": "prompt_injection",
    "D6b.hardcoded_mock_stub": "hardcoded_mock_stub",
    "D7a.n_plus_one_loop": "n_plus_one_loop",
    "D7b.missing_boundary_schema": "missing_boundary_schema",
}

SEVERITY_QUESTION_CRITERIA: list[str] = [
    "Clean: proper auth (local or upstream), boundary validation, and real production logic.",
    "Medium: engineering slop (N+1 loop, missing schema validation, or stubbed fallback).",
    "Critical: auth bypass, IDOR/price tampering, prompt injection, or fake production endpoint.",
]

DEFAULT_THRESHOLD = 0.75
FIX_THRESHOLD = 0.85


@dataclass
class SourceFile:
    path: str  # repo-relative POSIX path
    abs_path: Path
    language: Language
    text: str
    line_offset: int = 0  # non-zero when extracted from a fenced block in a doc file

    @property
    def line_count(self) -> int:
        return self.text.count("\n") + (0 if self.text.endswith("\n") or not self.text else 1)


@dataclass
class CodeUnit:
    """A function/handler-level slice sent to Layer 2 (never whole files)."""

    file: str
    language: Language
    name: str
    kind: str  # "route" | "function" | "module"
    start_line: int  # 1-based, inclusive
    end_line: int  # 1-based, inclusive
    source: str
    http_method: str | None = None
    route_path: str | None = None
    label: str = ""  # "MOD_01".. assigned per Layer 2 chunk
    line_offset: int = 0  # non-zero when sliced from a Markdown code fence

    @property
    def unit_id(self) -> str:
        return f"{self.file}:{self.start_line}:{self.name}"

    def content_hash(self, auth_context: str) -> str:
        return hashlib.sha256((auth_context + "\n\x00\n" + self.source).encode("utf-8")).hexdigest()

    def contains_line(self, line: int) -> bool:
        return self.start_line <= line <= self.end_line


@dataclass
class ScanContext:
    root: Path
    files: list[SourceFile]
    units: list[CodeUnit]  # Layer 2 candidates (mutating routes + core functions), already diff-filtered
    auth_context: str  # GLOBAL_AUTH_CONTEXT text (~500 tokens max)
    diff_base: str | None = None
    changed_files: list[str] | None = None  # None means full scan
    changed_lines: dict[str, set[int] | None] | None = None
    embedded_files: list[SourceFile] | None = None


@dataclass
class Finding:
    rule_id: str
    file: str
    line: int
    message: str
    end_line: int | None = None
    symbol: str | None = None
    probability: float | None = None  # Layer 2 calibrated noul; None for Layer 1 (exact)
    snippet: str | None = None
    fix_patch: str | None = None  # unified diff from patcher (--fix)
    module_risk: float | None = None  # Layer 2 `severity` score question: expected level 0 (clean) .. 2 (critical)
    rule_spec: RuleSpec | None = field(default=None, repr=False, compare=False)

    @property
    def spec(self) -> RuleSpec:
        return self.rule_spec if self.rule_spec is not None else RULES[self.rule_id]

    @property
    def severity(self) -> Severity:
        return self.spec.severity

    @property
    def category(self) -> Category:
        return self.spec.category

    @property
    def layer(self) -> int:
        return self.spec.layer

    @property
    def detector(self) -> str:
        return self.spec.detector


@dataclass
class JudgeStats:
    mode: str = "disabled"  # "live" | "offline" | "disabled"
    units_judged: int = 0
    units_skipped_layer1: int = 0
    cache_hits: int = 0
    requests: int = 0
    input_tokens: int = 0
    errors: list[str] = field(default_factory=list)
    fallback_reason: str | None = None


class RiskTier(str, Enum):
    HIGH = "high"  # auth, payments, data integrity, migrations, security config
    MEDIUM = "medium"  # API routes, data access, background jobs
    LOW = "low"  # UI, docs, tests, internal scripts

    @property
    def rank(self) -> int:
        return {"high": 3, "medium": 2, "low": 1}[self.value]


@dataclass
class ReviewRouting:
    """Which review tier a change needs: 1 static-only .. 4 security review."""

    tier: int
    reason: str
    file_risk: dict[str, RiskTier] = field(default_factory=dict)
    human_review: list[str] = field(default_factory=list)  # files a person should read


@dataclass
class ScanResult:
    root: Path
    findings: list[Finding]
    files_scanned: int
    judge: JudgeStats
    duration_s: float
    diff_base: str | None = None
    review: ReviewRouting | None = None
    project_rule_specs: tuple[RuleSpec, ...] = ()
    supported_code_files: int = 0
    unsupported_code_files: dict[str, int] = field(default_factory=dict)
