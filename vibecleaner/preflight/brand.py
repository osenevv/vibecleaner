"""Stale brand, domain, and contact-email residue detector for preflight."""

from __future__ import annotations

import json
import re
import urllib.parse
from pathlib import PurePosixPath

from vibecleaner.preflight.code_text import is_blankable
from vibecleaner.preflight.view import RepoView, _is_test_path
from vibecleaner.verify.config_text import dig, load_toml

_SCAN_SUFFIXES = frozenset({".html", ".htm", ".tsx", ".jsx", ".md", ".mdx", ".json"})
_UI_URL_SUFFIXES = frozenset({".html", ".htm", ".tsx", ".jsx", ".mdx"})
_SKIP_FILENAMES = frozenset(
    {
        "package.json",
        "package-lock.json",
        "pyproject.toml",
        "tsconfig.json",
        "changelog.md",
        "license",
        "license.md",
        "papercuts.md",
    }
)
_EMAIL_RE = re.compile(
    r"(mailto:|(?<![\w.-]))([A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}))",
    re.IGNORECASE,
)
_PLACEHOLDER_ATTR_RE = re.compile(r"\bplaceholder\s*=\s*['\"][^'\"]*@[^'\"]*['\"]", re.IGNORECASE)
_ENV_LOCALHOST_FALLBACK_RE = re.compile(
    r"(?:process\.env\.|import\.meta\.env\.|\|\||\?\?)\s*['\"]https?://localhost(?::\d+)?",
    re.IGNORECASE,
)
_BRAND_SURFACE_TOKENS = frozenset({"footer", "layout", "head", "meta", "seo", "brand", "contact", "about"})
_CONTACT_LOCAL_PARTS = frozenset(
    {"support", "hello", "info", "contact", "help", "sales", "team", "admin", "privacy", "legal", "billing", "security"}
)
_URL_RE = re.compile(r"https?://([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+|localhost)(?::\d+)?(?:/[^\s\"'<>)]*)?", re.IGNORECASE)
_FENCE_RE = re.compile(r"```.*?```", re.S)
_INLINE_CODE_RE = re.compile(r"`[^`\n]+`")
_BRAND_URL_CONTEXT_RE = re.compile(
    r"(?i)(?:canonical|og:url|twitter:url|metadatabase|site_?url|app_?url|base_?url|public_?url|homepage|copyright|©|footer|brand|support|contact)"
)
_PREVIEW_SUFFIXES = (".vercel.app", ".netlify.app", ".pages.dev")

_PLACEHOLDER_DOMAINS = frozenset(
    {
        "example.com",
        "example.org",
        "example.net",
        "your-domain.com",
        "yourdomain.com",
        "yoursite.com",
        "mybrand.com",
        "acme.com",
        "company.com",
        "localhost",
    }
)
_THIRD_PARTY_DOMAINS = frozenset(
    {
        "github.com",
        "githubusercontent.com",
        "gitlab.com",
        "bitbucket.org",
        "google.com",
        "googleapis.com",
        "gstatic.com",
        "googletagmanager.com",
        "google-analytics.com",
        "w3.org",
        "mozilla.org",
        "npmjs.com",
        "pypi.org",
        "python.org",
        "stripe.com",
        "supabase.co",
        "supabase.com",
        "cloudflare.com",
        "vercel.com",
        "netlify.com",
        "amazon.com",
        "aws.amazon.com",
        "twitter.com",
        "x.com",
        "linkedin.com",
        "youtube.com",
        "youtu.be",
        "discord.gg",
        "discord.com",
        "slack.com",
        "openai.com",
        "anthropic.com",
        "reactjs.org",
        "react.dev",
        "nextjs.org",
        "typescriptlang.org",
        "tailwindcss.com",
        "sentry.io",
        "datadoghq.com",
        "resend.com",
        "postmarkapp.com",
        "sendgrid.com",
        "gravatar.com",
        "unsplash.com",
        "schema.org",
        "creativecommons.org",
        "opensource.org",
        "spdx.org",
        "ietf.org",
        "shields.io",
        "badge.fury.io",
        "unpkg.com",
        "jsdelivr.net",
        "cdnjs.cloudflare.com",
        "apple.com",
        "microsoft.com",
        "cloudflareinsights.com",
    }
)


def extract_canonical_domains(view: RepoView) -> set[str]:
    """Extract canonical project domains from package.json, pyproject.toml, and .vibecleaner/rules.json."""
    domains: set[str] = set()
    root = view.root_dir()

    pkg_text = _file_text(view, "package.json")
    if pkg_text:
        try:
            pkg = json.loads(pkg_text)
        except json.JSONDecodeError:
            pkg = None
        if isinstance(pkg, dict):
            homepage = pkg.get("homepage")
            if isinstance(homepage, str):
                dom = _domain_from_url(homepage)
                if dom and not _is_third_party(dom) and not _is_placeholder(dom):
                    domains.add(dom)

    py_text = _file_text(view, "pyproject.toml")
    if py_text:
        data = load_toml(py_text)
        urls_table = dig(data, "project", "urls")
        if isinstance(urls_table, dict):
            for key, val in urls_table.items():
                if isinstance(key, str) and key.lower() in {"homepage", "documentation", "website"} and isinstance(val, str):
                    dom = _domain_from_url(val)
                    if dom and not _is_third_party(dom) and not _is_placeholder(dom):
                        domains.add(dom)
        for poetry_key in ("homepage", "documentation"):
            val = dig(data, "tool", "poetry", poetry_key)
            if isinstance(val, str):
                dom = _domain_from_url(val)
                if dom and not _is_third_party(dom) and not _is_placeholder(dom):
                    domains.add(dom)

    # Read .vibecleaner/rules.json directly without calling load_project_rules(),
    # keeping preflight strictly read-only (no global models.RULES mutation).
    rules_text = _file_text(view, ".vibecleaner/rules.json")
    if rules_text:
        try:
            rdata = json.loads(rules_text)
        except json.JSONDecodeError:
            rdata = None
        if isinstance(rdata, dict) and isinstance(rdata.get("canonical_domains"), list):
            for entry in rdata["canonical_domains"]:
                if isinstance(entry, str) and entry.strip():
                    dom = _domain_from_url(entry) or _domain_from_url("https://" + entry.strip()) or _normalize_domain(entry)
                    if dom and not _is_placeholder(dom):
                        domains.add(dom)

    return domains


def _blank_code_spans(text: str) -> str:
    def _keep_newlines(match: re.Match[str]) -> str:
        return "".join("\n" if ch == "\n" else " " for ch in match.group(0))

    stripped = _FENCE_RE.sub(_keep_newlines, text)
    return _INLINE_CODE_RE.sub(lambda m: " " * len(m.group(0)), stripped)


def find_stale_brand_residue(view: RepoView) -> list[tuple[str, str]]:
    """Return ``[(file:line, detail), ...]`` for mismatched or placeholder contact emails/domains."""
    canonical = extract_canonical_domains(view)
    hits: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()

    for source in view.files:
        if _is_test_path(source.path):
            continue
        pure = PurePosixPath(source.path)
        name_low = pure.name.lower()
        suffix = pure.suffix.lower()
        if suffix not in _SCAN_SUFFIXES or name_low in _SKIP_FILENAMES or name_low.startswith("tsconfig"):
            continue

        scan_text = view.comments_only_blanked(source) if is_blankable(source) else source.text
        if suffix in {".md", ".mdx"}:
            scan_text = _blank_code_spans(scan_text)
        path_tokens = set(re.split(r"[/._-]+", source.path.lower()))
        file_is_brand_surface = bool(path_tokens & _BRAND_SURFACE_TOKENS)

        for lineno, line in enumerate(scan_text.splitlines(), start=1):
            is_placeholder_attr = _PLACEHOLDER_ATTR_RE.search(line) is not None
            for match in _EMAIL_RE.finditer(line):
                is_mailto = bool(match.group(1))
                if not is_mailto and is_placeholder_attr:
                    continue
                full_email = match.group(2)
                local_part = full_email.split("@", 1)[0].lower()
                if not is_mailto and local_part not in _CONTACT_LOCAL_PARTS:
                    continue
                dom = _normalize_domain(match.group(3))
                reason = _domain_issue(dom, canonical, is_email=True, check_mismatch=True)
                if reason is None:
                    continue
                loc = f"{source.path}:{lineno}"
                key = (loc, full_email.lower())
                if key not in seen:
                    seen.add(key)
                    hits.append((loc, f"{full_email} ({reason})"))

            if suffix in _UI_URL_SUFFIXES:
                brand_ctx = file_is_brand_surface or bool(_BRAND_URL_CONTEXT_RE.search(line))
                has_env_localhost = _ENV_LOCALHOST_FALLBACK_RE.search(line) is not None
                for match in _URL_RE.finditer(line):
                    dom = _normalize_domain(match.group(1))
                    if dom == "localhost" and (has_env_localhost or not brand_ctx):
                        continue
                    reason = _domain_issue(dom, canonical, is_email=False, check_mismatch=brand_ctx)
                    if reason is None:
                        continue
                    loc = f"{source.path}:{lineno}"
                    key = (loc, dom)
                    if key not in seen:
                        seen.add(key)
                        hits.append((loc, f"{match.group(0)[:60]} ({reason})"))

    return hits


def _is_placeholder(domain: str) -> bool:
    if not domain:
        return False
    if any(domain == ph or domain.endswith("." + ph) for ph in _PLACEHOLDER_DOMAINS):
        return True
    return domain.endswith(_PREVIEW_SUFFIXES)


def _domain_issue(
    domain: str,
    canonical: set[str],
    *,
    is_email: bool,
    check_mismatch: bool = True,
) -> str | None:
    if not domain:
        return None
    if _is_placeholder(domain):
        return f"placeholder/preview domain `{domain}`"
    if _is_third_party(domain):
        return None
    if not check_mismatch or not canonical:
        return None
    if any(domain == c or domain.endswith("." + c) for c in canonical):
        return None
    expected = ", ".join(sorted(canonical))
    kind = "contact email domain" if is_email else "brand URL domain"
    return f"{kind} `{domain}` does not match canonical `{expected}`"


def _is_third_party(domain: str) -> bool:
    return any(domain == tp or domain.endswith("." + tp) for tp in _THIRD_PARTY_DOMAINS)


def _domain_from_url(raw: str) -> str:
    text = raw.strip()
    if "://" not in text:
        return ""
    parsed = urllib.parse.urlsplit(text)
    if not parsed.hostname:
        return ""
    return _normalize_domain(parsed.hostname)


def _normalize_domain(host: str) -> str:
    cleaned = host.strip().lower().rstrip(".")
    if cleaned.startswith("www."):
        cleaned = cleaned[4:]
    return cleaned


def _file_text(view: RepoView, rel_path: str) -> str | None:
    for sf in view.files:
        if sf.path == rel_path:
            return sf.text
    root = view.root_dir()
    if root is not None and (root / rel_path).is_file():
        try:
            return (root / rel_path).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            return None
    return None
