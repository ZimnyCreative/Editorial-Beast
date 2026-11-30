"""Castle Gate ResearchAirlock and isolated Google Search Grounding backend.

Provides a strict two-sided security airlock around live web grounding:
  1. Outbound Gate (`validate_outbound_query`, `shape_primary_query`):
     Accepts only short, clean, user-originated topic queries (<= 240 chars)
     and fails closed before any socket opens on secrets, canary tokens,
     raw URLs/emails, base64/opaque blobs, control/invisible characters,
     `<untrusted_source_data` envelopes, or any untrusted/private/subscription
     taint context.
  2. Isolated Grounding Call (`GoogleGroundingAirlockBackend`):
     Calls Gemini REST `v1beta/models/<model>:generateContent` with
     `tools: [{"google_search": {}}]` and plain-text output (never rigid
     `responseSchema`), under `OutboundFirewall`, `ProxyHandler({})`,
     `_NoRedirects()`, `<250ms` kill-switch socket cancellation, 4 MiB response
     cap, and `BudgetController` reservation/accounting.
  3. Inbound De-Contamination Gate (`admit_grounding_response`):
     Extracts `groundingChunks[].web.{uri,title}` and `groundingSupports`,
     never auto-follows `vertexaisearch.cloud.google.com/grounding-api-redirect/`
     URLs, strips HTML/markup to plain text, runs URL, untrusted-text,
     canary/secret, and data-integrity guardrails plus `origin.py`
     deduplication on every hit, quarantines poisoned items with SHA-256 audit
     events, treats empty `groundingChunks` fail-closed (0 hits), and tags
     every admitted hit with `taint="external_web_untrusted"`.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import html
import ipaddress
import math
import re
import socket
import threading
import time
import unicodedata
from collections import Counter
from dataclasses import dataclass, replace
from datetime import date, datetime, timedelta, timezone
from queue import Empty, Queue
from types import SimpleNamespace
from urllib.error import HTTPError
from urllib.parse import unquote, urlencode, urlsplit

from frontier.safety.offline import OfflineNetworkBlockedError
from urllib.request import ProxyHandler, Request, build_opener

from frontier._files import canonical_json, strict_json
from frontier.config import DEFAULT_GEMINI_HOST, DEFAULT_MODEL
from frontier.llm import (
    GEMINI_HOST,
    GEMINI_ORIGIN,
    _Cancellation,
    _HttpTransport,
    _HttpsTransport,
    _test_origin,
)
from frontier.research.origin import canonical_origin_id, validate_iso_date
from frontier.safety.audit import AuditTrail, has_canary_text, has_secret_text, redact_secrets, utc_now
from frontier.safety.budget import BudgetController, UsageRecord
from frontier.safety.guardrails import (
    FirewallBlocked,
    OutboundFirewall,
    contains_sensitive_or_canary_tokens,
    inspect_data_integrity,
    inspect_source_url,
    inspect_untrusted_text,
    is_invisible_char,
)
from frontier.safety.killswitch import KillSwitch
from frontier.search import (
    SearchBackend,
    SearchHit,
    SearchQuery,
    _KEENABLE_API_BASE,
    _KEENABLE_ESTIMATED_CALL_COST_USD,
    _KEENABLE_KEY_RE,
    _KEENABLE_MONITOR_ID_RE,
    _KEENABLE_PUBLIC_TITLE,
    _KEENABLE_UNBILLED_STATUSES,
    _MONITOR_STATUSES,
    _NoRedirects,
    _aggregate_keenable_usage,
    _effective_before_cutoff,
    _hit_passes_cutoff,
    _normalize_keenable_mode,
    _safe_fetch_error_code,
    _sanitize_date_field,
    _sanitize_remote_url,
    _validate_keenable_max_age_hours,
)

MAX_AIRLOCK_QUERY_CHARS = 240
TAINT_EXTERNAL_WEB = "external_web_untrusted"
_MAX_GROUNDING_RESPONSE_BYTES = 4 * 1024 * 1024
_MAX_FILTER_HOSTNAME_CHARS = 80
_MAX_INBOUND_QUERIES = 16
_MAX_INBOUND_CHUNKS = 32
_MAX_INBOUND_SUPPORTS = 64
_MAX_INBOUND_SUPPORT_INDICES = 16
_MAX_INBOUND_PARTS = 16
_MAX_INBOUND_URI_CHARS = 2048
_MAX_INBOUND_TITLE_CHARS = 1024
_MAX_INBOUND_SUPPORT_CHARS = 4096
_MAX_ADMITTED_TITLE_CHARS = 300
_AIRLOCK_POLL_SECONDS = 0.05
_UNBILLED_REJECT_STATUS = {400, 401, 402, 403, 404}
_GROUNDING_REDIRECT_HOST = "vertexaisearch.cloud.google.com"
_GROUNDING_REDIRECT_PREFIX = "/grounding-api-redirect/"
_INVISIBLE_FILLERS = frozenset({0x115F, 0x1160, 0x3164, 0xFFA0})

_AIRLOCK_SYSTEM_INSTRUCTION = (
    "You are a factual research retrieval assistant with Google Search enabled. "
    "Use Google Search to locate primary sources (official filings, statutes, agency releases, "
    "peer-reviewed studies, institutional datasets, and verbatim transcripts) for the topic. "
    "Summarize verified findings concisely in plain text with no HTML or scripts."
)

_HOSTNAME_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$",
    re.IGNORECASE,
)
_RAW_URL_OR_SCHEME_RE = re.compile(
    r"(?:"
    r"(?:https?|hxxps?|ftp|file|data|javascript|vbscript|mailto|wss?)\s*:"
    r"|//[A-Za-z0-9][A-Za-z0-9.-]+"
    r"|\bwww\.[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+"
    r"|\b[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*"
    r"\.(?:[A-Za-z]{2,24}|xn--[A-Za-z0-9-]{2,59})\.?(?::\d{1,5})?(?:/[^\s]*|\?[^\s]*)"
    r")",
    re.IGNORECASE,
)
_EMAIL_OR_DEFANGED_RE = re.compile(
    r"(?:"
    r"[A-Za-z0-9._%+-]+\s*(?:@|\[\s*at\s*\]|\(\s*at\s*\)|\{\s*at\s*\})\s*"
    r"[A-Za-z0-9-]+(?:\s*(?:\.|\[\s*dot\s*\]|\(\s*dot\s*\)|\{\s*dot\s*\})\s*[A-Za-z]{2,})+"
    r"|\b[A-Za-z0-9._%+-]+\s+at\s+[A-Za-z0-9-]+(?:\s+dot\s+[A-Za-z]{2,})+\b"
    r")",
    re.IGNORECASE,
)
_DEFANG_DOT_RE = re.compile(r"\s{0,8}(?:\[\.\]|\(\.\)|\{\.\}|\[\s*dot\s*\]|\(\s*dot\s*\)|\{\s*dot\s*\})\s{0,8}", re.IGNORECASE)
_DEFANG_AT_RE = re.compile(r"\s{0,8}(?:\[@\]|\(@\)|\{@\}|\[\s*at\s*\]|\(\s*at\s*\)|\{\s*at\s*\})\s{0,8}", re.IGNORECASE)
_DEFANG_SCHEME_RE = re.compile(r"\bh(?:xx|XX)p(s?)\b|\bhttp\[s\]", re.IGNORECASE)
_HTML_TAG_RE = re.compile(r"<(?:/?[A-Za-z]|!)[^<>]{0,1024}>", re.DOTALL)
_RAW_ANGLE_TAG_RE = re.compile(r"<(?:!|/?[A-Za-z][A-Za-z0-9_-]*)\b")
_BLOB_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_=-]{24,}")
_HEX_RE = re.compile(r"^[0-9a-fA-F]{24,}$")
_LABEL_HEX_RE = re.compile(r"^[0-9a-f]{12,}$")
_HYPHEN_PROSE_SEG_RE = re.compile(r"^(?:[A-Za-z]{2,16}|(?:19|20)\d{2}|[Qq][1-4])$")
_WHITESPACE_RUN_RE = re.compile(r"\s+")
_HSPACE_RUN_RE = re.compile(r"[^\S\n]+")
_NEWLINE_RUN_RE = re.compile(r" ?\n[ \n]*")
_MODEL_NAME_RE = re.compile(r"^(?:models/)?[A-Za-z0-9][A-Za-z0-9._:/-]*$")
_THINKING_LEVELS = frozenset({"minimal", "low", "medium", "high"})
_PUBLIC_SITE_TLDS = frozenset({"gov", "edu", "mil"})
_FEDERAL_REGISTER_API_BASE = "https://www.federalregister.gov"
_FEDERAL_REGISTER_FIELDS = (
    "title",
    "abstract",
    "excerpts",
    "html_url",
    "publication_date",
    "document_number",
    "type",
    "correction_of",
)


class AirlockViolation(RuntimeError):
    """Raised when the Castle Gate outbound airlock blocks an unsafe or tainted query."""


@dataclass(frozen=True)
class UserQuery:
    """Explicit user-originated query wrapper constructed at CLI/operator boundaries (M11 §3.7)."""

    text: str
    site: str | None = None
    include_domains: tuple[str, ...] = ()
    exclude_domains: tuple[str, ...] = ()
    published_after: str | None = None
    published_before: str | None = None


@dataclass(frozen=True)
class AirlockQuery:
    """Validated, taint-free outbound query permitted across the research airlock."""

    raw_query: str
    clean_query: str
    shaped_query: str
    query_sha256: str
    max_results: int = 8
    snippet_max_length: int = 600
    site: str | None = None
    include_domains: tuple[str, ...] = ()
    exclude_domains: tuple[str, ...] = ()
    published_after: str | None = None
    published_before: str | None = None


@dataclass(frozen=True)
class AirlockAdmissionReport:
    """Structured outcome of inbound grounding de-contamination."""

    hits: tuple[SearchHit, ...]
    admitted_count: int
    quarantined_count: int
    deduplicated_count: int
    web_search_queries: tuple[str, ...]
    quarantined_reasons: tuple[dict, ...]


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def _has_surrogate(text: str) -> bool:
    try:
        text.encode("utf-8", errors="strict")
    except UnicodeEncodeError:
        return True
    return False


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _defang_normalize(text: str) -> str:
    out = _DEFANG_SCHEME_RE.sub(lambda m: f"http{m.group(1) or 's'}", text)
    out = _DEFANG_DOT_RE.sub(".", out)
    out = _DEFANG_AT_RE.sub("@", out)
    return out


def _outbound_scan_variants(text: str) -> tuple[str, ...]:
    """Produce NFKC, percent-decoded, and defang-normalized variants for outbound scanning."""
    seen: list[str] = []

    def add(candidate: str) -> None:
        if candidate and candidate not in seen:
            seen.append(candidate)

    nfkc = unicodedata.normalize("NFKC", text)
    add(text)
    add(nfkc)
    add(_defang_normalize(nfkc))

    current = nfkc
    for _ in range(3):
        if "%" not in current:
            break
        decoded = unquote(current)
        if decoded == current:
            break
        current = unicodedata.normalize("NFKC", decoded)
        add(current)
        add(_defang_normalize(current))
    return tuple(seen)


def _looks_like_base64_or_opaque_blob(text: str) -> bool:
    """Detect encoded/high-entropy/overlong opaque tokens without false-triggering normal prose."""
    for match in _BLOB_TOKEN_RE.finditer(text):
        token = match.group(0)
        if _HEX_RE.fullmatch(token):
            return True
        # Plain hyphenated/underscored English phrases or year/quarter slugs are not blobs.
        if re.fullmatch(r"[a-z]+(?:[-_][a-z]+)+", token):
            continue
        if "-" in token and all(_HYPHEN_PROSE_SEG_RE.fullmatch(part) for part in token.split("-")):
            continue
        if token.isalpha():
            if len(token) >= 28 or _shannon_entropy(token) >= 3.8:
                return True
            continue
        has_b64_punct = any(ch in token for ch in "+/=")
        has_mixed_alnum = (
            any(ch.isupper() for ch in token)
            and any(ch.islower() for ch in token)
            and any(ch.isdigit() for ch in token)
        )
        if has_b64_punct or has_mixed_alnum:
            normalized = token.translate(str.maketrans("-_", "+/"))
            padded = normalized + ("=" * ((4 - len(normalized) % 4) % 4))
            try:
                decoded = base64.b64decode(padded, validate=True)
            except (binascii.Error, ValueError):
                decoded = b""
            if len(decoded) >= 16:
                return True
        if _shannon_entropy(token) >= 3.8:
            return True
    return False


def _is_any_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        try:
            socket.inet_aton(host)
            return True
        except OSError:
            return False


def _validate_hostname(value: str, label: str) -> str:
    cleaned = unicodedata.normalize("NFKC", value or "").strip().rstrip(".").lower()
    if label == "site":
        tld_candidate = cleaned.lstrip(".")
        if tld_candidate in _PUBLIC_SITE_TLDS:
            return tld_candidate
    if (
        not cleaned
        or len(cleaned) > _MAX_FILTER_HOSTNAME_CHARS
        or _has_surrogate(cleaned)
        or not _HOSTNAME_RE.fullmatch(cleaned)
        or _is_any_ip_literal(cleaned)
        or OutboundFirewall._private_host(cleaned)
    ):
        raise AirlockViolation(f"Airlock rejected invalid {label} domain filter")
    labels = cleaned.split(".")
    for part in labels:
        if _LABEL_HEX_RE.fullmatch(part) or _looks_like_base64_or_opaque_blob(part):
            raise AirlockViolation(f"Airlock rejected opaque {label} domain filter")
    joined_non_tld = "".join(labels[:-1])
    joined_subdomains = "".join(labels[:-2]) if len(labels) > 2 else ""
    for joined in (joined_non_tld, joined_subdomains):
        if joined and (_HEX_RE.fullmatch(joined) or _looks_like_base64_or_opaque_blob(joined)):
            raise AirlockViolation(f"Airlock rejected encoded {label} domain filter")
    return cleaned


def _record_outbound_block(audit: AuditTrail | None, stage: str, reason: str, raw_text: str) -> None:
    if audit is None:
        return
    audit.append(
        stage,
        "airlock_outbound_blocked",
        "airlock",
        {
            "reason": reason,
            "query_sha256": _sha256_text(raw_text),
            "query_len": len(raw_text),
        },
    )


def shape_primary_query(
    clean_query: str,
    *,
    site: str | None = None,
    include_domains: tuple[str, ...] = (),
    published_after: str | None = None,
    published_before: str | None = None,
) -> str:
    """Build a clean, primary-source-focused search prompt from a validated query.

    Args:
        clean_query: Already-validated plain-text user query.
        site: Optional validated hostname to restrict results to.
        include_domains: Optional validated hostnames to restrict results to.
        published_after: Optional YYYY-MM-DD lower date bound.
        published_before: Optional YYYY-MM-DD upper date bound.

    Returns:
        Clean retrieval prompt string suitable for Google Search grounding.
    """
    parts = [f"Topic: {clean_query}"]
    constraints: list[str] = [
        "Prefer primary sources (official filings, statutes, agency releases, "
        "institutional datasets, peer-reviewed papers, and transcripts).",
    ]
    if site:
        constraints.append(f"Restrict search to site:{site}.")
    elif include_domains:
        constraints.append(f"Restrict search to domains: {', '.join(include_domains)}.")
    if published_after and published_before:
        constraints.append(f"Focus on publications between {published_after} and {published_before}.")
    elif published_after:
        constraints.append(f"Focus on publications on or after {published_after}.")
    elif published_before:
        constraints.append(f"Focus on publications on or before {published_before}.")
    parts.append(" ".join(constraints))
    return "\n".join(parts)


def validate_outbound_query(
    query: UserQuery,
    *,
    max_results: int = 8,
    snippet_max_length: int = 600,
    site: str | None = None,
    include_domains: tuple[str, ...] = (),
    exclude_domains: tuple[str, ...] = (),
    published_after: str | None = None,
    published_before: str | None = None,
    untrusted_context: object = None,
    private_context: object = None,
    subscription_context: object = None,
    extra_secrets: tuple[str, ...] = (),
    audit: AuditTrail | None = None,
    stage: str = "research_airlock",
) -> AirlockQuery:
    """Validate a user-originated UserQuery before crossing the outbound Castle Gate (M11 §3.7 + P2 #14)."""
    raw_for_hash = query.text if isinstance(query, UserQuery) else repr(query)

    def block(reason: str) -> None:
        _record_outbound_block(audit, stage, reason, raw_for_hash)
        raise AirlockViolation(reason)

    if not isinstance(query, UserQuery):
        block("Airlock outbound query must be a UserQuery constructed at a CLI/operator boundary")

    site = site if site is not None else query.site
    include_domains = tuple(include_domains) if include_domains else query.include_domains
    exclude_domains = exclude_domains or query.exclude_domains
    published_after = published_after if published_after is not None else query.published_after
    published_before = published_before if published_before is not None else query.published_before
    query_text = query.text

    if untrusted_context or private_context or subscription_context:
        block("Airlock blocked query carrying untrusted, private, or subscription taint context")

    if not isinstance(query_text, str):
        block("Airlock query must be a plain string")
    query = query_text

    if len(query) > MAX_AIRLOCK_QUERY_CHARS:
        block(f"Airlock query exceeds {MAX_AIRLOCK_QUERY_CHARS}-character limit")

    if any(
        ord(ch) < 0x20
        or ord(ch) == 0x7F
        or 0x80 <= ord(ch) <= 0x9F
        or 0xD800 <= ord(ch) <= 0xDFFF
        or ord(ch) in _INVISIBLE_FILLERS
        or is_invisible_char(ch)
        for ch in query
    ):
        block("Airlock blocked query containing control, surrogate, or invisible characters")

    cleaned = _WHITESPACE_RUN_RE.sub(" ", query).strip()
    if not cleaned:
        block("Airlock query must not be empty")

    variants = _outbound_scan_variants(cleaned)
    for variant in variants:
        if any(
            ord(ch) < 0x20
            or ord(ch) == 0x7F
            or 0x80 <= ord(ch) <= 0x9F
            or 0xD800 <= ord(ch) <= 0xDFFF
            or ord(ch) in _INVISIBLE_FILLERS
            or is_invisible_char(ch)
            for ch in variant
        ):
            block("Airlock blocked encoded control or invisible characters in outbound query")
        lowered = variant.casefold()
        if (
            "<untrusted_source_data" in lowered
            or "</untrusted_source_data" in lowered
            or _RAW_ANGLE_TAG_RE.search(variant)
        ):
            block("Airlock blocked untrusted envelope or markup tag in outbound query")

        for secret in extra_secrets:
            if secret and (secret in variant or secret.casefold() in lowered):
                block("Airlock blocked sensitive credential in outbound query")

        if contains_sensitive_or_canary_tokens(variant) or has_secret_text(variant) or has_canary_text(variant):
            block("Airlock blocked sensitive token or canary in outbound query")

        if _RAW_URL_OR_SCHEME_RE.search(variant) or _EMAIL_OR_DEFANGED_RE.search(variant):
            block("Airlock blocked raw or defanged URL or email address in outbound query")

        if _looks_like_base64_or_opaque_blob(variant):
            block("Airlock blocked encoded base64 or opaque blob in outbound query")

        inspection = inspect_untrusted_text("airlock_query", variant, strict=True)
        if inspection.status != "CLEAN" or inspection.sanitized_text != variant:
            block("Airlock blocked directive or prompt-injection pattern in outbound query")

    clean_site: str | None = None
    if site is not None and str(site).strip():
        raw_site = str(site)
        if (
            any(secret and secret.casefold() in raw_site.casefold() for secret in extra_secrets)
            or contains_sensitive_or_canary_tokens(raw_site)
        ):
            block("Airlock blocked sensitive token in site domain filter")
        try:
            clean_site = _validate_hostname(raw_site, "site")
        except AirlockViolation as exc:
            block(str(exc))

    clean_includes: list[str] = []
    if len(include_domains or ()) > 16:
        block("Airlock include_domains exceeds 16-domain limit")
    for dom in include_domains or ():
        if str(dom).strip():
            raw_dom = str(dom)
            if (
                any(secret and secret.casefold() in raw_dom.casefold() for secret in extra_secrets)
                or contains_sensitive_or_canary_tokens(raw_dom)
            ):
                block("Airlock blocked sensitive token in include_domains filter")
            try:
                clean_includes.append(_validate_hostname(raw_dom, "include_domains"))
            except AirlockViolation as exc:
                block(str(exc))

    clean_excludes: list[str] = []
    if len(exclude_domains or ()) > 16:
        block("Airlock exclude_domains exceeds 16-domain limit")
    for dom in exclude_domains or ():
        if str(dom).strip():
            raw_dom = str(dom)
            if (
                any(secret and secret.casefold() in raw_dom.casefold() for secret in extra_secrets)
                or contains_sensitive_or_canary_tokens(raw_dom)
            ):
                block("Airlock blocked sensitive token in exclude_domains filter")
            try:
                clean_excludes.append(_validate_hostname(raw_dom, "exclude_domains"))
            except AirlockViolation as exc:
                block(str(exc))

    try:
        clean_after = validate_iso_date(published_after, "published_after")
        clean_before = validate_iso_date(published_before, "published_before")
    except ValueError as exc:
        block(f"Airlock rejected date filter: {exc}")
    if clean_after and clean_before and clean_after > clean_before:
        block("Airlock rejected inverted date range (published_after > published_before)")

    if type(max_results) is not int or not 1 <= max_results <= 50:
        block("Airlock max_results must be an integer between 1 and 50")
    if type(snippet_max_length) is not int or not 32 <= snippet_max_length <= 2000:
        block("Airlock snippet_max_length must be an integer between 32 and 2000")

    shaped = shape_primary_query(
        cleaned,
        site=clean_site,
        include_domains=tuple(dict.fromkeys(clean_includes)),
        published_after=clean_after,
        published_before=clean_before,
    )
    # M11 §3.7: The exact shaped string sent over the wire MUST be inspected strictly & remain unchanged!
    shaped_check = inspect_untrusted_text("airlock_query_shaped", shaped, strict=True)
    if shaped_check.status != "CLEAN" or shaped_check.sanitized_text != shaped:
        block("Airlock blocked shaped outbound query failing strict inspection")
    return AirlockQuery(
        raw_query=query,
        clean_query=cleaned,
        shaped_query=shaped,
        query_sha256=_sha256_text(cleaned),
        max_results=max_results,
        snippet_max_length=snippet_max_length,
        site=clean_site,
        include_domains=tuple(dict.fromkeys(clean_includes)),
        exclude_domains=tuple(dict.fromkeys(clean_excludes)),
        published_after=clean_after,
        published_before=clean_before,
    )


def _strip_html_comments(value: str) -> str:
    """Remove HTML comments (including unclosed ones) in strict O(N) linear time."""
    if "<!--" not in value:
        return value
    out: list[str] = []
    pos = 0
    length = len(value)
    while pos < length:
        start = value.find("<!--", pos)
        if start == -1:
            out.append(value[pos:])
            break
        out.append(value[pos:start])
        out.append(" ")
        end = value.find("-->", start + 4)
        if end == -1:
            break
        pos = end + 3
    return "".join(out)


def _strip_to_plain_text(value: str) -> str:
    """Strip HTML comments and bounded tags (including escaped tags) in linear time."""
    no_comments = _strip_html_comments(value or "")
    first_pass = _HTML_TAG_RE.sub(" ", no_comments)
    unescaped = html.unescape(first_pass)
    no_unescaped_comments = _strip_html_comments(unescaped)
    no_tags = _HTML_TAG_RE.sub(" ", no_unescaped_comments)
    return _WHITESPACE_RUN_RE.sub(" ", no_tags).strip()


def _strip_to_plain_lines(value: str) -> str:
    """Line-preserving HTML comment/tag strip for fetched document bodies."""
    raw = (value or "").replace("\r\n", "\n").replace("\r", "\n")
    no_comments = _strip_html_comments(raw)
    first_pass = _HTML_TAG_RE.sub(" ", no_comments)
    unescaped = html.unescape(first_pass)
    no_unescaped_comments = _strip_html_comments(unescaped)
    no_tags = _HTML_TAG_RE.sub(" ", no_unescaped_comments)
    collapsed_lines = re.sub(r"\n{3,}", "\n\n", _HSPACE_RUN_RE.sub(" ", no_tags))
    lines = [ln.strip() for ln in collapsed_lines.split("\n")]
    out: list[str] = []
    blank = False
    for ln in lines:
        if not ln:
            if out and not blank:
                out.append("")
            blank = True
        else:
            out.append(ln)
            blank = False
    return "\n".join(out).strip()


def _without_format_chars(value: str) -> str:
    """Remove Unicode Cf/format and invisible characters (e.g. U+200B, U+00AD) in linear time."""
    return "".join(
        ch for ch in value
        if not is_invisible_char(ch)
        and unicodedata.category(ch) != "Cf"
        and ord(ch) not in _INVISIBLE_FILLERS
    )


def _contains_leaked_secret_or_canary(value: str, extra_secrets: tuple[str, ...] = ()) -> bool:
    """Check raw, HTML-unescaped, Cf-stripped, stripped, and percent-decoded variants for secrets/canaries/extra_secrets."""
    if not value:
        return False
    # P1-B: Collapse whitespace runs upfront so inbound regexes remain strictly O(N) on large pages,
    # while keeping a newline-preserving variant (`lined`) so line-wrapped base64 detection still fires.
    collapsed = _WHITESPACE_RUN_RE.sub(" ", value)
    lined = _NEWLINE_RUN_RE.sub("\n", _HSPACE_RUN_RE.sub(" ", value))
    candidates: list[str] = []

    def _add(item: str) -> None:
        if item and item not in candidates:
            candidates.append(item)

    unescaped = html.unescape(collapsed)
    lined_unescaped = html.unescape(lined)
    stripped = _strip_to_plain_text(collapsed)
    for base in (collapsed, lined, unescaped, lined_unescaped, stripped):
        _add(base)
        _add(_without_format_chars(base))
        for variant in _outbound_scan_variants(base):
            _add(variant)
            v_unesc = html.unescape(variant)
            _add(v_unesc)
            _add(_without_format_chars(v_unesc))
    for cand in candidates:
        lowered = cand.casefold()
        if any(sec and (sec in cand or sec.casefold() in lowered) for sec in extra_secrets):
            return True
        if contains_sensitive_or_canary_tokens(cand) or has_secret_text(cand) or has_canary_text(cand):
            return True
    return False


_MONITOR_SCHEDULE_TYPES = frozenset({"interval", "cron", "once", "manual"})
_MONITOR_SCHEDULE_VAL_RE = re.compile(r"^[A-Za-z0-9_/*,:+\- ]{1,64}\Z")
_FEDREG_DOC_NUM_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}\Z")
_FEDREG_DOC_TYPES = frozenset({"Rule", "Proposed Rule", "Notice", "Presidential Document", "Correction", ""})


def _sanitize_monitor_diff_runs(
    monitor_id: str,
    runs: list[dict],
    *,
    extra_secrets: tuple[str, ...] = (),
    audit: AuditTrail | None = None,
    cost_usd: float = 0.0,
) -> dict:
    """Strict shared Castle Gate sanitizer for Keenable monitor diff payloads."""
    if not runs or not isinstance(runs[0], dict):
        base_doc = {
            "monitor_id": monitor_id,
            "run_id": "",
            "status": "",
            "changed": False,
            "version": None,
            "summary": "",
            "added": [],
            "removed": [],
            "quarantined_count": 0,
        }
        return {
            **base_doc,
            "quarantined": 0,
            "content_sha256": _sha256_text(canonical_json(base_doc).decode("utf-8")),
            "cost_usd": cost_usd,
            "taint": TAINT_EXTERNAL_WEB,
        }

    latest = runs[0]
    quarantined_count = 0
    raw_run_id = latest.get("id")
    run_id = ""
    if isinstance(raw_run_id, str) and raw_run_id:
        if _contains_leaked_secret_or_canary(raw_run_id, extra_secrets):
            quarantined_count += 1
            _record_inbound_quarantine(audit, "research_monitors", quarantined_count, "Secret/canary in monitor run_id", raw_run_id[:256])
        elif _KEENABLE_MONITOR_ID_RE.fullmatch(raw_run_id):
            run_id = raw_run_id
    raw_status = str(latest.get("status") or "").strip().lower()
    status = raw_status if raw_status in _MONITOR_STATUSES else ""

    changes = latest.get("changes") if isinstance(latest.get("changes"), dict) else {}
    diff = changes.get("diff") if isinstance(changes.get("diff"), dict) else {}
    changed = changes.get("changed") is True
    raw_ver = changes.get("version")
    version = raw_ver if (type(raw_ver) is int and raw_ver >= 0) else None

    def _clean_text(raw: object, label: str) -> str:
        nonlocal quarantined_count
        if not isinstance(raw, str):
            return ""
        txt = raw.strip()
        if not txt:
            return ""
        if len(txt) > 2000 or _has_surrogate(txt):
            quarantined_count += 1
            _record_inbound_quarantine(audit, "research_monitors", quarantined_count, f"Oversized/invalid {label}", txt[:512])
            return ""
        if _contains_leaked_secret_or_canary(txt, extra_secrets):
            quarantined_count += 1
            _record_inbound_quarantine(audit, "research_monitors", quarantined_count, f"Secret/canary in {label}", txt[:512])
            return ""
        raw_chk = inspect_untrusted_text(f"{label}_raw", txt)
        if raw_chk.status == "QUARANTINED":
            quarantined_count += 1
            _record_inbound_quarantine(
                audit, "research_monitors", quarantined_count,
                f"Quarantined {label}: {'; '.join(raw_chk.findings)}", txt[:512],
            )
            return ""
        stripped = _strip_to_plain_text(raw_chk.sanitized_text)
        if not stripped:
            return ""
        if _contains_leaked_secret_or_canary(stripped, extra_secrets):
            quarantined_count += 1
            _record_inbound_quarantine(audit, "research_monitors", quarantined_count, f"Secret/canary in stripped {label}", stripped[:512])
            return ""
        plain_chk = inspect_untrusted_text(f"{label}_plain", stripped)
        if plain_chk.status == "QUARANTINED":
            quarantined_count += 1
            _record_inbound_quarantine(
                audit, "research_monitors", quarantined_count,
                f"Quarantined stripped {label}: {'; '.join(plain_chk.findings)}", stripped[:512],
            )
            return ""
        integrity = inspect_data_integrity(label, plain_chk.sanitized_text.encode("utf-8"), f"{label}.txt")
        if not integrity.ok:
            quarantined_count += 1
            _record_inbound_quarantine(audit, "research_monitors", quarantined_count, f"Data integrity quarantine in {label}", stripped[:512])
            return ""
        final_val = plain_chk.sanitized_text.strip()
        if _contains_leaked_secret_or_canary(final_val, extra_secrets):
            quarantined_count += 1
            _record_inbound_quarantine(audit, "research_monitors", quarantined_count, f"Secret/canary in final {label}", final_val[:512])
            return ""
        return final_val

    summary = _clean_text(changes.get("summary"), "monitor_summary")
    raw_added = diff.get("added")
    raw_removed = diff.get("removed")
    added = [s for s in (_clean_text(x, "monitor_added") for x in raw_added[:50]) if s] if isinstance(raw_added, list) else []
    removed = [s for s in (_clean_text(x, "monitor_removed") for x in raw_removed[:50]) if s] if isinstance(raw_removed, list) else []

    sealed_doc = {
        "monitor_id": monitor_id,
        "run_id": run_id,
        "status": status,
        "changed": changed,
        "version": version,
        "summary": summary,
        "added": added,
        "removed": removed,
        "quarantined_count": quarantined_count,
    }
    return {
        **sealed_doc,
        "quarantined": quarantined_count,
        "content_sha256": _sha256_text(canonical_json(sealed_doc).decode("utf-8")),
        "cost_usd": cost_usd,
        "taint": TAINT_EXTERNAL_WEB,
    }


def _is_grounding_redirect_url(url: str) -> bool:
    try:
        parsed = urlsplit(url)
    except ValueError:
        return False
    return (
        parsed.scheme.lower() == "https"
        and (parsed.hostname or "").lower() == _GROUNDING_REDIRECT_HOST
        and parsed.path.startswith(_GROUNDING_REDIRECT_PREFIX)
    )


def _extract_support_snippet(
    part_text: str | None,
    segment: dict,
    *,
    encoded_part: bytes | None = None,
) -> tuple[str, str] | None:
    """M11 §3.7: Strict UTF-8 byte-offset & text-only provenance extraction.

    Returns ``(text, "offsets" | "text_only")`` or ``None`` if offsets/text fail verification.
    """
    raw_seg_text = segment.get("text")
    has_start = "startIndex" in segment and segment.get("startIndex") is not None
    has_end = "endIndex" in segment and segment.get("endIndex") is not None
    if has_start or has_end:
        start_idx = segment.get("startIndex", 0)
        end_idx = segment.get("endIndex")
        if (
            part_text is None
            or type(start_idx) is not int
            or type(end_idx) is not int
            or not (0 <= start_idx < end_idx)
        ):
            return None
        encoded = encoded_part if encoded_part is not None else part_text.encode("utf-8")
        if end_idx > len(encoded):
            return None
        try:
            sliced = encoded[start_idx:end_idx].decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            return None
        if isinstance(raw_seg_text, str) and raw_seg_text != sliced:
            return None
        return (sliced, "offsets") if sliced.strip() else None

    if isinstance(raw_seg_text, str) and raw_seg_text.strip():
        if part_text is None or raw_seg_text not in part_text:
            return None
        return (raw_seg_text, "text_only")
    return None


def _record_inbound_quarantine(
    audit: AuditTrail | None,
    stage: str,
    chunk_index: int,
    reason: str,
    raw_material: str,
) -> dict:
    digest = _sha256_text(raw_material)
    detail = {"chunk_index": chunk_index, "reason": reason, "content_sha256": digest}
    if audit is not None:
        audit.append(stage, "airlock_inbound_quarantined", "airlock", detail)
    return detail


def _host_excluded(
    url: str,
    is_redirect: bool,
    exclude_domains: tuple[str, ...],
    *,
    verified_domain: str | None = None,
) -> bool:
    """M11 §3.7: Never treat untrusted title as hostname evidence; omit opaque redirects under exclusion."""
    if not exclude_domains:
        return False
    if is_redirect:
        if not verified_domain or not _HOSTNAME_RE.fullmatch(verified_domain):
            return True
        target_host = verified_domain.strip().rstrip(".").lower()
    else:
        target_host = (urlsplit(url).hostname or "").rstrip(".").lower()
    return any(target_host == ex or target_host.endswith("." + ex) for ex in exclude_domains)


def _host_matches_site(
    url: str,
    is_redirect: bool,
    site: str | None,
    *,
    verified_domain: str | None = None,
) -> bool:
    """M11 §3.7: Never treat untrusted title as hostname evidence; require direct URL or verified origin."""
    if not site:
        return True
    target = site.strip().rstrip(".").lower()
    if is_redirect:
        if not verified_domain or not _HOSTNAME_RE.fullmatch(verified_domain):
            return False
        host = verified_domain.strip().rstrip(".").lower()
        return host == target or host.endswith("." + target)
    parsed_host = (urlsplit(url).hostname or "").rstrip(".").lower()
    return parsed_host == target or parsed_host.endswith("." + target)


def admit_grounding_response(
    reply: dict,
    *,
    max_results: int = 8,
    snippet_max_length: int = 600,
    site: str | None = None,
    include_domains: tuple[str, ...] = (),
    exclude_domains: tuple[str, ...] = (),
    cost_usd: float = 0.0,
    extra_secrets: tuple[str, ...] = (),
    audit: AuditTrail | None = None,
    stage: str = "research_airlock",
) -> AirlockAdmissionReport:
    """De-contaminate a raw Gemini ``generateContent`` response at the inbound gate.

    Fail-closed contract:
      - Missing or empty ``groundingMetadata.groundingChunks`` returns 0 hits
        (never admits parametric model memory as grounded search evidence).
      - Grounding redirect URLs (``vertexaisearch.cloud.google.com/grounding-api-redirect/...``)
        are preserved with ``is_grounding_redirect=True`` and NEVER followed.
      - Every chunk's URL, title, and grounded support text must pass
        ``_sanitize_remote_url``, ``inspect_source_url``, secret/canary scans,
        ``inspect_untrusted_text``, and ``inspect_data_integrity``.
      - Poisoned or malformed chunks are quarantined individually with SHA-256
        audit events without aborting clean sibling chunks.
      - Surviving hits enforce ``site``/``exclude_domains``, are deduplicated
        via ``origin.canonical_origin_id``, and are tagged
        ``taint="external_web_untrusted"``.

    Args:
        reply: Parsed JSON response dict from Gemini ``generateContent``.
        max_results: Maximum number of admitted hits to return.
        snippet_max_length: Character limit per admitted hit snippet.
        site: Optional validated hostname filter enforced on admitted hits.
        include_domains: Optional validated hostnames allowlist enforced on admitted hits.
        exclude_domains: Hostnames to exclude from admitted hits.
        cost_usd: Recorded API cost for this grounding call.
        extra_secrets: Caller-known secrets to quarantine if echoed back.
        audit: Optional audit trail for quarantine/admission events.
        stage: Audit stage name.

    Returns:
        ``AirlockAdmissionReport`` containing admitted hits and quarantine counts.
    """
    if not isinstance(reply, dict):
        return AirlockAdmissionReport((), 0, 0, 0, (), ())
    candidates = reply.get("candidates")
    if not isinstance(candidates, list) or not candidates or not isinstance(candidates[0], dict):
        return AirlockAdmissionReport((), 0, 0, 0, (), ())

    candidate = candidates[0]
    gm = candidate.get("groundingMetadata")
    if not isinstance(gm, dict):
        return AirlockAdmissionReport((), 0, 0, 0, (), ())

    raw_queries = gm.get("webSearchQueries", [])
    web_queries: list[str] = []
    if isinstance(raw_queries, list):
        for item in raw_queries[:_MAX_INBOUND_QUERIES]:
            if (
                isinstance(item, str)
                and item.strip()
                and len(item) <= MAX_AIRLOCK_QUERY_CHARS * 2
                and not _has_surrogate(item)
            ):
                # M11 §3.7: Check raw, decoded variants, and final text against generic + extra_secrets.
                q_variants = _outbound_scan_variants(item.strip())
                leaked = False
                for qv in q_variants:
                    if (
                        any(sec and (sec in qv or sec.casefold() in qv.casefold()) for sec in extra_secrets)
                        or contains_sensitive_or_canary_tokens(qv)
                        or has_secret_text(qv)
                        or has_canary_text(qv)
                    ):
                        leaked = True
                        break
                if leaked:
                    continue
                q_check = inspect_untrusted_text("airlock_search_query", item.strip(), strict=True)
                final_q = q_check.sanitized_text.strip()[:MAX_AIRLOCK_QUERY_CHARS]
                if (
                    q_check.status == "CLEAN"
                    and final_q
                    and not any(sec and sec.casefold() in final_q.casefold() for sec in extra_secrets)
                    and not contains_sensitive_or_canary_tokens(final_q)
                    and not has_secret_text(final_q)
                    and not has_canary_text(final_q)
                ):
                    web_queries.append(final_q)

    raw_chunks = gm.get("groundingChunks")
    if not isinstance(raw_chunks, list) or not raw_chunks:
        return AirlockAdmissionReport((), 0, 0, 0, tuple(web_queries), ())

    content = candidate.get("content")
    parts = (
        content.get("parts", [])[:_MAX_INBOUND_PARTS]
        if isinstance(content, dict) and isinstance(content.get("parts"), list)
        else []
    )
    part_texts: list[str | None] = []
    encoded_parts: list[bytes | None] = []
    for part in parts:
        text = part.get("text") if isinstance(part, dict) else None
        if isinstance(text, str) and not _has_surrogate(text):
            part_texts.append(text)
            encoded_parts.append(text.encode("utf-8"))
        else:
            part_texts.append(None)
            encoded_parts.append(None)

    supports_by_chunk: dict[int, list[str]] = {}
    confidences_by_chunk: dict[int, list[float]] = {}
    raw_supports = gm.get("groundingSupports")
    if isinstance(raw_supports, list):
        for support in raw_supports[:_MAX_INBOUND_SUPPORTS]:
            if not isinstance(support, dict):
                continue
            segment = support.get("segment")
            indices = support.get("groundingChunkIndices")
            scores = support.get("confidenceScores")
            if not isinstance(segment, dict) or not isinstance(indices, list):
                continue
            part_idx = segment.get("partIndex", 0)
            p_text = part_texts[part_idx] if (type(part_idx) is int and 0 <= part_idx < len(part_texts)) else None
            p_enc = encoded_parts[part_idx] if (type(part_idx) is int and 0 <= part_idx < len(encoded_parts)) else None
            extracted = _extract_support_snippet(p_text, segment, encoded_part=p_enc)
            seg_text = extracted[0] if extracted is not None else ""
            for pos, chunk_idx in enumerate(indices[:_MAX_INBOUND_SUPPORT_INDICES]):
                if type(chunk_idx) is not int or not (0 <= chunk_idx < _MAX_INBOUND_CHUNKS):
                    continue
                if seg_text:
                    chunk_supports = supports_by_chunk.setdefault(chunk_idx, [])
                    if len(chunk_supports) < _MAX_INBOUND_SUPPORT_INDICES:
                        chunk_supports.append(seg_text)
                if isinstance(scores, list) and pos < len(scores):
                    raw_score = scores[pos]
                    if type(raw_score) is int and 0 <= raw_score <= 1:
                        confidences_by_chunk.setdefault(chunk_idx, []).append(float(raw_score))
                    elif type(raw_score) is float and math.isfinite(raw_score) and 0.0 <= raw_score <= 1.0:
                        confidences_by_chunk.setdefault(chunk_idx, []).append(raw_score)

    admitted: list[SearchHit] = []
    quarantined_reasons: list[dict] = []
    seen_origins: set[str] = set()
    deduplicated_count = 0
    acquired_at = utc_now()

    for idx, chunk in enumerate(raw_chunks[:_MAX_INBOUND_CHUNKS]):
        raw_material = ""
        try:
            if not isinstance(chunk, dict) or not isinstance(chunk.get("web"), dict):
                quarantined_reasons.append(
                    _record_inbound_quarantine(audit, stage, idx, "Malformed grounding chunk", repr(chunk)[:512]),
                )
                continue
            web = chunk["web"]
            raw_uri = web.get("uri")
            raw_title = web.get("title")
            if not isinstance(raw_uri, str) or not raw_uri.strip():
                quarantined_reasons.append(
                    _record_inbound_quarantine(audit, stage, idx, "Missing grounding chunk URI", str(raw_uri)[:256]),
                )
                continue
            raw_title_str = raw_title if isinstance(raw_title, str) else ""
            raw_support_list = supports_by_chunk.get(idx, [])
            raw_joined_support = " ".join(raw_support_list)
            raw_material = f"{raw_uri[:_MAX_INBOUND_URI_CHARS]}\n{raw_title_str[:_MAX_INBOUND_TITLE_CHARS]}\n{raw_joined_support[:_MAX_INBOUND_SUPPORT_CHARS]}"

            # 0. Fail-closed per-field length and surrogate bounds before regex/guardrail work.
            if (
                len(raw_uri) > _MAX_INBOUND_URI_CHARS
                or len(raw_title_str) > _MAX_INBOUND_TITLE_CHARS
                or len(raw_joined_support) > _MAX_INBOUND_SUPPORT_CHARS
                or any(len(seg) > _MAX_INBOUND_SUPPORT_CHARS for seg in raw_support_list)
            ):
                quarantined_reasons.append(
                    _record_inbound_quarantine(audit, stage, idx, "Oversized grounding chunk field", raw_material),
                )
                continue
            if _has_surrogate(raw_uri) or _has_surrogate(raw_title_str) or _has_surrogate(raw_joined_support):
                quarantined_reasons.append(
                    _record_inbound_quarantine(audit, stage, idx, "Invalid Unicode surrogate in grounding chunk", raw_material),
                )
                continue

            # 1. URL validation (never follow redirects; block unsafe schemes/SSRF/private/injection URLs).
            clean_url = _sanitize_remote_url(raw_uri)
            url_host = (urlsplit(clean_url).hostname or "").rstrip(".").lower() if clean_url else ""
            if (
                clean_url is None
                or not url_host
                or OutboundFirewall._private_host(url_host)
                or inspect_source_url(clean_url) is not None
            ):
                quarantined_reasons.append(
                    _record_inbound_quarantine(audit, stage, idx, "Unsafe or private grounding URI", raw_material),
                )
                continue

            is_redirect = _is_grounding_redirect_url(clean_url)

            # 2. Check raw HTML/markup + untrusted text BEFORE stripping so concealed HTML injections are caught!
            raw_title_check = inspect_untrusted_text(f"grounding_title_raw_{idx}", raw_title_str)
            if raw_title_check.status == "QUARANTINED":
                quarantined_reasons.append(
                    _record_inbound_quarantine(
                        audit, stage, idx, f"Quarantined title: {'; '.join(raw_title_check.findings)}", raw_material,
                    ),
                )
                continue

            poisoned_support_reason = ""
            sanitized_supports: list[str] = []
            for seg_idx, seg_raw in enumerate(raw_support_list):
                seg_check = inspect_untrusted_text(f"grounding_support_raw_{idx}_{seg_idx}", seg_raw)
                if seg_check.status == "QUARANTINED":
                    poisoned_support_reason = f"Quarantined support snippet: {'; '.join(seg_check.findings)}"
                    break
                sanitized_supports.append(seg_check.sanitized_text)
            if poisoned_support_reason:
                quarantined_reasons.append(
                    _record_inbound_quarantine(audit, stage, idx, poisoned_support_reason, raw_material),
                )
                continue

            # 3. Strip HTML/markup to plain text and re-verify untrusted text, secrets/canaries, and data integrity.
            plain_title = _strip_to_plain_text(raw_title_check.sanitized_text)
            plain_support = _strip_to_plain_text(" ".join(sanitized_supports))
            snippet_source = plain_support or plain_title
            if not snippet_source:
                quarantined_reasons.append(
                    _record_inbound_quarantine(audit, stage, idx, "Empty grounding title and snippet", raw_material),
                )
                continue

            # P2 #13: NEVER trust inbound web["verified_domain"] from untrusted Gemini JSON.
            if not _host_matches_site(clean_url, is_redirect, site, verified_domain=None):
                continue
            if include_domains and not any(
                _host_matches_site(clean_url, is_redirect, dom, verified_domain=None)
                for dom in include_domains
            ):
                continue
            if _host_excluded(clean_url, is_redirect, exclude_domains, verified_domain=None):
                continue

            secret_hit = any(
                secret and (secret in raw_material or secret.casefold() in raw_material.casefold())
                for secret in extra_secrets
            )
            if (
                secret_hit
                or contains_sensitive_or_canary_tokens(raw_material)
                or has_secret_text(raw_material)
                or has_canary_text(raw_material)
            ):
                quarantined_reasons.append(
                    _record_inbound_quarantine(audit, stage, idx, "Secret or canary token in grounding chunk", raw_material),
                )
                continue

            title_plain_check = inspect_untrusted_text(f"grounding_title_{idx}", plain_title)
            snippet_plain_check = inspect_untrusted_text(f"grounding_snippet_{idx}", snippet_source)
            if title_plain_check.status == "QUARANTINED" or snippet_plain_check.status == "QUARANTINED":
                reasons = title_plain_check.findings + snippet_plain_check.findings
                quarantined_reasons.append(
                    _record_inbound_quarantine(
                        audit, stage, idx, f"Quarantined plain text: {'; '.join(reasons)}", raw_material,
                    ),
                )
                continue

            # Preserve raw control bytes for inspect_data_integrity before normalized output.
            raw_integrity = inspect_data_integrity(
                f"grounding_raw_{idx}",
                f"{raw_title_str}\n{raw_joined_support}".encode("utf-8"),
                f"grounding_raw_{idx}.txt",
            )
            if not raw_integrity.ok:
                quarantined_reasons.append(
                    _record_inbound_quarantine(
                        audit, stage, idx, f"Data integrity quarantine: {'; '.join(raw_integrity.anomalies)}", raw_material,
                    ),
                )
                continue

            combined_plain = f"{title_plain_check.sanitized_text}\n{snippet_plain_check.sanitized_text}".strip()
            integrity = inspect_data_integrity(
                f"grounding_chunk_{idx}",
                combined_plain.encode("utf-8"),
                f"grounding_chunk_{idx}.txt",
            )
            if not integrity.ok:
                quarantined_reasons.append(
                    _record_inbound_quarantine(
                        audit, stage, idx, f"Data integrity quarantine: {'; '.join(integrity.anomalies)}", raw_material,
                    ),
                )
                continue

            # 4. Canonical origin deduplication via frontier.research.origin.
            origin_id = canonical_origin_id(SimpleNamespace(url=clean_url))
            if origin_id in seen_origins:
                deduplicated_count += 1
                continue
            seen_origins.add(origin_id)

            clean_title = (
                title_plain_check.sanitized_text.strip() or (urlsplit(clean_url).hostname or "Web Source")
            )[:_MAX_ADMITTED_TITLE_CHARS]
            clean_snippet = snippet_plain_check.sanitized_text.strip()[:snippet_max_length]
            scores = confidences_by_chunk.get(idx, [])
            metadata: dict = {
                "taint": TAINT_EXTERNAL_WEB,
                "origin_id": origin_id,
                "is_grounding_redirect": is_redirect,
                "grounding_chunk_index": idx,
                "web_search_query_count": len(web_queries),
            }
            if scores:
                metadata["support_confidence"] = round(max(scores), 4)

            admitted.append(
                SearchHit(
                    title=clean_title,
                    url=clean_url,
                    snippet=clean_snippet,
                    acquired_at=acquired_at,
                    source_backend="google-grounding",
                    cost_usd=cost_usd,
                    metadata=metadata,
                )
            )
            if len(admitted) >= max_results:
                break
        except (ValueError, TypeError, UnicodeError, RecursionError):
            quarantined_reasons.append(
                _record_inbound_quarantine(
                    audit, stage, idx, "Malformed or unparseable grounding chunk", raw_material or repr(chunk)[:256],
                ),
            )
            continue

    return AirlockAdmissionReport(
        hits=tuple(admitted),
        admitted_count=len(admitted),
        quarantined_count=len(quarantined_reasons),
        deduplicated_count=deduplicated_count,
        web_search_queries=tuple(web_queries),
        quarantined_reasons=tuple(quarantined_reasons),
    )


def _airlock_urllib_transport(
    url: str,
    body: bytes,
    headers: dict,
    timeout: float,
    cancellation: _Cancellation,
) -> bytes:
    handler = (
        _HttpsTransport(cancellation) if url.startswith("https://")
        else _HttpTransport(cancellation)
    )
    opener = build_opener(ProxyHandler({}), _NoRedirects(), handler)
    request = Request(url, data=body, headers=headers, method="POST")
    try:
        with opener.open(request, timeout=timeout) as response:
            raw = response.read(_MAX_GROUNDING_RESPONSE_BYTES + 1)
    except HTTPError as error:
        with error:
            code = error.code
        raise _AirlockHTTPError(code) from None
    if len(raw) > _MAX_GROUNDING_RESPONSE_BYTES:
        raise RuntimeError("Google grounding response exceeded 4 MiB safety cap")
    return raw


class _AirlockHTTPError(RuntimeError):
    def __init__(self, status: int):
        self.status = status
        super().__init__(f"Google grounding API returned HTTP {status}")


class GoogleGroundingAirlockBackend(SearchBackend):
    """Castle Gate search backend using Gemini REST Google Search grounding."""

    name = "google-grounding"

    def __init__(
        self,
        *,
        api_key: str,
        model: str = DEFAULT_MODEL,
        base_url: str | None = None,
        budget: BudgetController | None = None,
        killswitch: KillSwitch | None = None,
        audit: AuditTrail | None = None,
        timeout_sec: float = 60.0,
        thinking_level: str = "low",
        allowed_domains: frozenset[str] | None = None,
        transport=None,
    ):
        if not isinstance(api_key, str) or not api_key.strip():
            raise ValueError("GEMINI_API_KEY_FILE or GEMINI_API_KEY is required for google-grounding")
        if not re.fullmatch(r"[A-Za-z0-9._~+/=-]{1,4096}", api_key.strip()):
            raise ValueError("GEMINI_API_KEY contains invalid header characters")
        if not isinstance(model, str) or not _MODEL_NAME_RE.fullmatch(model.strip()):
            raise ValueError("Invalid Gemini model identifier for google-grounding")
        level = (thinking_level or "low").strip().lower()
        if level not in _THINKING_LEVELS:
            raise ValueError(f"Invalid thinking_level {thinking_level!r}")
        if not math.isfinite(timeout_sec) or timeout_sec <= 0:
            raise ValueError("timeout_sec must be finite and positive")

        self._api_key = api_key.strip()
        self.model = model.strip().removeprefix("models/")
        self._base_url = _test_origin(base_url) if base_url is not None else GEMINI_ORIGIN
        self.budget = budget
        self.killswitch = killswitch
        self.audit = audit
        self.timeout_sec = float(timeout_sec)
        self.thinking_level = level
        self._transport = transport or _airlock_urllib_transport
        self._tracks_dispatch = transport is None
        domains = set(allowed_domains or frozenset({DEFAULT_GEMINI_HOST}))
        host = (urlsplit(self._base_url).hostname or "").lower()
        if host in {"127.0.0.1", "localhost"}:
            domains.add(host)
        self.firewall = OutboundFirewall(frozenset(domains))
        self.last_report: AirlockAdmissionReport | None = None
        self.last_cost_usd: float = 0.0
        self.last_search_queries: int = 0

    def _build_payload(self, airlock_query: AirlockQuery) -> dict:
        return {
            "systemInstruction": {"parts": [{"text": _AIRLOCK_SYSTEM_INSTRUCTION}]},
            "contents": [{"role": "user", "parts": [{"text": airlock_query.shaped_query}]}],
            "generationConfig": {
                "maxOutputTokens": 2048,
                "temperature": 0.2,
                "thinkingConfig": {"thinkingLevel": self.thinking_level.upper()},
            },
            "tools": [{"google_search": {}}],
        }

    def _execute_cancellable(
        self,
        url: str,
        encoded: bytes,
        headers: dict,
        checkpoint,
        cancellation: _Cancellation,
    ) -> bytes:
        started = time.monotonic()
        result: Queue = Queue(maxsize=1)

        def worker():
            try:
                if self.killswitch is not None:
                    self.killswitch.assert_alive("research_airlock", "Google grounding request", since=checkpoint)
                if not self._tracks_dispatch:
                    cancellation.begin_dispatch()
                raw = self._transport(url, encoded, headers, self.timeout_sec, cancellation)
                result.put((True, raw))
            except Exception as error:
                result.put((False, error))

        thread = threading.Thread(target=worker, name="frontier-airlock", daemon=True)
        thread.start()
        try:
            while True:
                if self.killswitch is not None:
                    self.killswitch.assert_alive("research_airlock", "Google grounding request", since=checkpoint)
                remaining = started + self.timeout_sec - time.monotonic()
                if remaining <= 0:
                    raise RuntimeError("Google grounding request exceeded timeout")
                try:
                    ok, value = result.get(timeout=min(_AIRLOCK_POLL_SECONDS, remaining))
                except Empty:
                    continue
                if self.killswitch is not None:
                    self.killswitch.assert_alive("research_airlock", "Google grounding request", since=checkpoint)
                if ok:
                    return value
                if isinstance(value, _AirlockHTTPError):
                    raise value
                if isinstance(value, OfflineNetworkBlockedError):
                    raise value
                if isinstance(value, RuntimeError):
                    raise RuntimeError(redact_secrets(str(value), extra_secrets=(self._api_key,))) from None
                raise RuntimeError("Google grounding transport failed") from None
        finally:
            cancellation.cancel()

    @staticmethod
    def _count_web_queries(reply: dict) -> int:
        candidates = reply.get("candidates", [])
        if not isinstance(candidates, list):
            raise ValueError("Invalid Gemini candidates")
        total = 0
        for candidate in candidates:
            if not isinstance(candidate, dict):
                continue
            gm = candidate.get("groundingMetadata")
            if not isinstance(gm, dict):
                continue
            queries = gm.get("webSearchQueries", [])
            if not isinstance(queries, list) or any(not isinstance(q, str) for q in queries):
                raise ValueError("Invalid Gemini webSearchQueries")
            total += sum(bool(q.strip()) for q in queries)
        return total

    def search_with_report(
        self,
        query: SearchQuery | UserQuery,
        *,
        untrusted_context: object = None,
        private_context: object = None,
        subscription_context: object = None,
    ) -> AirlockAdmissionReport:
        """Execute one airlocked Google Search grounding call and return the full admission report.

        Args:
            query: Caller ``SearchQuery`` (whose ``.query`` MUST be a ``UserQuery``) or direct ``UserQuery``.
            untrusted_context: Optional taint guard (any non-empty value fails closed).
            private_context: Optional taint guard (any non-empty value fails closed).
            subscription_context: Optional taint guard (any non-empty value fails closed).

        Returns:
            ``AirlockAdmissionReport`` with admitted sanitized hits and quarantine metadata.
        """
        # P2 #14: Enforce UserQuery from CLI/operator boundaries; NEVER fabricate UserQuery from raw str.
        if isinstance(query, UserQuery):
            user_q: object = query
            max_results = 8
            snippet_max_length = 600
            site = query.site
            include_domains = query.include_domains
            exclude_domains = query.exclude_domains
            published_after = query.published_after
            published_before = query.published_before
            as_of_requested = None
        elif isinstance(query, SearchQuery):
            user_q = query.query
            max_results = query.max_results
            snippet_max_length = query.snippet_max_length
            site = query.site
            include_domains = query.include_domains
            exclude_domains = query.exclude_domains
            published_after = query.published_after
            published_before = query.published_before
            as_of_requested = query.as_of_date
        else:
            user_q = query
            max_results = 8
            snippet_max_length = 600
            site = None
            include_domains = ()
            exclude_domains = ()
            published_after = None
            published_before = None
            as_of_requested = None
        if as_of_requested:
            raise AirlockViolation(
                "Google Search Grounding cannot enforce historical as_of cutoffs; refusing live search"
            )
        airlock_query = validate_outbound_query(
            user_q,  # type: ignore[arg-type]
            max_results=max_results,
            snippet_max_length=snippet_max_length,
            site=site,
            include_domains=include_domains,
            exclude_domains=exclude_domains,
            published_after=published_after,
            published_before=published_before,
            untrusted_context=untrusted_context,
            private_context=private_context,
            subscription_context=subscription_context,
            extra_secrets=(self._api_key,),
            audit=self.audit,
        )

        checkpoint = None
        if self.killswitch is not None:
            checkpoint = self.killswitch.checkpoint("research_airlock", "Airlock grounding preflight")
            self.killswitch.assert_alive("research_airlock", "Airlock grounding preflight", since=checkpoint)

        payload = self._build_payload(airlock_query)
        encoded = canonical_json(payload)
        url = f"{self._base_url}/v1beta/models/{self.model}:generateContent"
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "x-goog-api-key": self._api_key,
        }
        decision = self.firewall.check_outbound(
            url,
            payload=encoded.decode("utf-8"),
            headers=headers,
        )
        if not decision.allowed:
            raise FirewallBlocked(decision.reason)

        cost_usd = 0.0
        started_utc = utc_now()

        def run_once() -> tuple[dict, float]:
            ticket = None
            cancellation = _Cancellation()
            rejected = False
            reason = "Google grounding failed before dispatch"
            if self.budget is not None:
                estimated_input = max(1, (len(encoded) + 2) // 3)
                ticket = self.budget.preflight_check(
                    "research_airlock",
                    estimated_input,
                    2048,
                    True,
                    model=self.model,
                    estimated_search_queries=1,
                    shared_output_limit=True,
                )
            try:
                if self.audit is not None:
                    self.audit.append(
                        "research_airlock",
                        "outbound_allowed",
                        "airlock",
                        {"host": urlsplit(url).hostname or GEMINI_HOST, "query_sha256": airlock_query.query_sha256},
                    )
                raw = self._execute_cancellable(url, encoded, headers, checkpoint, cancellation)
                try:
                    reply_obj = strict_json(raw)
                    if not isinstance(reply_obj, dict):
                        raise ValueError("Invalid Gemini JSON payload")
                    query_count = self._count_web_queries(reply_obj)
                    usage_cost = 0.0
                    if self.budget is not None and ticket is not None:
                        usage_meta = reply_obj.get("usageMetadata")
                        if usage_meta is None:
                            settled = self.budget.close_reservation(
                                ticket,
                                settle=True,
                                reason="Google grounding response lacks usage metadata",
                                audit=self.audit,
                            )
                            usage_cost = float(settled["cost_usd"])
                        else:
                            usage = UsageRecord.from_gemini(
                                usage_meta,
                                model=self.model,
                                stage="research_airlock",
                                search_queries=query_count,
                            )
                            recorded = self.budget.record_usage(
                                replace(usage, ts_utc=started_utc),
                                self.audit,
                                reservation=ticket,
                            )
                            usage_cost = recorded.cost_usd
                except (AttributeError, KeyError, TypeError, ValueError, RecursionError):
                    reason = "Invalid Google grounding response or usage metadata"
                    raise RuntimeError(reason) from None
                return reply_obj, usage_cost
            except _AirlockHTTPError as error:
                rejected = error.status in _UNBILLED_REJECT_STATUS
                reason = str(error)
                raise
            finally:
                cancellation.cancel()
                if self.budget is not None and ticket is not None:
                    dispatched = cancellation.dispatched
                    if dispatched and not rejected and reason == "Google grounding failed before dispatch":
                        reason = "Google grounding outcome unknown after dispatch"
                    self.budget.close_reservation(
                        ticket,
                        settle=dispatched and not rejected,
                        reason=reason,
                        dispatched=dispatched,
                        audit=self.audit,
                    )

        if self.budget is not None:
            with self.budget.paid_request_lock():
                reply, cost_usd = run_once()
        else:
            reply, cost_usd = run_once()

        self.last_cost_usd = float(cost_usd)
        try:
            self.last_search_queries = self._count_web_queries(reply)
        except ValueError:
            self.last_search_queries = 0

        report = admit_grounding_response(
            reply,
            max_results=airlock_query.max_results,
            snippet_max_length=airlock_query.snippet_max_length,
            site=airlock_query.site,
            include_domains=airlock_query.include_domains,
            exclude_domains=airlock_query.exclude_domains,
            cost_usd=cost_usd,
            extra_secrets=(self._api_key,),
            audit=self.audit,
        )
        self.last_report = report
        return report

    def search(self, query: SearchQuery) -> list[SearchHit]:
        """Execute an airlocked Google Search grounding query and return clean hits."""
        return list(self.search_with_report(query).hits)


@dataclass(frozen=True)
class AirlockFetchedDocument:
    """De-contaminated page fetched through Castle Gate KeenableAirlockBackend with SHA-256 receipt."""

    url: str
    requested_url: str
    title: str
    text: str
    source_backend: str
    tier: str
    max_age_hours: int | float
    index_only: bool
    content_sha256: str
    stale: bool | None = None
    published_at: str = ""
    acquired_at: str = ""
    cost_usd: float = 0.0
    credits_remaining: float | None = None
    taint: str = TAINT_EXTERNAL_WEB


def _airlock_http_transport(
    url: str,
    body: bytes | None,
    headers: dict,
    timeout: float,
    cancellation: _Cancellation,
    method: str = "POST",
) -> bytes:
    handler = (
        _HttpsTransport(cancellation) if url.startswith("https://")
        else _HttpTransport(cancellation)
    )
    opener = build_opener(ProxyHandler({}), _NoRedirects(), handler)
    request = Request(url, data=body, headers=headers, method=method)
    try:
        with opener.open(request, timeout=timeout) as response:
            raw = response.read(_MAX_GROUNDING_RESPONSE_BYTES + 1)
    except HTTPError as error:
        with error:
            code = error.code
            retry_after = error.headers.get("Retry-After") if error.headers else None
        err = _AirlockHTTPError(code)
        err.retry_after = retry_after  # type: ignore[attr-defined]
        raise err from None
    if len(raw) > _MAX_GROUNDING_RESPONSE_BYTES:
        raise RuntimeError("Keenable airlock response exceeded 4 MiB safety cap")
    return raw


_RFC3339_UTC_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})\Z"
)
_URL_DATE_PATTERNS = (
    ("ymd_slash", re.compile(r"/documents/((?:19|20)\d{2})/(\d{2})/(\d{2})/", re.IGNORECASE)),
    ("wayback", re.compile(r"web\.archive\.org/web/((?:19|20)\d{2})(\d{2})(\d{2})\d{0,6}/", re.IGNORECASE)),
    ("ymd_dash", re.compile(r"((?:19|20)\d{2})-(\d{2})-(\d{2})")),
    ("mdy_under", re.compile(r"_(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])((?:19|20)\d{2})\b")),
    ("ymd_under", re.compile(r"_((?:19|20)\d{2})(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])\b")),
)
_MUTABLE_ALIAS_PATH_RE = re.compile(
    r"(?:/latest(?:/|$)|/current(?:/|$)|\.nr0\.htm$)",
    re.IGNORECASE,
)


def normalize_as_of_rfc3339(raw: str | None) -> tuple[str | None, str | None]:
    """Validate and normalize an as_of date or RFC 3339 timestamp to (YYYY-MM-DDTHH:MM:SSZ, YYYY-MM-DD)."""
    if raw is None:
        return None, None
    if not isinstance(raw, str):
        raise AirlockViolation("Airlock rejected as_of: must be an ISO date or RFC 3339 UTC timestamp string")
    cleaned = raw.strip()
    if not cleaned:
        return None, None
    if len(cleaned) == 10:
        try:
            date_only = validate_iso_date(cleaned, "as_of")
        except ValueError as exc:
            raise AirlockViolation(f"Airlock rejected as_of: {exc}") from None
        return f"{date_only}T23:59:59Z", date_only
    if not _RFC3339_UTC_RE.fullmatch(cleaned):
        raise AirlockViolation("Airlock rejected as_of: use YYYY-MM-DD or RFC 3339 timestamp with UTC/offset")
    try:
        dt = datetime.fromisoformat(cleaned.replace("Z", "+00:00"))
    except ValueError:
        raise AirlockViolation("Airlock rejected as_of: invalid RFC 3339 calendar timestamp") from None
    if dt.tzinfo is None:
        raise AirlockViolation("Airlock rejected as_of: timestamp must include UTC 'Z' or explicit offset")
    utc_dt = dt.astimezone(timezone.utc)
    if not 1900 <= utc_dt.year <= 2100:
        raise AirlockViolation("Airlock rejected as_of: timestamp outside valid calendar bounds")
    rfc3339 = utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    return rfc3339, rfc3339[:10]


def _parse_iso_utc(raw: str) -> datetime | None:
    if not raw or not isinstance(raw, str):
        return None
    val = raw.strip()
    if len(val) == 10:
        try:
            valid = validate_iso_date(val, "date")
            return datetime.fromisoformat(f"{valid}T00:00:00+00:00")
        except ValueError:
            return None
    try:
        dt = datetime.fromisoformat(val.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _timestamp_within_cutoff(value: str, as_of_utc: str, as_of_date: str) -> bool:
    """Return True iff ISO date or RFC 3339 timestamp `value` is provably <= historical `as_of` cutoff."""
    if not value:
        return False
    val = value.strip()
    if len(val) == 10:
        try:
            validate_iso_date(val, "date")
        except ValueError:
            return False
        # P2-3: Date-only metadata on an intra-day cutoff cannot prove sub-day ordering; require earlier day
        # unless cutoff is end-of-day (23:59:59Z).
        if as_of_utc.endswith("T23:59:59Z"):
            return val <= as_of_date
        return val < as_of_date
    parsed_val = _parse_iso_utc(val)
    parsed_cutoff = _parse_iso_utc(as_of_utc)
    if parsed_val is None or parsed_cutoff is None:
        return False
    return parsed_val <= parsed_cutoff


def _extract_url_embedded_date(url: str) -> str | None:
    try:
        parsed = urlsplit(url)
    except ValueError:
        return None
    target = f"{parsed.netloc}{parsed.path or ''}"
    for kind, pat in _URL_DATE_PATTERNS:
        m = pat.search(target)
        if not m:
            continue
        if kind == "mdy_under":
            month, day, year = m.group(1), m.group(2), m.group(3)
        else:
            year, month, day = m.group(1), m.group(2), m.group(3)
        candidate = f"{year}-{month}-{day}"
        try:
            return validate_iso_date(candidate, "url_date")
        except ValueError:
            continue
    return None


def _is_immutable_archive_url(url: str, *, cutoff_date: str | None = None) -> bool:
    """Return True only when URL targets a concrete dated archive URL (not a rolling index/alias) <= cutoff."""
    try:
        parsed = urlsplit(url)
    except ValueError:
        return False
    path = parsed.path or ""
    if _MUTABLE_ALIAS_PATH_RE.search(path):
        return False
    embedded_date = _extract_url_embedded_date(url)
    if not embedded_date:
        return False
    if cutoff_date and embedded_date > cutoff_date:
        return False
    return True


def admit_keenable_search_response(
    reply: dict,
    *,
    max_results: int = 8,
    snippet_max_length: int = 600,
    site: str | None = None,
    include_domains: tuple[str, ...] = (),
    exclude_domains: tuple[str, ...] = (),
    published_after: str | None = None,
    published_before: str | None = None,
    as_of_utc: str | None = None,
    strict_historical: bool = False,
    require_dated_for_cutoff: bool = False,
    clean_query: str = "",
    cost_usd: float = 0.0,
    credits_remaining: float | None = None,
    tier: str = "public",
    mode: str = "pro",
    time_machine_fallback: bool = False,
    extra_secrets: tuple[str, ...] = (),
    audit: AuditTrail | None = None,
    stage: str = "research_airlock",
) -> AirlockAdmissionReport:
    """De-contaminate a raw Keenable `/v1/search`, `/v1/search/public`, or Time Machine response."""
    if not isinstance(reply, dict):
        return AirlockAdmissionReport((), 0, 0, 0, (), ())
    as_of_date = as_of_utc[:10] if as_of_utc else None
    if strict_historical and as_of_utc:
        echoed_as_of = reply.get("as_of")
        if echoed_as_of is not None:
            if not isinstance(echoed_as_of, str) or not echoed_as_of.strip():
                raise AirlockViolation("Keenable Time Machine returned invalid echoed as_of metadata")
            echoed_rfc, _ = normalize_as_of_rfc3339(echoed_as_of)
            if echoed_rfc is None or not _timestamp_within_cutoff(echoed_rfc, as_of_utc, as_of_date or ""):
                raise AirlockViolation("Keenable Time Machine echoed as_of exceeds requested historical cutoff")
    raw_results = reply.get("results")
    if not isinstance(raw_results, list) or not raw_results:
        return AirlockAdmissionReport((), 0, 0, 0, (), ())

    admitted: list[SearchHit] = []
    quarantined_reasons: list[dict] = []
    seen_origins: set[str] = set()
    deduplicated_count = 0
    default_acquired = utc_now()
    backend_label = "keenable" if tier == "keyed" else "keenable-public"

    for idx, item in enumerate(raw_results[:50]):
        raw_material = ""
        try:
            if not isinstance(item, dict):
                quarantined_reasons.append(
                    _record_inbound_quarantine(audit, stage, idx, "Malformed Keenable result", repr(item)[:512]),
                )
                continue
            raw_uri = item.get("url")
            raw_title = item.get("title")
            raw_snippet = item.get("snippet") or item.get("text") or item.get("description") or ""
            if not isinstance(raw_uri, str) or not raw_uri.strip():
                quarantined_reasons.append(
                    _record_inbound_quarantine(audit, stage, idx, "Missing Keenable result URL", repr(raw_uri)[:256]),
                )
                continue
            raw_title_str = raw_title if isinstance(raw_title, str) else ""
            raw_snippet_str = raw_snippet if isinstance(raw_snippet, str) else ""
            raw_material = (
                f"{raw_uri[:_MAX_INBOUND_URI_CHARS]}\n"
                f"{raw_title_str[:_MAX_INBOUND_TITLE_CHARS]}\n"
                f"{raw_snippet_str[:_MAX_INBOUND_SUPPORT_CHARS]}"
            )
            if (
                len(raw_uri) > _MAX_INBOUND_URI_CHARS
                or len(raw_title_str) > _MAX_INBOUND_TITLE_CHARS
                or len(raw_snippet_str) > _MAX_INBOUND_SUPPORT_CHARS
            ):
                quarantined_reasons.append(
                    _record_inbound_quarantine(audit, stage, idx, "Oversized Keenable result field", raw_material),
                )
                continue
            if _has_surrogate(raw_uri) or _has_surrogate(raw_title_str) or _has_surrogate(raw_snippet_str):
                quarantined_reasons.append(
                    _record_inbound_quarantine(audit, stage, idx, "Invalid Unicode surrogate in Keenable result", raw_material),
                )
                continue

            clean_url = _sanitize_remote_url(raw_uri)
            url_host = (urlsplit(clean_url).hostname or "").rstrip(".").lower() if clean_url else ""
            if (
                clean_url is None
                or not url_host
                or OutboundFirewall._private_host(url_host)
                or inspect_source_url(clean_url) is not None
            ):
                quarantined_reasons.append(
                    _record_inbound_quarantine(audit, stage, idx, "Unsafe or private Keenable result URL", raw_material),
                )
                continue

            if not _host_matches_site(clean_url, False, site):
                continue
            if include_domains and not any(_host_matches_site(clean_url, False, dom) for dom in include_domains):
                continue
            if _host_excluded(clean_url, False, exclude_domains):
                continue

            if _contains_leaked_secret_or_canary(raw_material, extra_secrets):
                quarantined_reasons.append(
                    _record_inbound_quarantine(audit, stage, idx, "Secret or canary token in Keenable result", raw_material),
                )
                continue

            raw_title_check = inspect_untrusted_text(f"keenable_title_raw_{idx}", raw_title_str)
            raw_snip_check = inspect_untrusted_text(f"keenable_snippet_raw_{idx}", raw_snippet_str)
            if raw_title_check.status == "QUARANTINED" or raw_snip_check.status == "QUARANTINED":
                reasons = raw_title_check.findings + raw_snip_check.findings
                quarantined_reasons.append(
                    _record_inbound_quarantine(
                        audit, stage, idx, f"Quarantined Keenable raw text: {'; '.join(reasons)}", raw_material,
                    ),
                )
                continue

            plain_title = _strip_to_plain_text(raw_title_check.sanitized_text)
            plain_snippet = _strip_to_plain_text(raw_snip_check.sanitized_text)
            snippet_source = plain_snippet or plain_title
            if not snippet_source:
                quarantined_reasons.append(
                    _record_inbound_quarantine(audit, stage, idx, "Empty Keenable title and snippet", raw_material),
                )
                continue

            if _contains_leaked_secret_or_canary(f"{plain_title}\n{snippet_source}", extra_secrets):
                quarantined_reasons.append(
                    _record_inbound_quarantine(audit, stage, idx, "Secret or canary in stripped Keenable result", raw_material),
                )
                continue

            title_plain_check = inspect_untrusted_text(f"keenable_title_{idx}", plain_title)
            snip_plain_check = inspect_untrusted_text(f"keenable_snippet_{idx}", snippet_source)
            if title_plain_check.status == "QUARANTINED" or snip_plain_check.status == "QUARANTINED":
                reasons = title_plain_check.findings + snip_plain_check.findings
                quarantined_reasons.append(
                    _record_inbound_quarantine(
                        audit, stage, idx, f"Quarantined Keenable plain text: {'; '.join(reasons)}", raw_material,
                    ),
                )
                continue

            raw_integrity = inspect_data_integrity(
                f"keenable_raw_{idx}",
                f"{raw_title_str}\n{raw_snippet_str}".encode("utf-8"),
                f"keenable_raw_{idx}.txt",
            )
            if not raw_integrity.ok:
                quarantined_reasons.append(
                    _record_inbound_quarantine(
                        audit, stage, idx, f"Data integrity quarantine: {'; '.join(raw_integrity.anomalies)}", raw_material,
                    ),
                )
                continue

            combined_plain = f"{title_plain_check.sanitized_text}\n{snip_plain_check.sanitized_text}".strip()
            integrity = inspect_data_integrity(
                f"keenable_hit_{idx}",
                combined_plain.encode("utf-8"),
                f"keenable_hit_{idx}.txt",
            )
            if not integrity.ok:
                quarantined_reasons.append(
                    _record_inbound_quarantine(
                        audit, stage, idx, f"Data integrity quarantine: {'; '.join(integrity.anomalies)}", raw_material,
                    ),
                )
                continue

            raw_pub = item.get("published_at")
            raw_acq = item.get("acquired_at")
            if raw_acq is None:
                raw_acq = item.get("captured_at") if item.get("captured_at") is not None else item.get("crawled_at")
            clean_pub = _sanitize_date_field("" if raw_pub is None else (raw_pub if isinstance(raw_pub, str) else "\x00"))
            clean_acq = _sanitize_date_field("" if raw_acq is None else (raw_acq if isinstance(raw_acq, str) else "\x00"))
            if clean_pub is None or clean_acq is None:
                quarantined_reasons.append(
                    _record_inbound_quarantine(audit, stage, idx, "Quarantined non-ISO Keenable date metadata", raw_material),
                )
                continue

            if strict_historical and as_of_utc and as_of_date:
                # P1-2: Strict historical results MUST prove acquired_at <= as_of; never accept missing acquired_at!
                if not clean_acq:
                    quarantined_reasons.append(
                        _record_inbound_quarantine(
                            audit, stage, idx, "Missing acquired_at under historical as_of cutoff", raw_material,
                        ),
                    )
                    continue
                if not _timestamp_within_cutoff(clean_acq, as_of_utc, as_of_date):
                    quarantined_reasons.append(
                        _record_inbound_quarantine(
                            audit, stage, idx, "Post-cutoff acquired_at in Time Machine result", raw_material,
                        ),
                    )
                    continue
                if clean_pub and not _timestamp_within_cutoff(clean_pub, as_of_utc, as_of_date):
                    quarantined_reasons.append(
                        _record_inbound_quarantine(
                            audit, stage, idx, "Post-cutoff published_at in Time Machine result", raw_material,
                        ),
                    )
                    continue
            if published_after and clean_pub and clean_pub[:10] < published_after:
                continue
            if not _hit_passes_cutoff(clean_pub, published_before, require_dated=require_dated_for_cutoff):
                continue

            origin_id = canonical_origin_id(SimpleNamespace(url=clean_url))
            if origin_id in seen_origins:
                deduplicated_count += 1
                continue
            seen_origins.add(origin_id)

            clean_title = (
                title_plain_check.sanitized_text.strip() or url_host or "Web Source"
            )[:_MAX_ADMITTED_TITLE_CHARS]
            clean_snippet = snip_plain_check.sanitized_text.strip()[:snippet_max_length]
            if _contains_leaked_secret_or_canary(f"{clean_title}\n{clean_snippet}", extra_secrets):
                quarantined_reasons.append(
                    _record_inbound_quarantine(audit, stage, idx, "Secret or canary in final admitted Keenable result", raw_material),
                )
                continue
            content_sha256 = _sha256_text(f"{clean_url}\n{clean_title}\n{clean_snippet}")
            metadata: dict = {
                "taint": TAINT_EXTERNAL_WEB,
                "origin_id": origin_id,
                "content_sha256": content_sha256,
                "keenable_tier": tier,
                "keenable_mode": mode,
                "time_machine_fallback": bool(time_machine_fallback),
            }
            if as_of_utc:
                metadata["as_of_utc"] = as_of_utc
                metadata["strict_historical"] = bool(strict_historical)
            if credits_remaining is not None:
                metadata["credits_remaining"] = credits_remaining

            admitted.append(
                SearchHit(
                    title=clean_title,
                    url=clean_url,
                    snippet=clean_snippet,
                    published_at=clean_pub,
                    acquired_at=clean_acq if strict_historical else (clean_acq or default_acquired),
                    source_backend=backend_label,
                    cost_usd=cost_usd,
                    metadata=metadata,
                )
            )
            if len(admitted) >= max_results:
                break
        except (ValueError, TypeError, UnicodeError, RecursionError):
            quarantined_reasons.append(
                _record_inbound_quarantine(
                    audit, stage, idx, "Malformed or unparseable Keenable result", raw_material or repr(item)[:256],
                ),
            )
            continue

    # P2-9: Never echo untrusted remote reply["query"]; record only locally validated clean_query.
    web_queries = (clean_query,) if clean_query else ()
    return AirlockAdmissionReport(
        hits=tuple(admitted),
        admitted_count=len(admitted),
        quarantined_count=len(quarantined_reasons),
        deduplicated_count=deduplicated_count,
        web_search_queries=web_queries,
        quarantined_reasons=tuple(quarantined_reasons),
    )


class KeenableAirlockBackend(SearchBackend):
    """Castle Gate airlocked Keenable backend with auto-keyed -> $0.00 public fallback & Index-Only fetch."""

    name = "keenable-airlock"

    def __init__(
        self,
        *,
        api_key: str | None = None,
        key_file: str | None = None,
        env_file=None,
        workspace_root=None,
        env: dict[str, str] | None = None,
        allow_public_fallback: bool = True,
        base_url: str = _KEENABLE_API_BASE,
        budget: BudgetController | None = None,
        killswitch: KillSwitch | None = None,
        audit: AuditTrail | None = None,
        timeout_sec: float = 25.0,
        allowed_domains: frozenset[str] | None = None,
        transport=None,
    ):
        if not math.isfinite(timeout_sec) or timeout_sec <= 0:
            raise ValueError("timeout_sec must be finite and positive")

        if api_key is not None:
            resolved_key = api_key.strip()
        else:
            from frontier.research.keenable import load_keenable_api_key

            # P2-3: Never swallow misconfigured key-file/permission/char errors; fall back ONLY when no key is configured.
            resolved_key = load_keenable_api_key(
                key_file=key_file,
                env_file=env_file,
                workspace_root=workspace_root,
                env=env,
            )

        if resolved_key:
            if not _KEENABLE_KEY_RE.fullmatch(resolved_key):
                raise ValueError("KEENABLE_API_KEY contains invalid header characters")
            self.tier = "keyed"
        elif allow_public_fallback:
            self.tier = "public"
        else:
            raise ValueError("KEENABLE_API_KEY is required when allow_public_fallback=False")

        self._api_key = resolved_key
        cleaned_base = (base_url or _KEENABLE_API_BASE).strip().rstrip("/")
        parsed = urlsplit(cleaned_base)
        host = (parsed.hostname or "").rstrip(".").lower()
        if parsed.scheme == "http" and host not in {"127.0.0.1", "localhost"}:
            raise ValueError("Plain HTTP Keenable origin is permitted only on loopback")
        if parsed.scheme not in {"http", "https"} or not host:
            raise ValueError("Invalid Keenable base_url")

        self.base_url = cleaned_base
        self.budget = budget
        self.killswitch = killswitch
        self.audit = audit
        self.timeout_sec = float(timeout_sec)
        self._transport = transport or _airlock_http_transport
        domains = set(allowed_domains or frozenset({"api.keenable.ai"}))
        if host in {"127.0.0.1", "localhost"}:
            domains.add(host)
        self.firewall = OutboundFirewall(frozenset(domains))
        self.last_report: AirlockAdmissionReport | None = None
        self.last_cost_usd: float = 0.0
        self.last_search_queries: int = 0
        self.last_usage: dict = {"cost_usd": 0.0, "credits_remaining": None, "credits_used": None, "sku": "", "paid": None}

    @property
    def _extra_secrets(self) -> tuple[str, ...]:
        return (self._api_key,) if self._api_key else ()

    def _headers(self, *, has_body: bool) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        if has_body:
            headers["Content-Type"] = "application/json"
        if self.tier == "keyed":
            headers["X-API-Key"] = self._api_key
        else:
            headers["X-Keenable-Title"] = _KEENABLE_PUBLIC_TITLE
        return headers

    def _execute_cancellable(
        self,
        url: str,
        encoded: bytes | None,
        headers: dict,
        checkpoint,
        cancellation: _Cancellation,
        *,
        method: str = "POST",
    ) -> bytes:
        started = time.monotonic()
        result: Queue = Queue(maxsize=1)

        def worker():
            try:
                if self.killswitch is not None:
                    self.killswitch.assert_alive("research_airlock", "Keenable airlock request", since=checkpoint)
                # P2-5: Require strict 6-arg transport signature; never catch TypeError & resend.
                raw = self._transport(url, encoded, headers, self.timeout_sec, cancellation, method)
                result.put((True, raw))
            except Exception as error:
                result.put((False, error))

        thread = threading.Thread(target=worker, name="frontier-keenable-airlock", daemon=True)
        thread.start()
        try:
            while True:
                if self.killswitch is not None:
                    self.killswitch.assert_alive("research_airlock", "Keenable airlock request", since=checkpoint)
                remaining = started + self.timeout_sec - time.monotonic()
                if remaining <= 0:
                    raise RuntimeError("Keenable airlock request exceeded timeout")
                try:
                    ok, value = result.get(timeout=min(_AIRLOCK_POLL_SECONDS, remaining))
                except Empty:
                    continue
                if self.killswitch is not None:
                    self.killswitch.assert_alive("research_airlock", "Keenable airlock request", since=checkpoint)
                if ok:
                    return value
                if isinstance(value, _AirlockHTTPError):
                    raise value
                if isinstance(value, OfflineNetworkBlockedError):
                    raise value
                if isinstance(value, RuntimeError):
                    raise RuntimeError(redact_secrets(str(value), extra_secrets=self._extra_secrets)) from None
                raise RuntimeError("Keenable airlock transport failed") from None
        finally:
            cancellation.cancel()

    def _sleep_cancellable(self, seconds: float, stage: str, checkpoint) -> None:
        """P2-6: Slice retry sleeps to <= 50ms chunks checking KillSwitch on every slice."""
        deadline = time.monotonic() + max(0.0, seconds)
        while True:
            if self.killswitch is not None:
                self.killswitch.assert_alive(stage, "Keenable retry wait", since=checkpoint)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return
            time.sleep(min(_AIRLOCK_POLL_SECONDS, remaining))

    def _request_json(
        self,
        method: str,
        path: str,
        body: dict | None = None,
        *,
        stage: str = "research_airlock",
        query_sha256: str = "",
        estimated_cost_usd: float = _KEENABLE_ESTIMATED_CALL_COST_USD,
    ) -> tuple[dict, float]:
        url = f"{self.base_url}{path}"
        encoded = canonical_json(body) if body is not None else None
        headers = self._headers(has_body=encoded is not None)
        decision = self.firewall.check_outbound(
            url,
            payload=encoded.decode("utf-8") if encoded is not None else "",
            headers=headers,
        )
        if not decision.allowed:
            raise FirewallBlocked(decision.reason)

        checkpoint = None
        if self.killswitch is not None:
            checkpoint = self.killswitch.checkpoint(stage, f"Keenable {method} {path}")
            self.killswitch.assert_alive(stage, f"Keenable {method} {path}", since=checkpoint)

        def _run_paid_or_public() -> tuple[dict, float]:
            if self.tier == "keyed" and self.budget is not None and estimated_cost_usd > 0:
                self.budget.preflight_external_cost(stage, estimated_cost_usd, audit=self.audit)

            for attempt in range(2):
                cancellation = _Cancellation()
                dispatched = False
                try:
                    if self.audit is not None:
                        self.audit.append(
                            stage,
                            "outbound_allowed",
                            "airlock",
                            {
                                "host": urlsplit(url).hostname or "api.keenable.ai",
                                "path": path,
                                "tier": self.tier,
                                "query_sha256": query_sha256,
                            },
                        )
                    dispatched = True
                    raw = self._execute_cancellable(url, encoded, headers, checkpoint, cancellation, method=method)
                except _AirlockHTTPError as error:
                    if error.status == 402:
                        raise RuntimeError("Keenable API returned HTTP 402 Payment Required (fail-closed, 0 retries)") from None
                    if error.status == 429 and attempt == 0:
                        retry_hdr = getattr(error, "retry_after", None) or "1"
                        try:
                            delay = min(5.0, max(0.0, float(retry_hdr)))
                        except ValueError:
                            delay = 1.0
                        if delay > 0:
                            self._sleep_cancellable(delay, stage, checkpoint)
                        continue
                    if error.status not in _KEENABLE_UNBILLED_STATUSES and self.tier == "keyed" and self.budget is not None and estimated_cost_usd > 0:
                        self.budget.record_external_cost(stage, "keenable", estimated_cost_usd, self.audit, detail=f"{path}:http_{error.status}")
                    raise RuntimeError(f"Keenable API returned HTTP {error.status}") from None
                except Exception:
                    if self.tier == "keyed" and self.budget is not None and estimated_cost_usd > 0 and (dispatched or cancellation.dispatched):
                        self.budget.record_external_cost(stage, "keenable", estimated_cost_usd, self.audit, detail=f"{path}:unsettled")
                    raise
                finally:
                    cancellation.cancel()

                try:
                    parsed = strict_json(raw)
                except ValueError:
                    if self.tier == "keyed" and self.budget is not None and estimated_cost_usd > 0:
                        self.budget.record_external_cost(stage, "keenable", estimated_cost_usd, self.audit, detail=f"{path}:malformed_json")
                    raise
                if not isinstance(parsed, dict):
                    if self.tier == "keyed" and self.budget is not None and estimated_cost_usd > 0:
                        self.budget.record_external_cost(stage, "keenable", estimated_cost_usd, self.audit, detail=f"{path}:non_dict")
                    raise ValueError("Invalid Keenable JSON response")

                usage = _aggregate_keenable_usage(parsed)
                if self.tier == "keyed" and (usage["invalid_cost"] or usage["cost_usd"] is None):
                    if self.budget is not None and estimated_cost_usd > 0:
                        self.budget.record_external_cost(stage, "keenable", estimated_cost_usd, self.audit, detail=f"{path}:invalid_usage")
                    raise ValueError("Invalid Keenable usage cost metadata")
                self.last_usage = usage
                cost = float(usage["cost_usd"] or 0.0) if self.tier == "keyed" else 0.0
                if self.tier == "keyed" and self.budget is not None and cost > 0:
                    self.budget.record_external_cost(stage, "keenable", cost, self.audit, detail=path)
                return parsed, cost
            raise RuntimeError("Keenable API retries exhausted")

        if self.tier == "keyed" and self.budget is not None:
            with self.budget.paid_request_lock():
                return _run_paid_or_public()
        return _run_paid_or_public()

    def search_with_report(
        self,
        query: SearchQuery | UserQuery,
        *,
        as_of_date: str | None = None,
        mode: str | None = None,
        include_domains: tuple[str, ...] = (),
        allow_live_fallback: bool = False,
        untrusted_context: object = None,
        private_context: object = None,
        subscription_context: object = None,
    ) -> AirlockAdmissionReport:
        """Execute one airlocked Keenable search (keyed or $0.00 public) and return the admission report."""
        if isinstance(query, UserQuery):
            user_q: object = query
            max_results = 8
            snippet_max_length = 600
            site = query.site
            q_includes = query.include_domains
            exclude_domains = query.exclude_domains
            published_after = query.published_after
            published_before = query.published_before
            effective_as_of = as_of_date
            effective_mode = _normalize_keenable_mode(mode or "pro")
        elif isinstance(query, SearchQuery):
            user_q = query.query
            max_results = query.max_results
            snippet_max_length = query.snippet_max_length
            site = query.site
            q_includes = query.include_domains
            exclude_domains = query.exclude_domains
            published_after = query.published_after
            published_before = query.published_before
            effective_as_of = as_of_date or query.as_of_date
            effective_mode = _normalize_keenable_mode(mode or query.mode)
        else:
            user_q = query
            max_results = 8
            snippet_max_length = 600
            site = None
            q_includes = ()
            exclude_domains = ()
            published_after = None
            published_before = None
            effective_as_of = as_of_date
            effective_mode = _normalize_keenable_mode(mode or "pro")

        merged_includes = tuple(dict.fromkeys((*q_includes, *include_domains)))
        cutoff_rfc3339, cutoff_date = normalize_as_of_rfc3339(effective_as_of)

        airlock_query = validate_outbound_query(
            user_q,  # type: ignore[arg-type]
            max_results=max_results,
            snippet_max_length=snippet_max_length,
            site=site,
            include_domains=merged_includes,
            exclude_domains=exclude_domains,
            published_after=published_after,
            published_before=published_before,
            untrusted_context=untrusted_context,
            private_context=private_context,
            subscription_context=subscription_context,
            extra_secrets=self._extra_secrets,
            audit=self.audit,
        )

        # P1-7: Enforce min(published_before, cutoff_date) and reject published_after > cutoff!
        effective_before = _effective_before_cutoff(airlock_query.published_before, cutoff_date)
        if airlock_query.published_after and effective_before and airlock_query.published_after > effective_before:
            raise AirlockViolation("Airlock rejected inverted date range (published_after > as_of_date/published_before)")

        payload: dict = {
            "query": airlock_query.clean_query,
            "mode": effective_mode,
            "max_results": airlock_query.max_results,
            "snippet_max_length": airlock_query.snippet_max_length,
        }
        if airlock_query.site:
            payload["site"] = airlock_query.site
        elif len(airlock_query.include_domains) == 1:
            payload["site"] = airlock_query.include_domains[0]
        if airlock_query.exclude_domains:
            payload["exclude_domains"] = list(airlock_query.exclude_domains)
        if airlock_query.published_after:
            payload["published_after"] = airlock_query.published_after
        if effective_before:
            payload["published_before"] = effective_before

        tm_fallback = False
        if self.tier == "keyed":
            if cutoff_rfc3339:
                tm_payload: dict = {
                    "query": airlock_query.clean_query,
                    "as_of": cutoff_rfc3339,
                    "max_results": airlock_query.max_results,
                }
                tm_domains = list(airlock_query.include_domains)
                if airlock_query.site and "." in airlock_query.site and airlock_query.site not in tm_domains:
                    tm_domains.insert(0, airlock_query.site)
                if tm_domains:
                    tm_payload["include_domains"] = tm_domains
                if airlock_query.exclude_domains:
                    tm_payload["exclude_domains"] = list(airlock_query.exclude_domains)
                try:
                    reply, cost = self._request_json(
                        "POST", "/v1/time-machine/search", tm_payload, query_sha256=airlock_query.query_sha256,
                    )
                except RuntimeError as error:
                    if "HTTP 403" in str(error) or "HTTP 404" in str(error) or "HTTP 501" in str(error):
                        if self.audit is not None:
                            self.audit.append(
                                "research_airlock",
                                "time_machine_unavailable",
                                "airlock",
                                {
                                    "as_of": cutoff_rfc3339,
                                    "allow_live_fallback": bool(allow_live_fallback),
                                    "reason": str(error),
                                },
                            )
                        if not allow_live_fallback:
                            raise RuntimeError(
                                f"Keenable Time Machine unavailable for historical as_of={cutoff_rfc3339} "
                                "(silent fallback to live index disabled)"
                            ) from None
                        tm_fallback = True
                        fb_payload = dict(payload, published_before=effective_before)
                        reply, cost = self._request_json(
                            "POST", "/v1/search", fb_payload, query_sha256=airlock_query.query_sha256,
                        )
                    else:
                        raise
            else:
                reply, cost = self._request_json(
                    "POST", "/v1/search", payload, query_sha256=airlock_query.query_sha256,
                )
        else:
            if cutoff_rfc3339:
                if self.audit is not None:
                    self.audit.append(
                        "research_airlock",
                        "time_machine_unavailable",
                        "airlock",
                        {
                            "as_of": cutoff_rfc3339,
                            "allow_live_fallback": bool(allow_live_fallback),
                            "reason": "public_tier_no_time_machine",
                        },
                    )
                if not allow_live_fallback:
                    raise AirlockViolation(
                        f"Historical as_of={cutoff_rfc3339} requires keyed Keenable Time Machine "
                        "(silent fallback to live public index disabled)"
                    )
                payload["published_before"] = effective_before
                tm_fallback = True
            reply, cost = self._request_json(
                "POST", "/v1/search/public", payload, query_sha256=airlock_query.query_sha256,
            )

        strict_hist = bool(cutoff_rfc3339 and not tm_fallback)
        report = admit_keenable_search_response(
            reply,
            max_results=airlock_query.max_results,
            snippet_max_length=airlock_query.snippet_max_length,
            site=airlock_query.site,
            include_domains=airlock_query.include_domains,
            exclude_domains=airlock_query.exclude_domains,
            published_after=airlock_query.published_after,
            published_before=effective_before,
            as_of_utc=cutoff_rfc3339,
            strict_historical=strict_hist,
            require_dated_for_cutoff=bool(cutoff_rfc3339 and tm_fallback),
            clean_query=airlock_query.clean_query,
            cost_usd=cost,
            credits_remaining=self.last_usage.get("credits_remaining"),
            tier=self.tier,
            mode=effective_mode,
            time_machine_fallback=tm_fallback,
            extra_secrets=self._extra_secrets,
            audit=self.audit,
        )
        self.last_report = report
        return report

    def search(self, query: SearchQuery) -> list[SearchHit]:
        """Execute an airlocked Keenable search and return de-contaminated hits."""
        return list(self.search_with_report(query).hits)

    def fetch_with_receipt(
        self,
        url: str,
        *,
        max_age_hours: int | float = -1,
        allow_live_fetch: bool = False,
        as_of_date: str | None = None,
        allow_immutable_archive_fetch: bool = False,
        max_chars: int = 50000,
        untrusted_context: object = None,
        private_context: object = None,
        subscription_context: object = None,
    ) -> AirlockFetchedDocument:
        """Fetch a page via Keenable using Index-Only mode (`max_age_hours=-1`) by default to eliminate SSRF."""
        if untrusted_context or private_context or subscription_context:
            raise AirlockViolation("Airlock blocked fetch carrying untrusted, private, or subscription taint context")
        if not isinstance(url, str) or not url.strip() or len(url) > _MAX_INBOUND_URI_CHARS or _has_surrogate(url):
            raise AirlockViolation("Airlock rejected malformed target URL for fetch")
        if _contains_leaked_secret_or_canary(url, self._extra_secrets):
            raise AirlockViolation("Airlock blocked secret or canary token in fetch target URL")
        clean_url = _sanitize_remote_url(url)
        host = (urlsplit(clean_url).hostname or "").rstrip(".").lower() if clean_url else ""
        if (
            clean_url is None
            or not host
            or OutboundFirewall._private_host(host)
            or inspect_source_url(clean_url) is not None
        ):
            raise AirlockViolation("Airlock blocked unsafe or private target URL for fetch")

        cutoff_rfc3339, cutoff_date = normalize_as_of_rfc3339(as_of_date)
        if cutoff_rfc3339:
            if not allow_immutable_archive_fetch:
                raise AirlockViolation(
                    "Full-body fetch_with_receipt is forbidden under historical as_of cutoff unless "
                    "allow_immutable_archive_fetch=True is explicitly passed for a dated archive URL"
                )
            if not _is_immutable_archive_url(clean_url, cutoff_date=cutoff_date):
                raise AirlockViolation(
                    "Airlock refused historical full-body fetch for non-archive, rolling, or post-cutoff target URL"
                )

        try:
            validated_age = _validate_keenable_max_age_hours(max_age_hours)
        except ValueError as exc:
            raise AirlockViolation(str(exc)) from None
        # P2-7: Require explicit allow_live_fetch=True opt-in to leave Index-Only mode!
        if validated_age != -1 and not allow_live_fetch:
            raise AirlockViolation(
                "Airlock enforces Index-Only fetch (max_age_hours=-1) by default; pass allow_live_fetch=True to permit live origin fetch"
            )
        if cutoff_rfc3339 and validated_age != -1:
            raise AirlockViolation("Historical archive fetch must stay Index-Only (max_age_hours=-1)")
        if type(max_chars) is not int or not (1 <= max_chars <= 200_000):
            raise AirlockViolation("Airlock max_chars must be an integer between 1 and 200000")

        body = {
            "urls": [clean_url],
            "retrieval": {"max_age_hours": validated_age},
            "content": {"max_chars": max_chars},
        }
        path = "/v1/fetch" if self.tier == "keyed" else "/v1/fetch/public"
        url_sha = _sha256_text(clean_url)
        data, cost = self._request_json("POST", path, body, query_sha256=url_sha)

        results = data.get("results")
        if isinstance(results, list):
            if not results or not isinstance(results[0], dict):
                raise RuntimeError("Keenable fetch failed: empty_results")
            item = results[0]
        elif isinstance(data, dict) and any(k in data for k in ("content", "markdown", "text", "error")):
            item = data
        else:
            raise RuntimeError("Keenable fetch failed: malformed_response")

        # P1-4: Never echo raw untrusted item["error"] text in exceptions or audit reason!
        if item.get("error"):
            safe_code = _safe_fetch_error_code(item["error"])
            _record_inbound_quarantine(
                self.audit, "research_airlock", 0, f"Keenable fetch error: {safe_code}", f"{clean_url}\n{str(item['error'])[:512]}",
            )
            raise RuntimeError(f"Keenable fetch failed: {safe_code}")

        returned_raw = str(item.get("url") or clean_url)
        returned_url = _sanitize_remote_url(returned_raw)
        ret_host = (urlsplit(returned_url).hostname or "").rstrip(".").lower() if returned_url else ""
        if (
            returned_url is None
            or not ret_host
            or OutboundFirewall._private_host(ret_host)
            or inspect_source_url(returned_url) is not None
            or _contains_leaked_secret_or_canary(returned_raw, self._extra_secrets)
        ):
            _record_inbound_quarantine(self.audit, "research_airlock", 0, "Unsafe returned fetch URL", returned_raw[:512])
            raise AirlockViolation("Returned fetch URL failed Castle Gate URL validation")

        raw_title = item.get("title") if isinstance(item.get("title"), str) else ""
        raw_content = item.get("content") if isinstance(item.get("content"), str) else (
            item.get("markdown") if isinstance(item.get("markdown"), str) else (
                item.get("text") if isinstance(item.get("text"), str) else ""
            )
        )
        if not raw_content.strip():
            _record_inbound_quarantine(self.audit, "research_airlock", 0, "Empty fetched page content", clean_url)
            raise ValueError("Fetched page content was empty")
        if len(raw_title) > _MAX_INBOUND_TITLE_CHARS or len(raw_content) > 500_000:
            _record_inbound_quarantine(self.audit, "research_airlock", 0, "Oversized fetched page", clean_url)
            raise ValueError("Fetched page exceeded Castle Gate size limit")
        if _has_surrogate(raw_title) or _has_surrogate(raw_content):
            _record_inbound_quarantine(self.audit, "research_airlock", 0, "Invalid Unicode surrogate in fetched page", clean_url)
            raise ValueError("Fetched page contained invalid Unicode surrogate")

        combined_raw = f"{raw_title}\n{raw_content}"
        if _contains_leaked_secret_or_canary(combined_raw, self._extra_secrets):
            _record_inbound_quarantine(self.audit, "research_airlock", 0, "Secret or canary in fetched page", combined_raw[:1024])
            raise ValueError("Fetched page quarantined: secret or canary token detected")

        title_raw_chk = inspect_untrusted_text("keenable_airlock_fetch_title_raw", raw_title)
        body_raw_chk = inspect_untrusted_text("keenable_airlock_fetch_raw", raw_content)
        if title_raw_chk.status == "QUARANTINED" or body_raw_chk.status == "QUARANTINED":
            reasons = title_raw_chk.findings + body_raw_chk.findings
            _record_inbound_quarantine(self.audit, "research_airlock", 0, f"Quarantined fetch: {'; '.join(reasons)}", combined_raw[:1024])
            raise ValueError(f"Fetched page quarantined by untrusted text guardrail: {'; '.join(reasons)}")

        # P1-1 & P2-8: Strip HTML/comments preserving lines, cap to max_chars locally, and re-inspect FINAL text!
        stripped_title = _strip_to_plain_text(title_raw_chk.sanitized_text)[:_MAX_ADMITTED_TITLE_CHARS]
        stripped_body = _strip_to_plain_lines(body_raw_chk.sanitized_text)[:max_chars].strip()
        if not stripped_body:
            _record_inbound_quarantine(self.audit, "research_airlock", 0, "Empty fetched page after HTML strip", clean_url)
            raise ValueError("Fetched page was empty after HTML de-contamination")

        combined_stripped = f"{stripped_title}\n{stripped_body}"
        if _contains_leaked_secret_or_canary(combined_stripped, self._extra_secrets):
            _record_inbound_quarantine(self.audit, "research_airlock", 0, "Secret or canary after HTML strip", combined_stripped[:1024])
            raise ValueError("Fetched page quarantined: secret or canary token detected after HTML de-contamination")

        title_plain_chk = inspect_untrusted_text("keenable_airlock_fetch_title_plain", stripped_title)
        body_plain_chk = inspect_untrusted_text("keenable_airlock_fetch_plain", stripped_body)
        if title_plain_chk.status == "QUARANTINED" or body_plain_chk.status == "QUARANTINED":
            reasons = title_plain_chk.findings + body_plain_chk.findings
            _record_inbound_quarantine(
                self.audit, "research_airlock", 0,
                f"Quarantined stripped fetch: {'; '.join(reasons)}",
                combined_stripped[:1024],
            )
            raise ValueError("Fetched page quarantined after HTML de-contamination")

        raw_integrity = inspect_data_integrity("keenable_airlock_fetch_raw", combined_raw.encode("utf-8"), "fetched_raw.txt")
        final_integrity = inspect_data_integrity(
            "keenable_airlock_fetch_plain",
            f"{title_plain_chk.sanitized_text}\n{body_plain_chk.sanitized_text}".encode("utf-8"),
            "fetched_page.txt",
        )
        if not raw_integrity.ok or not final_integrity.ok:
            anomalies = raw_integrity.anomalies + final_integrity.anomalies
            _record_inbound_quarantine(
                self.audit, "research_airlock", 0,
                f"Data integrity quarantine: {'; '.join(anomalies)}",
                combined_raw[:1024],
            )
            raise ValueError("Fetched page failed data integrity inspection")

        raw_pub = item.get("published_at")
        raw_acq = item.get("acquired_at")
        if raw_acq is None:
            raw_acq = item.get("captured_at") if item.get("captured_at") is not None else item.get("crawled_at")
        clean_pub = _sanitize_date_field("" if raw_pub is None else (raw_pub if isinstance(raw_pub, str) else "\x00"))
        clean_acq = _sanitize_date_field("" if raw_acq is None else (raw_acq if isinstance(raw_acq, str) else "\x00"))
        if clean_pub is None or clean_acq is None:
            _record_inbound_quarantine(self.audit, "research_airlock", 0, "Quarantined non-ISO fetched date metadata", str(raw_pub)[:256])
            raise ValueError("Fetched page contained invalid published_at or acquired_at metadata")
        if cutoff_rfc3339 and cutoff_date:
            if not _is_immutable_archive_url(returned_url, cutoff_date=cutoff_date):
                _record_inbound_quarantine(self.audit, "research_airlock", 0, "Returned fetch URL is not an immutable archive <= as_of", returned_url[:512])
                raise AirlockViolation("Returned fetch URL is not a dated immutable archive URL <= historical as_of cutoff")
            if not clean_acq:
                _record_inbound_quarantine(self.audit, "research_airlock", 0, "Fetched archive missing acquired_at under as_of", returned_url[:512])
                raise AirlockViolation("Fetched archive document missing acquired_at under historical as_of cutoff")
            if not _timestamp_within_cutoff(clean_acq, cutoff_rfc3339, cutoff_date):
                _record_inbound_quarantine(self.audit, "research_airlock", 0, "Fetched archive acquired_at exceeds as_of", clean_acq)
                raise AirlockViolation("Fetched archive document acquired_at exceeds historical as_of cutoff")
            if clean_pub and not _timestamp_within_cutoff(clean_pub, cutoff_rfc3339, cutoff_date):
                _record_inbound_quarantine(self.audit, "research_airlock", 0, "Fetched archive published_at exceeds as_of", clean_pub)
                raise AirlockViolation("Fetched archive document published_at exceeds historical as_of cutoff")

        admitted_title = (title_plain_chk.sanitized_text.strip() or ret_host)[:_MAX_ADMITTED_TITLE_CHARS]
        admitted_text = body_plain_chk.sanitized_text.strip()[:max_chars]
        if _contains_leaked_secret_or_canary(f"{admitted_title}\n{admitted_text}", self._extra_secrets):
            _record_inbound_quarantine(self.audit, "research_airlock", 0, "Secret or canary in final admitted fetch", combined_stripped[:1024])
            raise ValueError("Fetched page quarantined: secret or canary token detected in final output")
        content_sha256 = _sha256_text(admitted_text)
        index_only = validated_age == -1
        stale = item.get("stale") if isinstance(item.get("stale"), bool) else None

        if self.audit is not None:
            self.audit.append(
                "research_airlock",
                "airlock_fetch_admitted",
                "airlock",
                {
                    "url": returned_url,
                    "tier": self.tier,
                    "index_only": index_only,
                    "allow_live_fetch": bool(allow_live_fetch),
                    "max_age_hours": validated_age,
                    "content_sha256": content_sha256,
                    "chars": len(admitted_text),
                },
            )

        return AirlockFetchedDocument(
            url=returned_url,
            requested_url=clean_url,
            title=admitted_title,
            text=admitted_text,
            source_backend="keenable" if self.tier == "keyed" else "keenable-public",
            tier=self.tier,
            max_age_hours=validated_age,
            index_only=index_only,
            content_sha256=content_sha256,
            stale=stale,
            published_at=clean_pub,
            acquired_at=clean_acq,
            cost_usd=cost,
            credits_remaining=self.last_usage.get("credits_remaining"),
            taint=TAINT_EXTERNAL_WEB,
        )

    def _sanitize_monitor_summary(self, item: dict) -> dict | None:
        if not isinstance(item, dict):
            return None
        raw_id = item.get("id")
        if (
            not isinstance(raw_id, str)
            or not _KEENABLE_MONITOR_ID_RE.fullmatch(raw_id)
            or _contains_leaked_secret_or_canary(raw_id, self._extra_secrets)
        ):
            return None
        m_type = str(item.get("type") or "").strip().lower()
        if m_type not in {"search", "page"}:
            return None
        status = str(item.get("status") or "").strip().lower()
        if status not in _MONITOR_STATUSES:
            status = ""
        raw_name = item.get("name") if isinstance(item.get("name"), str) else ""
        clean_name = ""
        if raw_name.strip():
            if not _contains_leaked_secret_or_canary(raw_name, self._extra_secrets):
                chk = inspect_untrusted_text("monitor_meta_name", _strip_to_plain_text(raw_name)[:200])
                if chk.status != "QUARANTINED" and not _contains_leaked_secret_or_canary(chk.sanitized_text, self._extra_secrets):
                    clean_name = chk.sanitized_text.strip()
        return {
            "id": raw_id,
            "type": m_type,
            "status": status,
            "name": clean_name,
            "taint": TAINT_EXTERNAL_WEB,
        }

    def create_monitor(
        self,
        *,
        monitor_type: str = "search",
        name: str | None = None,
        query: UserQuery | None = None,
        url: str | None = None,
        watch_for: str | None = None,
        sensitivity: str = "meaningful",
        max_results: int = 10,
        schedule: dict | None = None,
        untrusted_context: object = None,
        private_context: object = None,
        subscription_context: object = None,
    ) -> dict:
        """Create a keyed Keenable search or page monitor through the Castle Gate outbound airlock."""
        if self.tier != "keyed":
            raise AirlockViolation("Keenable Monitors require a keyed API session")
        if untrusted_context or private_context or subscription_context:
            raise AirlockViolation("Airlock blocked monitor creation carrying untrusted, private, or subscription taint")
        if monitor_type not in {"search", "page"}:
            raise AirlockViolation("monitor_type must be 'search' or 'page'")

        body: dict = {"type": monitor_type}
        if name is not None:
            if not isinstance(name, str) or not name.strip() or len(name) > 200:
                raise AirlockViolation("Airlock rejected invalid monitor name")
            aq_name = validate_outbound_query(
                UserQuery(name),
                extra_secrets=self._extra_secrets,
                audit=self.audit,
                stage="research_monitors",
            )
            body["name"] = aq_name.clean_query[:200]

        if monitor_type == "search":
            if not isinstance(query, UserQuery):
                raise AirlockViolation("Search monitor query must be a UserQuery")
            if query.published_after or query.published_before:
                raise AirlockViolation("Keenable search monitors do not support published_after/published_before filters")
            aq = validate_outbound_query(
                query,
                max_results=max(1, min(50, int(max_results))),
                extra_secrets=self._extra_secrets,
                audit=self.audit,
                stage="research_monitors",
            )
            search_obj: dict = {"query": aq.clean_query, "max_results": aq.max_results}
            if aq.site:
                search_obj["include_domains"] = [aq.site]
            if aq.exclude_domains:
                search_obj["exclude_domains"] = list(aq.exclude_domains)
            body["search"] = search_obj
            q_sha = aq.query_sha256
        else:
            if not isinstance(url, str) or not url.strip() or len(url) > _MAX_INBOUND_URI_CHARS or _has_surrogate(url):
                raise AirlockViolation("Page monitor requires a valid target URL")
            if _contains_leaked_secret_or_canary(url, self._extra_secrets):
                raise AirlockViolation("Airlock blocked secret or canary token in page monitor URL")
            clean_url = _sanitize_remote_url(url)
            host = (urlsplit(clean_url).hostname or "").rstrip(".").lower() if clean_url else ""
            if (
                clean_url is None
                or not host
                or OutboundFirewall._private_host(host)
                or inspect_source_url(clean_url) is not None
            ):
                raise AirlockViolation("Airlock blocked unsafe or private page monitor URL")
            if sensitivity not in {"meaningful", "any"}:
                raise AirlockViolation("sensitivity must be 'meaningful' or 'any'")
            page_obj: dict = {"url": clean_url, "sensitivity": sensitivity}
            if watch_for is not None:
                if not isinstance(watch_for, str) or not watch_for.strip():
                    raise AirlockViolation("Airlock rejected invalid monitor watch_for directive")
                aq_wf = validate_outbound_query(
                    UserQuery(watch_for),
                    extra_secrets=self._extra_secrets,
                    audit=self.audit,
                    stage="research_monitors",
                )
                page_obj["watch_for"] = aq_wf.clean_query
            body["page"] = page_obj
            q_sha = _sha256_text(clean_url)

        if schedule is not None:
            if not isinstance(schedule, dict) or not set(schedule.keys()).issubset({"type", "value", "timezone"}):
                raise AirlockViolation("Airlock rejected unsupported monitor schedule keys")
            s_type = schedule.get("type")
            if not isinstance(s_type, str) or s_type not in _MONITOR_SCHEDULE_TYPES:
                raise AirlockViolation("Airlock rejected invalid monitor schedule type")
            clean_sched: dict = {"type": s_type}
            for s_key in ("value", "timezone"):
                if s_key in schedule and schedule[s_key] is not None:
                    s_val = schedule[s_key]
                    if not isinstance(s_val, str) or not _MONITOR_SCHEDULE_VAL_RE.fullmatch(s_val):
                        raise AirlockViolation(f"Airlock rejected invalid monitor schedule {s_key}")
                    clean_sched[s_key] = s_val
            body["schedule"] = clean_sched

        data, _ = self._request_json("POST", "/v1/monitors", body, stage="research_monitors", query_sha256=q_sha)
        sanitized = self._sanitize_monitor_summary(data)
        if sanitized is None:
            raise ValueError("Invalid Keenable monitor creation response")
        return sanitized

    def list_monitors(self) -> list[dict]:
        """List keyed Keenable monitors (read-only, allowlisted & sanitized)."""
        if self.tier != "keyed":
            raise AirlockViolation("Keenable Monitors require a keyed API session")
        data, _ = self._request_json("GET", "/v1/monitors", stage="research_monitors", estimated_cost_usd=0.0)
        items = data.get("data", [])
        if not isinstance(items, list):
            return []
        out: list[dict] = []
        for entry in items[:100]:
            cleaned = self._sanitize_monitor_summary(entry)
            if cleaned is not None:
                out.append(cleaned)
        return out

    def monitor_stats(self) -> dict:
        """Fetch keyed Keenable monitor aggregate counts (read-only, integer-only allowlisted fields)."""
        if self.tier != "keyed":
            raise AirlockViolation("Keenable Monitors require a keyed API session")
        data, _ = self._request_json("GET", "/v1/monitors/stats", stage="research_monitors", estimated_cost_usd=0.0)

        def _int_map(raw: object, allowed_keys: frozenset[str]) -> dict[str, int]:
            if not isinstance(raw, dict):
                return {}
            return {
                k: v for k, v in raw.items()
                if isinstance(k, str) and k in allowed_keys and type(v) is int and v >= 0
            }

        raw_total = data.get("total")
        total = raw_total if (type(raw_total) is int and raw_total >= 0) else 0
        return {
            "total": total,
            "by_status": _int_map(data.get("by_status"), _MONITOR_STATUSES),
            "by_schedule": _int_map(data.get("by_schedule"), _MONITOR_SCHEDULE_TYPES),
            "taint": TAINT_EXTERNAL_WEB,
        }

    def get_monitor_diff(self, monitor_id: str) -> dict:
        """Fetch latest keyed Keenable monitor run diff with Castle Gate inbound sanitization & SHA-256 receipt."""
        if self.tier != "keyed":
            raise AirlockViolation("Keenable Monitors require a keyed API session")
        if not isinstance(monitor_id, str) or not _KEENABLE_MONITOR_ID_RE.fullmatch(monitor_id):
            raise AirlockViolation("Invalid Keenable monitor_id")

        data, cost = self._request_json(
            "GET", f"/v1/monitors/{monitor_id}/runs", stage="research_monitors",
            query_sha256=_sha256_text(monitor_id), estimated_cost_usd=0.0,
        )
        runs = data.get("data", []) if isinstance(data.get("data"), list) else []
        return _sanitize_monitor_diff_runs(
            monitor_id, runs, extra_secrets=self._extra_secrets, audit=self.audit, cost_usd=cost,
        )


def _is_valid_federal_register_url(url: str, *, allow_api_documents: bool = False) -> bool:
    try:
        parsed = urlsplit(url)
    except ValueError:
        return False
    if parsed.scheme.lower() != "https":
        return False
    if (parsed.hostname or "").rstrip(".").lower() != "www.federalregister.gov":
        return False
    try:
        port = parsed.port
    except ValueError:
        return False
    if port not in (None, 443):
        return False
    if parsed.path.startswith("/documents/"):
        return True
    if allow_api_documents and parsed.path.startswith("/api/v1/documents/"):
        return True
    return False


def admit_federal_register_response(
    reply: dict,
    *,
    max_results: int = 8,
    snippet_max_length: int = 600,
    site: str | None = None,
    include_domains: tuple[str, ...] = (),
    exclude_domains: tuple[str, ...] = (),
    published_after: str | None = None,
    published_before: str | None = None,
    audit: AuditTrail | None = None,
    stage: str = "research_airlock",
) -> AirlockAdmissionReport:
    """De-contaminate a raw Federal Register `/api/v1/documents.json` response at the Castle Gate inbound gate."""
    if not isinstance(reply, dict):
        return AirlockAdmissionReport((), 0, 0, 0, (), ())
    raw_results = reply.get("results")
    if not isinstance(raw_results, list) or not raw_results:
        return AirlockAdmissionReport((), 0, 0, 0, (), ())

    admitted: list[SearchHit] = []
    quarantined_reasons: list[dict] = []
    seen_origins: set[str] = set()
    deduplicated_count = 0
    acquired_at = utc_now()

    for idx, doc in enumerate(raw_results[:50]):
        raw_material = ""
        try:
            if not isinstance(doc, dict):
                quarantined_reasons.append(
                    _record_inbound_quarantine(audit, stage, idx, "Malformed Federal Register result", repr(doc)[:512]),
                )
                continue
            raw_uri = doc.get("html_url")
            raw_title = doc.get("title")
            raw_body = doc.get("abstract") or doc.get("excerpts") or ""
            if not isinstance(raw_uri, str) or not raw_uri.strip():
                quarantined_reasons.append(
                    _record_inbound_quarantine(audit, stage, idx, "Missing Federal Register html_url", repr(raw_uri)[:256]),
                )
                continue
            raw_title_str = raw_title if isinstance(raw_title, str) else ""
            raw_body_str = raw_body if isinstance(raw_body, str) else ""
            raw_material = (
                f"{raw_uri[:_MAX_INBOUND_URI_CHARS]}\n"
                f"{raw_title_str[:_MAX_INBOUND_TITLE_CHARS]}\n"
                f"{raw_body_str[:_MAX_INBOUND_SUPPORT_CHARS]}"
            )
            if (
                len(raw_uri) > _MAX_INBOUND_URI_CHARS
                or len(raw_title_str) > _MAX_INBOUND_TITLE_CHARS
                or len(raw_body_str) > _MAX_INBOUND_SUPPORT_CHARS
            ):
                quarantined_reasons.append(
                    _record_inbound_quarantine(audit, stage, idx, "Oversized Federal Register field", raw_material),
                )
                continue
            if _has_surrogate(raw_uri) or _has_surrogate(raw_title_str) or _has_surrogate(raw_body_str):
                quarantined_reasons.append(
                    _record_inbound_quarantine(audit, stage, idx, "Invalid Unicode surrogate in Federal Register result", raw_material),
                )
                continue

            clean_url = _sanitize_remote_url(raw_uri)
            url_host = (urlsplit(clean_url).hostname or "").rstrip(".").lower() if clean_url else ""
            if (
                clean_url is None
                or not url_host
                or OutboundFirewall._private_host(url_host)
                or inspect_source_url(clean_url) is not None
                or not _is_valid_federal_register_url(clean_url)
            ):
                quarantined_reasons.append(
                    _record_inbound_quarantine(audit, stage, idx, "Off-domain or unsafe Federal Register html_url", raw_material),
                )
                continue

            if not _host_matches_site(clean_url, False, site):
                continue
            if include_domains and not any(_host_matches_site(clean_url, False, dom) for dom in include_domains):
                continue
            if _host_excluded(clean_url, False, exclude_domains):
                continue

            # R1B P1-1: Strict type + secret/canary + format validation on all 4 metadata fields; quarantine on failure!
            meta_raw_vals: dict[str, str] = {}
            meta_failed_reason = ""
            for mkey in ("publication_date", "document_number", "type", "correction_of"):
                mval = doc.get(mkey)
                if mval is None:
                    meta_raw_vals[mkey] = ""
                    continue
                if not isinstance(mval, str):
                    meta_failed_reason = f"Non-string Federal Register {mkey}"
                    break
                if len(mval) > _MAX_INBOUND_URI_CHARS or _has_surrogate(mval):
                    meta_failed_reason = f"Oversized or invalid Federal Register {mkey}"
                    break
                if _contains_leaked_secret_or_canary(mval):
                    meta_failed_reason = f"Secret or canary in Federal Register {mkey}"
                    break
                meta_raw_vals[mkey] = mval.strip()
            if meta_failed_reason:
                quarantined_reasons.append(
                    _record_inbound_quarantine(audit, stage, idx, meta_failed_reason, raw_material),
                )
                continue

            clean_pub = ""
            if meta_raw_vals["publication_date"]:
                try:
                    clean_pub = validate_iso_date(meta_raw_vals["publication_date"], "publication_date") or ""
                except ValueError:
                    quarantined_reasons.append(
                        _record_inbound_quarantine(audit, stage, idx, "Invalid Federal Register publication_date", raw_material),
                    )
                    continue

            # R1B P1-2: Enforce published_after / published_before bounds and quarantine missing or out-of-range dates!
            if published_after or published_before:
                if not clean_pub:
                    quarantined_reasons.append(
                        _record_inbound_quarantine(audit, stage, idx, "Missing Federal Register publication_date under date filter", raw_material),
                    )
                    continue
                if published_after and clean_pub < published_after:
                    quarantined_reasons.append(
                        _record_inbound_quarantine(audit, stage, idx, "Federal Register publication_date before published_after", raw_material),
                    )
                    continue
                if published_before and clean_pub > published_before:
                    quarantined_reasons.append(
                        _record_inbound_quarantine(audit, stage, idx, "Federal Register publication_date after cutoff", raw_material),
                    )
                    continue

            doc_num = meta_raw_vals["document_number"]
            if doc_num and not _FEDREG_DOC_NUM_RE.fullmatch(doc_num):
                quarantined_reasons.append(
                    _record_inbound_quarantine(audit, stage, idx, "Invalid Federal Register document_number", raw_material),
                )
                continue

            doc_type = meta_raw_vals["type"]
            if doc_type and doc_type not in _FEDREG_DOC_TYPES:
                quarantined_reasons.append(
                    _record_inbound_quarantine(audit, stage, idx, "Unknown Federal Register document type", raw_material),
                )
                continue

            correction_of: str | None = None
            raw_co = meta_raw_vals["correction_of"]
            if raw_co:
                if _FEDREG_DOC_NUM_RE.fullmatch(raw_co):
                    correction_of = raw_co
                else:
                    co_url = _sanitize_remote_url(raw_co)
                    if co_url and _is_valid_federal_register_url(co_url, allow_api_documents=True):
                        correction_of = co_url
                    else:
                        quarantined_reasons.append(
                            _record_inbound_quarantine(audit, stage, idx, "Invalid Federal Register correction_of", raw_material),
                        )
                        continue

            if _contains_leaked_secret_or_canary(raw_material):
                quarantined_reasons.append(
                    _record_inbound_quarantine(audit, stage, idx, "Secret or canary in Federal Register result", raw_material),
                )
                continue

            raw_title_chk = inspect_untrusted_text(f"fedreg_title_raw_{idx}", raw_title_str)
            raw_body_chk = inspect_untrusted_text(f"fedreg_body_raw_{idx}", raw_body_str)
            if raw_title_chk.status == "QUARANTINED" or raw_body_chk.status == "QUARANTINED":
                reasons = raw_title_chk.findings + raw_body_chk.findings
                quarantined_reasons.append(
                    _record_inbound_quarantine(
                        audit, stage, idx, f"Quarantined Federal Register text: {'; '.join(reasons)}", raw_material,
                    ),
                )
                continue

            plain_title = _strip_to_plain_text(raw_title_chk.sanitized_text)
            plain_body = _strip_to_plain_text(raw_body_chk.sanitized_text)
            snippet_source = plain_body or plain_title
            if not snippet_source:
                quarantined_reasons.append(
                    _record_inbound_quarantine(audit, stage, idx, "Empty Federal Register title and abstract", raw_material),
                )
                continue
            if _contains_leaked_secret_or_canary(f"{plain_title}\n{snippet_source}"):
                quarantined_reasons.append(
                    _record_inbound_quarantine(audit, stage, idx, "Secret or canary in stripped Federal Register result", raw_material),
                )
                continue

            title_chk = inspect_untrusted_text(f"fedreg_title_{idx}", plain_title)
            body_chk = inspect_untrusted_text(f"fedreg_body_{idx}", snippet_source)
            if title_chk.status == "QUARANTINED" or body_chk.status == "QUARANTINED":
                reasons = title_chk.findings + body_chk.findings
                quarantined_reasons.append(
                    _record_inbound_quarantine(
                        audit, stage, idx, f"Quarantined Federal Register plain text: {'; '.join(reasons)}", raw_material,
                    ),
                )
                continue

            combined_plain = f"{title_chk.sanitized_text}\n{body_chk.sanitized_text}".strip()
            integrity = inspect_data_integrity(f"fedreg_{idx}", combined_plain.encode("utf-8"), f"fedreg_{idx}.txt")
            if not integrity.ok:
                quarantined_reasons.append(
                    _record_inbound_quarantine(
                        audit, stage, idx, f"Data integrity quarantine: {'; '.join(integrity.anomalies)}", raw_material,
                    ),
                )
                continue

            origin_id = canonical_origin_id(SimpleNamespace(url=clean_url))
            if origin_id in seen_origins:
                deduplicated_count += 1
                continue
            seen_origins.add(origin_id)

            clean_title = (title_chk.sanitized_text.strip() or url_host)[:_MAX_ADMITTED_TITLE_CHARS]
            clean_snippet = body_chk.sanitized_text.strip()[:snippet_max_length]
            sealed_record = {
                "url": clean_url,
                "title": clean_title,
                "snippet": clean_snippet,
                "publication_date": clean_pub,
                "document_number": doc_num,
                "doc_type": doc_type,
                "correction_of": correction_of,
            }
            content_sha256 = _sha256_text(canonical_json(sealed_record).decode("utf-8"))
            metadata: dict = {
                "taint": TAINT_EXTERNAL_WEB,
                "origin_id": origin_id,
                "content_sha256": content_sha256,
                "document_number": doc_num,
                "doc_type": doc_type,
                "correction_of": correction_of,
                "public_domain_17usc105": True,
            }

            admitted.append(
                SearchHit(
                    title=clean_title,
                    url=clean_url,
                    snippet=clean_snippet,
                    published_at=clean_pub,
                    acquired_at=acquired_at,
                    source_backend="federal-register",
                    cost_usd=0.0,
                    metadata=metadata,
                )
            )
            if len(admitted) >= max_results:
                break
        except (ValueError, TypeError, UnicodeError, RecursionError):
            quarantined_reasons.append(
                _record_inbound_quarantine(
                    audit, stage, idx, "Malformed Federal Register item", raw_material or repr(doc)[:256],
                ),
            )
            continue

    return AirlockAdmissionReport(
        hits=tuple(admitted),
        admitted_count=len(admitted),
        quarantined_count=len(quarantined_reasons),
        deduplicated_count=deduplicated_count,
        web_search_queries=(),
        quarantined_reasons=tuple(quarantined_reasons),
    )


class FederalRegisterSearchBackend(SearchBackend):
    """Keyless $0.00 Castle Gate backend for US Federal Register primary rules, notices, and errata."""

    name = "federal-register"

    def __init__(
        self,
        *,
        base_url: str = _FEDERAL_REGISTER_API_BASE,
        killswitch: KillSwitch | None = None,
        audit: AuditTrail | None = None,
        timeout_sec: float = 20.0,
        allowed_domains: frozenset[str] | None = None,
        transport=None,
    ):
        if not math.isfinite(timeout_sec) or timeout_sec <= 0:
            raise ValueError("timeout_sec must be finite and positive")
        cleaned_base = (base_url or _FEDERAL_REGISTER_API_BASE).strip().rstrip("/")
        parsed = urlsplit(cleaned_base)
        host = (parsed.hostname or "").rstrip(".").lower()
        if parsed.scheme == "http" and host not in {"127.0.0.1", "localhost"}:
            raise ValueError("Plain HTTP Federal Register origin is permitted only on loopback")
        if parsed.scheme not in {"http", "https"} or not host:
            raise ValueError("Invalid Federal Register base_url")

        self.base_url = cleaned_base
        self.killswitch = killswitch
        self.audit = audit
        self.timeout_sec = float(timeout_sec)
        self._transport = transport or _airlock_http_transport
        domains = set(allowed_domains or frozenset({"www.federalregister.gov"}))
        if host in {"127.0.0.1", "localhost"}:
            domains.add(host)
        self.firewall = OutboundFirewall(frozenset(domains))
        self.last_report: AirlockAdmissionReport | None = None
        self.last_cost_usd: float = 0.0
        self.last_search_queries: int = 0

    def _execute_cancellable(
        self,
        url: str,
        headers: dict,
        checkpoint,
        cancellation: _Cancellation,
    ) -> bytes:
        started = time.monotonic()
        result: Queue = Queue(maxsize=1)

        def worker():
            try:
                if self.killswitch is not None:
                    self.killswitch.assert_alive("research_airlock", "Federal Register request", since=checkpoint)
                raw = self._transport(url, None, headers, self.timeout_sec, cancellation, "GET")
                result.put((True, raw))
            except Exception as error:
                result.put((False, error))

        thread = threading.Thread(target=worker, name="frontier-fedreg-airlock", daemon=True)
        thread.start()
        try:
            while True:
                if self.killswitch is not None:
                    self.killswitch.assert_alive("research_airlock", "Federal Register request", since=checkpoint)
                remaining = started + self.timeout_sec - time.monotonic()
                if remaining <= 0:
                    raise RuntimeError("Federal Register request exceeded timeout")
                try:
                    ok, value = result.get(timeout=min(_AIRLOCK_POLL_SECONDS, remaining))
                except Empty:
                    continue
                if self.killswitch is not None:
                    self.killswitch.assert_alive("research_airlock", "Federal Register request", since=checkpoint)
                if ok:
                    return value
                if isinstance(value, _AirlockHTTPError):
                    raise RuntimeError(f"Federal Register API returned HTTP {value.status}") from None
                if isinstance(value, RuntimeError):
                    raise value
                raise RuntimeError("Federal Register transport failed") from None
        finally:
            cancellation.cancel()

    def search_with_report(
        self,
        query: SearchQuery | UserQuery,
        *,
        corrections_only: bool = False,
        as_of_date: str | None = None,
        untrusted_context: object = None,
        private_context: object = None,
        subscription_context: object = None,
    ) -> AirlockAdmissionReport:
        """Execute one airlocked keyless Federal Register document/erratum query ($0.00)."""
        if isinstance(query, UserQuery):
            user_q: object = query
            max_results = 8
            snippet_max_length = 600
            site = query.site
            include_domains = query.include_domains
            exclude_domains = query.exclude_domains
            explicit_after = None
            explicit_before = None
            effective_as_of = as_of_date
        elif isinstance(query, SearchQuery):
            user_q = query.query
            max_results = query.max_results
            snippet_max_length = query.snippet_max_length
            site = query.site
            include_domains = query.include_domains
            exclude_domains = query.exclude_domains
            explicit_after = query.published_after
            explicit_before = query.published_before
            effective_as_of = as_of_date or query.as_of_date
        else:
            user_q = query
            max_results = 8
            snippet_max_length = 600
            site = None
            include_domains = ()
            exclude_domains = ()
            explicit_after = None
            explicit_before = None
            effective_as_of = as_of_date

        # R1B P1-2 + M14-A P2-A: Strictest date bounds across SearchQuery, UserQuery, and as_of_date!
        # Federal Register carries publication_date (YYYY-MM-DD) only; for intraday cutoffs (<23:59:59Z),
        # tighten the publication_date upper bound to cutoff_date - 1 day so same-day filings never leak.
        user_after = user_q.published_after if isinstance(user_q, UserQuery) else None
        user_before = user_q.published_before if isinstance(user_q, UserQuery) else None
        try:
            c_explicit_after = validate_iso_date(explicit_after, "published_after")
            c_user_after = validate_iso_date(user_after, "published_after")
            c_explicit_before = validate_iso_date(explicit_before, "published_before")
            c_user_before = validate_iso_date(user_before, "published_before")
            cutoff_rfc, cutoff = normalize_as_of_rfc3339(effective_as_of)
        except ValueError as exc:
            raise AirlockViolation(f"Airlock rejected date filter: {exc}") from None

        if cutoff_rfc and cutoff and not cutoff_rfc.endswith("T23:59:59Z"):
            cutoff = (date.fromisoformat(cutoff) - timedelta(days=1)).isoformat()

        after_candidates = [d for d in (c_explicit_after, c_user_after) if d]
        before_candidates = [d for d in (c_explicit_before, c_user_before, cutoff) if d]
        strict_after = max(after_candidates) if after_candidates else None
        strict_before = min(before_candidates) if before_candidates else None

        airlock_query = validate_outbound_query(
            user_q,  # type: ignore[arg-type]
            max_results=max_results,
            snippet_max_length=snippet_max_length,
            site=site,
            include_domains=include_domains,
            exclude_domains=exclude_domains,
            published_after=strict_after,
            published_before=strict_before,
            untrusted_context=untrusted_context,
            private_context=private_context,
            subscription_context=subscription_context,
            audit=self.audit,
        )

        params: list[tuple[str, str]] = [
            ("conditions[term]", airlock_query.clean_query),
            ("per_page", str(airlock_query.max_results)),
        ]
        if airlock_query.published_after:
            params.append(("conditions[publication_date][gte]", airlock_query.published_after))
        if airlock_query.published_before:
            params.append(("conditions[publication_date][lte]", airlock_query.published_before))
        if corrections_only:
            params.append(("conditions[correction]", "1"))
        for fld in _FEDERAL_REGISTER_FIELDS:
            params.append(("fields[]", fld))

        url = f"{self.base_url}/api/v1/documents.json?{urlencode(params)}"
        headers = {"Accept": "application/json", "User-Agent": "Editorial-Beast/1.0"}
        decision = self.firewall.check_outbound(url, headers=headers)
        if not decision.allowed:
            raise FirewallBlocked(decision.reason)

        checkpoint = None
        if self.killswitch is not None:
            checkpoint = self.killswitch.checkpoint("research_airlock", "Federal Register search")
            self.killswitch.assert_alive("research_airlock", "Federal Register search", since=checkpoint)

        cancellation = _Cancellation()
        try:
            if self.audit is not None:
                self.audit.append(
                    "research_airlock",
                    "outbound_allowed",
                    "airlock",
                    {
                        "host": urlsplit(url).hostname or "www.federalregister.gov",
                        "path": "/api/v1/documents.json",
                        "tier": "public",
                        "query_sha256": airlock_query.query_sha256,
                    },
                )
            raw = self._execute_cancellable(url, headers, checkpoint, cancellation)
        finally:
            cancellation.cancel()

        parsed = strict_json(raw)
        if not isinstance(parsed, dict):
            raise ValueError("Invalid Federal Register JSON response")
        report = admit_federal_register_response(
            parsed,
            max_results=airlock_query.max_results,
            snippet_max_length=airlock_query.snippet_max_length,
            site=airlock_query.site,
            include_domains=airlock_query.include_domains,
            exclude_domains=airlock_query.exclude_domains,
            published_after=airlock_query.published_after,
            published_before=airlock_query.published_before,
            audit=self.audit,
        )
        self.last_report = report
        return report

    def search(self, query: SearchQuery) -> list[SearchHit]:
        """Execute an airlocked Federal Register search and return de-contaminated hits."""
        return list(self.search_with_report(query).hits)
