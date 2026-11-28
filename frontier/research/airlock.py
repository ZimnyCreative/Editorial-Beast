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
from queue import Empty, Queue
from types import SimpleNamespace
from urllib.error import HTTPError
from urllib.parse import unquote, urlsplit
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
from frontier.search import SearchBackend, SearchHit, SearchQuery, _NoRedirects, _sanitize_remote_url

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
_DEFANG_DOT_RE = re.compile(r"\s*(?:\[\.\]|\(\.\)|\{\.\}|\[\s*dot\s*\]|\(\s*dot\s*\)|\{\s*dot\s*\})\s*", re.IGNORECASE)
_DEFANG_AT_RE = re.compile(r"\s*(?:\[@\]|\(@\)|\{@\}|\[\s*at\s*\]|\(\s*at\s*\)|\{\s*at\s*\})\s*", re.IGNORECASE)
_DEFANG_SCHEME_RE = re.compile(r"\bh(?:xx|XX)p(s?)\b|\bhttp\[s\]", re.IGNORECASE)
_HTML_TAG_RE = re.compile(r"<(?:/?[A-Za-z]|!)[^<>]{0,1024}>", re.DOTALL)
_RAW_ANGLE_TAG_RE = re.compile(r"<(?:!|/?[A-Za-z][A-Za-z0-9_-]*)\b")
_BLOB_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_=-]{24,}")
_HEX_RE = re.compile(r"^[0-9a-fA-F]{24,}$")
_LABEL_HEX_RE = re.compile(r"^[0-9a-f]{12,}$")
_HYPHEN_PROSE_SEG_RE = re.compile(r"^(?:[A-Za-z]{2,16}|(?:19|20)\d{2}|[Qq][1-4])$")
_WHITESPACE_RUN_RE = re.compile(r"\s+")
_MODEL_NAME_RE = re.compile(r"^(?:models/)?[A-Za-z0-9][A-Za-z0-9._:/-]*$")
_THINKING_LEVELS = frozenset({"minimal", "low", "medium", "high"})


class AirlockViolation(RuntimeError):
    """Raised when the Castle Gate outbound airlock blocks an unsafe or tainted query."""


@dataclass(frozen=True)
class UserQuery:
    """Explicit user-originated query wrapper constructed at CLI/operator boundaries (M11 §3.7)."""

    text: str
    site: str | None = None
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
    return any(0xD800 <= ord(ch) <= 0xDFFF for ch in text)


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
    published_after: str | None = None,
    published_before: str | None = None,
) -> str:
    """Build a clean, primary-source-focused search prompt from a validated query.

    Args:
        clean_query: Already-validated plain-text user query.
        site: Optional validated hostname to restrict results to.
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

    clean_excludes: list[str] = []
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
            exclude_domains = query.exclude_domains
            published_after = query.published_after
            published_before = query.published_before
        elif isinstance(query, SearchQuery):
            user_q = query.query
            max_results = query.max_results
            snippet_max_length = query.snippet_max_length
            site = query.site
            exclude_domains = query.exclude_domains
            published_after = query.published_after
            published_before = query.published_before
        else:
            user_q = query
            max_results = 8
            snippet_max_length = 600
            site = None
            exclude_domains = ()
            published_after = None
            published_before = None
        airlock_query = validate_outbound_query(
            user_q,  # type: ignore[arg-type]
            max_results=max_results,
            snippet_max_length=snippet_max_length,
            site=site,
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

        report = admit_grounding_response(
            reply,
            max_results=airlock_query.max_results,
            snippet_max_length=airlock_query.snippet_max_length,
            site=airlock_query.site,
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
