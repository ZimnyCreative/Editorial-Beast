"""Pure-stdlib search backends (local BM25, SearXNG, Keenable public, Keenable keyed)."""

from __future__ import annotations

import json
import math
import re
import time
from abc import ABC, abstractmethod
from collections import Counter
from dataclasses import dataclass, field
from datetime import date, datetime
from decimal import Decimal, InvalidOperation
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from frontier._document import document_view
from frontier._files import canonical_json, read_file, strict_json
from frontier.corpus import SUPPORTED_EXTENSIONS
from frontier.safety.audit import AuditTrail
from frontier.safety.budget import BudgetController
from frontier.safety.guardrails import (
    FirewallBlocked,
    OutboundFirewall,
    inspect_source_url,
    inspect_untrusted_text,
    is_invisible_char,
)

_MAX_SEARCH_BYTES = 2 * 1024 * 1024
_KEENABLE_API_BASE = "https://api.keenable.ai"
_KEENABLE_SELECT_MCP = "https://select.keenable.ai/mcp"
_KEENABLE_PUBLIC_TITLE = "Editorial-Beast"
_KEENABLE_SEARCH_MODES = frozenset({"pro", "realtime"})
_KEENABLE_MONITOR_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}\Z")
_KEENABLE_KEY_RE = re.compile(r"[A-Za-z0-9._~+/=-]{1,4096}\Z")
_KEENABLE_ESTIMATED_CALL_COST_USD = 0.004
_KEENABLE_UNBILLED_STATUSES = frozenset({400, 401, 402, 403, 404, 429})
_ISO_DATE_ONLY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}\Z")
_SAFE_FETCH_ERROR_CODES = frozenset({
    "not_stored", "not_found", "private_url_not_allowed", "invalid_url",
    "timeout", "blocked", "rate_limited", "forbidden", "unauthorized",
    "upstream_error", "too_large", "invalid_parameter", "invalid_request",
})
_ISO_DATE_OR_TS_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2})(?:[T ]\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})?)?\Z"
)
_MONITOR_STATUSES = frozenset({"", "pending", "running", "completed", "failed", "cancelled", "succeeded", "active", "paused", "disabled"})
_TAVILY_API_BASE = "https://api.tavily.com"
_TAVILY_CREDIT_USD = 0.008
_ALLOWED_MCP_TOOLS = frozenset({"select"})


def _safe_fetch_error_code(raw_error: object) -> str:
    """Map untrusted remote fetch error payloads to a fixed allowlisted error code (zero raw echo)."""
    if isinstance(raw_error, dict):
        code = str(raw_error.get("code") or "").strip().lower()
    elif isinstance(raw_error, str):
        code = raw_error.strip().lower()
    else:
        code = ""
    return code if code in _SAFE_FETCH_ERROR_CODES else "remote_fetch_error"


def _normalize_keenable_mode(mode: str | None) -> str:
    """Map legacy 'search' -> 'pro' and validate Keenable OpenAPI SearchMode enum ('pro' | 'realtime')."""
    if mode is None:
        return "pro"
    cleaned = str(mode).strip().lower()
    if not cleaned or cleaned == "search":
        return "pro"
    if cleaned not in _KEENABLE_SEARCH_MODES:
        raise ValueError(f"Invalid Keenable search mode {mode!r}; expected 'pro' or 'realtime'")
    return cleaned


def _validate_keenable_max_age_hours(max_age_hours: int | float) -> int | float:
    """Validate Keenable OpenAPI retrieval.max_age_hours (-1 for index-only, or 0..720)."""
    if isinstance(max_age_hours, bool) or not isinstance(max_age_hours, (int, float)):
        raise ValueError("max_age_hours must be -1 or a finite number between 0 and 720")
    value = float(max_age_hours)
    if not math.isfinite(value):
        raise ValueError("max_age_hours must be finite")
    if value == -1.0:
        return -1
    if 0.0 <= value <= 720.0:
        return int(max_age_hours) if isinstance(max_age_hours, int) else value
    raise ValueError("max_age_hours must be -1 (index-only) or between 0 and 720")


def _parse_decimal_bounded(raw: object, *, allow_negative: bool = False, max_abs: Decimal = Decimal("1000000")) -> Decimal | None:
    if raw is None or isinstance(raw, bool):
        return None
    if not isinstance(raw, (str, int, float, Decimal)):
        return None
    try:
        dec = Decimal(str(raw).strip())
    except (InvalidOperation, ValueError):
        return None
    if not dec.is_finite():
        return None
    if not allow_negative and dec < 0:
        return None
    if abs(dec) > max_abs:
        return None
    return dec


def _parse_keenable_usage(payload: dict) -> dict:
    """Strictly parse Keenable usage telemetry in Decimal (flags invalid_cost=True if usage is malformed)."""
    usage = payload.get("usage")
    if usage is None:
        return {
            "cost_usd": 0.0, "cost_decimal": Decimal("0"), "credits_remaining": None,
            "credits_used": None, "sku": "", "paid": None, "has_usage": False, "has_cost": False, "invalid_cost": False,
        }
    if not isinstance(usage, dict):
        return {
            "cost_usd": None, "cost_decimal": None, "credits_remaining": None,
            "credits_used": None, "sku": "", "paid": None, "has_usage": True, "has_cost": True, "invalid_cost": True,
        }

    cost_dec: Decimal | None = None
    invalid_cost = False
    found_cost_section = False
    for key in ("cost", "total"):
        section = usage.get(key)
        if section is not None:
            found_cost_section = True
            if not isinstance(section, dict) or section.get("amount_decimal") is None:
                invalid_cost = True
            else:
                parsed = _parse_decimal_bounded(section.get("amount_decimal"), allow_negative=False, max_abs=Decimal("1000"))
                if parsed is None:
                    invalid_cost = True
                else:
                    cost_dec = parsed
                    invalid_cost = False
                    break

    credits_remaining: float | None = None
    balance = usage.get("balance")
    if isinstance(balance, dict) and balance.get("amount_decimal") is not None:
        bal = _parse_decimal_bounded(balance.get("amount_decimal"), allow_negative=True)
        if bal is not None:
            credits_remaining = float(bal)
    elif usage.get("credits_remaining") is not None:
        bal = _parse_decimal_bounded(usage.get("credits_remaining"), allow_negative=True)
        if bal is not None:
            credits_remaining = float(bal)

    credits_used: float | None = None
    if usage.get("credits") is not None:
        cu = _parse_decimal_bounded(usage.get("credits"), allow_negative=False)
        if cu is not None:
            credits_used = float(cu)

    sku = str(usage.get("sku") or "").strip()[:64]
    paid = usage.get("paid") if isinstance(usage.get("paid"), bool) else None
    if found_cost_section and cost_dec is None:
        invalid_cost = True
    return {
        "cost_usd": (None if invalid_cost else float(cost_dec if cost_dec is not None else Decimal("0"))),
        "cost_decimal": (None if invalid_cost else (cost_dec if cost_dec is not None else Decimal("0"))),
        "credits_remaining": credits_remaining,
        "credits_used": credits_used,
        "sku": sku,
        "paid": paid,
        "has_usage": True,
        "has_cost": found_cost_section,
        "invalid_cost": invalid_cost,
    }


def _aggregate_keenable_usage(payload: dict) -> dict:
    """Extract top-level, MCP result, or summed Decimal batch-results usage telemetry (preserving top-level balance)."""
    usage = _parse_keenable_usage(payload)
    if usage["invalid_cost"] or usage["has_cost"]:
        return usage
    top_bal = usage["credits_remaining"]
    if isinstance(payload.get("result"), dict):
        res_u = _parse_keenable_usage(payload["result"])
        if res_u["invalid_cost"] or res_u["has_cost"]:
            if res_u["credits_remaining"] is None and top_bal is not None:
                res_u = dict(res_u, credits_remaining=top_bal)
            return res_u
    if isinstance(payload.get("results"), list):
        total_dec = Decimal("0")
        last_bal: float | None = top_bal
        any_usage = False
        any_invalid = False
        sku = usage["sku"]
        paid: bool | None = usage["paid"]
        for entry in payload["results"]:
            if isinstance(entry, dict) and entry.get("usage") is not None:
                any_usage = True
                iu = _parse_keenable_usage(entry)
                if iu["invalid_cost"] or iu.get("cost_decimal") is None:
                    any_invalid = True
                else:
                    total_dec += iu["cost_decimal"]
                if iu["credits_remaining"] is not None:
                    last_bal = iu["credits_remaining"]
                if iu["sku"] and not sku:
                    sku = iu["sku"]
                if iu["paid"] is not None:
                    paid = iu["paid"]
        if any_usage:
            return {
                "cost_usd": None if any_invalid else float(total_dec),
                "cost_decimal": None if any_invalid else total_dec,
                "credits_remaining": last_bal,
                "credits_used": usage["credits_used"],
                "sku": sku,
                "paid": paid,
                "has_usage": True,
                "has_cost": True,
                "invalid_cost": any_invalid,
            }
    return usage


def _validate_search_iso_date(raw: str | None, label: str) -> str | None:
    """Validate optional YYYY-MM-DD search date filter fail-closed before comparison or min()."""
    if raw is None:
        return None
    if not isinstance(raw, str):
        raise ValueError(f"{label} must be a YYYY-MM-DD string")
    val = raw.strip()
    if not val:
        return None
    if not _ISO_DATE_ONLY_RE.fullmatch(val):
        raise ValueError(f"{label} must be a valid YYYY-MM-DD date")
    date.fromisoformat(val)
    return val


def _effective_before_cutoff(published_before: str | None, as_of_date: str | None) -> str | None:
    """Return the stricter (earlier) ISO date bound between published_before and as_of_date."""
    if published_before and as_of_date:
        return min(published_before, as_of_date)
    return published_before or as_of_date


def _hit_passes_cutoff(published_at: str, cutoff_date: str | None, *, require_dated: bool = False) -> bool:
    """Enforce zero-hindsight publication date cutoff (and optionally drop undated hits)."""
    if not cutoff_date:
        return True
    if not published_at:
        return not require_dated
    return published_at[:10] <= cutoff_date
_BM25_STOPWORDS_2 = frozenset({
    "am", "an", "as", "at", "be", "by", "do", "go", "he", "if",
    "in", "is", "it", "me", "my", "no", "of", "on", "or", "so",
    "to", "up", "us", "we",
})
_BM25_TOKEN_RE = re.compile(r"[^\W_]{2,}", re.UNICODE)


class _NoRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise RuntimeError(f"Search HTTP redirects are disabled (status {code})")


@dataclass(frozen=True)
class SearchQuery:
    query: str
    max_results: int = 8
    site: str | None = None
    include_domains: tuple[str, ...] = ()
    exclude_domains: tuple[str, ...] = ()
    published_after: str | None = None
    published_before: str | None = None
    as_of_date: str | None = None
    snippet_max_length: int = 600
    mode: str = "search"


@dataclass(frozen=True)
class SearchHit:
    title: str
    url: str
    snippet: str
    published_at: str = ""
    acquired_at: str = ""
    source_backend: str = "local"
    cost_usd: float = 0.0
    metadata: dict = field(default_factory=dict)


@dataclass(frozen=True)
class FetchedDocument:
    url: str
    title: str
    text: str
    source_backend: str
    cost_usd: float = 0.0


def _bm25_tokens(text: str) -> list[str]:
    """Tokenize text preserving 2-char/numeric domain terms (AI, Q3, 2026, EU, G7, 5G) while dropping 2-char stopwords."""
    return [tok for tok in _BM25_TOKEN_RE.findall(text.casefold()) if tok not in _BM25_STOPWORDS_2]


def _query_centered_snippet(clean: str, q_tokens: list[str], max_len: int) -> str:
    """Extract an O(N) snippet window centered on the highest-density query-term cluster without casefold drift."""
    limit = max(32, int(max_len))
    if len(clean) <= limit:
        return clean
    if not q_tokens:
        return clean[:limit]
    term_set = set(q_tokens)
    positions: list[tuple[int, int, str]] = []
    for match in _BM25_TOKEN_RE.finditer(clean):
        tok = match.group(0).casefold()
        if tok in term_set:
            positions.append((match.start(), match.end(), tok))
    if not positions:
        return clean[:limit]
    # Two-pointer O(N) sliding window of character span <= limit maximizing distinct terms + total hits.
    counts: Counter[str] = Counter()
    distinct = 0
    total = 0
    left = 0
    best_score = -1
    best_span = (positions[0][0], positions[0][1])
    for right, (r_start, r_end, r_tok) in enumerate(positions):
        if counts[r_tok] == 0:
            distinct += 1
        counts[r_tok] += 1
        total += 1
        while left < right and (r_end - positions[left][0]) > limit:
            l_tok = positions[left][2]
            counts[l_tok] -= 1
            total -= 1
            if counts[l_tok] == 0:
                distinct -= 1
            left += 1
        score = distinct * 10 + total
        if score > best_score:
            best_score = score
            best_span = (positions[left][0], r_end)
    center = (best_span[0] + best_span[1]) // 2
    half = limit // 2
    start = max(0, center - half)
    end = min(len(clean), start + limit)
    start = max(0, end - limit)
    if start > 0:
        next_space = clean.find(" ", start, min(len(clean), start + 24))
        if next_space != -1 and next_space < best_span[0]:
            start = next_space + 1
    if end < len(clean):
        prev_space = clean.rfind(" ", max(start, end - 24), end)
        if prev_space != -1 and prev_space > best_span[1]:
            end = prev_space
    prefix = "…" if start > 0 else ""
    suffix = "…" if end < len(clean) else ""
    body_budget = limit - len(prefix) - len(suffix)
    body = clean[start:end].strip()
    if len(body) > body_budget:
        body = body[:body_budget].rstrip()
    return f"{prefix}{body}{suffix}"


def _sanitize_remote_url(raw_url: str) -> str | None:
    """Validate an external http(s) URL (host required, zero whitespace/control/invisible chars, guardrail-clean)."""
    url = (raw_url or "").strip()
    if not url:
        return None
    if re.search(r"[\s\x00-\x1f\x7f]", url) or any(is_invisible_char(ch) for ch in url):
        return None
    try:
        parsed = urlsplit(url)
    except ValueError:
        return None
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        return None
    if inspect_source_url(url) is not None:
        return None
    if inspect_untrusted_text("search_url", url).status == "QUARANTINED":
        return None
    return url


def _sanitize_date_field(raw_date: str) -> str | None:
    """Validate optional published_at/acquired_at strictly as ISO-8601 date or timestamp."""
    if not isinstance(raw_date, str):
        return None
    val = raw_date.strip()
    if not val:
        return ""
    if len(val) > 40 or any(is_invisible_char(ch) for ch in val):
        return None
    match = _ISO_DATE_OR_TS_RE.fullmatch(val)
    if not match:
        return None
    try:
        iso_for_py = val[:-1] + "+00:00" if val.endswith("Z") else val
        datetime.fromisoformat(iso_for_py)
    except ValueError:
        return None
    return val


def _parse_usage_cost(payload: dict) -> float:
    cost = _aggregate_keenable_usage(payload)["cost_usd"]
    return float(cost) if cost is not None else 0.0


def _sanitize_hit(title: str, url: str, snippet: str, *, published_at: str = "",
                  acquired_at: str = "", backend: str = "", cost_usd: float = 0.0,
                  metadata: dict | None = None, require_http_url: bool = False) -> SearchHit | None:
    clean_url = url.strip()
    if require_http_url:
        validated = _sanitize_remote_url(clean_url)
        if validated is None:
            return None
        clean_url = validated
    elif clean_url and inspect_source_url(clean_url):
        return None
    clean_pub = _sanitize_date_field(published_at)
    clean_acq = _sanitize_date_field(acquired_at)
    if clean_pub is None or clean_acq is None:
        return None
    title_check = inspect_untrusted_text("search_title", title or "")
    snippet_check = inspect_untrusted_text("search_snippet", snippet or "")
    if title_check.status == "QUARANTINED" or snippet_check.status == "QUARANTINED":
        return None
    return SearchHit(
        title=title_check.sanitized_text.strip(),
        url=clean_url,
        snippet=snippet_check.sanitized_text.strip(),
        published_at=clean_pub,
        acquired_at=clean_acq,
        source_backend=backend,
        cost_usd=cost_usd,
        metadata=dict(metadata or {}),
    )


class SearchBackend(ABC):
    name: str = "base"

    @abstractmethod
    def search(self, query: SearchQuery) -> list[SearchHit]:
        """Execute a search query and return sanitized hits."""


class LocalSearchBackend(SearchBackend):
    """Offline $0.00 BM25 search over local corpus files and .rss/.atom feeds."""

    name = "local"

    def __init__(self, corpus_dir: Path):
        self.corpus_dir = Path(corpus_dir).resolve()

    def search(self, query: SearchQuery) -> list[SearchHit]:
        docs: list[tuple[Path, str, list[str]]] = []
        if not self.corpus_dir.is_dir():
            return []
        for path in sorted(self.corpus_dir.rglob("*")):
            if not path.is_file() or path.is_symlink():
                continue
            ext = path.suffix.casefold()
            if ext not in SUPPORTED_EXTENSIONS or any(p.startswith(".") for p in path.relative_to(self.corpus_dir).parts):
                continue
            try:
                with read_file(path) as handle:
                    raw = handle.read(4 * 1024 * 1024)
                if ext == ".txt" and re.search(rb"[^\n]\x0c", raw):
                    continue
                text = raw.decode("utf-8-sig")
                view = document_view(ext, raw, text)
            except Exception:
                continue
            inspection = inspect_untrusted_text(path.name, view.text)
            if inspection.status == "QUARANTINED":
                continue
            clean = inspection.sanitized_text.strip()
            if clean:
                docs.append((path, clean, _bm25_tokens(clean)))
        q_tokens = list(dict.fromkeys(_bm25_tokens(query.query)))
        if not docs or not q_tokens:
            return []
        n_docs = len(docs)
        df: Counter[str] = Counter()
        for _, _, tokens in docs:
            df.update(set(tokens))
        avgdl = sum(len(tokens) for _, _, tokens in docs) / max(1, n_docs)
        scored = []
        for path, clean, tokens in docs:
            tf = Counter(tokens)
            dl = len(tokens)
            score = 0.0
            for term in q_tokens:
                freq = tf.get(term, 0)
                if not freq:
                    continue
                idf = math.log(1.0 + (n_docs - df[term] + 0.5) / (df[term] + 0.5))
                score += idf * (freq * 2.5) / (freq + 1.5 * (0.25 + 0.75 * dl / max(1.0, avgdl)))
            if score > 0:
                scored.append((score, path, clean))
        scored.sort(key=lambda item: (-item[0], str(item[1])))
        hits: list[SearchHit] = []
        for _, path, clean in scored[:max(1, query.max_results)]:
            rel = path.relative_to(self.corpus_dir).as_posix()
            snippet = _query_centered_snippet(clean, q_tokens, query.snippet_max_length)
            hits.append(SearchHit(
                title=path.stem, url=f"local://{rel}", snippet=snippet,
                source_backend=self.name, cost_usd=0.0,
            ))
        return hits


def _result_items(value) -> list:
    """Return provider results only when they are a list; null/dict/str payloads yield nothing."""
    return value if isinstance(value, list) else []


class SearXNGSearchBackend(SearchBackend):
    """Open-source $0.00 loopback SearXNG JSON search backend."""

    name = "searxng"

    def __init__(self, base_url: str = "http://127.0.0.1:8888", *, timeout_sec: float = 15.0):
        self.base_url = base_url.rstrip("/")
        self.timeout_sec = timeout_sec
        self.firewall = OutboundFirewall(frozenset({"127.0.0.1", "localhost"}))

    def search(self, query: SearchQuery) -> list[SearchHit]:
        params = urlencode({"q": query.query, "format": "json"})
        url = f"{self.base_url}/search?{params}"
        decision = self.firewall.check_outbound(url)
        if not decision.allowed:
            raise FirewallBlocked(decision.reason)
        opener = build_opener(ProxyHandler({}), _NoRedirects())
        req = Request(url, headers={"Accept": "application/json"}, method="GET")
        try:
            with opener.open(req, timeout=self.timeout_sec) as response:
                raw = response.read(_MAX_SEARCH_BYTES + 1)
        except HTTPError as error:
            raise RuntimeError(f"SearXNG returned HTTP {error.code}") from None
        if len(raw) > _MAX_SEARCH_BYTES:
            raise RuntimeError("SearXNG response exceeded 2 MiB safety cap")
        payload = strict_json(raw)
        if not isinstance(payload, dict) or not isinstance(payload.get("results"), list):
            raise ValueError("Invalid SearXNG JSON response")
        hits: list[SearchHit] = []
        for item in payload["results"]:
            if not isinstance(item, dict):
                continue
            hit = _sanitize_hit(
                str(item.get("title") or ""),
                str(item.get("url") or ""),
                str(item.get("content") or item.get("snippet") or "")[:query.snippet_max_length],
                published_at=str(item.get("publishedDate") or ""),
                backend=self.name,
                cost_usd=0.0,
            )
            if hit is not None:
                hits.append(hit)
            if len(hits) >= query.max_results:
                break
        return hits


class KeenablePublicSearchBackend(SearchBackend):
    """Keyless $0.00 Keenable public search & fetch backend (opt-in)."""

    name = "keenable-public"

    def __init__(self, *, base_url: str = _KEENABLE_API_BASE, timeout_sec: float = 20.0):
        self.base_url = base_url.rstrip("/")
        self.timeout_sec = timeout_sec
        host = (urlsplit(self.base_url).hostname or "").lower()
        allowed = {"api.keenable.ai"}
        if host in {"127.0.0.1", "localhost"}:
            allowed.add(host)
        self.firewall = OutboundFirewall(frozenset(allowed))

    def _post(self, path: str, body: dict) -> dict:
        url = f"{self.base_url}{path}"
        encoded = canonical_json(body)
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "X-Keenable-Title": _KEENABLE_PUBLIC_TITLE,
        }
        decision = self.firewall.check_outbound(url, payload=encoded.decode("utf-8"), headers=headers)
        if not decision.allowed:
            raise FirewallBlocked(decision.reason)
        opener = build_opener(ProxyHandler({}), _NoRedirects())
        req = Request(url, data=encoded, headers=headers, method="POST")
        try:
            with opener.open(req, timeout=self.timeout_sec) as response:
                raw = response.read(_MAX_SEARCH_BYTES + 1)
        except HTTPError as error:
            raise RuntimeError(f"Keenable public API returned HTTP {error.code}") from None
        if len(raw) > _MAX_SEARCH_BYTES:
            raise RuntimeError("Keenable public response exceeded 2 MiB safety cap")
        data = strict_json(raw)
        if not isinstance(data, dict):
            raise ValueError("Invalid Keenable public JSON response")
        return data

    def search(self, query: SearchQuery) -> list[SearchHit]:
        clean_after = _validate_search_iso_date(query.published_after, "published_after")
        clean_before = _validate_search_iso_date(query.published_before, "published_before")
        clean_as_of = _validate_search_iso_date(query.as_of_date, "as_of_date")
        effective_before = _effective_before_cutoff(clean_before, clean_as_of)
        if clean_after and effective_before and clean_after > effective_before:
            raise ValueError("published_after must not exceed published_before / as_of_date")
        payload: dict = {
            "query": query.query,
            "mode": _normalize_keenable_mode(query.mode),
            "max_results": query.max_results,
            "snippet_max_length": query.snippet_max_length,
        }
        if query.site:
            payload["site"] = query.site
        if query.exclude_domains:
            payload["exclude_domains"] = list(query.exclude_domains)
        if clean_after:
            payload["published_after"] = clean_after
        if effective_before:
            payload["published_before"] = effective_before
        data = self._post("/v1/search/public", payload)
        hits: list[SearchHit] = []
        hit_meta = {"time_machine_fallback": True} if clean_as_of else {}
        for item in _result_items(data.get("results")):
            if not isinstance(item, dict):
                continue
            hit = _sanitize_hit(
                str(item.get("title") or ""),
                str(item.get("url") or ""),
                str(item.get("snippet") or item.get("text") or "")[:query.snippet_max_length],
                published_at=str(item.get("published_at") or ""),
                acquired_at=str(item.get("acquired_at") or ""),
                backend=self.name,
                cost_usd=0.0,
                metadata=hit_meta,
            )
            if hit is not None and _hit_passes_cutoff(hit.published_at, effective_before, require_dated=bool(clean_as_of)):
                hits.append(hit)
        return hits

    def fetch(
        self,
        url: str,
        *,
        max_age_hours: int | float = -1,
        max_chars: int | None = None,
        include_markdown: bool = True,
    ) -> FetchedDocument:
        del include_markdown  # FetchPostPublicRequest always returns markdown in `content` and forbids extra keys.
        clean_url = _sanitize_remote_url(url)
        if clean_url is None or OutboundFirewall._private_host((urlsplit(clean_url).hostname or "").lower()):
            raise FirewallBlocked("Blocked unsafe target URL for fetch")
        validated_age = _validate_keenable_max_age_hours(max_age_hours)
        limit_chars = max(1, int(max_chars)) if max_chars is not None else None
        body: dict = {"urls": [clean_url], "retrieval": {"max_age_hours": validated_age}}
        if limit_chars is not None:
            body["content"] = {"max_chars": limit_chars}
        data = self._post("/v1/fetch/public", body)
        results = data.get("results")
        if isinstance(results, list):
            if not results or not isinstance(results[0], dict):
                raise RuntimeError("Keenable public fetch failed: empty_results")
            item = results[0]
        elif isinstance(data, dict):
            item = data
        else:
            raise RuntimeError("Keenable public fetch failed: malformed_response")
        if item.get("error"):
            raise RuntimeError(f"Keenable public fetch failed: {_safe_fetch_error_code(item['error'])}")
        returned_url = _sanitize_remote_url(str(item.get("url") or clean_url))
        if returned_url is None or OutboundFirewall._private_host((urlsplit(returned_url).hostname or "").lower()):
            raise FirewallBlocked("Returned fetch URL failed source URL guardrail")
        title_check = inspect_untrusted_text("keenable_fetch_title", str(item.get("title") or ""))
        if title_check.status == "QUARANTINED":
            raise ValueError("Fetched document title failed untrusted text inspection")
        raw_content = item.get("content") if isinstance(item.get("content"), str) else (
            item.get("markdown") if isinstance(item.get("markdown"), str) else (
                item.get("text") if isinstance(item.get("text"), str) else ""
            )
        )
        if not raw_content.strip():
            raise ValueError("Fetched document content was empty")
        inspection = inspect_untrusted_text("keenable_fetch", raw_content)
        if inspection.status == "QUARANTINED":
            raise ValueError("Fetched document failed untrusted text inspection")
        final_text = inspection.sanitized_text[:limit_chars] if limit_chars is not None else inspection.sanitized_text
        return FetchedDocument(
            url=returned_url,
            title=title_check.sanitized_text.strip(),
            text=final_text,
            source_backend=self.name,
            cost_usd=0.0,
        )


class KeenableSearchBackend(SearchBackend):
    """Keyed Keenable API backend with X-API-Key, Time Machine, Select MCP, Monitors, and cost ledger."""

    name = "keenable"

    def __init__(self, *, api_key: str, base_url: str = _KEENABLE_API_BASE,
                 select_mcp_url: str = _KEENABLE_SELECT_MCP,
                 budget: BudgetController | None = None,
                 audit: AuditTrail | None = None,
                 timeout_sec: float = 20.0):
        if not isinstance(api_key, str) or not api_key.strip():
            raise ValueError("KEENABLE_API_KEY is required for the keyed keenable search backend")
        cleaned_key = api_key.strip()
        if not _KEENABLE_KEY_RE.fullmatch(cleaned_key):
            raise ValueError("KEENABLE_API_KEY contains invalid header characters")
        self._api_key = cleaned_key
        self.base_url = base_url.rstrip("/")
        self.select_mcp_url = select_mcp_url.rstrip("/")
        self.budget = budget
        self.audit = audit
        self.timeout_sec = timeout_sec
        self.last_usage: dict = {"cost_usd": 0.0, "credits_remaining": None, "credits_used": None, "sku": "", "paid": None}
        allowed = {"api.keenable.ai", "select.keenable.ai"}
        for candidate in (self.base_url, self.select_mcp_url):
            host = (urlsplit(candidate).hostname or "").lower()
            if host in {"127.0.0.1", "localhost"}:
                allowed.add(host)
        self.firewall = OutboundFirewall(frozenset(allowed))

    def _request_json(
        self,
        method: str,
        url: str,
        body: dict | None = None,
        *,
        stage: str = "research",
        estimated_cost_usd: float = _KEENABLE_ESTIMATED_CALL_COST_USD,
    ) -> tuple[dict, float]:
        encoded = canonical_json(body) if body is not None else None
        headers = {
            "Accept": "application/json",
            "X-API-Key": self._api_key,
        }
        if encoded is not None:
            headers["Content-Type"] = "application/json"
        decision = self.firewall.check_outbound(
            url,
            payload=encoded.decode("utf-8") if encoded is not None else "",
            headers=headers,
        )
        if not decision.allowed:
            raise FirewallBlocked(decision.reason)
        opener = build_opener(ProxyHandler({}), _NoRedirects())

        def _execute() -> tuple[dict, float]:
            if self.budget is not None and estimated_cost_usd > 0:
                self.budget.preflight_external_cost(stage, estimated_cost_usd, audit=self.audit)
            for attempt in range(2):
                req = Request(url, data=encoded, headers=headers, method=method)
                try:
                    with opener.open(req, timeout=self.timeout_sec) as response:
                        raw = response.read(_MAX_SEARCH_BYTES + 1)
                except HTTPError as error:
                    if error.code == 402:
                        raise RuntimeError("Keenable API returned HTTP 402 Payment Required (fail-closed, 0 retries)") from None
                    if error.code == 429 and attempt == 0:
                        retry_after = error.headers.get("Retry-After", "1") if error.headers else "1"
                        try:
                            delay = min(10.0, max(0.0, float(retry_after)))
                        except ValueError:
                            delay = 1.0
                        if delay > 0:
                            time.sleep(delay)
                        continue
                    if error.code not in _KEENABLE_UNBILLED_STATUSES and self.budget is not None and estimated_cost_usd > 0:
                        self.budget.record_external_cost(stage, self.name, estimated_cost_usd, self.audit, detail=f"{urlsplit(url).path}:http_{error.code}")
                    raise RuntimeError(f"Keenable API returned HTTP {error.code}") from None
                except Exception:
                    if self.budget is not None and estimated_cost_usd > 0:
                        self.budget.record_external_cost(stage, self.name, estimated_cost_usd, self.audit, detail=f"{urlsplit(url).path}:unsettled")
                    raise
                if len(raw) > _MAX_SEARCH_BYTES:
                    if self.budget is not None and estimated_cost_usd > 0:
                        self.budget.record_external_cost(stage, self.name, estimated_cost_usd, self.audit, detail=f"{urlsplit(url).path}:oversized")
                    raise RuntimeError("Keenable API response exceeded 2 MiB safety cap")
                try:
                    data = strict_json(raw)
                except ValueError:
                    if self.budget is not None and estimated_cost_usd > 0:
                        self.budget.record_external_cost(stage, self.name, estimated_cost_usd, self.audit, detail=f"{urlsplit(url).path}:malformed_json")
                    raise
                if not isinstance(data, dict):
                    if self.budget is not None and estimated_cost_usd > 0:
                        self.budget.record_external_cost(stage, self.name, estimated_cost_usd, self.audit, detail=f"{urlsplit(url).path}:non_dict")
                    raise ValueError("Invalid Keenable JSON response")
                usage = _aggregate_keenable_usage(data)
                if usage["invalid_cost"] or usage["cost_usd"] is None:
                    if self.budget is not None and estimated_cost_usd > 0:
                        self.budget.record_external_cost(stage, self.name, estimated_cost_usd, self.audit, detail=f"{urlsplit(url).path}:invalid_usage")
                    raise ValueError("Invalid Keenable usage cost metadata")
                self.last_usage = usage
                cost = float(usage["cost_usd"])
                if self.budget is not None and cost > 0:
                    self.budget.record_external_cost(stage, self.name, cost, self.audit, detail=urlsplit(url).path)
                return data, cost
            raise RuntimeError("Keenable API retries exhausted")

        if self.budget is not None:
            with self.budget.paid_request_lock():
                return _execute()
        return _execute()

    def _post_json(self, url: str, body: dict, *, stage: str = "research", estimated_cost_usd: float = _KEENABLE_ESTIMATED_CALL_COST_USD) -> tuple[dict, float]:
        return self._request_json("POST", url, body, stage=stage, estimated_cost_usd=estimated_cost_usd)

    def _build_search_body(self, query: SearchQuery) -> dict:
        body: dict = {
            "query": query.query,
            "max_results": query.max_results,
            "snippet_max_length": query.snippet_max_length,
            "mode": _normalize_keenable_mode(query.mode),
        }
        if query.site:
            body["site"] = query.site
        if query.exclude_domains:
            body["exclude_domains"] = list(query.exclude_domains)
        if query.published_after:
            body["published_after"] = query.published_after
        if query.published_before:
            body["published_before"] = query.published_before
        return body

    def search(self, query: SearchQuery) -> list[SearchHit]:
        clean_after = _validate_search_iso_date(query.published_after, "published_after")
        clean_before = _validate_search_iso_date(query.published_before, "published_before")
        clean_as_of = _validate_search_iso_date(query.as_of_date, "as_of_date")
        effective_before = _effective_before_cutoff(clean_before, clean_as_of)
        if clean_after and effective_before and clean_after > effective_before:
            raise ValueError("published_after must not exceed published_before / as_of_date")
        body = self._build_search_body(query)
        if clean_after:
            body["published_after"] = clean_after
        if clean_before:
            body["published_before"] = clean_before
        tm_fallback = False
        if clean_as_of:
            tm_body = dict(body, as_of=clean_as_of)
            if effective_before:
                tm_body["published_before"] = effective_before
            try:
                data, cost = self._post_json(f"{self.base_url}/v1/time-machine/search", tm_body)
            except RuntimeError as error:
                if "HTTP 403" in str(error) or "HTTP 404" in str(error) or "HTTP 501" in str(error):
                    tm_fallback = True
                    fallback_body = dict(body, published_before=effective_before)
                    data, cost = self._post_json(f"{self.base_url}/v1/search", fallback_body)
                else:
                    raise
        else:
            data, cost = self._post_json(f"{self.base_url}/v1/search", body)
        hits: list[SearchHit] = []
        hit_meta: dict = {}
        if tm_fallback:
            hit_meta["time_machine_fallback"] = True
        if self.last_usage.get("credits_remaining") is not None:
            hit_meta["credits_remaining"] = self.last_usage["credits_remaining"]
        for item in _result_items(data.get("results")):
            if not isinstance(item, dict):
                continue
            hit = _sanitize_hit(
                str(item.get("title") or ""),
                str(item.get("url") or ""),
                str(item.get("snippet") or item.get("text") or "")[:query.snippet_max_length],
                published_at=str(item.get("published_at") or ""),
                acquired_at=str(item.get("acquired_at") or ""),
                backend=self.name,
                cost_usd=cost,
                metadata=hit_meta,
            )
            if hit is not None and _hit_passes_cutoff(hit.published_at, effective_before, require_dated=bool(clean_as_of and tm_fallback)):
                hits.append(hit)
        return hits

    def fetch(self, url: str, *, max_age_hours: int | float = -1, max_chars: int | None = None) -> FetchedDocument:
        clean_url = _sanitize_remote_url(url)
        if clean_url is None or OutboundFirewall._private_host((urlsplit(clean_url).hostname or "").lower()):
            raise FirewallBlocked("Blocked unsafe target URL for fetch")
        validated_age = _validate_keenable_max_age_hours(max_age_hours)
        limit_chars = max(1, int(max_chars)) if max_chars is not None else None
        body: dict = {"urls": [clean_url], "retrieval": {"max_age_hours": validated_age}}
        if limit_chars is not None:
            body["content"] = {"max_chars": limit_chars}
        data, cost = self._post_json(f"{self.base_url}/v1/fetch", body)
        results = data.get("results")
        if isinstance(results, list):
            if not results or not isinstance(results[0], dict):
                raise RuntimeError("Keenable fetch failed: empty_results")
            item = results[0]
        elif isinstance(data, dict):
            item = data
        else:
            raise RuntimeError("Keenable fetch failed: malformed_response")
        if item.get("error"):
            raise RuntimeError(f"Keenable fetch failed: {_safe_fetch_error_code(item['error'])}")
        returned_url = _sanitize_remote_url(str(item.get("url") or clean_url))
        if returned_url is None or OutboundFirewall._private_host((urlsplit(returned_url).hostname or "").lower()):
            raise FirewallBlocked("Returned fetch URL failed source URL guardrail")
        title_check = inspect_untrusted_text("keenable_fetch_title", str(item.get("title") or ""))
        if title_check.status == "QUARANTINED":
            raise ValueError("Fetched document title failed untrusted text inspection")
        raw_content = item.get("content") if isinstance(item.get("content"), str) else (
            item.get("markdown") if isinstance(item.get("markdown"), str) else (
                item.get("text") if isinstance(item.get("text"), str) else ""
            )
        )
        if not raw_content.strip():
            raise ValueError("Fetched document content was empty")
        inspection = inspect_untrusted_text("keenable_fetch", raw_content)
        if inspection.status == "QUARANTINED":
            raise ValueError("Fetched document failed untrusted text inspection")
        final_text = inspection.sanitized_text[:limit_chars] if limit_chars is not None else inspection.sanitized_text
        return FetchedDocument(
            url=returned_url,
            title=title_check.sanitized_text.strip(),
            text=final_text,
            source_backend=self.name,
            cost_usd=cost,
        )

    def create_monitor(
        self,
        *,
        monitor_type: str = "search",
        name: str | None = None,
        query: str | None = None,
        url: str | None = None,
        watch_for: str | None = None,
        sensitivity: str = "meaningful",
        max_results: int = 10,
        include_domains: tuple[str, ...] = (),
        exclude_domains: tuple[str, ...] = (),
        schedule: dict | None = None,
    ) -> dict:
        if monitor_type not in {"search", "page"}:
            raise ValueError("monitor_type must be 'search' or 'page'")
        body: dict = {"type": monitor_type}
        if name:
            body["name"] = str(name)[:200]
        if monitor_type == "search":
            if not query or not str(query).strip():
                raise ValueError("query is required for a 'search' monitor")
            search_obj: dict = {"query": str(query).strip(), "max_results": max(1, min(100, int(max_results)))}
            if include_domains:
                search_obj["include_domains"] = list(include_domains)
            if exclude_domains:
                search_obj["exclude_domains"] = list(exclude_domains)
            body["search"] = search_obj
        else:
            clean_url = _sanitize_remote_url(str(url or ""))
            if clean_url is None or OutboundFirewall._private_host((urlsplit(clean_url).hostname or "").lower()):
                raise FirewallBlocked("Blocked unsafe target URL for page monitor")
            if sensitivity not in {"meaningful", "any"}:
                raise ValueError("sensitivity must be 'meaningful' or 'any'")
            page_obj: dict = {"url": clean_url, "sensitivity": sensitivity}
            if watch_for:
                page_obj["watch_for"] = str(watch_for).strip()[:1000]
            body["page"] = page_obj
        if schedule is not None:
            body["schedule"] = dict(schedule)
        data, _ = self._post_json(f"{self.base_url}/v1/monitors", body, stage="research_monitors")
        return data

    def list_monitor_runs(self, monitor_id: str) -> list[dict]:
        if not isinstance(monitor_id, str) or not _KEENABLE_MONITOR_ID_RE.fullmatch(monitor_id):
            raise ValueError("Invalid Keenable monitor_id")
        data, _ = self._request_json("GET", f"{self.base_url}/v1/monitors/{monitor_id}/runs", stage="research_monitors")
        items = data.get("data", [])
        return [item for item in items if isinstance(item, dict)] if isinstance(items, list) else []

    def list_monitor_versions(self, monitor_id: str) -> list[dict]:
        if not isinstance(monitor_id, str) or not _KEENABLE_MONITOR_ID_RE.fullmatch(monitor_id):
            raise ValueError("Invalid Keenable monitor_id")
        data, _ = self._request_json("GET", f"{self.base_url}/v1/monitors/{monitor_id}/versions", stage="research_monitors")
        items = data.get("data", [])
        return [item for item in items if isinstance(item, dict)] if isinstance(items, list) else []

    def get_monitor_diff(self, monitor_id: str) -> dict:
        """Fetch latest page/search monitor run diff and sanitize every field through Castle Gate."""
        from frontier.research.airlock import _sanitize_monitor_diff_runs

        runs = self.list_monitor_runs(monitor_id)
        return _sanitize_monitor_diff_runs(monitor_id, runs, extra_secrets=(self._api_key,), audit=self.audit)

    def time_machine_versions(self, url: str) -> list[dict]:
        clean_url = _sanitize_remote_url(url)
        if clean_url is None or OutboundFirewall._private_host((urlsplit(clean_url).hostname or "").lower()):
            raise FirewallBlocked("Blocked unsafe target URL for Time Machine versions")
        data, _ = self._post_json(f"{self.base_url}/v1/time-machine/versions", {"url": clean_url})
        versions = data.get("versions", [])
        return versions if isinstance(versions, list) else []

    def call_mcp_tool(self, tool_name: str, arguments: dict) -> tuple[dict, float]:
        if tool_name not in _ALLOWED_MCP_TOOLS:
            raise ValueError(f"Keenable Select MCP tool {tool_name!r} is disallowed (allowed: {sorted(_ALLOWED_MCP_TOOLS)})")
        rpc_body = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": arguments},
        }
        return self._post_json(self.select_mcp_url, rpc_body, stage="research_mcp")

    def select_mcp(self, query: str, *, max_results: int = 5) -> list[SearchHit]:
        data, cost = self.call_mcp_tool("select", {"query": query, "max_results": max_results})
        result = data.get("result") if isinstance(data.get("result"), dict) else {}
        content = result.get("content") if isinstance(result.get("content"), list) else []
        hits: list[SearchHit] = []
        for chunk in content:
            if not isinstance(chunk, dict) or chunk.get("type") != "text":
                continue
            try:
                parsed = json.loads(chunk.get("text") if isinstance(chunk.get("text"), str) else "{}")
            except (ValueError, RecursionError):
                continue
            if not isinstance(parsed, dict):
                continue
            for item in _result_items(parsed.get("results")):
                if not isinstance(item, dict):
                    continue
                hit = _sanitize_hit(
                    str(item.get("title") or ""),
                    str(item.get("url") or ""),
                    str(item.get("snippet") or ""),
                    published_at=str(item.get("published_at") or ""),
                    acquired_at=str(item.get("acquired_at") or ""),
                    backend="keenable-mcp",
                    cost_usd=cost,
                )
                if hit is not None:
                    hits.append(hit)
        return hits


class TavilySearchBackend(SearchBackend):
    """Optional BYOK Tavily REST search & extract backend (Authorization: Bearer, budget-gated, fail-closed)."""

    name = "tavily"

    def __init__(self, *, api_key: str, base_url: str = _TAVILY_API_BASE,
                 budget: BudgetController | None = None,
                 audit: AuditTrail | None = None,
                 timeout_sec: float = 20.0):
        if not api_key or not api_key.strip():
            raise ValueError("TAVILY_API_KEY is required for the tavily search backend")
        self._api_key = api_key.strip()
        self.base_url = base_url.rstrip("/")
        self.budget = budget
        self.audit = audit
        self.timeout_sec = timeout_sec
        allowed = {"api.tavily.com"}
        host = (urlsplit(self.base_url).hostname or "").lower()
        if host in {"127.0.0.1", "localhost"}:
            allowed.add(host)
        self.firewall = OutboundFirewall(frozenset(allowed))

    def _parse_tavily_cost(self, payload: dict, fallback_cost_usd: float) -> float:
        usage = payload.get("usage")
        if isinstance(usage, dict):
            raw_credits = usage.get("credits")
            if raw_credits is not None:
                try:
                    credits = float(raw_credits)
                    if math.isfinite(credits) and credits > 0:
                        return round(credits * _TAVILY_CREDIT_USD, 6)
                except (TypeError, ValueError):
                    pass
        parsed = _parse_usage_cost(payload)
        return parsed if parsed > 0 else round(fallback_cost_usd, 6)

    def _post_json(self, path: str, body: dict, *, estimated_cost_usd: float, stage: str = "research") -> tuple[dict, float]:
        url = f"{self.base_url}{path}"
        encoded = canonical_json(body)
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Authorization": f"Bearer {self._api_key}",
        }
        decision = self.firewall.check_outbound(url, payload=encoded.decode("utf-8"), headers=headers)
        if not decision.allowed:
            raise FirewallBlocked(decision.reason)
        if self.budget is not None:
            self.budget.preflight_external_cost(stage, estimated_cost_usd, audit=self.audit)
        opener = build_opener(ProxyHandler({}), _NoRedirects())
        for attempt in range(2):
            req = Request(url, data=encoded, headers=headers, method="POST")
            try:
                with opener.open(req, timeout=self.timeout_sec) as response:
                    raw = response.read(_MAX_SEARCH_BYTES + 1)
            except HTTPError as error:
                if error.code in {401, 402}:
                    raise RuntimeError(f"Tavily API returned HTTP {error.code} (fail-closed, 0 retries)") from None
                if error.code == 429 and attempt == 0:
                    retry_after = error.headers.get("Retry-After", "1") if error.headers else "1"
                    try:
                        delay = min(10.0, max(0.0, float(retry_after)))
                    except ValueError:
                        delay = 1.0
                    if delay > 0:
                        time.sleep(delay)
                    continue
                raise RuntimeError(f"Tavily API returned HTTP {error.code}") from None
            if len(raw) > _MAX_SEARCH_BYTES:
                raise RuntimeError("Tavily API response exceeded 2 MiB safety cap")
            data = strict_json(raw)
            if not isinstance(data, dict):
                raise ValueError("Invalid Tavily JSON response")
            cost = self._parse_tavily_cost(data, estimated_cost_usd)
            if self.budget is not None and cost > 0:
                self.budget.record_external_cost(stage, self.name, cost, self.audit, detail=path)
            return data, cost
        raise RuntimeError("Tavily API retries exhausted")

    def search(self, query: SearchQuery) -> list[SearchHit]:
        depth = "advanced" if query.mode == "deep" else "basic"
        est_cost = _TAVILY_CREDIT_USD * (2 if depth == "advanced" else 1)
        body: dict = {
            "query": query.query,
            "max_results": max(1, int(query.max_results)),
            "search_depth": depth,
        }
        if query.site:
            body["include_domains"] = [query.site]
        if query.exclude_domains:
            body["exclude_domains"] = list(query.exclude_domains)
        if query.published_after:
            body["start_date"] = query.published_after
        if query.published_before:
            body["end_date"] = query.published_before
        data, cost = self._post_json("/search", body, estimated_cost_usd=est_cost)
        hits: list[SearchHit] = []
        for item in _result_items(data.get("results")):
            if not isinstance(item, dict):
                continue
            hit = _sanitize_hit(
                str(item.get("title") or ""),
                str(item.get("url") or ""),
                str(item.get("content") or item.get("snippet") or "")[:query.snippet_max_length],
                published_at=str(item.get("published_date") or item.get("published_at") or ""),
                backend=self.name,
                cost_usd=cost,
                require_http_url=True,
            )
            if hit is not None:
                hits.append(hit)
            if len(hits) >= query.max_results:
                break
        return hits

    def extract(self, urls: list[str] | tuple[str, ...]) -> list[FetchedDocument]:
        clean_urls: list[str] = []
        for raw in urls:
            validated = _sanitize_remote_url(str(raw))
            if validated is None:
                raise FirewallBlocked("Blocked unsafe or malformed target URL for Tavily extract")
            clean_urls.append(validated)
        if not clean_urls:
            return []
        est_cost = round(max(1, math.ceil(len(clean_urls) / 5)) * _TAVILY_CREDIT_USD, 6)
        data, cost = self._post_json("/extract", {"urls": clean_urls}, estimated_cost_usd=est_cost)
        docs: list[FetchedDocument] = []
        for item in _result_items(data.get("results")):
            if not isinstance(item, dict):
                continue
            returned_url = _sanitize_remote_url(str(item.get("url") or ""))
            if returned_url is None:
                continue
            title_check = inspect_untrusted_text("tavily_extract_title", str(item.get("title") or ""))
            raw_text = str(item.get("raw_content") or item.get("content") or item.get("text") or "")
            text_check = inspect_untrusted_text("tavily_extract", raw_text)
            if title_check.status == "QUARANTINED" or text_check.status == "QUARANTINED":
                continue
            docs.append(FetchedDocument(
                url=returned_url,
                title=title_check.sanitized_text.strip(),
                text=text_check.sanitized_text,
                source_backend=self.name,
                cost_usd=cost,
            ))
        return docs


def create_search_backend(kind: str = "local", *, corpus_dir: Path | None = None,
                          searxng_url: str = "http://127.0.0.1:8888",
                          keenable_api_key: str = "",
                          tavily_api_key: str = "",
                          gemini_api_key: str = "",
                          model: str = "gemini-4-carbon",
                          killswitch=None,
                          base_url: str | None = None,
                          timeout_sec: float = 60.0,
                          budget: BudgetController | None = None,
                          audit: AuditTrail | None = None) -> SearchBackend:
    if kind == "local":
        return LocalSearchBackend(corpus_dir or Path("examples/corpus"))
    if kind == "searxng":
        return SearXNGSearchBackend(base_url=searxng_url)
    if kind == "keenable-public":
        return KeenablePublicSearchBackend(base_url=base_url or _KEENABLE_API_BASE)
    if kind == "keenable":
        return KeenableSearchBackend(
            api_key=keenable_api_key,
            base_url=base_url or _KEENABLE_API_BASE,
            budget=budget,
            audit=audit,
        )
    if kind == "keenable-airlock":
        from frontier.research.airlock import KeenableAirlockBackend

        return KeenableAirlockBackend(
            api_key=keenable_api_key or None,
            base_url=base_url or _KEENABLE_API_BASE,
            budget=budget,
            killswitch=killswitch,
            audit=audit,
            timeout_sec=timeout_sec,
        )
    if kind == "tavily":
        return TavilySearchBackend(api_key=tavily_api_key, budget=budget, audit=audit)
    if kind == "federal-register":
        from frontier.research.airlock import FederalRegisterSearchBackend

        return FederalRegisterSearchBackend(
            base_url=base_url or "https://www.federalregister.gov",
            killswitch=killswitch,
            audit=audit,
            timeout_sec=timeout_sec,
        )
    if kind == "google-grounding":
        from frontier.research.airlock import GoogleGroundingAirlockBackend

        return GoogleGroundingAirlockBackend(
            api_key=gemini_api_key,
            model=model,
            base_url=base_url,
            budget=budget,
            killswitch=killswitch,
            audit=audit,
            timeout_sec=timeout_sec,
        )
    raise ValueError(f"Unknown search backend: {kind}")
