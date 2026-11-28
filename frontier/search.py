"""Pure-stdlib search backends (local BM25, SearXNG, Keenable public, Keenable keyed)."""

from __future__ import annotations

import json
import math
import re
import time
from abc import ABC, abstractmethod
from collections import Counter
from dataclasses import dataclass, field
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
_TAVILY_API_BASE = "https://api.tavily.com"
_TAVILY_CREDIT_USD = 0.008
_ALLOWED_MCP_TOOLS = frozenset({"select"})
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
    """Validate optional published_at/acquired_at metadata; returns None if quarantined or control-bearing."""
    val = (raw_date or "").strip()
    if not val:
        return ""
    if re.search(r"[\r\n\x00-\x1f\x7f]", val) or any(is_invisible_char(ch) for ch in val) or len(val) > 64:
        return None
    check = inspect_untrusted_text("search_date", val)
    if check.status == "QUARANTINED":
        return None
    return check.sanitized_text.strip()


def _parse_usage_cost(payload: dict) -> float:
    usage = payload.get("usage")
    if not isinstance(usage, dict):
        return 0.0
    for key in ("cost", "total"):
        section = usage.get(key)
        if isinstance(section, dict):
            raw = section.get("amount_decimal")
            if raw is not None:
                try:
                    value = float(raw)
                    if math.isfinite(value) and value >= 0:
                        return value
                except (TypeError, ValueError):
                    pass
    return 0.0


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
        payload: dict = {
            "query": query.query,
            "max_results": query.max_results,
            "snippet_max_length": query.snippet_max_length,
        }
        if query.site:
            payload["site"] = query.site
        if query.exclude_domains:
            payload["exclude_domains"] = list(query.exclude_domains)
        if query.published_after:
            payload["published_after"] = query.published_after
        if query.published_before:
            payload["published_before"] = query.published_before
        data = self._post("/v1/search/public", payload)
        hits: list[SearchHit] = []
        for item in data.get("results", []):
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
            )
            if hit is not None:
                hits.append(hit)
        return hits

    def fetch(self, url: str, *, include_markdown: bool = True) -> FetchedDocument:
        if inspect_source_url(url):
            raise FirewallBlocked("Blocked unsafe target URL for fetch")
        data = self._post("/v1/fetch/public", {"url": url, "include_markdown": include_markdown})
        item = (data["results"][0] if isinstance(data.get("results"), list) and data["results"]
                and isinstance(data["results"][0], dict) else data)
        returned_url = str(item.get("url") or url)
        if inspect_source_url(returned_url):
            raise FirewallBlocked("Returned fetch URL failed source URL guardrail")
        title_check = inspect_untrusted_text("keenable_fetch_title", str(item.get("title") or ""))
        if title_check.status == "QUARANTINED":
            raise ValueError("Fetched document title failed untrusted text inspection")
        raw_text = str(item.get("markdown") or item.get("text") or item.get("content") or "")
        inspection = inspect_untrusted_text("keenable_fetch", raw_text)
        if inspection.status == "QUARANTINED":
            raise ValueError("Fetched document failed untrusted text inspection")
        return FetchedDocument(
            url=returned_url,
            title=title_check.sanitized_text.strip(),
            text=inspection.sanitized_text,
            source_backend=self.name,
            cost_usd=0.0,
        )


class KeenableSearchBackend(SearchBackend):
    """Keyed Keenable API backend with X-API-Key, Time Machine, Select MCP, and cost ledger."""

    name = "keenable"

    def __init__(self, *, api_key: str, base_url: str = _KEENABLE_API_BASE,
                 select_mcp_url: str = _KEENABLE_SELECT_MCP,
                 budget: BudgetController | None = None,
                 audit: AuditTrail | None = None,
                 timeout_sec: float = 20.0):
        if not api_key or not api_key.strip():
            raise ValueError("KEENABLE_API_KEY is required for the keyed keenable search backend")
        self._api_key = api_key.strip()
        self.base_url = base_url.rstrip("/")
        self.select_mcp_url = select_mcp_url.rstrip("/")
        self.budget = budget
        self.audit = audit
        self.timeout_sec = timeout_sec
        allowed = {"api.keenable.ai", "select.keenable.ai"}
        for candidate in (self.base_url, self.select_mcp_url):
            host = (urlsplit(candidate).hostname or "").lower()
            if host in {"127.0.0.1", "localhost"}:
                allowed.add(host)
        self.firewall = OutboundFirewall(frozenset(allowed))

    def _post_json(self, url: str, body: dict, *, stage: str = "research") -> tuple[dict, float]:
        encoded = canonical_json(body)
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "X-API-Key": self._api_key,
        }
        decision = self.firewall.check_outbound(url, payload=encoded.decode("utf-8"), headers=headers)
        if not decision.allowed:
            raise FirewallBlocked(decision.reason)
        opener = build_opener(ProxyHandler({}), _NoRedirects())
        for attempt in range(2):
            req = Request(url, data=encoded, headers=headers, method="POST")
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
                raise RuntimeError(f"Keenable API returned HTTP {error.code}") from error
            if len(raw) > _MAX_SEARCH_BYTES:
                raise RuntimeError("Keenable API response exceeded 2 MiB safety cap")
            data = strict_json(raw)
            if not isinstance(data, dict):
                raise ValueError("Invalid Keenable JSON response")
            cost = _parse_usage_cost(data)
            if cost == 0.0 and isinstance(data.get("result"), dict):
                cost = _parse_usage_cost(data["result"])
            if self.budget is not None and cost > 0:
                self.budget.record_external_cost(stage, self.name, cost, self.audit, detail=urlsplit(url).path)
            return data, cost
        raise RuntimeError("Keenable API retries exhausted")

    def _build_search_body(self, query: SearchQuery) -> dict:
        body: dict = {
            "query": query.query,
            "max_results": query.max_results,
            "snippet_max_length": query.snippet_max_length,
            "mode": query.mode,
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
        body = self._build_search_body(query)
        tm_fallback = False
        if query.as_of_date:
            tm_body = dict(body, as_of=query.as_of_date)
            try:
                data, cost = self._post_json(f"{self.base_url}/v1/time-machine/search", tm_body)
            except RuntimeError as error:
                if "HTTP 404" in str(error) or "HTTP 501" in str(error):
                    tm_fallback = True
                    fallback_body = dict(body, published_before=query.published_before or query.as_of_date)
                    data, cost = self._post_json(f"{self.base_url}/v1/search", fallback_body)
                else:
                    raise
        else:
            data, cost = self._post_json(f"{self.base_url}/v1/search", body)
        hits: list[SearchHit] = []
        hit_meta = {"time_machine_fallback": True} if tm_fallback else {}
        for item in data.get("results", []):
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
            if hit is not None:
                hits.append(hit)
        return hits

    def fetch(self, url: str, *, max_age_hours: int = 24) -> FetchedDocument:
        if inspect_source_url(url):
            raise FirewallBlocked("Blocked unsafe target URL for fetch")
        data, cost = self._post_json(
            f"{self.base_url}/v1/fetch",
            {"urls": [url], "retrieval": {"max_age_hours": int(max_age_hours)}},
        )
        item = (data["results"][0] if isinstance(data.get("results"), list) and data["results"]
                and isinstance(data["results"][0], dict) else data)
        returned_url = str(item.get("url") or url)
        if inspect_source_url(returned_url):
            raise FirewallBlocked("Returned fetch URL failed source URL guardrail")
        title_check = inspect_untrusted_text("keenable_fetch_title", str(item.get("title") or ""))
        if title_check.status == "QUARANTINED":
            raise ValueError("Fetched document title failed untrusted text inspection")
        raw_text = str(item.get("markdown") or item.get("text") or item.get("content") or "")
        inspection = inspect_untrusted_text("keenable_fetch", raw_text)
        if inspection.status == "QUARANTINED":
            raise ValueError("Fetched document failed untrusted text inspection")
        return FetchedDocument(
            url=returned_url,
            title=title_check.sanitized_text.strip(),
            text=inspection.sanitized_text,
            source_backend=self.name,
            cost_usd=cost,
        )

    def time_machine_versions(self, url: str) -> list[dict]:
        if inspect_source_url(url):
            raise FirewallBlocked("Blocked unsafe target URL for Time Machine versions")
        data, _ = self._post_json(f"{self.base_url}/v1/time-machine/versions", {"url": url})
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
                parsed = json.loads(chunk.get("text", "{}"))
            except json.JSONDecodeError:
                continue
            for item in parsed.get("results", []):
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
        for item in data.get("results", []):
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
        for item in data.get("results", []):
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
        return KeenablePublicSearchBackend()
    if kind == "keenable":
        return KeenableSearchBackend(api_key=keenable_api_key, budget=budget, audit=audit)
    if kind == "tavily":
        return TavilySearchBackend(api_key=tavily_api_key, budget=budget, audit=audit)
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
