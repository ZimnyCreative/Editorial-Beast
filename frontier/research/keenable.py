"""Keenable API client (keyed, keyless public, Time Machine, Select MCP, cost ledger, guardrails)."""

from __future__ import annotations

import json
import math
import os
import re
import ssl
import stat
import time
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, ProxyHandler, Request, build_opener

from frontier._files import assert_path_within, directory_fd, open_regular_at, strict_json
from frontier.config import _dotenv
from frontier.contracts import SOURCE_ROLES
from frontier.research.origin import validate_iso_date
from frontier.safety.audit import AuditTrail
from frontier.safety.budget import BudgetController
from frontier.safety.guardrails import OutboundFirewall, inspect_source_url, inspect_untrusted_text

DEFAULT_KEENABLE_BASE_URL = "https://api.keenable.ai"
DEFAULT_KEENABLE_SELECT_MCP_URL = "https://select.keenable.ai/mcp"
DEFAULT_KEENABLE_KEY_FILE = "~/.config/frontier/keenable_api_key"
DEFAULT_KEENABLE_PUBLIC_TITLE = "Editorial-Beast"
DEFAULT_SELECT_COLUMNS = ("url", "title", "role", "published_date", "origin_url", "snippet")
_ALLOWED_MCP_TOOLS = frozenset({"select"})
_MAX_RESPONSE_BYTES = 2 * 1024 * 1024
_KEY_CHARS = re.compile(r"[A-Za-z0-9._~+/=-]{1,4096}\Z")


class KeenableError(RuntimeError):
    """Raised when Keenable configuration, firewall, or HTTP transport fails."""


class _NoRedirects(HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        return None


def _extract_iso_date(value: object) -> str | None:
    if not value:
        return None
    text = str(value).strip()
    if not text:
        return None
    if len(text) >= 10 and re.match(r"^\d{4}-\d{2}-\d{2}", text):
        return text[:10]
    return text


def _parse_usage_cost(payload: dict) -> float:
    usage = payload.get("usage")
    if not isinstance(usage, dict):
        return 0.0
    for key in ("cost", "total"):
        section = usage.get(key)
        if isinstance(section, dict) and section.get("amount_decimal") is not None:
            try:
                amount = float(section["amount_decimal"])
                if math.isfinite(amount) and amount >= 0:
                    return amount
            except (TypeError, ValueError):
                pass
    return 0.0


@dataclass(frozen=True)
class KeenableRecord:
    record_id: str
    url: str
    title: str
    snippet: str
    role: str = "supporting"
    published_date: str | None = None
    origin_url: str | None = None
    origin_id: str | None = None
    acquired_at: str | None = None

    def __post_init__(self):
        role = self.role.strip().casefold()
        if role not in SOURCE_ROLES:
            raise ValueError(f"KeenableRecord role must be one of {sorted(SOURCE_ROLES)}")
        object.__setattr__(self, "role", role)
        if self.published_date is not None:
            object.__setattr__(self, "published_date", validate_iso_date(self.published_date, "published_date"))


@dataclass(frozen=True)
class KeenableQueryResult:
    query: str
    as_of_date: str | None
    select_columns: tuple[str, ...]
    records: tuple[KeenableRecord, ...] = field(default_factory=tuple)
    quarantined: tuple[dict, ...] = field(default_factory=tuple)
    cost_usd: float = 0.0
    time_machine_fallback: bool = False


def load_keenable_api_key(
    *,
    key_file: str | None = None,
    env_file: Path | None = None,
    workspace_root: Path | None = None,
    env: dict[str, str] | None = None,
) -> str:
    """Load KEENABLE_API_KEY from a mode-600 key file, dotenv file, or environment variable."""
    environ = os.environ if env is None else env
    root = Path(workspace_root or Path.cwd()).resolve()
    dotenv_values = _dotenv(assert_path_within(env_file, root)) if env_file is not None else {}
    path_value = (
        key_file if key_file is not None
        else environ.get("KEENABLE_API_KEY_FILE", dotenv_values.get("KEENABLE_API_KEY_FILE", DEFAULT_KEENABLE_KEY_FILE))
    )

    if path_value:
        try:
            path = Path(path_value).expanduser()
            if not path.is_absolute():
                path = assert_path_within(path, root)
            with directory_fd(path.parent) as parent:
                fd = open_regular_at(parent, path.name, os.O_RDONLY)
                with os.fdopen(fd, "rb") as handle:
                    info = os.fstat(handle.fileno())
                    if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600:
                        raise ValueError("KEENABLE_API_KEY_FILE must be owned by the user with mode 600")
                    raw = handle.read(4097)
        except FileNotFoundError:
            raw = b""
        except (OSError, RuntimeError):
            raise ValueError("KEENABLE_API_KEY_FILE must be a readable regular file without symlinks") from None
        if len(raw) > 4096:
            raise ValueError("KEENABLE_API_KEY_FILE is too large")
        if raw:
            key = raw.decode("ascii").strip()
            if not _KEY_CHARS.fullmatch(key):
                raise ValueError("KEENABLE_API_KEY_FILE contains invalid characters")
            return key

    env_key = environ.get("KEENABLE_API_KEY", dotenv_values.get("KEENABLE_API_KEY", "")).strip()
    if env_key and not _KEY_CHARS.fullmatch(env_key):
        raise ValueError("KEENABLE_API_KEY contains invalid characters")
    return env_key


def inspect_records(
    query: str,
    raw_records: list[KeenableRecord] | tuple[KeenableRecord, ...],
    *,
    as_of_date: str | None = None,
    select_columns: tuple[str, ...] = DEFAULT_SELECT_COLUMNS,
    cost_usd: float = 0.0,
    time_machine_fallback: bool = False,
) -> KeenableQueryResult:
    """Apply untrusted-text and source-URL guardrails to every fetched record."""
    clean: list[KeenableRecord] = []
    quarantined: list[dict] = []
    for record in raw_records:
        url_issue = "missing source URL" if not record.url.strip() else inspect_source_url(record.url)
        origin_issue = inspect_source_url(record.origin_url) if record.origin_url else None
        text_check = inspect_untrusted_text(record.record_id, f"{record.title}\n{record.snippet}")
        findings = list(text_check.findings)
        if url_issue:
            findings.append(url_issue)
        if origin_issue:
            findings.append(origin_issue)
        if url_issue or origin_issue or text_check.status == "QUARANTINED":
            quarantined.append({
                "record_id": record.record_id,
                "url": record.url,
                "findings": tuple(dict.fromkeys(findings)),
            })
            continue
        snippet = record.snippet
        if text_check.status == "SANITIZED":
            parts = text_check.sanitized_text.split("\n", 1)
            snippet = parts[1] if len(parts) > 1 else parts[0]
        clean.append(
            KeenableRecord(
                record_id=record.record_id,
                url=record.url,
                title=record.title,
                snippet=snippet,
                role=record.role,
                published_date=record.published_date,
                origin_url=record.origin_url,
                origin_id=record.origin_id,
                acquired_at=record.acquired_at,
            )
        )
    return KeenableQueryResult(
        query=query,
        as_of_date=as_of_date,
        select_columns=tuple(select_columns),
        records=tuple(clean),
        quarantined=tuple(quarantined),
        cost_usd=cost_usd,
        time_machine_fallback=time_machine_fallback,
    )


def _parse_select_table(data: dict) -> list[KeenableRecord]:
    rows_out: list[KeenableRecord] = []
    if isinstance(data.get("columns"), list) and isinstance(data.get("rows"), list):
        columns = [str(col) for col in data["columns"]]
        dicts = [dict(zip(columns, row)) for row in data["rows"] if isinstance(row, list)]
    elif isinstance(data.get("results"), list):
        dicts = [item for item in data["results"] if isinstance(item, dict)]
    else:
        raise KeenableError("Keenable response must contain columns/rows or results")

    for index, row in enumerate(dicts, 1):
        role = str(row.get("role") or "supporting").strip().casefold()
        if role not in SOURCE_ROLES:
            role = "supporting"
        # Do not substitute acquired_at for publication date; handle malformed dates per-record.
        pub_raw = row.get("published_at") or row.get("published_date")
        pub_str = _extract_iso_date(pub_raw)
        if pub_str is not None:
            try:
                pub_str = validate_iso_date(pub_str, "published_date")
            except ValueError:
                pub_str = None
        acquired = str(row.get("acquired_at")).strip() if row.get("acquired_at") else None
        rows_out.append(
            KeenableRecord(
                record_id=str(row.get("record_id") or f"K{index:03d}"),
                url=str(row.get("url") or ""),
                title=str(row.get("title") or "Untitled"),
                snippet=str(row.get("snippet") or row.get("text") or ""),
                role=role,
                published_date=pub_str,
                origin_url=(str(row["origin_url"]).strip() if row.get("origin_url") else None),
                origin_id=(str(row["origin_id"]).strip() if row.get("origin_id") else None),
                acquired_at=acquired,
            )
        )
    return rows_out


class KeenableClient(ABC):
    @abstractmethod
    def search(
        self,
        query: str,
        *,
        limit: int = 10,
        select_columns: tuple[str, ...] = DEFAULT_SELECT_COLUMNS,
        as_of_date: str | None = None,
        round_no: int = 1,
        focus_role: str | None = None,
    ) -> KeenableQueryResult:
        """Run one structured search query and return guardrail-inspected records."""


class PublicKeenableClient(KeenableClient):
    """Keyless $0.00 Keenable public tier (/v1/search/public & /v1/fetch/public)."""

    def __init__(
        self,
        *,
        base_url: str = DEFAULT_KEENABLE_BASE_URL,
        timeout_sec: float = 20.0,
        allowed_domains: frozenset[str] | None = None,
    ):
        parsed = urlsplit(base_url.rstrip("/"))
        host = (parsed.hostname or "").rstrip(".").lower()
        default_allowed = frozenset({"api.keenable.ai", "127.0.0.1", "localhost"})
        allowed = default_allowed if allowed_domains is None else frozenset(allowed_domains)
        self._firewall = OutboundFirewall(allowed)
        probe = f"{base_url.rstrip('/')}/v1/search/public"
        decision = self._firewall.check_outbound(probe)
        if not decision.allowed:
            raise KeenableError(f"Keenable public base_url blocked by firewall: {decision.reason}")
        if parsed.scheme == "http" and host not in {"127.0.0.1", "localhost"}:
            raise KeenableError("Plain HTTP Keenable origin is permitted only on loopback")
        self._base_url = base_url.rstrip("/")
        self._timeout_sec = float(timeout_sec)

    def _post(self, path: str, payload_dict: dict) -> dict:
        body_text = json.dumps(payload_dict, sort_keys=True)
        url = f"{self._base_url}{path}"
        headers = {
            "X-Keenable-Title": DEFAULT_KEENABLE_PUBLIC_TITLE,
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        decision = self._firewall.check_outbound(url, payload=body_text, headers=headers)
        if not decision.allowed:
            raise KeenableError(f"Outbound Keenable public request blocked: {decision.reason}")
        handlers = [ProxyHandler({}), _NoRedirects()]
        if url.startswith("https://"):
            handlers.append(HTTPSHandler(context=ssl.create_default_context()))
        opener = build_opener(*handlers)
        req = Request(url, data=body_text.encode("utf-8"), headers=headers, method="POST")
        try:
            with opener.open(req, timeout=self._timeout_sec) as response:
                raw = response.read(_MAX_RESPONSE_BYTES + 1)
        except HTTPError as error:
            error.close()
            raise KeenableError(f"Keenable public API returned HTTP {error.code}") from None
        except URLError as error:
            raise KeenableError(f"Keenable public API transport error: {error.reason}") from None
        if len(raw) > _MAX_RESPONSE_BYTES:
            raise KeenableError("Keenable public response exceeds local size cap")
        parsed = strict_json(raw)
        if not isinstance(parsed, dict):
            raise KeenableError("Keenable public response must be a JSON object")
        return parsed

    def search(
        self,
        query: str,
        *,
        limit: int = 10,
        select_columns: tuple[str, ...] = DEFAULT_SELECT_COLUMNS,
        as_of_date: str | None = None,
        round_no: int = 1,
        focus_role: str | None = None,
        site: str | None = None,
        exclude_domains: tuple[str, ...] = (),
        published_after: str | None = None,
        published_before: str | None = None,
        snippet_max_length: int = 600,
    ) -> KeenableQueryResult:
        cutoff = validate_iso_date(as_of_date, "as_of_date")
        payload_dict: dict = {
            "query": query,
            "max_results": int(limit),
            "snippet_max_length": int(snippet_max_length),
        }
        if site:
            payload_dict["site"] = site
        if exclude_domains:
            payload_dict["exclude_domains"] = list(exclude_domains)
        if published_after:
            payload_dict["published_after"] = published_after
        if published_before or cutoff:
            payload_dict["published_before"] = published_before or cutoff
        data = self._post("/v1/search/public", payload_dict)
        records = _parse_select_table(data)
        return inspect_records(query, records, as_of_date=cutoff, select_columns=select_columns, cost_usd=0.0)

    def fetch(self, url: str, *, include_markdown: bool = True) -> dict:
        if inspect_source_url(url):
            raise KeenableError("Target URL blocked by source URL guardrail")
        data = self._post("/v1/fetch/public", {"url": url, "include_markdown": include_markdown})
        item = (data["results"][0] if isinstance(data.get("results"), list) and data["results"]
                and isinstance(data["results"][0], dict) else data)
        returned_url = str(item.get("url") or url)
        if inspect_source_url(returned_url):
            raise KeenableError("Returned fetch URL blocked by source URL guardrail")
        title_check = inspect_untrusted_text("keenable_public_fetch_title", str(item.get("title") or ""))
        if title_check.status == "QUARANTINED":
            raise KeenableError("Fetched public document title quarantined by untrusted text guardrail")
        text = str(item.get("markdown") or item.get("text") or item.get("content") or "")
        check = inspect_untrusted_text("keenable_public_fetch", text)
        if check.status == "QUARANTINED":
            raise KeenableError("Fetched public document quarantined by untrusted text guardrail")
        return {
            "url": returned_url,
            "title": title_check.sanitized_text.strip(),
            "text": check.sanitized_text,
        }


class HttpKeenableClient(KeenableClient):
    """Stdlib Keenable client using X-API-Key, real /v1/search, Time Machine, Select MCP, and cost ledger."""

    def __init__(
        self,
        *,
        api_key: str,
        base_url: str = DEFAULT_KEENABLE_BASE_URL,
        select_mcp_url: str = DEFAULT_KEENABLE_SELECT_MCP_URL,
        timeout_sec: float = 30.0,
        allowed_domains: frozenset[str] | None = None,
        budget: BudgetController | None = None,
        audit: AuditTrail | None = None,
    ):
        if not api_key or not _KEY_CHARS.fullmatch(api_key):
            raise KeenableError("Valid KEENABLE_API_KEY is required for live HTTP mode")
        parsed = urlsplit(base_url.rstrip("/"))
        host = (parsed.hostname or "").rstrip(".").lower()
        default_allowed = frozenset({"api.keenable.ai", "select.keenable.ai", "127.0.0.1", "localhost"})
        allowed = default_allowed if allowed_domains is None else frozenset(allowed_domains)
        self._firewall = OutboundFirewall(allowed)
        probe_url = f"{base_url.rstrip('/')}/v1/search"
        decision = self._firewall.check_outbound(probe_url, headers={"X-API-Key": api_key})
        if not decision.allowed:
            raise KeenableError(f"Keenable base_url blocked by firewall: {decision.reason}")
        if parsed.scheme == "http" and host not in {"127.0.0.1", "localhost"}:
            raise KeenableError("Plain HTTP Keenable origin is permitted only on loopback")
        self._api_key = api_key
        self._base_url = base_url.rstrip("/")
        self._select_mcp_url = select_mcp_url.rstrip("/")
        self._timeout_sec = float(timeout_sec)
        self._budget = budget
        self._audit = audit

    def __repr__(self) -> str:
        return f"HttpKeenableClient(base_url={self._base_url!r}, timeout_sec={self._timeout_sec!r})"

    def _post_json(self, url: str, payload_dict: dict, *, stage: str = "research") -> tuple[dict, float]:
        body_text = json.dumps(payload_dict, sort_keys=True)
        headers = {
            "X-API-Key": self._api_key,
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        decision = self._firewall.check_outbound(url, payload=body_text, headers=headers)
        if not decision.allowed:
            raise KeenableError(f"Outbound Keenable request blocked: {decision.reason}")

        handlers = [ProxyHandler({}), _NoRedirects()]
        if url.startswith("https://"):
            handlers.append(HTTPSHandler(context=ssl.create_default_context()))
        opener = build_opener(*handlers)

        for attempt in range(2):
            request = Request(url, data=body_text.encode("utf-8"), headers=headers, method="POST")
            try:
                with opener.open(request, timeout=self._timeout_sec) as response:
                    raw = response.read(_MAX_RESPONSE_BYTES + 1)
            except HTTPError as error:
                code = error.code
                retry_hdr = error.headers.get("Retry-After", "1") if error.headers else "1"
                error.close()
                if code == 402:
                    raise KeenableError("Keenable API returned HTTP 402 Payment Required (fail-closed, 0 retries)") from None
                if code == 429 and attempt == 0:
                    try:
                        delay = min(10.0, max(0.0, float(retry_hdr)))
                    except ValueError:
                        delay = 1.0
                    if delay > 0:
                        time.sleep(delay)
                    continue
                raise KeenableError(f"Keenable API returned HTTP {code}") from None
            except URLError as error:
                raise KeenableError(f"Keenable API transport error: {error.reason}") from None

            if len(raw) > _MAX_RESPONSE_BYTES:
                raise KeenableError("Keenable response exceeds local size cap")
            parsed = strict_json(raw)
            if not isinstance(parsed, dict):
                raise KeenableError("Keenable response must be a JSON object")
            cost = _parse_usage_cost(parsed)
            if cost == 0.0 and isinstance(parsed.get("result"), dict):
                cost = _parse_usage_cost(parsed["result"])
            if self._budget is not None and cost > 0:
                self._budget.record_external_cost(stage, "keenable", cost, self._audit, detail=urlsplit(url).path)
            return parsed, cost
        raise KeenableError("Keenable API retries exhausted")

    def search(
        self,
        query: str,
        *,
        limit: int = 10,
        select_columns: tuple[str, ...] = DEFAULT_SELECT_COLUMNS,
        as_of_date: str | None = None,
        round_no: int = 1,
        focus_role: str | None = None,
        site: str | None = None,
        exclude_domains: tuple[str, ...] = (),
        published_after: str | None = None,
        published_before: str | None = None,
        snippet_max_length: int = 600,
        mode: str = "search",
    ) -> KeenableQueryResult:
        cutoff = validate_iso_date(as_of_date, "as_of_date")
        payload_dict: dict = {
            "query": query,
            "max_results": int(limit),
            "snippet_max_length": int(snippet_max_length),
            "mode": mode,
        }
        if site:
            payload_dict["site"] = site
        if exclude_domains:
            payload_dict["exclude_domains"] = list(exclude_domains)
        if published_after:
            payload_dict["published_after"] = published_after
        if published_before:
            payload_dict["published_before"] = published_before
        if focus_role:
            payload_dict["focus_role"] = focus_role

        tm_fallback = False
        if cutoff:
            tm_payload = dict(payload_dict, as_of=cutoff)
            try:
                parsed, cost = self._post_json(f"{self._base_url}/v1/time-machine/search", tm_payload)
            except KeenableError as error:
                if "HTTP 404" in str(error) or "HTTP 501" in str(error):
                    tm_fallback = True
                    fallback = dict(payload_dict, published_before=published_before or cutoff)
                    parsed, cost = self._post_json(f"{self._base_url}/v1/search", fallback)
                else:
                    raise
        else:
            parsed, cost = self._post_json(f"{self._base_url}/v1/search", payload_dict)

        records = _parse_select_table(parsed)
        return inspect_records(
            query, records, as_of_date=cutoff, select_columns=select_columns,
            cost_usd=cost, time_machine_fallback=tm_fallback,
        )

    def fetch(self, url: str, *, max_age_hours: int = 24) -> dict:
        if inspect_source_url(url):
            raise KeenableError("Target URL blocked by source URL guardrail")
        data, cost = self._post_json(
            f"{self._base_url}/v1/fetch",
            {"urls": [url], "retrieval": {"max_age_hours": int(max_age_hours)}},
        )
        item = (data["results"][0] if isinstance(data.get("results"), list) and data["results"]
                and isinstance(data["results"][0], dict) else data)
        returned_url = str(item.get("url") or url)
        if inspect_source_url(returned_url):
            raise KeenableError("Returned fetch URL blocked by source URL guardrail")
        title_check = inspect_untrusted_text("keenable_fetch_title", str(item.get("title") or ""))
        if title_check.status == "QUARANTINED":
            raise KeenableError("Fetched document title quarantined by untrusted text guardrail")
        text = str(item.get("markdown") or item.get("text") or item.get("content") or "")
        check = inspect_untrusted_text("keenable_fetch", text)
        if check.status == "QUARANTINED":
            raise KeenableError("Fetched document quarantined by untrusted text guardrail")
        return {
            "url": returned_url,
            "title": title_check.sanitized_text.strip(),
            "text": check.sanitized_text,
            "cost_usd": cost,
        }

    def time_machine_versions(self, url: str) -> list[dict]:
        if inspect_source_url(url):
            raise KeenableError("Target URL blocked by source URL guardrail")
        data, _ = self._post_json(f"{self._base_url}/v1/time-machine/versions", {"url": url})
        versions = data.get("versions", [])
        return versions if isinstance(versions, list) else []

    def call_mcp_tool(self, tool_name: str, arguments: dict) -> tuple[dict, float]:
        if tool_name not in _ALLOWED_MCP_TOOLS:
            raise ValueError(f"Keenable Select MCP tool {tool_name!r} is disallowed (allowed: {sorted(_ALLOWED_MCP_TOOLS)})")
        rpc = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": arguments},
        }
        return self._post_json(self._select_mcp_url, rpc, stage="research_mcp")

    def select_mcp(self, query: str, *, max_results: int = 5) -> KeenableQueryResult:
        data, cost = self.call_mcp_tool("select", {"query": query, "max_results": int(max_results)})
        result = data.get("result") if isinstance(data.get("result"), dict) else {}
        content = result.get("content") if isinstance(result.get("content"), list) else []
        records: list[KeenableRecord] = []
        for chunk in content:
            if not isinstance(chunk, dict) or chunk.get("type") != "text":
                continue
            try:
                parsed = json.loads(chunk.get("text", "{}"))
            except json.JSONDecodeError:
                continue
            if isinstance(parsed, dict) and ("results" in parsed or "rows" in parsed):
                records.extend(_parse_select_table(parsed))
        return inspect_records(query, records, cost_usd=cost)


class MockKeenableClient(KeenableClient):
    """Deterministic $0.00 offline Keenable client for unit tests and judge replay mode."""

    def __init__(
        self,
        *,
        responder: Callable[[str, int, str | None], KeenableQueryResult] | None = None,
        records_by_round: dict[int, dict[str, tuple[KeenableRecord, ...]]] | None = None,
    ):
        self._responder = responder
        self._records_by_round = records_by_round or {}
        self.call_log: list[dict] = []

    def search(
        self,
        query: str,
        *,
        limit: int = 10,
        select_columns: tuple[str, ...] = DEFAULT_SELECT_COLUMNS,
        as_of_date: str | None = None,
        round_no: int = 1,
        focus_role: str | None = None,
    ) -> KeenableQueryResult:
        cutoff = validate_iso_date(as_of_date, "as_of_date")
        self.call_log.append({
            "query": query,
            "limit": limit,
            "as_of_date": cutoff,
            "round_no": round_no,
            "focus_role": focus_role,
        })
        if self._responder is not None:
            raw_result = self._responder(query, round_no, focus_role)
            return inspect_records(
                query,
                raw_result.records[:limit],
                as_of_date=cutoff or raw_result.as_of_date,
                select_columns=select_columns,
            )

        round_bucket = self._records_by_round.get(round_no, {})
        matched: list[KeenableRecord] = []
        for sub_q, recs in round_bucket.items():
            if sub_q in query or query in sub_q:
                matched.extend(recs)
        return inspect_records(query, matched[:limit], as_of_date=cutoff, select_columns=select_columns)
