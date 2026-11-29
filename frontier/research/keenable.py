"""Keenable API client (keyed, keyless public, Time Machine, Select MCP, cost ledger, guardrails)."""

from __future__ import annotations

import hashlib
import http.client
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
from frontier.search import (
    _KEENABLE_ESTIMATED_CALL_COST_USD,
    _KEENABLE_MONITOR_ID_RE,
    _KEENABLE_UNBILLED_STATUSES,
    _aggregate_keenable_usage,
    _effective_before_cutoff,
    _hit_passes_cutoff,
    _normalize_keenable_mode,
    _safe_fetch_error_code,
    _sanitize_remote_url,
    _validate_keenable_max_age_hours,
)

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
    credits_remaining: float | None = None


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
    credits_remaining: float | None = None,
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
        credits_remaining=credits_remaining,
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
        mode: str = "pro",
    ) -> KeenableQueryResult:
        del round_no, focus_role  # Not accepted by Keenable OpenAPI SearchRequest.
        cutoff = validate_iso_date(as_of_date, "as_of_date")
        clean_after = validate_iso_date(published_after, "published_after")
        clean_before = validate_iso_date(published_before, "published_before")
        effective_before = _effective_before_cutoff(clean_before, cutoff)
        if clean_after and effective_before and clean_after > effective_before:
            raise ValueError("published_after must not exceed published_before / as_of_date")
        payload_dict: dict = {
            "query": query,
            "mode": _normalize_keenable_mode(mode),
            "max_results": int(limit),
            "snippet_max_length": int(snippet_max_length),
        }
        if site:
            payload_dict["site"] = site
        if exclude_domains:
            payload_dict["exclude_domains"] = list(exclude_domains)
        if clean_after:
            payload_dict["published_after"] = clean_after
        if effective_before:
            payload_dict["published_before"] = effective_before
        data = self._post("/v1/search/public", payload_dict)
        records = [
            rec for rec in _parse_select_table(data)
            if _hit_passes_cutoff(rec.published_date or "", effective_before, require_dated=bool(cutoff))
        ]
        return inspect_records(
            query, records, as_of_date=cutoff, select_columns=select_columns,
            cost_usd=0.0, time_machine_fallback=bool(cutoff),
        )

    def fetch(
        self,
        url: str,
        *,
        max_age_hours: int | float = -1,
        max_chars: int | None = None,
        include_markdown: bool = True,
    ) -> dict:
        del include_markdown  # FetchPostPublicRequest always returns markdown in `content` and forbids extra keys.
        clean_url = _sanitize_remote_url(url)
        if clean_url is None or OutboundFirewall._private_host((urlsplit(clean_url).hostname or "").lower()):
            raise KeenableError("Target URL blocked by source URL guardrail")
        validated_age = _validate_keenable_max_age_hours(max_age_hours)
        limit_chars = max(1, int(max_chars)) if max_chars is not None else None
        body: dict = {"urls": [clean_url], "retrieval": {"max_age_hours": validated_age}}
        if limit_chars is not None:
            body["content"] = {"max_chars": limit_chars}
        data = self._post("/v1/fetch/public", body)
        results = data.get("results")
        if isinstance(results, list):
            if not results or not isinstance(results[0], dict):
                raise KeenableError("Keenable public fetch failed: empty_results")
            item = results[0]
        elif isinstance(data, dict):
            item = data
        else:
            raise KeenableError("Keenable public fetch failed: malformed_response")
        if item.get("error"):
            raise KeenableError(f"Keenable public fetch failed: {_safe_fetch_error_code(item['error'])}")
        returned_url = _sanitize_remote_url(str(item.get("url") or clean_url))
        if returned_url is None or OutboundFirewall._private_host((urlsplit(returned_url).hostname or "").lower()):
            raise KeenableError("Returned fetch URL blocked by source URL guardrail")
        title_check = inspect_untrusted_text("keenable_public_fetch_title", str(item.get("title") or ""))
        if title_check.status == "QUARANTINED":
            raise KeenableError("Fetched public document title quarantined by untrusted text guardrail")
        text = item.get("content") if isinstance(item.get("content"), str) else (
            item.get("markdown") if isinstance(item.get("markdown"), str) else (
                item.get("text") if isinstance(item.get("text"), str) else ""
            )
        )
        if not text.strip():
            raise KeenableError("Fetched public document content was empty")
        check = inspect_untrusted_text("keenable_public_fetch", text)
        if check.status == "QUARANTINED":
            raise KeenableError("Fetched public document quarantined by untrusted text guardrail")
        final_text = check.sanitized_text[:limit_chars] if limit_chars is not None else check.sanitized_text
        return {
            "url": returned_url,
            "title": title_check.sanitized_text.strip(),
            "text": final_text,
            "stale": item.get("stale") if isinstance(item.get("stale"), bool) else None,
            "max_age_hours": validated_age,
            "content_sha256": hashlib.sha256(final_text.encode("utf-8")).hexdigest(),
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
        self.last_usage: dict = {"cost_usd": 0.0, "credits_remaining": None, "credits_used": None, "sku": "", "paid": None}

    def __repr__(self) -> str:
        return f"HttpKeenableClient(base_url={self._base_url!r}, timeout_sec={self._timeout_sec!r})"

    def _request_json(
        self,
        method: str,
        url: str,
        payload_dict: dict | None = None,
        *,
        stage: str = "research",
        estimated_cost_usd: float = _KEENABLE_ESTIMATED_CALL_COST_USD,
    ) -> tuple[dict, float]:
        body_text = json.dumps(payload_dict, sort_keys=True) if payload_dict is not None else ""
        headers = {
            "X-API-Key": self._api_key,
            "Accept": "application/json",
        }
        if payload_dict is not None:
            headers["Content-Type"] = "application/json"
        decision = self._firewall.check_outbound(url, payload=body_text, headers=headers)
        if not decision.allowed:
            raise KeenableError(f"Outbound Keenable request blocked: {decision.reason}")

        handlers = [ProxyHandler({}), _NoRedirects()]
        if url.startswith("https://"):
            handlers.append(HTTPSHandler(context=ssl.create_default_context()))
        opener = build_opener(*handlers)

        def _execute() -> tuple[dict, float]:
            if self._budget is not None and estimated_cost_usd > 0:
                self._budget.preflight_external_cost(stage, estimated_cost_usd, audit=self._audit)
            for attempt in range(2):
                request = Request(
                    url,
                    data=body_text.encode("utf-8") if payload_dict is not None else None,
                    headers=headers,
                    method=method,
                )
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
                    if code not in _KEENABLE_UNBILLED_STATUSES and self._budget is not None and estimated_cost_usd > 0:
                        self._budget.record_external_cost(stage, "keenable", estimated_cost_usd, self._audit, detail=f"{urlsplit(url).path}:http_{code}")
                    raise KeenableError(f"Keenable API returned HTTP {code}") from None
                except (URLError, OSError, http.client.HTTPException):
                    if self._budget is not None and estimated_cost_usd > 0:
                        self._budget.record_external_cost(stage, "keenable", estimated_cost_usd, self._audit, detail=f"{urlsplit(url).path}:unsettled")
                    raise KeenableError("Keenable API transport error") from None

                if len(raw) > _MAX_RESPONSE_BYTES:
                    if self._budget is not None and estimated_cost_usd > 0:
                        self._budget.record_external_cost(stage, "keenable", estimated_cost_usd, self._audit, detail=f"{urlsplit(url).path}:oversized")
                    raise KeenableError("Keenable response exceeds local size cap")
                try:
                    parsed = strict_json(raw)
                except ValueError:
                    if self._budget is not None and estimated_cost_usd > 0:
                        self._budget.record_external_cost(stage, "keenable", estimated_cost_usd, self._audit, detail=f"{urlsplit(url).path}:malformed_json")
                    raise KeenableError("Invalid Keenable JSON response") from None
                if not isinstance(parsed, dict):
                    if self._budget is not None and estimated_cost_usd > 0:
                        self._budget.record_external_cost(stage, "keenable", estimated_cost_usd, self._audit, detail=f"{urlsplit(url).path}:non_dict")
                    raise KeenableError("Keenable response must be a JSON object")
                usage = _aggregate_keenable_usage(parsed)
                if usage["invalid_cost"] or usage["cost_usd"] is None:
                    if self._budget is not None and estimated_cost_usd > 0:
                        self._budget.record_external_cost(stage, "keenable", estimated_cost_usd, self._audit, detail=f"{urlsplit(url).path}:invalid_usage")
                    raise KeenableError("Invalid Keenable usage cost metadata")
                self.last_usage = usage
                cost = float(usage["cost_usd"])
                if self._budget is not None and cost > 0:
                    self._budget.record_external_cost(stage, "keenable", cost, self._audit, detail=urlsplit(url).path)
                return parsed, cost
            raise KeenableError("Keenable API retries exhausted")

        if self._budget is not None:
            with self._budget.paid_request_lock():
                return _execute()
        return _execute()

    def _post_json(
        self,
        url: str,
        payload_dict: dict,
        *,
        stage: str = "research",
        estimated_cost_usd: float = _KEENABLE_ESTIMATED_CALL_COST_USD,
    ) -> tuple[dict, float]:
        return self._request_json("POST", url, payload_dict, stage=stage, estimated_cost_usd=estimated_cost_usd)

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
        mode: str = "pro",
    ) -> KeenableQueryResult:
        del round_no, focus_role  # Strip unknown fields rejected by Keenable OpenAPI SearchRequest.
        cutoff = validate_iso_date(as_of_date, "as_of_date")
        clean_after = validate_iso_date(published_after, "published_after")
        clean_before = validate_iso_date(published_before, "published_before")
        effective_before = _effective_before_cutoff(clean_before, cutoff)
        if clean_after and effective_before and clean_after > effective_before:
            raise ValueError("published_after must not exceed published_before / as_of_date")
        payload_dict: dict = {
            "query": query,
            "max_results": int(limit),
            "snippet_max_length": int(snippet_max_length),
            "mode": _normalize_keenable_mode(mode),
        }
        if site:
            payload_dict["site"] = site
        if exclude_domains:
            payload_dict["exclude_domains"] = list(exclude_domains)
        if clean_after:
            payload_dict["published_after"] = clean_after
        if clean_before:
            payload_dict["published_before"] = clean_before

        tm_fallback = False
        if cutoff:
            tm_payload = dict(payload_dict, as_of=cutoff)
            if effective_before:
                tm_payload["published_before"] = effective_before
            try:
                parsed, cost = self._post_json(f"{self._base_url}/v1/time-machine/search", tm_payload)
            except KeenableError as error:
                if "HTTP 403" in str(error) or "HTTP 404" in str(error) or "HTTP 501" in str(error):
                    tm_fallback = True
                    fallback = dict(payload_dict, published_before=effective_before)
                    parsed, cost = self._post_json(f"{self._base_url}/v1/search", fallback)
                else:
                    raise
        else:
            parsed, cost = self._post_json(f"{self._base_url}/v1/search", payload_dict)

        records = [
            rec for rec in _parse_select_table(parsed)
            if _hit_passes_cutoff(rec.published_date or "", effective_before, require_dated=bool(cutoff and tm_fallback))
        ]
        return inspect_records(
            query, records, as_of_date=cutoff, select_columns=select_columns,
            cost_usd=cost, time_machine_fallback=tm_fallback,
            credits_remaining=self.last_usage.get("credits_remaining"),
        )

    def fetch(self, url: str, *, max_age_hours: int | float = -1, max_chars: int | None = None) -> dict:
        clean_url = _sanitize_remote_url(url)
        if clean_url is None or OutboundFirewall._private_host((urlsplit(clean_url).hostname or "").lower()):
            raise KeenableError("Target URL blocked by source URL guardrail")
        validated_age = _validate_keenable_max_age_hours(max_age_hours)
        limit_chars = max(1, int(max_chars)) if max_chars is not None else None
        body: dict = {"urls": [clean_url], "retrieval": {"max_age_hours": validated_age}}
        if limit_chars is not None:
            body["content"] = {"max_chars": limit_chars}
        data, cost = self._post_json(f"{self._base_url}/v1/fetch", body)
        results = data.get("results")
        if isinstance(results, list):
            if not results or not isinstance(results[0], dict):
                raise KeenableError("Keenable fetch failed: empty_results")
            item = results[0]
        elif isinstance(data, dict):
            item = data
        else:
            raise KeenableError("Keenable fetch failed: malformed_response")
        if item.get("error"):
            raise KeenableError(f"Keenable fetch failed: {_safe_fetch_error_code(item['error'])}")
        returned_url = _sanitize_remote_url(str(item.get("url") or clean_url))
        if returned_url is None or OutboundFirewall._private_host((urlsplit(returned_url).hostname or "").lower()):
            raise KeenableError("Returned fetch URL blocked by source URL guardrail")
        title_check = inspect_untrusted_text("keenable_fetch_title", str(item.get("title") or ""))
        if title_check.status == "QUARANTINED":
            raise KeenableError("Fetched document title quarantined by untrusted text guardrail")
        text = item.get("content") if isinstance(item.get("content"), str) else (
            item.get("markdown") if isinstance(item.get("markdown"), str) else (
                item.get("text") if isinstance(item.get("text"), str) else ""
            )
        )
        if not text.strip():
            raise KeenableError("Fetched document content was empty")
        check = inspect_untrusted_text("keenable_fetch", text)
        if check.status == "QUARANTINED":
            raise KeenableError("Fetched document quarantined by untrusted text guardrail")
        final_text = check.sanitized_text[:limit_chars] if limit_chars is not None else check.sanitized_text
        return {
            "url": returned_url,
            "title": title_check.sanitized_text.strip(),
            "text": final_text,
            "cost_usd": cost,
            "credits_remaining": self.last_usage.get("credits_remaining"),
            "stale": item.get("stale") if isinstance(item.get("stale"), bool) else None,
            "max_age_hours": validated_age,
            "content_sha256": hashlib.sha256(final_text.encode("utf-8")).hexdigest(),
        }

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
                raise KeenableError("Target URL blocked by source URL guardrail")
            if sensitivity not in {"meaningful", "any"}:
                raise ValueError("sensitivity must be 'meaningful' or 'any'")
            page_obj: dict = {"url": clean_url, "sensitivity": sensitivity}
            if watch_for:
                page_obj["watch_for"] = str(watch_for).strip()[:1000]
            body["page"] = page_obj
        if schedule is not None:
            body["schedule"] = dict(schedule)
        data, _ = self._post_json(f"{self._base_url}/v1/monitors", body, stage="research_monitors")
        return data

    def list_monitor_runs(self, monitor_id: str) -> list[dict]:
        if not isinstance(monitor_id, str) or not _KEENABLE_MONITOR_ID_RE.fullmatch(monitor_id):
            raise ValueError("Invalid Keenable monitor_id")
        data, _ = self._request_json("GET", f"{self._base_url}/v1/monitors/{monitor_id}/runs", stage="research_monitors")
        items = data.get("data", [])
        return [item for item in items if isinstance(item, dict)] if isinstance(items, list) else []

    def list_monitor_versions(self, monitor_id: str) -> list[dict]:
        if not isinstance(monitor_id, str) or not _KEENABLE_MONITOR_ID_RE.fullmatch(monitor_id):
            raise ValueError("Invalid Keenable monitor_id")
        data, _ = self._request_json("GET", f"{self._base_url}/v1/monitors/{monitor_id}/versions", stage="research_monitors")
        items = data.get("data", [])
        return [item for item in items if isinstance(item, dict)] if isinstance(items, list) else []

    def get_monitor_diff(self, monitor_id: str) -> dict:
        from frontier.research.airlock import _sanitize_monitor_diff_runs

        runs = self.list_monitor_runs(monitor_id)
        return _sanitize_monitor_diff_runs(monitor_id, runs, extra_secrets=(self._api_key,), audit=self._audit)

    def time_machine_versions(self, url: str) -> list[dict]:
        clean_url = _sanitize_remote_url(url)
        if clean_url is None or OutboundFirewall._private_host((urlsplit(clean_url).hostname or "").lower()):
            raise KeenableError("Target URL blocked by source URL guardrail")
        data, _ = self._post_json(f"{self._base_url}/v1/time-machine/versions", {"url": clean_url})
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
