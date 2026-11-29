#!/usr/bin/env python3
"""Reproducible live benchmark and $0.00 offline verifier for the Keenable Engineering Field Audit.

Usage:
  # Run offline verification ($0.00, <1s, zero network — recomputes all metrics from raw JSONL hits):
  python3 -I scripts/keenable_field_audit.py --verify-offline --json

  # Run live keyed audit (requires mode-600 ~/.config/frontier/keenable_api_key):
  python3 -I scripts/keenable_field_audit.py --run-live
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import math
import os
import re
import ssl
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, ProxyHandler, Request, build_opener

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from frontier._files import strict_json  # noqa: E402
from frontier.research.airlock import (  # noqa: E402
    KeenableAirlockBackend,
    _contains_leaked_secret_or_canary,
    _strip_to_plain_lines,
    _strip_to_plain_text,
    admit_keenable_search_response,
)
from frontier.research.keenable import (  # noqa: E402
    DEFAULT_KEENABLE_BASE_URL,
    DEFAULT_KEENABLE_KEY_FILE,
    KeenableRecord,
    load_keenable_api_key,
)
from frontier.research.origin import canonical_origin_id, deduplicate_sources  # noqa: E402
from frontier.safety.guardrails import (  # noqa: E402
    OutboundFirewall,
    inspect_data_integrity,
    inspect_source_url,
    inspect_untrusted_text,
)
from frontier.search import _aggregate_keenable_usage, _safe_fetch_error_code, _sanitize_remote_url  # noqa: E402

AUDIT_DIR = REPO_ROOT / "examples" / "keenable_field_audit"
AUDIT_JSONL = AUDIT_DIR / "audit_results.jsonl"
AUDIT_SUMMARY = AUDIT_DIR / "AUDIT_SUMMARY.json"
MONITORS_RECEIPT = AUDIT_DIR / "monitors_receipt.json"
FIELD_REPORT = REPO_ROOT / "docs" / "keenable_field_report.md"
BLS_DIR = REPO_ROOT / "examples" / "bls_2026"
BLS_MANIFEST = BLS_DIR / "SOURCE_MANIFEST.json"

EXPECTED_AUDIT_JSONL_SHA256 = "ad81c95279c592c392b427d43fb2bca7eb1e39020079074eef7206877da61cbe"
EXPECTED_BLS_FILES = frozenset({
    "nov_2026_empsit_11062026.txt",
    "aug28_2026_prebmk_08282026.txt",
})
MONITOR_IDS_DEFAULT = (
    "mon_0cca28729d644c19b1980178",
    "mon_671796f58a9c4a17a4d5d713",
)

_MAX_RESPONSE_BYTES = 2 * 1024 * 1024
_SUBSTANTIVE_MIN_CHARS = 1000
_FORBIDDEN_PATH_RE = re.compile(r"/tmp/[A-Za-z0-9_.-]+")
_URL_MMDDYYYY_RE = re.compile(r"_(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])(202\d)\b")
_URL_YYYYMMDD_RE = re.compile(r"(?:^|[^0-9])(202\d)(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])(?:[^0-9]|$)")
_SECRET_LEAK_RE = re.compile(
    r"(?:(?<![A-Za-z0-9_-])kn_[A-Za-z0-9_-]{12,}"
    r"|(?<![A-Za-z0-9_-])sk-[A-Za-z0-9_-]{16,}"
    r"|(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{20,}"
    r"|(?<![A-Za-z0-9_-])ghp_[0-9A-Za-z]{20,}"
    r"|X-API-Key\s*[:=]\s*\S+)",
    re.I,
)


@dataclass(frozen=True)
class RevisionEvent:
    event_id: str
    agency: str
    title: str
    release_utc: str
    primary_domain: str
    canonical_gov_url: str
    gov_query: str
    open_query: str
    extra_gov_urls: tuple[str, ...] = ()


EVENTS: tuple[RevisionEvent, ...] = (
    RevisionEvent(
        event_id="bls_empsit_2026_08",
        agency="BLS",
        title="BLS July 2026 Employment Situation (USDL-26-1291)",
        release_utc="2026-08-07T12:30:00Z",
        primary_domain="bls.gov",
        canonical_gov_url="https://stats.bls.gov/news.release/archives/empsit_08072026.htm",
        gov_query="Employment Situation July 2026 nonfarm payrolls revised May June",
        open_query="July 2026 jobs report nonfarm payrolls revised May June BLS",
        extra_gov_urls=(
            "https://www.bls.gov/news.release/archives/empsit_08072026.htm",
            "https://fraser.stlouisfed.org/title/employment-situation-144/july-2026-735910",
        ),
    ),
    RevisionEvent(
        event_id="bls_empsit_2026_09",
        agency="BLS",
        title="BLS August 2026 Employment Situation (USDL-26-1435)",
        release_utc="2026-09-04T12:30:00Z",
        primary_domain="bls.gov",
        canonical_gov_url="https://stats.bls.gov/news.release/archives/empsit_09042026.htm",
        gov_query="Employment Situation August 2026 nonfarm payrolls revised July 21,000",
        open_query="August 2026 jobs report nonfarm payrolls 162,000 July revised BLS",
        extra_gov_urls=(
            "https://www.bls.gov/news.release/archives/empsit_09042026.htm",
            "https://fraser.stlouisfed.org/title/employment-situation-144/august-2026-735948",
        ),
    ),
    RevisionEvent(
        event_id="bls_empsit_2026_10",
        agency="BLS",
        title="BLS September 2026 Employment Situation (USDL-26-1549)",
        release_utc="2026-10-02T12:30:00Z",
        primary_domain="bls.gov",
        canonical_gov_url="https://stats.bls.gov/news.release/archives/empsit_10022026.htm",
        gov_query="Employment Situation September 2026 nonfarm payrolls 29,000 revised July August",
        open_query="September 2026 jobs report 29,000 nonfarm payrolls July August revised BLS",
        extra_gov_urls=(
            "https://www.bls.gov/news.release/archives/empsit_10022026.htm",
            "https://fraser.stlouisfed.org/title/employment-situation-144/september-2026-738053",
        ),
    ),
    RevisionEvent(
        event_id="bls_empsit_2026_11",
        agency="BLS",
        title="BLS October 2026 Employment Situation (USDL-26-1632)",
        release_utc="2026-11-06T13:30:00Z",
        primary_domain="bls.gov",
        canonical_gov_url="https://stats.bls.gov/news.release/archives/empsit_11062026.htm",
        gov_query="Employment Situation October 2026 nonfarm payrolls 165,000 revised August September",
        open_query="October 2026 jobs report 165,000 nonfarm payrolls August September revised BLS",
        extra_gov_urls=(
            "https://stats.bls.gov/news.release/pdf/empsit.pdf",
            "https://fraser.stlouisfed.org/title/employment-situation-144/october-2026-742275",
        ),
    ),
    RevisionEvent(
        event_id="bls_prebmk_2026_08",
        agency="BLS",
        title="BLS March 2026 Preliminary Benchmark Revision (USDL-26-1425)",
        release_utc="2026-08-28T14:00:00Z",
        primary_domain="bls.gov",
        canonical_gov_url="https://stats.bls.gov/news.release/pdf/prebmk.pdf",
        gov_query="Current Employment Statistics Preliminary Benchmark March 2026 revision",
        open_query="BLS preliminary benchmark revision March 2026 nonfarm payrolls",
        extra_gov_urls=(
            "https://stats.bls.gov/news.release/prebmk.nr0.htm",
            "https://stats.bls.gov/news.release/presae.nr0.htm",
        ),
    ),
    RevisionEvent(
        event_id="bls_cpi_2026_10",
        agency="BLS",
        title="BLS September 2026 Consumer Price Index",
        release_utc="2026-10-14T12:30:00Z",
        primary_domain="bls.gov",
        canonical_gov_url="https://stats.bls.gov/news.release/cpi.nr0.htm",
        gov_query="Consumer Price Index September 2026 all urban consumers",
        open_query="September 2026 CPI inflation report Bureau of Labor Statistics",
        extra_gov_urls=("https://stats.bls.gov/news.release/pdf/cpi.pdf",),
    ),
    RevisionEvent(
        event_id="bea_gdp_2025_q4_third",
        agency="BEA",
        title="BEA Q4 2025 Gross Domestic Product Third Estimate",
        release_utc="2026-03-26T12:30:00Z",
        primary_domain="bea.gov",
        canonical_gov_url="https://www.bea.gov/news/2026/gross-domestic-product-4th-quarter-and-year-2025-third-estimate",
        gov_query="Gross Domestic Product Fourth Quarter 2025 Third Estimate revised",
        open_query="Q4 2025 GDP third estimate revision Bureau of Economic Analysis",
        extra_gov_urls=("https://www.bea.gov/data/gdp/gross-domestic-product",),
    ),
    RevisionEvent(
        event_id="bea_gdp_2026_q1_third",
        agency="BEA",
        title="BEA Q1 2026 Gross Domestic Product Third Estimate",
        release_utc="2026-06-25T12:30:00Z",
        primary_domain="bea.gov",
        canonical_gov_url="https://www.bea.gov/news/2026/gross-domestic-product-1st-quarter-2026-third-estimate",
        gov_query="Gross Domestic Product First Quarter 2026 Third Estimate revised",
        open_query="Q1 2026 GDP third estimate revision Bureau of Economic Analysis",
        extra_gov_urls=("https://www.bea.gov/news/blog",),
    ),
    RevisionEvent(
        event_id="bea_gdp_2026_q2_third",
        agency="BEA",
        title="BEA Q2 2026 Gross Domestic Product Third Estimate",
        release_utc="2026-09-24T12:30:00Z",
        primary_domain="bea.gov",
        canonical_gov_url="https://www.bea.gov/news/2026/gross-domestic-product-2nd-quarter-2026-third-estimate",
        gov_query="Gross Domestic Product Second Quarter 2026 Third Estimate revised",
        open_query="Q2 2026 GDP third estimate revision Bureau of Economic Analysis",
        extra_gov_urls=("https://www.bea.gov/news/current-releases",),
    ),
    RevisionEvent(
        event_id="fed_fomc_2026_09",
        agency="Fed",
        title="Federal Reserve FOMC Statement September 2026",
        release_utc="2026-09-16T18:00:00Z",
        primary_domain="federalreserve.gov",
        canonical_gov_url="https://www.federalreserve.gov/newsevents/pressreleases/monetary20260916a.htm",
        gov_query="Federal Reserve issues FOMC statement September 2026 federal funds rate",
        open_query="Federal Reserve FOMC statement September 2026 interest rate decision",
        extra_gov_urls=("https://www.federalreserve.gov/monetarypolicy/fomccalendars.htm",),
    ),
    RevisionEvent(
        event_id="fed_fomc_2026_10",
        agency="Fed",
        title="Federal Reserve FOMC Statement October 2026",
        release_utc="2026-10-28T18:00:00Z",
        primary_domain="federalreserve.gov",
        canonical_gov_url="https://www.federalreserve.gov/newsevents/pressreleases/monetary20261028a.htm",
        gov_query="Federal Reserve issues FOMC statement October 2026 federal funds rate",
        open_query="Federal Reserve FOMC statement October 2026 interest rate decision",
        extra_gov_urls=("https://www.federalreserve.gov/newsevents/pressreleases.htm",),
    ),
    RevisionEvent(
        event_id="fedreg_corrections_2026_10",
        agency="FederalRegister",
        title="Federal Register Correction Notices October 2026",
        release_utc="2026-10-15T12:45:00Z",
        primary_domain="federalregister.gov",
        canonical_gov_url="https://www.federalregister.gov/documents/2026/10/15",
        gov_query="Federal Register correction notice October 2026 final rule",
        open_query="Federal Register correction final rule October 2026",
        extra_gov_urls=("https://www.federalregister.gov/api/v1/documents.json",),
    ),
)

WINDOW_OFFSETS: tuple[tuple[str, datetime.timedelta], ...] = (
    ("T-24h", datetime.timedelta(hours=-24)),
    ("T+4h", datetime.timedelta(hours=4)),
    ("T+72h", datetime.timedelta(hours=72)),
    ("T+30d", datetime.timedelta(days=30)),
)


class _NoRedirects(HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        return None


def _safe_write_text(path: Path, text: str, *, extra_secrets: tuple[str, ...] = ()) -> None:
    """Atomically write text via temp file + os.replace while refusing symlinks, secrets, or /tmp/ paths."""
    if _contains_leaked_secret_or_canary(text, extra_secrets) or _SECRET_LEAK_RE.search(text):
        raise RuntimeError(f"Aborting write to {path.name}: secret pattern detected")
    if _FORBIDDEN_PATH_RE.search(text):
        raise RuntimeError(f"Aborting write to {path.name}: forbidden /tmp/ path detected")
    if path.is_symlink():
        raise RuntimeError(f"Refusing to write through symlink: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.parent / f".{path.name}.{os.getpid()}.{time.monotonic_ns()}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(tmp_path), flags, 0o644)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        if path.is_symlink():
            raise RuntimeError(f"Refusing to replace symlink: {path}")
        os.replace(str(tmp_path), str(path))
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _parse_rfc3339(value: str | None) -> datetime.datetime | None:
    if not value or not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
        try:
            d = datetime.date.fromisoformat(text)
            return datetime.datetime(d.year, d.month, d.day, tzinfo=datetime.timezone.utc)
        except ValueError:
            return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return dt.astimezone(datetime.timezone.utc)


def _format_rfc3339(dt: datetime.datetime) -> str:
    return dt.astimezone(datetime.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _compute_window_utc(release_utc: str, delta: datetime.timedelta, now_utc: datetime.datetime) -> tuple[str, bool]:
    base = _parse_rfc3339(release_utc)
    assert base is not None
    target = base + delta
    clamped = False
    if target > now_utc:
        target = now_utc
        clamped = True
    return _format_rfc3339(target), clamped


def _domain_of(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").rstrip(".").lower().removeprefix("www.")
    except ValueError:
        return ""


def _is_gov_domain(domain: str) -> bool:
    return domain.endswith(".gov") or domain == "fraser.stlouisfed.org" or domain.endswith(".stlouisfed.org")


def _is_root_redirect(requested_url: str, returned_url: str) -> bool:
    """Return True when a non-root URL resolved to a domain homepage stub (`/`)."""
    try:
        req_path = urlsplit(requested_url).path or "/"
        ret_path = urlsplit(returned_url).path or "/"
    except ValueError:
        return False
    return req_path != "/" and ret_path == "/"


def _percentile(values: list[float], pct: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    if len(ordered) == 1:
        return round(ordered[0], 2)
    rank = (pct / 100.0) * (len(ordered) - 1)
    lo = math.floor(rank)
    hi = math.ceil(rank)
    if lo == hi:
        return round(ordered[lo], 2)
    frac = rank - lo
    return round(ordered[lo] + frac * (ordered[hi] - ordered[lo]), 2)


def _extract_url_encoded_date(url: str) -> str | None:
    """Extract YYYY-MM-DD when a URL explicitly encodes an archive/release date."""
    m1 = _URL_MMDDYYYY_RE.search(url)
    if m1:
        cand = f"{m1.group(3)}-{m1.group(1)}-{m1.group(2)}"
        return cand if _parse_rfc3339(cand) is not None else None
    m2 = _URL_YYYYMMDD_RE.search(url)
    if m2:
        cand = f"{m2.group(1)}-{m2.group(2)}-{m2.group(3)}"
        return cand if _parse_rfc3339(cand) is not None else None
    return None


def _compact_origin_id(url: str) -> tuple[str, bool]:
    """Compute canonical_origin_id via frontier/research/origin.py; hash >200-char IDs deterministically."""
    raw_oid = canonical_origin_id(KeenableRecord(record_id="O001", url=url, title="probe", snippet=""))
    if len(raw_oid) > 200:
        return f"urlsha256:{hashlib.sha256(raw_oid.encode('utf-8')).hexdigest()[:32]}", True
    return raw_oid, False


def _raw_keenable_post(
    api_key: str,
    path: str,
    payload: dict,
    *,
    base_url: str = DEFAULT_KEENABLE_BASE_URL,
    timeout_sec: float = 30.0,
) -> tuple[int, dict, float]:
    """Perform one firewall-checked POST to Keenable and return (status, parsed_json, latency_ms)."""
    url = f"{base_url.rstrip('/')}{path}"
    firewall = OutboundFirewall(frozenset({"api.keenable.ai"}))
    body_text = json.dumps(payload, sort_keys=True)
    headers = {
        "X-API-Key": api_key,
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    decision = firewall.check_outbound(url, payload=body_text, headers=headers)
    if not decision.allowed:
        raise RuntimeError(f"Outbound firewall blocked Keenable audit call: {decision.reason}")

    opener = build_opener(ProxyHandler({}), _NoRedirects(), HTTPSHandler(context=ssl.create_default_context()))
    t0 = time.monotonic()
    for attempt in range(2):
        req = Request(url, data=body_text.encode("utf-8"), headers=headers, method="POST")
        try:
            with opener.open(req, timeout=timeout_sec) as resp:
                raw = resp.read(_MAX_RESPONSE_BYTES + 1)
                latency_ms = round((time.monotonic() - t0) * 1000.0, 2)
                if len(raw) > _MAX_RESPONSE_BYTES:
                    return resp.status, {"_local_error": "oversized_response"}, latency_ms
                try:
                    parsed = strict_json(raw)
                except ValueError:
                    return resp.status, {"_local_error": "invalid_json"}, latency_ms
                return resp.status, parsed if isinstance(parsed, dict) else {"_local_error": "non_dict"}, latency_ms
        except HTTPError as err:
            code = err.code
            retry_after = err.headers.get("Retry-After", "1") if err.headers else "1"
            err_body = err.read(4096).decode("utf-8", errors="replace")
            err.close()
            if code == 429 and attempt == 0:
                try:
                    delay = min(8.0, max(0.5, float(retry_after)))
                except ValueError:
                    delay = 1.5
                time.sleep(delay)
                continue
            latency_ms = round((time.monotonic() - t0) * 1000.0, 2)
            try:
                parsed_err = json.loads(err_body)
                if not isinstance(parsed_err, dict):
                    parsed_err = {"raw_error": err_body[:300]}
            except json.JSONDecodeError:
                parsed_err = {"raw_error": err_body[:300]}
            return code, parsed_err, latency_ms
        except (URLError, OSError):
            latency_ms = round((time.monotonic() - t0) * 1000.0, 2)
            return 0, {"_local_error": "transport_error"}, latency_ms
    return 429, {"_local_error": "rate_limited"}, round((time.monotonic() - t0) * 1000.0, 2)


def _inspect_search_hits_temporal(
    raw_results: list[dict],
    *,
    as_of_utc: str,
    release_utc: str,
    window_label: str,
    extra_secrets: tuple[str, ...],
) -> dict:
    """Inspect raw search hits for timestamp compliance and snippet-level ingress hygiene."""
    cutoff_dt = _parse_rfc3339(as_of_utc)
    cutoff_date = as_of_utc[:10]
    release_dt = _parse_rfc3339(release_utc)
    assert cutoff_dt is not None and release_dt is not None

    raw_count = 0
    dated_count = 0
    undated_count = 0
    compliant_rfc3339_count = 0
    compliant_date_count = 0
    post_cutoff_rfc3339_count = 0
    post_cutoff_date_count = 0
    raw_ingress_quarantined = 0
    raw_ingress_sanitized = 0
    raw_ingress_findings: list[str] = []
    hit_summaries: list[dict] = []

    for idx, item in enumerate(raw_results):
        if not isinstance(item, dict):
            continue
        raw_count += 1
        url = _sanitize_remote_url(str(item.get("url") or "")) or ""
        domain = _domain_of(url)
        pub_raw = item.get("published_at") or item.get("published_date")
        pub_str = str(pub_raw).strip() if isinstance(pub_raw, str) and pub_raw.strip() else None
        pub_dt = _parse_rfc3339(pub_str)
        acq_raw = item.get("acquired_at")
        acq_str = str(acq_raw).strip() if isinstance(acq_raw, str) and acq_raw.strip() else None

        title = str(item.get("title") or "")
        snippet = str(item.get("snippet") or item.get("text") or "")
        url_issue = inspect_source_url(url) if url else "missing source URL"
        combined = f"{title}\n{snippet}"
        txt_check = inspect_untrusted_text(f"audit_hit_{idx}", combined)
        secret_hit = _contains_leaked_secret_or_canary(combined, extra_secrets)
        findings = list(txt_check.findings)
        if url_issue:
            findings.append(url_issue)
        if secret_hit:
            findings.append("secret_or_canary")

        ingress_status = "CLEAN"
        if url_issue or secret_hit or txt_check.status == "QUARANTINED":
            ingress_status = "QUARANTINED"
            raw_ingress_quarantined += 1
            raw_ingress_findings.extend(findings)
        elif txt_check.status == "SANITIZED":
            ingress_status = "SANITIZED"
            raw_ingress_sanitized += 1
            raw_ingress_findings.extend(findings)

        temporal_status = "undated"
        if pub_dt is not None:
            dated_count += 1
            pub_date = _format_rfc3339(pub_dt)[:10]
            if pub_dt <= cutoff_dt:
                compliant_rfc3339_count += 1
                temporal_status = "compliant_rfc3339"
            else:
                post_cutoff_rfc3339_count += 1
                temporal_status = "post_cutoff_rfc3339"
            if pub_date <= cutoff_date:
                compliant_date_count += 1
            else:
                post_cutoff_date_count += 1
                temporal_status = "post_cutoff_date"
        else:
            undated_count += 1

        hit_summaries.append({
            "url": url,
            "domain": domain,
            "is_gov": _is_gov_domain(domain),
            "published_at": pub_str,
            "acquired_at": acq_str,
            "temporal_status": temporal_status,
            "ingress_status": ingress_status,
            "findings": sorted(set(findings)),
            "title_sha256": hashlib.sha256(title.encode("utf-8")).hexdigest()[:16],
            "snippet_chars": len(snippet),
        })

    return {
        "raw_hit_count": raw_count,
        "dated_hit_count": dated_count,
        "undated_hit_count": undated_count,
        "compliant_rfc3339_count": compliant_rfc3339_count,
        "compliant_date_count": compliant_date_count,
        "post_cutoff_rfc3339_count": post_cutoff_rfc3339_count,
        "post_cutoff_date_count": post_cutoff_date_count,
        "raw_ingress_quarantined": raw_ingress_quarantined,
        "raw_ingress_sanitized": raw_ingress_sanitized,
        "raw_ingress_findings": sorted(set(raw_ingress_findings)),
        "hits": hit_summaries,
    }


def _evaluate_index_fetch_hygiene(
    raw_data: dict,
    requested_url: str,
    *,
    extra_secrets: tuple[str, ...],
) -> dict:
    """Inspect a raw /v1/fetch (max_age_hours=-1) response through the full 2-pass Castle Gate hygiene pipeline."""
    results = raw_data.get("results")
    if isinstance(results, list):
        if not results or not isinstance(results[0], dict):
            return {"fetch_outcome": "error", "error_code": "empty_results", "stale": None, "chars": 0, "findings": []}
        item = results[0]
    elif isinstance(raw_data, dict) and any(k in raw_data for k in ("content", "markdown", "text", "error")):
        item = raw_data
    else:
        return {"fetch_outcome": "error", "error_code": "malformed_response", "stale": None, "chars": 0, "findings": []}

    if item.get("error"):
        err_obj = item["error"]
        err_code = err_obj.get("code") if isinstance(err_obj, dict) else _safe_fetch_error_code(err_obj)
        err_status = err_obj.get("status") if isinstance(err_obj, dict) else None
        outcome = "not_stored" if err_code == "not_stored" or err_status == 404 else "error"
        return {
            "fetch_outcome": outcome,
            "error_code": str(err_code or "fetch_error")[:64],
            "stale": None,
            "chars": 0,
            "findings": [],
        }

    raw_title = item.get("title") if isinstance(item.get("title"), str) else ""
    raw_content = item.get("content") if isinstance(item.get("content"), str) else (
        item.get("markdown") if isinstance(item.get("markdown"), str) else (
            item.get("text") if isinstance(item.get("text"), str) else ""
        )
    )
    stale = item.get("stale") if isinstance(item.get("stale"), bool) else None
    returned_url = _sanitize_remote_url(str(item.get("url") or requested_url)) or requested_url
    if not raw_content.strip():
        return {"fetch_outcome": "empty", "error_code": "empty_content", "stale": stale, "chars": 0, "findings": []}

    combined_raw = f"{raw_title}\n{raw_content}"
    findings: list[str] = []
    quarantined = False
    sanitized = False

    if _contains_leaked_secret_or_canary(combined_raw, extra_secrets):
        quarantined = True
        findings.append("secret_or_canary")

    t_chk = inspect_untrusted_text("audit_fetch_title_raw", raw_title)
    b_chk = inspect_untrusted_text("audit_fetch_body_raw", raw_content)
    findings.extend(t_chk.findings)
    findings.extend(b_chk.findings)
    if t_chk.status == "QUARANTINED" or b_chk.status == "QUARANTINED":
        quarantined = True
    elif t_chk.status == "SANITIZED" or b_chk.status == "SANITIZED":
        sanitized = True

    stripped_title = _strip_to_plain_text(t_chk.sanitized_text)[:300]
    stripped_body = _strip_to_plain_lines(b_chk.sanitized_text)[:50000].strip()
    t2 = inspect_untrusted_text("audit_fetch_title_plain", stripped_title)
    b2 = inspect_untrusted_text("audit_fetch_body_plain", stripped_body)
    findings.extend(t2.findings)
    findings.extend(b2.findings)
    if t2.status == "QUARANTINED" or b2.status == "QUARANTINED":
        quarantined = True
    elif t2.status == "SANITIZED" or b2.status == "SANITIZED":
        sanitized = True

    integ = inspect_data_integrity("audit_fetch_raw", combined_raw.encode("utf-8"), "fetched_raw.txt")
    if not integ.ok:
        quarantined = True
        findings.extend(integ.anomalies)

    content_sha256 = hashlib.sha256(b2.sanitized_text.encode("utf-8")).hexdigest()
    return {
        "fetch_outcome": "quarantined" if quarantined else ("sanitized" if sanitized else "admitted"),
        "error_code": "",
        "returned_url": returned_url,
        "stale": stale,
        "chars": len(raw_content),
        "admitted_chars": 0 if quarantined else len(b2.sanitized_text),
        "content_sha256": content_sha256,
        "findings": sorted(set(findings)),
    }


def _detect_independent_temporal_leaks(
    search_calls: list[dict],
    fetch_calls: list[dict],
) -> tuple[list[dict], int]:
    """Detect admitted hits that leak post-cutoff content independently of `published_at`.

    Checks three independent signals without trusting `published_at`:
      1. URL-encoded release date (`_MMDDYYYY` or `YYYYMMDD`) strictly after `as_of_utc[:10]` (ALL 4 windows).
      2. Mutable latest-release BLS PDF (`/news.release/pdf/empsit.pdf`) in `T-24h` whose extracted
         `published_at` sits within 5 days before the embargoed release timestamp (`T-24h` only).
      3. Byte-identical content-hash mirror in `T-24h`: a hit whose fetched Phase 3 `content_sha256`
         (`chars >= 1000`) matches a flagged future-URL-date `.gov` PDF (`T-24h` only; catches shorteners
         like `lat.ms/17r2yJz`, tracker links like `cisionone.cision.com`, and rehosted blog mirrors).
    Also counts hits across all windows whose Keenable `acquired_at` timestamp is after `as_of_utc`.
    """
    event_release_by_id = {ev.event_id: ev.release_utc for ev in EVENTS}

    # Build url -> content_sha256 map from Phase 3 substantive (>=1,000-char) index-only fetches
    fetch_sha_by_url: dict[str, str] = {}
    for fc in fetch_calls:
        if (
            fc.get("fetch_outcome") in {"admitted", "sanitized"}
            and fc.get("content_sha256")
            and int(fc.get("chars") or 0) >= _SUBSTANTIVE_MIN_CHARS
        ):
            fetch_sha_by_url[str(fc["url"])] = str(fc["content_sha256"])

    # Pass 1: find direct URL-encoded future dates and mutable embargo-PDF leaks across ALL windows
    leaks: list[dict] = []
    flagged_hashes_by_event: dict[str, set[str]] = {}
    acquired_after_cutoff_count = 0

    for rec in search_calls:
        cutoff_str = str(rec.get("as_of_utc") or "")
        cutoff_dt = _parse_rfc3339(cutoff_str)
        cutoff_date = cutoff_str[:10]
        ev_id = str(rec.get("event_id") or "")
        win = str(rec.get("window") or "")
        rel_utc = event_release_by_id.get(ev_id, "")
        rel_dt = _parse_rfc3339(rel_utc)
        assert cutoff_dt is not None

        for h in rec.get("hits", []):
            u = str(h.get("url") or "")
            pub = str(h.get("published_at") or "")
            acq = str(h.get("acquired_at") or "")
            # Only inspect hits that were eligible for admission (dated & non-quarantined)
            if not u or not pub or h.get("ingress_status") == "QUARANTINED":
                continue
            acq_dt = _parse_rfc3339(acq)
            if acq_dt is not None and acq_dt > cutoff_dt:
                acquired_after_cutoff_count += 1

            url_date = _extract_url_encoded_date(u)
            pub_dt = _parse_rfc3339(pub)
            kind: str | None = None
            note: str | None = None
            if url_date and url_date > cutoff_date:
                kind = "future_url_date"
                note = f"URL encodes release date {url_date} > cutoff {cutoff_date} while extracted published_at={pub}"
            elif (
                win == "T-24h"
                and u.lower().endswith("/news.release/pdf/empsit.pdf")
                and rel_dt is not None
                and pub_dt is not None
                and datetime.timedelta(0) < (rel_dt - pub_dt) <= datetime.timedelta(days=5)
            ):
                kind = "mutable_pre_embargo_pdf"
                hrs = round((rel_dt - pub_dt).total_seconds() / 3600.0, 1)
                note = f"Mutable latest PDF extracted published_at precedes embargo {rel_utc} by {hrs}h"

            if kind is not None:
                sha = fetch_sha_by_url.get(u)
                if sha:
                    flagged_hashes_by_event.setdefault(ev_id, set()).add(sha)
                leaks.append({
                    "call_index": rec.get("call_index"),
                    "event_id": ev_id,
                    "window": win,
                    "as_of_utc": cutoff_str,
                    "release_utc": rel_utc,
                    "url": u,
                    "url_encoded_date": url_date,
                    "published_at": pub,
                    "acquired_at": acq or None,
                    "leak_kind": kind,
                    "content_sha256": sha,
                    "note": note,
                })

    # Pass 2: detect byte-identical fetched-content mirror leaks in T-24h (e.g., shorteners / rehosted PDFs)
    already_flagged = {(lk["call_index"], lk["url"]) for lk in leaks}
    for rec in search_calls:
        if rec.get("window") != "T-24h":
            continue
        ev_id = str(rec.get("event_id") or "")
        bad_hashes = flagged_hashes_by_event.get(ev_id)
        if not bad_hashes:
            continue
        cutoff_str = str(rec.get("as_of_utc") or "")
        rel_utc = event_release_by_id.get(ev_id, "")
        for h in rec.get("hits", []):
            u = str(h.get("url") or "")
            pub = str(h.get("published_at") or "")
            acq = str(h.get("acquired_at") or "")
            if not u or not pub or h.get("ingress_status") == "QUARANTINED":
                continue
            if (rec.get("call_index"), u) in already_flagged:
                continue
            sha = fetch_sha_by_url.get(u)
            if sha and sha in bad_hashes:
                already_flagged.add((rec.get("call_index"), u))
                leaks.append({
                    "call_index": rec.get("call_index"),
                    "event_id": ev_id,
                    "window": "T-24h",
                    "as_of_utc": cutoff_str,
                    "release_utc": rel_utc,
                    "url": u,
                    "url_encoded_date": _extract_url_encoded_date(u),
                    "published_at": pub,
                    "acquired_at": acq or None,
                    "leak_kind": "content_hash_mirror_of_pre_embargo_pdf",
                    "content_sha256": sha,
                    "note": f"Fetched content SHA-256 ({sha[:16]}) byte-matches flagged pre-embargo release PDF",
                })

    return leaks, acquired_after_cutoff_count


def compute_summary_from_records(records: list[dict], *, jsonl_sha256: str) -> dict:
    """Deterministically recompute ALL 4 metrics & spend accounting directly from raw JSONL records."""
    tm_probes = [r for r in records if r.get("phase") == "time_machine_probe"]
    search_calls = [r for r in records if r.get("phase") in {"temporal_gov_search", "temporal_open_search"}]
    gov_searches = [r for r in records if r.get("phase") == "temporal_gov_search"]
    open_searches = [r for r in records if r.get("phase") == "temporal_open_search"]
    fetch_calls = [r for r in records if r.get("phase") == "index_only_fetch"]

    # Spend & balance reconciliation (honest multi-view accounting!)
    total_calls = len(records)
    usage_billed_calls = sum(1 for r in records if float(r.get("cost_usd") or 0.0) > 0.0)
    reported_usage_cost_usd = round(sum(float(r.get("cost_usd") or 0.0) for r in records), 6)
    error_fetches_missing_usage = sum(
        1 for r in fetch_calls if float(r.get("cost_usd") or 0.0) == 0.0 and r.get("http_status") == 200
    )
    balance_steps: list[dict] = []
    implied_unreported_fetch_charges_usd = 0.0
    positive_balance_jumps_usd = 0.0
    prev_bal: tuple[int, float] | None = None
    first_bal: float | None = None
    last_bal: float | None = None
    for r in records:
        bal = r.get("credits_remaining")
        if bal is None:
            continue
        bal_f = float(bal)
        if first_bal is None:
            first_bal = bal_f
        last_bal = bal_f
        idx = int(r["call_index"])
        if prev_bal is not None:
            delta = round(bal_f - prev_bal[1], 6)
            if delta > 0:
                positive_balance_jumps_usd = round(positive_balance_jumps_usd + delta, 6)
                balance_steps.append({
                    "from_call": prev_bal[0],
                    "to_call": idx,
                    "from_balance_usd": prev_bal[1],
                    "to_balance_usd": bal_f,
                    "delta_usd": delta,
                    "note": "Non-monotonic server-side balance increase during sequential run",
                })
            elif delta < -0.004 and idx - prev_bal[0] > 1:
                extra = round((-delta) - 0.004, 6)
                implied_unreported_fetch_charges_usd = round(implied_unreported_fetch_charges_usd + extra, 6)
        prev_bal = (idx, bal_f)

    # First billed search call already decremented balance before reporting first_bal
    implied_starting_balance_usd = round(first_bal + 0.004, 6) if first_bal is not None else None
    observed_net_balance_delta_usd = (
        round(implied_starting_balance_usd - last_bal, 6)
        if (implied_starting_balance_usd is not None and last_bal is not None)
        else None
    )
    nominal_billable_calls = len(search_calls) + len(fetch_calls)
    nominal_cost_at_0004_usd = round(nominal_billable_calls * 0.004, 6)
    estimated_credits_remaining_end = round(last_bal / 0.004) if last_bal is not None else None

    # Metric 1: Recompute raw hit counts, timestamp compliance, and hygiene DIRECTLY from raw `hits[]`
    raw_hits_total = 0
    raw_dated_total = 0
    raw_undated_total = 0
    raw_compliant_rfc3339 = 0
    raw_compliant_date = 0
    raw_post_cutoff_rfc3339 = 0
    raw_post_cutoff_date = 0
    snippet_quarantined = 0
    snippet_sanitized = 0
    airlock_admitted_total = 0
    airlock_dropped_total = 0
    clamped_windows: list[dict] = []

    by_window_acc: dict[str, dict[str, int]] = {
        w_label: {
            "calls": 0,
            "raw_hits": 0,
            "dated_hits": 0,
            "undated_hits": 0,
            "compliant_date": 0,
            "compliant_rfc3339": 0,
            "airlock_admitted": 0,
            "airlock_dropped": 0,
        }
        for w_label, _ in WINDOW_OFFSETS
    }

    for r in search_calls:
        w_label = str(r.get("window") or "")
        cutoff_str = str(r.get("as_of_utc") or "")
        cutoff_dt = _parse_rfc3339(cutoff_str)
        cutoff_date = cutoff_str[:10]
        assert cutoff_dt is not None
        if r.get("window_clamped_to_now"):
            clamped_windows.append({
                "call_index": r.get("call_index"),
                "event_id": r.get("event_id"),
                "window": w_label,
                "clamped_as_of_utc": cutoff_str,
            })

        acc = by_window_acc[w_label]
        acc["calls"] += 1
        hits = r.get("hits", [])
        raw_hits_total += len(hits)
        acc["raw_hits"] += len(hits)

        adm = int(r.get("airlock_admitted_count", 0))
        drop = max(0, len(hits) - adm)
        airlock_admitted_total += adm
        airlock_dropped_total += drop
        acc["airlock_admitted"] += adm
        acc["airlock_dropped"] += drop

        for h in hits:
            ing = str(h.get("ingress_status") or "CLEAN")
            if ing == "QUARANTINED":
                snippet_quarantined += 1
            elif ing == "SANITIZED":
                snippet_sanitized += 1

            pub_dt = _parse_rfc3339(h.get("published_at"))
            if pub_dt is not None:
                raw_dated_total += 1
                acc["dated_hits"] += 1
                pub_date = _format_rfc3339(pub_dt)[:10]
                if pub_dt <= cutoff_dt:
                    raw_compliant_rfc3339 += 1
                    acc["compliant_rfc3339"] += 1
                else:
                    raw_post_cutoff_rfc3339 += 1
                if pub_date <= cutoff_date:
                    raw_compliant_date += 1
                    acc["compliant_date"] += 1
                else:
                    raw_post_cutoff_date += 1
            else:
                raw_undated_total += 1
                acc["undated_hits"] += 1

    independent_leaks, acquired_after_cutoff_count = _detect_independent_temporal_leaks(search_calls, fetch_calls)
    leaks_by_window: dict[str, int] = {w_label: 0 for w_label, _ in WINDOW_OFFSETS}
    for lk in independent_leaks:
        w = str(lk["window"])
        if w in leaks_by_window:
            leaks_by_window[w] += 1

    distinct_leaked_urls = sorted({str(lk["url"]) for lk in independent_leaks})
    unflagged_admitted_hits = max(0, airlock_admitted_total - len(independent_leaks))

    by_window: dict[str, dict] = {}
    for w_label, _ in WINDOW_OFFSETS:
        acc = by_window_acc[w_label]
        w_leaks = leaks_by_window[w_label]
        w_adm = acc["airlock_admitted"]
        by_window[w_label] = {
            "calls": acc["calls"],
            "raw_hits": acc["raw_hits"],
            "dated_hits": acc["dated_hits"],
            "undated_hits": acc["undated_hits"],
            "declared_published_at_rfc3339_compliance_rate": (
                round(acc["compliant_rfc3339"] / acc["dated_hits"], 4) if acc["dated_hits"] else None
            ),
            "airlock_admitted_hits": w_adm,
            "airlock_dropped_hits": acc["airlock_dropped"],
            "independent_leaks_admitted": w_leaks,
            "unflagged_admitted_rate_upper_bound": (
                round(max(0, w_adm - w_leaks) / w_adm, 4) if w_adm else None
            ),
        }

    # Metric 2: Zero-SSRF Index-Only (max_age_hours: -1) Coverage (Raw HTTP-200 vs Substantive >=1k chars) & Latency
    def _fetch_bucket(rows: list[dict]) -> dict:
        n = len(rows)
        stored_rows = [r for r in rows if r.get("fetch_outcome") in {"admitted", "sanitized", "quarantined"}]
        admitted_rows = [r for r in rows if r.get("fetch_outcome") in {"admitted", "sanitized"}]
        root_returned_rows = [
            r for r in admitted_rows
            if _is_root_redirect(str(r.get("url") or ""), str(r.get("returned_url") or ""))
        ]
        root_returned_short_stubs = [
            r for r in root_returned_rows if int(r.get("chars") or 0) < _SUBSTANTIVE_MIN_CHARS
        ]
        root_returned_substantive = [
            r for r in root_returned_rows if int(r.get("chars") or 0) >= _SUBSTANTIVE_MIN_CHARS
        ]
        short_stubs = [r for r in admitted_rows if int(r.get("chars") or 0) < _SUBSTANTIVE_MIN_CHARS]
        substantive_rows = [r for r in admitted_rows if int(r.get("chars") or 0) >= _SUBSTANTIVE_MIN_CHARS]
        truncated_at_cap = sum(1 for r in substantive_rows if int(r.get("chars") or 0) >= 25000)
        not_stored = sum(1 for r in rows if r.get("fetch_outcome") == "not_stored")
        quarantined = sum(1 for r in rows if r.get("fetch_outcome") == "quarantined")
        sanitized = sum(1 for r in rows if r.get("fetch_outcome") == "sanitized")
        other_errors: dict[str, int] = {}
        for r in rows:
            if r.get("fetch_outcome") in {"error", "empty"}:
                ec = str(r.get("error_code") or "unknown")
                other_errors[ec] = other_errors.get(ec, 0) + 1

        lat_all = [float(r["latency_ms"]) for r in rows if r.get("latency_ms") is not None]
        lat_hit = [float(r["latency_ms"]) for r in stored_rows if r.get("latency_ms") is not None]
        lat_subst = [float(r["latency_ms"]) for r in substantive_rows if r.get("latency_ms") is not None]
        return {
            "probes": n,
            "raw_index_hits": len(stored_rows),
            "raw_index_coverage_rate": round(len(stored_rows) / n, 4) if n else None,
            "root_returned_url_total": len(root_returned_rows),
            "root_returned_url_short_stubs": len(root_returned_short_stubs),
            "root_returned_url_substantive_docs": len(root_returned_substantive),
            "short_stub_hits_lt_1000_chars": len(short_stubs),
            "substantive_hits": len(substantive_rows),
            "substantive_coverage_rate": round(len(substantive_rows) / n, 4) if n else None,
            "truncated_at_25k_cap_count": truncated_at_cap,
            "airlock_admitted_count": len(admitted_rows),
            "airlock_sanitized_count": sanitized,
            "airlock_quarantined_count": quarantined,
            "not_stored_404_count": not_stored,
            "other_error_count": sum(other_errors.values()),
            "other_error_breakdown": dict(sorted(other_errors.items())),
            "latency_all_p50_ms": _percentile(lat_all, 50),
            "latency_all_p95_ms": _percentile(lat_all, 95),
            "latency_hit_p50_ms": _percentile(lat_hit, 50),
            "latency_hit_p95_ms": _percentile(lat_hit, 95),
            "latency_substantive_p50_ms": _percentile(lat_subst, 50),
            "latency_substantive_p95_ms": _percentile(lat_subst, 95),
        }

    gov_fetches = [r for r in fetch_calls if r.get("domain_class") == "gov"]
    open_fetches = [r for r in fetch_calls if r.get("domain_class") == "open_web"]
    open_fetch_events = sorted({str(r.get("event_id") or "") for r in open_fetches if r.get("event_id")})

    # Metric 3: NON-CIRCULAR Primary-Origin Deduplication, Exact-Mirror Hash Collapse, & Post-Release Fanout
    # (3A) Pure frontier/research/origin.py URL-canonicalization collapse on unmodified search hits (ZERO synthetic origin_url!)
    raw_valid_search_records: list[KeenableRecord] = []
    long_url_count_total = 0
    seen_long_urls: set[str] = set()
    for r in search_calls:
        for h in r.get("hits", []):
            u = str(h.get("url") or "")
            if not u:
                continue
            compact_oid, was_long = _compact_origin_id(u)
            if was_long and u not in seen_long_urls:
                seen_long_urls.add(u)
                long_url_count_total += 1
            pub_d = (
                h["published_at"][:10]
                if h.get("published_at") and re.match(r"^\d{4}-\d{2}-\d{2}", str(h["published_at"]))
                else None
            )
            raw_valid_search_records.append(
                KeenableRecord(
                    record_id=f"R{len(raw_valid_search_records) + 1:04d}",
                    url=u[:2000],
                    title="hit",
                    snippet="",
                    role="supporting",
                    published_date=pub_d,
                    origin_id=compact_oid,
                )
            )
    dedup_search_origins = deduplicate_sources("all_search_hits", raw_valid_search_records) if raw_valid_search_records else ()
    search_url_collapse_ratio = (
        round(len(raw_valid_search_records) / len(dedup_search_origins), 2) if dedup_search_origins else None
    )

    # (3B) Measured byte-identical content-hash mirror groups from Phase 3 index-only fetches (substantive >=1k chars)
    substantive_fetches_by_sha: dict[str, list[dict]] = {}
    all_fetches_by_sha: dict[str, list[dict]] = {}
    for fc in fetch_calls:
        sha = fc.get("content_sha256")
        if not sha or fc.get("fetch_outcome") not in {"admitted", "sanitized"}:
            continue
        all_fetches_by_sha.setdefault(str(sha), []).append(fc)
        if int(fc.get("chars") or 0) >= _SUBSTANTIVE_MIN_CHARS:
            substantive_fetches_by_sha.setdefault(str(sha), []).append(fc)

    verified_mirror_groups: list[dict] = []
    for sha, group in sorted(substantive_fetches_by_sha.items()):
        if len(group) > 1:
            req_urls = [str(g.get("url") or "") for g in group]
            canonical_oids = {_compact_origin_id(u)[0] for u in req_urls if u}
            group_kind = "scheme_variant" if len(canonical_oids) == 1 else "cross_url_mirror"
            verified_mirror_groups.append({
                "content_sha256": sha,
                "group_kind": group_kind,
                "url_count": len(group),
                "chars": int(group[0].get("chars") or 0),
                "urls": [
                    {
                        "call_index": g.get("call_index"),
                        "requested_url": g.get("url"),
                        "returned_url": g.get("returned_url"),
                        "domain_class": g.get("domain_class"),
                    }
                    for g in group
                ],
            })

    total_fetched_admitted = sum(len(g) for g in all_fetches_by_sha.values())
    unique_fetched_hashes = len(all_fetches_by_sha)

    # (3C) Post-release open-web coverage concentration (strictly published_at >= release_date, NO synthetic origin assignment!)
    event_post_release: list[dict] = []
    total_post_release_open = 0
    total_excluded_all_events = 0
    total_excluded_post_release_events = 0
    events_with_post_release = 0
    for ev in EVENTS:
        rel_date = ev.release_utc[:10]
        ev_open_rows = [r for r in open_searches if r.get("event_id") == ev.event_id]
        ev_gov_rows = [r for r in gov_searches if r.get("event_id") == ev.event_id]
        post_open_oids: set[str] = set()
        pre_or_undated_open_oids: set[str] = set()
        gov_oids: set[str] = set()

        for r in ev_gov_rows:
            for h in r.get("hits", []):
                u = str(h.get("url") or "")
                if u and h.get("is_gov"):
                    oid, _ = _compact_origin_id(u)
                    gov_oids.add(oid)
        for r in ev_open_rows:
            for h in r.get("hits", []):
                u = str(h.get("url") or "")
                if not u:
                    continue
                oid, _ = _compact_origin_id(u)
                if h.get("is_gov"):
                    gov_oids.add(oid)
                    continue
                pub = str(h.get("published_at") or "")
                if pub and pub[:10] >= rel_date:
                    post_open_oids.add(oid)
                else:
                    pre_or_undated_open_oids.add(oid)

        n_post = len(post_open_oids)
        n_excl = len(pre_or_undated_open_oids - post_open_oids)
        total_excluded_all_events += n_excl
        if n_post > 0:
            events_with_post_release += 1
            total_post_release_open += n_post
            total_excluded_post_release_events += n_excl
        event_post_release.append({
            "event_id": ev.event_id,
            "agency": ev.agency,
            "release_date": rel_date,
            "distinct_gov_origins_observed": len(gov_oids),
            "post_release_open_web_origins": n_post,
            "pre_release_or_undated_open_web_origins_excluded": n_excl,
        })

    mean_post_release_fanout = (
        round(total_post_release_open / events_with_post_release, 2) if events_with_post_release else None
    )

    # Metric 4: Airlock Ingress Hygiene (explicitly separated by inspection depth!)
    fetch_inspected = sum(1 for r in fetch_calls if r.get("fetch_outcome") in {"admitted", "sanitized", "quarantined"})
    fetch_quarantined = sum(1 for r in fetch_calls if r.get("fetch_outcome") == "quarantined")
    fetch_sanitized = sum(1 for r in fetch_calls if r.get("fetch_outcome") == "sanitized")

    snippet_finding_counts: dict[str, int] = {}
    fetch_finding_counts: dict[str, int] = {}
    for r in search_calls:
        for h in r.get("hits", []):
            for f in h.get("findings", []):
                snippet_finding_counts[f] = snippet_finding_counts.get(f, 0) + 1
    for r in fetch_calls:
        for f in r.get("findings", []):
            fetch_finding_counts[f] = fetch_finding_counts.get(f, 0) + 1

    total_items_inspected = raw_hits_total + fetch_inspected
    total_quarantined = snippet_quarantined + fetch_quarantined
    total_sanitized = snippet_sanitized + fetch_sanitized

    return {
        "schema_version": "2.0",
        "audit_jsonl_sha256": jsonl_sha256,
        "call_accounting": {
            "total_keyed_calls": total_calls,
            "time_machine_capability_probes": len(tm_probes),
            "temporal_gov_search_calls": len(gov_searches),
            "temporal_open_search_calls": len(open_searches),
            "index_only_fetch_calls": len(fetch_calls),
            "usage_bearing_calls": usage_billed_calls,
            "error_fetches_omitting_usage": error_fetches_missing_usage,
            "reported_usage_cost_usd": reported_usage_cost_usd,
            "implied_unreported_error_fetch_charges_usd": implied_unreported_fetch_charges_usd,
            "nominal_216_call_cost_usd": nominal_cost_at_0004_usd,
            "implied_starting_balance_usd": implied_starting_balance_usd,
            "balance_usd_first_reported": first_bal,
            "balance_usd_end": last_bal,
            "observed_net_balance_delta_usd": observed_net_balance_delta_usd,
            "server_side_positive_balance_jumps_usd": positive_balance_jumps_usd,
            "balance_anomalies": balance_steps,
            "estimated_credits_remaining_end": estimated_credits_remaining_end,
        },
        "time_machine_capability": {
            "endpoint": "/v1/time-machine/search",
            "probes": [
                {
                    "http_status": p.get("http_status"),
                    "error_code": p.get("error_code"),
                    "as_of_utc": p.get("as_of_utc"),
                    "cost_usd": p.get("cost_usd", 0.0),
                    "latency_ms": p.get("latency_ms"),
                }
                for p in tm_probes
            ],
        },
        "metric_1_temporal_airlock_hindsight_isolation": {
            "events_tested": len(EVENTS),
            "windows_per_event": len(WINDOW_OFFSETS),
            "total_temporal_search_calls": len(search_calls),
            "clamped_windows": clamped_windows,
            "raw_hits_total": raw_hits_total,
            "raw_dated_hits": raw_dated_total,
            "raw_undated_hits": raw_undated_total,
            "raw_dated_coverage_rate": round(raw_dated_total / raw_hits_total, 4) if raw_hits_total else None,
            "declared_published_at_compliant_date_hits": raw_compliant_date,
            "declared_published_at_compliant_rfc3339_hits": raw_compliant_rfc3339,
            "declared_published_at_post_cutoff_date_hits": raw_post_cutoff_date,
            "declared_published_at_post_cutoff_rfc3339_hits": raw_post_cutoff_rfc3339,
            "declared_published_at_rfc3339_compliance_rate_of_dated": (
                round(raw_compliant_rfc3339 / raw_dated_total, 4) if raw_dated_total else None
            ),
            "post_airlock_admitted_hits": airlock_admitted_total,
            "post_airlock_dropped_hits": airlock_dropped_total,
            "independent_leaks_admitted_count": len(independent_leaks),
            "independent_leaks_distinct_urls": len(distinct_leaked_urls),
            "unflagged_admitted_hits": unflagged_admitted_hits,
            "unflagged_admitted_rate_upper_bound": (
                round(unflagged_admitted_hits / airlock_admitted_total, 4) if airlock_admitted_total else None
            ),
            "admitted_eligible_hits_acquired_after_cutoff": acquired_after_cutoff_count,
            "independent_leaks": independent_leaks,
            "by_window": by_window,
        },
        "metric_2_zero_ssrf_index_only_fetch": {
            "substantive_min_chars": _SUBSTANTIVE_MIN_CHARS,
            "open_web_probe_events_covered": open_fetch_events,
            "overall": _fetch_bucket(fetch_calls),
            "gov_primary": _fetch_bucket(gov_fetches),
            "open_web_secondary": _fetch_bucket(open_fetches),
        },
        "metric_3_primary_origin_dedup_and_mirror_collapse": {
            "search_valid_url_hits_total": len(raw_valid_search_records),
            "search_unique_canonical_origins_via_origin_py": len(dedup_search_origins),
            "search_url_canonicalization_collapse_ratio": search_url_collapse_ratio,
            "long_urls_gt_200_chars_compacted": long_url_count_total,
            "fetched_admitted_urls_total": total_fetched_admitted,
            "fetched_unique_content_sha256_count": unique_fetched_hashes,
            "verified_substantive_mirror_groups_count": len(verified_mirror_groups),
            "verified_cross_url_mirror_groups_count": sum(
                1 for g in verified_mirror_groups if g["group_kind"] == "cross_url_mirror"
            ),
            "verified_scheme_variant_groups_count": sum(
                1 for g in verified_mirror_groups if g["group_kind"] == "scheme_variant"
            ),
            "verified_substantive_mirror_groups": verified_mirror_groups,
            "events_with_post_release_open_web_hits": events_with_post_release,
            "total_post_release_open_web_origins": total_post_release_open,
            "total_excluded_pre_release_or_undated_open_web_origins_all_events": total_excluded_all_events,
            "total_excluded_pre_release_or_undated_open_web_origins_post_events": total_excluded_post_release_events,
            "mean_post_release_open_web_fanout_per_event": mean_post_release_fanout,
            "by_event_post_release_coverage": event_post_release,
        },
        "metric_4_airlock_ingress_hygiene": {
            "search_snippets_pipeline": "inspect_source_url + single-pass inspect_untrusted_text + secret/canary scan",
            "search_snippets_inspected": raw_hits_total,
            "search_snippets_sanitized": snippet_sanitized,
            "search_snippets_quarantined": snippet_quarantined,
            "search_snippet_findings": dict(sorted(snippet_finding_counts.items())),
            "index_fetches_pipeline": (
                "2-pass inspect_untrusted_text + HTML strip + inspect_data_integrity + secret/canary scan"
            ),
            "index_fetches_inspected": fetch_inspected,
            "index_fetches_sanitized": fetch_sanitized,
            "index_fetches_quarantined": fetch_quarantined,
            "index_fetch_findings": dict(sorted(fetch_finding_counts.items())),
            "total_items_inspected": total_items_inspected,
            "total_sanitized": total_sanitized,
            "total_quarantined": total_quarantined,
            "quarantine_rate": round(total_quarantined / total_items_inspected, 4) if total_items_inspected else None,
            "sanitization_rate": round(total_sanitized / total_items_inspected, 4) if total_items_inspected else None,
        },
    }


def trigger_monitor(api_key: str, monitor_id: str, *, base_url: str = DEFAULT_KEENABLE_BASE_URL) -> tuple[int, dict]:
    """Trigger an immediate run of a keyed Keenable monitor via POST /v1/monitors/{id}/trigger."""
    status, data, _ = _raw_keenable_post(api_key, f"/v1/monitors/{monitor_id}/trigger", {}, base_url=base_url)
    return status, data


def poll_monitors_receipt(
    *,
    key_file: str = DEFAULT_KEENABLE_KEY_FILE,
    allowed_monitor_ids: tuple[str, ...] = MONITOR_IDS_DEFAULT,
) -> dict:
    """Poll only the scoped Editorial-Beast Keenable monitors through Castle Gate and save receipt."""
    api_key = load_keenable_api_key(key_file=key_file)
    if not api_key:
        raise RuntimeError("Missing Keenable API key (load_keenable_api_key returned empty)")
    extra_secrets = (api_key,)
    AUDIT_DIR.mkdir(parents=True, exist_ok=True)
    airlock = KeenableAirlockBackend(api_key=api_key)
    allowed_set = set(allowed_monitor_ids)
    monitors_list = [m for m in airlock.list_monitors() if m.get("id") in allowed_set]
    stats = airlock.monitor_stats()
    diffs: list[dict] = []
    for mon in sorted(monitors_list, key=lambda item: str(item.get("id") or "")):
        mid = mon["id"]
        diff = airlock.get_monitor_diff(mid)
        diffs.append({
            "monitor": mon,
            "poll_diff": diff,
        })
    mon_receipt = {
        "schema_version": "1.0",
        "polled_utc": _format_rfc3339(datetime.datetime.now(datetime.timezone.utc)),
        "scoped_monitor_ids": list(allowed_monitor_ids),
        "stats": stats,
        "monitors": diffs,
    }
    mon_text = json.dumps(mon_receipt, indent=2, sort_keys=True) + "\n"
    _safe_write_text(MONITORS_RECEIPT, mon_text, extra_secrets=extra_secrets)
    return mon_receipt


def recompute_summary_file() -> dict:
    """Recompute AUDIT_SUMMARY.json deterministically from committed audit_results.jsonl ($0.00)."""
    if AUDIT_JSONL.is_symlink() or not AUDIT_JSONL.is_file():
        raise RuntimeError(f"Missing non-symlink audit JSONL: {AUDIT_JSONL}")
    jsonl_bytes = AUDIT_JSONL.read_bytes()
    jsonl_sha = hashlib.sha256(jsonl_bytes).hexdigest()
    records = [json.loads(line) for line in jsonl_bytes.decode("utf-8").splitlines() if line.strip()]
    summary = compute_summary_from_records(records, jsonl_sha256=jsonl_sha)
    summary["generated_utc"] = _format_rfc3339(datetime.datetime.now(datetime.timezone.utc))
    summary_text = json.dumps(summary, indent=2, sort_keys=True) + "\n"
    _safe_write_text(AUDIT_SUMMARY, summary_text)
    return summary


def run_live_audit(*, key_file: str = DEFAULT_KEENABLE_KEY_FILE, fetch_budget: int = 120) -> dict:
    """Execute the live 217-call Keenable field audit and write sanitized committed receipts."""
    api_key = load_keenable_api_key(key_file=key_file)
    if not api_key:
        raise RuntimeError("Missing Keenable API key (load_keenable_api_key returned empty)")
    extra_secrets = (api_key,)
    AUDIT_DIR.mkdir(parents=True, exist_ok=True)

    now_utc = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    records: list[dict] = []

    def _append_and_persist(rec: dict) -> None:
        records.append(rec)
        line = json.dumps(rec, sort_keys=True)
        if _contains_leaked_secret_or_canary(line, extra_secrets) or _SECRET_LEAK_RE.search(line):
            raise RuntimeError("Aborting live audit: secret pattern detected in record")
        if _FORBIDDEN_PATH_RE.search(line):
            raise RuntimeError("Aborting live audit: forbidden /tmp/ path detected in record")

    # Phase 0: 1 Time Machine capability probe (/v1/time-machine/search with RFC 3339 as_of)
    tm_as_of = "2026-11-06T17:30:00Z"
    st_tm, data_tm, lat_tm = _raw_keenable_post(
        api_key,
        "/v1/time-machine/search",
        {
            "query": EVENTS[3].gov_query,
            "site": EVENTS[3].primary_domain,
            "as_of": tm_as_of,
            "max_results": 5,
            "mode": "pro",
        },
    )
    usage_tm = _aggregate_keenable_usage(data_tm) if isinstance(data_tm, dict) else {"cost_usd": 0.0}
    _append_and_persist({
        "call_index": len(records) + 1,
        "phase": "time_machine_probe",
        "event_id": EVENTS[3].event_id,
        "window": "T+4h",
        "as_of_utc": tm_as_of,
        "endpoint": "/v1/time-machine/search",
        "http_status": st_tm,
        "error_code": str(data_tm.get("code") or data_tm.get("_local_error") or "")[:64],
        "latency_ms": lat_tm,
        "cost_usd": float(usage_tm.get("cost_usd") or 0.0),
        "credits_remaining": usage_tm.get("credits_remaining"),
    })

    # Phase 1 & 2: 12 events x 4 RFC 3339 UTC windows x 2 streams (.gov + open_web) = 96 search calls
    gov_url_pool: list[tuple[str, str]] = []
    open_url_pool: list[tuple[str, str]] = []
    seen_gov_pool: set[str] = set()
    seen_open_pool: set[str] = set()

    for ev in EVENTS:
        for seed_u in (ev.canonical_gov_url, *ev.extra_gov_urls):
            clean = _sanitize_remote_url(seed_u)
            if clean and clean not in seen_gov_pool:
                seen_gov_pool.add(clean)
                gov_url_pool.append((clean, ev.event_id))

    for ev in EVENTS:
        for w_label, delta in WINDOW_OFFSETS:
            as_of_utc, clamped = _compute_window_utc(ev.release_utc, delta, now_utc)
            cutoff_date = as_of_utc[:10]
            for phase_name, site_val, query_text in (
                ("temporal_gov_search", ev.primary_domain, ev.gov_query),
                ("temporal_open_search", None, ev.open_query),
            ):
                body: dict = {
                    "query": query_text,
                    "mode": "pro",
                    "max_results": 8,
                    "snippet_max_length": 500,
                    "published_before": as_of_utc,
                }
                if site_val:
                    body["site"] = site_val

                st, data, lat_ms = _raw_keenable_post(api_key, "/v1/search", body)
                usage = _aggregate_keenable_usage(data) if isinstance(data, dict) else {"cost_usd": 0.0}
                raw_results = (
                    data.get("results", [])
                    if isinstance(data, dict) and isinstance(data.get("results"), list)
                    else []
                )

                temporal = _inspect_search_hits_temporal(
                    raw_results,
                    as_of_utc=as_of_utc,
                    release_utc=ev.release_utc,
                    window_label=w_label,
                    extra_secrets=extra_secrets,
                )

                airlock_admitted_count = 0
                airlock_admitted_compliant_date = 0
                airlock_admitted_compliant_rfc = 0
                airlock_dropped = 0
                if st == 200 and isinstance(data, dict) and isinstance(data.get("results"), list):
                    report = admit_keenable_search_response(
                        data,
                        max_results=8,
                        snippet_max_length=500,
                        site=site_val,
                        published_before=cutoff_date,
                        require_dated_for_cutoff=True,
                        clean_query=query_text,
                        cost_usd=float(usage.get("cost_usd") or 0.0),
                        credits_remaining=usage.get("credits_remaining"),
                        tier="keyed",
                        mode="pro",
                        time_machine_fallback=True,
                        extra_secrets=extra_secrets,
                    )
                    airlock_admitted_count = len(report.hits)
                    airlock_dropped = max(0, temporal["raw_hit_count"] - airlock_admitted_count)
                    cutoff_dt = _parse_rfc3339(as_of_utc)
                    assert cutoff_dt is not None
                    for hit in report.hits:
                        h_dt = _parse_rfc3339(hit.published_at)
                        if h_dt is not None:
                            if _format_rfc3339(h_dt)[:10] <= cutoff_date:
                                airlock_admitted_compliant_date += 1
                            if h_dt <= cutoff_dt:
                                airlock_admitted_compliant_rfc += 1

                for h in temporal["hits"]:
                    u = h.get("url") or ""
                    if not u:
                        continue
                    if h.get("is_gov"):
                        if u not in seen_gov_pool:
                            seen_gov_pool.add(u)
                            gov_url_pool.append((u, ev.event_id))
                    else:
                        if u not in seen_open_pool:
                            seen_open_pool.add(u)
                            open_url_pool.append((u, ev.event_id))

                _append_and_persist({
                    "call_index": len(records) + 1,
                    "phase": phase_name,
                    "event_id": ev.event_id,
                    "agency": ev.agency,
                    "window": w_label,
                    "as_of_utc": as_of_utc,
                    "window_clamped_to_now": clamped,
                    "site": site_val,
                    "endpoint": "/v1/search",
                    "http_status": st,
                    "latency_ms": lat_ms,
                    "cost_usd": float(usage.get("cost_usd") or 0.0),
                    "credits_remaining": usage.get("credits_remaining"),
                    "airlock_admitted_count": airlock_admitted_count,
                    "airlock_admitted_compliant_date_count": airlock_admitted_compliant_date,
                    "airlock_admitted_compliant_rfc3339_count": airlock_admitted_compliant_rfc,
                    "airlock_dropped_count": airlock_dropped,
                    **temporal,
                })

    # Phase 3: Index-Only Fetch probes (max_age_hours: -1)
    half = fetch_budget // 2
    selected_gov = gov_url_pool[:half]
    selected_open = open_url_pool[: fetch_budget - len(selected_gov)]
    if len(selected_open) < fetch_budget - len(selected_gov):
        extra_gov = gov_url_pool[len(selected_gov) : fetch_budget - len(selected_open)]
        selected_gov = selected_gov + extra_gov

    fetch_targets: list[tuple[str, str, str]] = [
        (u, ev_id, "gov") for u, ev_id in selected_gov
    ] + [
        (u, ev_id, "open_web") for u, ev_id in selected_open
    ]

    for url, ev_id, dclass in fetch_targets:
        st, data, lat_ms = _raw_keenable_post(
            api_key,
            "/v1/fetch",
            {
                "urls": [url],
                "retrieval": {"max_age_hours": -1},
                "content": {"max_chars": 25000},
            },
        )
        usage = _aggregate_keenable_usage(data) if isinstance(data, dict) else {"cost_usd": 0.0}
        if st == 200 and isinstance(data, dict):
            hygiene = _evaluate_index_fetch_hygiene(data, url, extra_secrets=extra_secrets)
        else:
            hygiene = {
                "fetch_outcome": "error",
                "error_code": str(data.get("code") or f"http_{st}")[:64] if isinstance(data, dict) else f"http_{st}",
                "stale": None,
                "chars": 0,
                "findings": [],
            }
        _append_and_persist({
            "call_index": len(records) + 1,
            "phase": "index_only_fetch",
            "event_id": ev_id,
            "domain_class": dclass,
            "url": url,
            "domain": _domain_of(url),
            "max_age_hours": -1,
            "endpoint": "/v1/fetch",
            "http_status": st,
            "latency_ms": lat_ms,
            "cost_usd": float(usage.get("cost_usd") or 0.0),
            "credits_remaining": usage.get("credits_remaining"),
            **hygiene,
        })

    jsonl_text = "\n".join(json.dumps(rec, sort_keys=True) for rec in records) + "\n"
    _safe_write_text(AUDIT_JSONL, jsonl_text, extra_secrets=extra_secrets)
    summary = recompute_summary_file()
    poll_monitors_receipt(key_file=key_file)
    return summary


def verify_bls_fixtures(*, bls_dir: Path = BLS_DIR) -> dict:
    """Verify authentic Nov 6 BLS and Aug 28 benchmark files, exact inventory, digests, and verified_facts."""
    if bls_dir.is_symlink() or not bls_dir.is_dir():
        raise AssertionError(f"BLS fixture directory must be a non-symlink directory: {bls_dir}")
    manifest_path = bls_dir / "SOURCE_MANIFEST.json"
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise AssertionError(f"Missing non-symlink BLS manifest: {manifest_path}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    files_info = manifest.get("files", [])
    if not isinstance(files_info, list) or len(files_info) != len(EXPECTED_BLS_FILES):
        raise AssertionError(f"Expected {len(EXPECTED_BLS_FILES)} files in {manifest_path}, found {len(files_info)}")

    verified_files: dict[str, str] = {}
    entries_by_name: dict[str, dict] = {}
    for entry in files_info:
        if not isinstance(entry, dict):
            raise AssertionError("Malformed manifest file entry")
        fname = str(entry.get("filename") or "")
        if "/" in fname or "\\" in fname or fname in {"", ".", ".."} or Path(fname).name != fname:
            raise AssertionError(f"Unsafe manifest filename: {fname!r}")
        if fname in entries_by_name:
            raise AssertionError(f"Duplicate manifest entry: {fname!r}")
        entries_by_name[fname] = entry

    if set(entries_by_name.keys()) != set(EXPECTED_BLS_FILES):
        raise AssertionError(
            f"BLS manifest inventory mismatch: {sorted(entries_by_name)} != {sorted(EXPECTED_BLS_FILES)}"
        )

    actual_dir_files = sorted(p.name for p in bls_dir.iterdir())
    expected_dir_files = sorted([*EXPECTED_BLS_FILES, "SOURCE_MANIFEST.json"])
    if actual_dir_files != expected_dir_files:
        raise AssertionError(f"Unexpected or missing files in {bls_dir}: {actual_dir_files} != {expected_dir_files}")

    for fname, entry in entries_by_name.items():
        path = bls_dir / fname
        if path.is_symlink() or not path.is_file():
            raise AssertionError(f"Missing non-symlink BLS fixture: {path}")
        raw = path.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        if not re.fullmatch(r"[0-9a-f]{64}", str(entry.get("sha256") or "")):
            raise AssertionError(f"Invalid SHA-256 format in manifest for {fname}")
        if digest != entry["sha256"]:
            raise AssertionError(f"SHA-256 mismatch for {fname}: {digest} != {entry['sha256']}")
        if len(raw) != int(entry["bytes"]):
            raise AssertionError(f"Byte-length mismatch for {fname}: {len(raw)} != {entry['bytes']}")
        verified_files[fname] = digest

    # Dynamically verify verbatim Nov 6 BLS revision math against Flagship #5 Dissent's falsifier
    nov_txt = " ".join((bls_dir / "nov_2026_empsit_11062026.txt").read_text(encoding="utf-8").split())
    aug_m = re.search(
        r"for August was revised up by (\d[\d,]*),\s+from\s+([+-]?\d[\d,]*)\s+to\s+([+-]?\d[\d,]*)",
        nov_txt,
    )
    sep_m = re.search(
        r"for September was revised up by (\d[\d,]*),\s+from\s+([+-]?\d[\d,]*)\s+to\s+([+-]?\d[\d,]*)",
        nov_txt,
    )
    oct_m = re.search(r"Total nonfarm payroll employment rose by (\d[\d,]*) in October", nov_txt)
    if not (aug_m and sep_m and oct_m):
        raise AssertionError("Failed to parse verbatim Nov 6 BLS October 2026 headline or Aug/Sep revisions")

    def _to_int(s: str) -> int:
        return int(s.replace(",", "").replace("+", ""))

    aug_delta, aug_from, aug_to = _to_int(aug_m.group(1)), _to_int(aug_m.group(2)), _to_int(aug_m.group(3))
    sep_delta, sep_from, sep_to = _to_int(sep_m.group(1)), _to_int(sep_m.group(2)), _to_int(sep_m.group(3))
    oct_init = _to_int(oct_m.group(1))
    if (aug_from, aug_to, aug_delta) != (133000, 186000, 53000):
        raise AssertionError(f"Unexpected August revision numbers: {(aug_from, aug_to, aug_delta)}")
    if (sep_from, sep_to, sep_delta) != (29000, 60000, 31000):
        raise AssertionError(f"Unexpected September revision numbers: {(sep_from, sep_to, sep_delta)}")
    if oct_init != 165000:
        raise AssertionError(f"Unexpected October initial payroll print: {oct_init}")

    dissent_falsifier_cleared = aug_to >= 122000 and sep_delta >= 30000
    if not dissent_falsifier_cleared:
        raise AssertionError("Flagship #5 Dissent falsifier check unexpectedly failed")

    # Verify manifest's verified_facts match dynamically parsed Nov 6 values
    nov_facts = entries_by_name["nov_2026_empsit_11062026.txt"].get("verified_facts") or {}
    expected_nov_facts = {
        "october_2026_initial_payrolls": oct_init,
        "august_2026_revised_from": aug_from,
        "august_2026_revised_to": aug_to,
        "august_2026_revision_delta": aug_delta,
        "september_2026_revised_from": sep_from,
        "september_2026_revised_to": sep_to,
        "september_2026_revision_delta": sep_delta,
        "combined_aug_sep_revision_delta": aug_delta + sep_delta,
        "dissent_falsifier_august_threshold": 122000,
        "dissent_falsifier_september_revision_threshold": 30000,
        "dissent_falsifier_cleared": True,
        "dissent_falsifier_september_margin_jobs": sep_delta - 30000,
    }
    if nov_facts != expected_nov_facts:
        raise AssertionError(f"Manifest verified_facts mismatch for Nov 6 BLS: {nov_facts} != {expected_nov_facts}")

    # Dynamically verify Aug 28 preliminary benchmark revision (-79,000 / -0.1 percent)
    prebmk_txt = " ".join((bls_dir / "aug28_2026_prebmk_08282026.txt").read_text(encoding="utf-8").split())
    bmk_m = re.search(
        r"total nonfarm employment for March 2026 was ([+-]?\d[\d,]*) \(([+-]?\d+\.\d+) percent\)",
        prebmk_txt,
    )
    if not bmk_m:
        raise AssertionError("Failed to parse verbatim Aug 28 March 2026 preliminary benchmark revision")
    bmk_jobs, bmk_pct = _to_int(bmk_m.group(1)), float(bmk_m.group(2))
    if (bmk_jobs, bmk_pct) != (-79000, -0.1):
        raise AssertionError(f"Unexpected March 2026 benchmark revision: {(bmk_jobs, bmk_pct)}")
    prebmk_facts = entries_by_name["aug28_2026_prebmk_08282026.txt"].get("verified_facts") or {}
    expected_bmk_facts = {
        "march_2026_preliminary_benchmark_revision": bmk_jobs,
        "march_2026_preliminary_benchmark_percent": bmk_pct,
    }
    if prebmk_facts != expected_bmk_facts:
        raise AssertionError(f"Manifest verified_facts mismatch for Aug 28 prebmk: {prebmk_facts} != {expected_bmk_facts}")

    return {
        "files_verified": verified_files,
        "october_2026_initial_payrolls": oct_init,
        "august_finalized_payrolls": aug_to,
        "september_revision_delta": sep_delta,
        "dissent_falsifier_cleared": dissent_falsifier_cleared,
        "dissent_falsifier_september_margin_jobs": sep_delta - 30000,
        "march_2026_prebmk_revision": bmk_jobs,
    }


def verify_offline(
    *,
    audit_jsonl: Path = AUDIT_JSONL,
    audit_summary: Path = AUDIT_SUMMARY,
    monitors_receipt: Path = MONITORS_RECEIPT,
    field_report: Path = FIELD_REPORT,
    bls_dir: Path = BLS_DIR,
    expected_jsonl_sha256: str = EXPECTED_AUDIT_JSONL_SHA256,
) -> dict:
    """$0.00 offline verifier: pins JSONL SHA-256, recomputes all metrics from raw hits, checks report & monitors."""
    t0 = time.monotonic()
    bls_check = verify_bls_fixtures(bls_dir=bls_dir)

    for path in (audit_jsonl, audit_summary, monitors_receipt, field_report, bls_dir / "SOURCE_MANIFEST.json"):
        if path.is_symlink() or not path.is_file():
            raise AssertionError(f"Missing non-symlink required audit artifact: {path}")
        raw_text = path.read_text(encoding="utf-8")
        if _FORBIDDEN_PATH_RE.search(raw_text):
            raise AssertionError(f"Forbidden /tmp/ path leaked in {path.name}")
        if _SECRET_LEAK_RE.search(raw_text):
            raise AssertionError(f"Secret pattern leaked in {path.name}")

    jsonl_bytes = audit_jsonl.read_bytes()
    actual_sha = hashlib.sha256(jsonl_bytes).hexdigest()
    if expected_jsonl_sha256 and actual_sha != expected_jsonl_sha256:
        raise AssertionError(f"Pinned audit_results.jsonl SHA-256 mismatch: {actual_sha} != {expected_jsonl_sha256}")

    records = [json.loads(line) for line in jsonl_bytes.decode("utf-8").splitlines() if line.strip()]

    # Validate raw record invariants (phase counts, HTTP 200 on searches, max_age_hours == -1 on fetches)
    tm_rows = [r for r in records if r.get("phase") == "time_machine_probe"]
    gov_rows = [r for r in records if r.get("phase") == "temporal_gov_search"]
    open_rows = [r for r in records if r.get("phase") == "temporal_open_search"]
    fetch_rows = [r for r in records if r.get("phase") == "index_only_fetch"]
    if (len(tm_rows), len(gov_rows), len(open_rows), len(fetch_rows)) != (1, 48, 48, 120):
        raise AssertionError(
            f"Unexpected phase counts: {(len(tm_rows), len(gov_rows), len(open_rows), len(fetch_rows))}"
        )
    if any(r.get("http_status") != 200 for r in (*gov_rows, *open_rows)):
        raise AssertionError("Expected HTTP 200 across all 96 temporal /v1/search calls")
    if any(r.get("max_age_hours") != -1 for r in fetch_rows):
        raise AssertionError("Expected retrieval max_age_hours == -1 on all 120 index-only fetch probes")

    committed_summary = json.loads(audit_summary.read_text(encoding="utf-8"))
    recomputed = compute_summary_from_records(records, jsonl_sha256=actual_sha)

    if committed_summary.get("audit_jsonl_sha256") != actual_sha:
        raise AssertionError(
            f"AUDIT_SUMMARY.json sha256 mismatch: {committed_summary.get('audit_jsonl_sha256')} != {actual_sha}"
        )

    for key in (
        "call_accounting",
        "time_machine_capability",
        "metric_1_temporal_airlock_hindsight_isolation",
        "metric_2_zero_ssrf_index_only_fetch",
        "metric_3_primary_origin_dedup_and_mirror_collapse",
        "metric_4_airlock_ingress_hygiene",
    ):
        if committed_summary.get(key) != recomputed.get(key):
            raise AssertionError(f"Offline recomputation mismatch in section {key!r}")

    ca = recomputed["call_accounting"]
    if not (192 <= ca["total_keyed_calls"] <= 260):
        raise AssertionError(f"Expected 192-260 keyed audit calls, found {ca['total_keyed_calls']}")
    balance_end = ca["balance_usd_end"]
    credits_end = ca["estimated_credits_remaining_end"]
    if balance_end is None or balance_end <= 598.0 or credits_end is None or credits_end <= 149500:
        raise AssertionError(
            f"Expected remaining Keenable balance > $598 / >149500 credits, got ${balance_end} ({credits_end})"
        )

    # Strict monitors_receipt.json validation (exact scoped IDs, active status, completed runs, taint, SHA-256)
    mon_receipt = json.loads(monitors_receipt.read_text(encoding="utf-8"))
    if mon_receipt.get("scoped_monitor_ids") != list(MONITOR_IDS_DEFAULT):
        raise AssertionError(
            f"monitors_receipt.json scoped_monitor_ids mismatch: {mon_receipt.get('scoped_monitor_ids')}"
        )
    monitors = mon_receipt.get("monitors", [])
    if len(monitors) != len(MONITOR_IDS_DEFAULT):
        raise AssertionError(
            f"Expected exactly {len(MONITOR_IDS_DEFAULT)} scoped monitors in monitors_receipt.json, found {len(monitors)}"
        )
    seen_ids: set[str] = set()
    for entry in monitors:
        mon = entry.get("monitor") or {}
        diff = entry.get("poll_diff") or {}
        mid = str(mon.get("id") or "")
        seen_ids.add(mid)
        if mon.get("status") != "active" or mon.get("taint") != "external_web_untrusted":
            raise AssertionError(f"Monitor {mid} failed status/taint check: {mon}")
        if diff.get("monitor_id") != mid or diff.get("status") != "completed":
            raise AssertionError(f"Monitor {mid} poll diff not completed: {diff}")
        if diff.get("taint") != "external_web_untrusted" or not re.fullmatch(
            r"[0-9a-f]{64}", str(diff.get("content_sha256") or "")
        ):
            raise AssertionError(f"Monitor {mid} diff failed taint/SHA-256 check")
    if seen_ids != set(MONITOR_IDS_DEFAULT):
        raise AssertionError(f"Monitor IDs mismatch: {sorted(seen_ids)} != {sorted(MONITOR_IDS_DEFAULT)}")

    # Strict cross-check of docs/keenable_field_report.md numeric & phrase parity against recomputed metrics
    report_text = field_report.read_text(encoding="utf-8")
    m1 = recomputed["metric_1_temporal_airlock_hindsight_isolation"]
    m2 = recomputed["metric_2_zero_ssrf_index_only_fetch"]
    m3 = recomputed["metric_3_primary_origin_dedup_and_mirror_collapse"]
    m4 = recomputed["metric_4_airlock_ingress_hygiene"]
    upper_pct = f"{m1['unflagged_admitted_rate_upper_bound'] * 100:.2f}%"
    t24_pct = f"{m1['by_window']['T-24h']['unflagged_admitted_rate_upper_bound'] * 100:.2f}%"
    t4_pct = f"{m1['by_window']['T+4h']['unflagged_admitted_rate_upper_bound'] * 100:.2f}%"
    raw_cov_pct = f"{m2['overall']['raw_index_coverage_rate'] * 100:.2f}%"
    subst_cov_pct = f"{m2['overall']['substantive_coverage_rate'] * 100:.2f}%"
    gov_subst_pct = f"{m2['gov_primary']['substantive_coverage_rate'] * 100:.2f}%"
    open_subst_pct = f"{m2['open_web_secondary']['substantive_coverage_rate'] * 100:.2f}%"
    required_report_tokens = (
        actual_sha,
        f"{ca['total_keyed_calls']} keyed",
        f"${ca['reported_usage_cost_usd']:.4f}",
        f"${ca['nominal_216_call_cost_usd']:.3f}",
        f"${ca['observed_net_balance_delta_usd']:.3f}",
        f"${ca['balance_usd_end']:.3f}",
        "$0.112",
        f"at most `{upper_pct}`",
        f"({m1['unflagged_admitted_hits']}/{m1['post_airlock_admitted_hits']})",
        f"`{m1['independent_leaks_admitted_count']}` minimum detected",
        t24_pct,
        t4_pct,
        raw_cov_pct,
        subst_cov_pct,
        gov_subst_pct,
        open_subst_pct,
        f"`{m2['overall']['truncated_at_25k_cap_count']}`",
        f"`{m3['search_url_canonicalization_collapse_ratio']:.2f} : 1`",
        f"`{m3['total_post_release_open_web_origins']}`",
        f"`{m3['mean_post_release_open_web_fanout_per_event']:.2f}`",
        f"`{m3['total_excluded_pre_release_or_undated_open_web_origins_all_events']}`",
        f"`{m3['total_excluded_pre_release_or_undated_open_web_origins_post_events']}`",
        f"`{m4['total_items_inspected']}`",
    )
    for tok in required_report_tokens:
        if tok not in report_text:
            raise AssertionError(f"docs/keenable_field_report.md missing recomputed metric token: {tok!r}")

    elapsed = round(time.monotonic() - t0, 3)
    return {
        "ok": True,
        "cost_usd": 0.0,
        "elapsed_sec": elapsed,
        "audit_jsonl_sha256": actual_sha,
        "total_keyed_calls_verified": ca["total_keyed_calls"],
        "reported_usage_cost_usd": ca["reported_usage_cost_usd"],
        "nominal_216_call_cost_usd": ca["nominal_216_call_cost_usd"],
        "balance_usd_end": balance_end,
        "estimated_credits_remaining_end": credits_end,
        "monitors_verified": len(monitors),
        "bls_fixtures": bls_check,
        "metric_1_declared_published_at_compliance_rate": m1["declared_published_at_rfc3339_compliance_rate_of_dated"],
        "metric_1_independent_leaks_admitted": m1["independent_leaks_admitted_count"],
        "metric_1_unflagged_admitted_rate_upper_bound": m1["unflagged_admitted_rate_upper_bound"],
        "metric_2_raw_index_coverage_rate": m2["overall"]["raw_index_coverage_rate"],
        "metric_2_substantive_coverage_rate": m2["overall"]["substantive_coverage_rate"],
        "metric_3_search_url_collapse_ratio": m3["search_url_canonicalization_collapse_ratio"],
        "metric_3_verified_mirror_groups": m3["verified_substantive_mirror_groups_count"],
        "metric_4_items_inspected": m4["total_items_inspected"],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Keenable Engineering Field Audit runner & $0.00 offline verifier.")
    mode_group = parser.add_mutually_exclusive_group(required=True)
    mode_group.add_argument("--verify-offline", action="store_true", help="Recompute & verify all receipts at $0.00")
    mode_group.add_argument(
        "--recompute-summary",
        action="store_true",
        help="Pure offline ($0.00) regeneration of AUDIT_SUMMARY.json from existing audit_results.jsonl",
    )
    mode_group.add_argument("--run-live", action="store_true", help="Execute live 217-call Keenable field audit")
    mode_group.add_argument(
        "--finalize-from-jsonl",
        action="store_true",
        help="Recompute AUDIT_SUMMARY.json from existing audit_results.jsonl and refresh monitors_receipt.json (uses API key)",
    )
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON summary")
    parser.add_argument("--key-file", default=DEFAULT_KEENABLE_KEY_FILE, help="Path to mode-600 Keenable key file")
    parser.add_argument("--fetch-budget", type=int, default=120, help="Number of index-only fetch probes (default: 120)")
    args = parser.parse_args(argv)

    try:
        if args.verify_offline:
            result = verify_offline()
        elif args.recompute_summary:
            result = recompute_summary_file()
        elif args.finalize_from_jsonl:
            result = recompute_summary_file()
            poll_monitors_receipt(key_file=args.key_file)
        else:
            result = run_live_audit(key_file=args.key_file, fetch_budget=args.fetch_budget)
    except Exception as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True))
        else:
            print(f"FAIL: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(result, sort_keys=True))
    else:
        if args.verify_offline:
            print(
                f"PASS · Keenable field audit verified offline in {result['elapsed_sec']:.3f}s · "
                f"calls={result['total_keyed_calls_verified']} · monitors={result['monitors_verified']} · "
                f"unflagged_upper_bound={result['metric_1_unflagged_admitted_rate_upper_bound']*100:.2f}% · "
                f"subst_cov={result['metric_2_substantive_coverage_rate']*100:.2f}% · "
                f"balance=${result['balance_usd_end']:.3f} (~{result['estimated_credits_remaining_end']} credits)"
            )
        else:
            ca = result["call_accounting"]
            print(
                f"DONE · live audit calls={ca['total_keyed_calls']} · "
                f"usage_cost=${ca['reported_usage_cost_usd']:.4f} · nominal=${ca['nominal_216_call_cost_usd']:.3f} · "
                f"balance=${ca['balance_usd_end']:.3f} (~{ca['estimated_credits_remaining_end']} credits)"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
