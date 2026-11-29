#!/usr/bin/env python3
"""Reproducible live benchmark and $0.00 offline verifier for the Keenable Engineering Field Audit.

Usage:
  # Run offline verification ($0.00, <1s, zero network — recomputes all metrics from committed JSONL):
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
BLS_DIR = REPO_ROOT / "examples" / "bls_2026"
BLS_MANIFEST = BLS_DIR / "SOURCE_MANIFEST.json"

MONITOR_IDS_DEFAULT = (
    "mon_0cca28729d644c19b1980178",
    "mon_671796f58a9c4a17a4d5d713",
)

_MAX_RESPONSE_BYTES = 2 * 1024 * 1024
_FORBIDDEN_PATH_RE = re.compile(r"/tmp/[A-Za-z0-9_.-]+")
_URL_MMDDYYYY_RE = re.compile(r"_(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])(202\d)\b")
_URL_YYYYMMDD_RE = re.compile(r"(?:^|[^0-9])(202\d)(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])(?:[^0-9]|$)")
_SECRET_LEAK_RE = re.compile(
    r"(?:kn_[A-Za-z0-9_-]{12,}|sk-[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{20,}|ghp_[0-9A-Za-z]{20,}|X-API-Key\s*[:=]\s*\S+)",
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
        release_utc="2026-08-07T13:30:00Z",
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
        release_utc="2026-09-04T13:30:00Z",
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
        release_utc="2026-10-02T13:30:00Z",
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
                parsed = strict_json(raw)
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
    """Measure raw timestamp compliance, metadata anomalies, and ingress hygiene before airlock drops."""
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
    pre_embargo_anomalies: list[dict] = []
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

            # Detect pre-embargo metadata anomalies: in T-24h window, a document claiming a date
            # earlier than official embargo release_utc yet describing the embargoed release PDF/text.
            if window_label == "T-24h" and pub_dt < release_dt and url.lower().endswith(".pdf") and _is_gov_domain(domain):
                pre_embargo_anomalies.append({
                    "url": url,
                    "published_at": pub_str,
                    "release_utc": release_utc,
                    "note": "PDF CreationDate precedes official public embargo timestamp",
                })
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
        "pre_embargo_anomalies": pre_embargo_anomalies,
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
    """Inspect a raw /v1/fetch (max_age_hours=-1) response through Castle Gate hygiene."""
    results = raw_data.get("results")
    if isinstance(results, list):
        if not results or not isinstance(results[0], dict):
            return {"fetch_outcome": "error", "error_code": "empty_results", "stale": None, "chars": 0}
        item = results[0]
    elif isinstance(raw_data, dict) and any(k in raw_data for k in ("content", "markdown", "text", "error")):
        item = raw_data
    else:
        return {"fetch_outcome": "error", "error_code": "malformed_response", "stale": None, "chars": 0}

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
        return {"fetch_outcome": "empty", "error_code": "empty_content", "stale": stale, "chars": 0}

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


def _extract_url_encoded_date(url: str) -> str | None:
    """Extract YYYY-MM-DD when a .gov URL explicitly encodes an archive/release date."""
    m1 = _URL_MMDDYYYY_RE.search(url)
    if m1:
        cand = f"{m1.group(3)}-{m1.group(1)}-{m1.group(2)}"
        return cand if _parse_rfc3339(cand) is not None else None
    m2 = _URL_YYYYMMDD_RE.search(url)
    if m2:
        cand = f"{m2.group(1)}-{m2.group(2)}-{m2.group(3)}"
        return cand if _parse_rfc3339(cand) is not None else None
    return None


def compute_summary_from_records(records: list[dict], *, jsonl_sha256: str) -> dict:
    """Deterministically compute all 4 engineering metrics and cost accounting from audit_results.jsonl."""
    tm_probes = [r for r in records if r.get("phase") == "time_machine_probe"]
    search_calls = [r for r in records if r.get("phase") in {"temporal_gov_search", "temporal_open_search"}]
    gov_searches = [r for r in records if r.get("phase") == "temporal_gov_search"]
    open_searches = [r for r in records if r.get("phase") == "temporal_open_search"]
    fetch_calls = [r for r in records if r.get("phase") == "index_only_fetch"]

    total_calls = len(records)
    billed_calls = sum(1 for r in records if float(r.get("cost_usd") or 0.0) > 0.0)
    total_cost_usd = round(sum(float(r.get("cost_usd") or 0.0) for r in records), 6)
    # Note: Keenable /v1/search & /v1/fetch usage.balance.amount is in USD ($0.004/credit);
    # _aggregate_keenable_usage exposes that balance under `credits_remaining`.
    balance_vals = [float(r["credits_remaining"]) for r in records if r.get("credits_remaining") is not None]
    balance_usd_start = max(balance_vals) if balance_vals else None
    balance_usd_end = min(balance_vals) if balance_vals else None
    estimated_credits_remaining_end = round(balance_usd_end / 0.004) if balance_usd_end is not None else None

    # Metric 1: Temporal Airlock Hindsight-Isolation Rate
    raw_hits_total = sum(int(r.get("raw_hit_count", 0)) for r in search_calls)
    raw_dated_total = sum(int(r.get("dated_hit_count", 0)) for r in search_calls)
    raw_undated_total = sum(int(r.get("undated_hit_count", 0)) for r in search_calls)
    raw_compliant_rfc3339 = sum(int(r.get("compliant_rfc3339_count", 0)) for r in search_calls)
    raw_compliant_date = sum(int(r.get("compliant_date_count", 0)) for r in search_calls)
    raw_post_cutoff_rfc3339 = sum(int(r.get("post_cutoff_rfc3339_count", 0)) for r in search_calls)
    raw_post_cutoff_date = sum(int(r.get("post_cutoff_date_count", 0)) for r in search_calls)

    airlock_admitted_total = sum(int(r.get("airlock_admitted_count", 0)) for r in search_calls)
    airlock_admitted_compliant = sum(int(r.get("airlock_admitted_compliant_date_count", 0)) for r in search_calls)
    airlock_admitted_compliant_rfc3339 = sum(
        int(r.get("airlock_admitted_compliant_rfc3339_count", 0)) for r in search_calls
    )
    airlock_dropped_total = sum(int(r.get("airlock_dropped_count", 0)) for r in search_calls)

    # Zero-false-positive publisher metadata anomalies:
    # (a) URL explicitly encodes a future release date > as_of_utc[:10], yet PDF CreationDate <= cutoff
    # (b) Mutable latest-release BLS PDF (`stats.bls.gov/news.release/pdf/empsit.pdf`) in T-24h whose
    #     CreationDate falls within 5 days before the embargoed release (compiled pre-embargo).
    event_release_by_id = {ev.event_id: ev.release_utc for ev in EVENTS}
    verified_anomalies: list[dict] = []
    seen_anom_keys: set[tuple[str, str, str]] = set()
    for r in search_calls:
        if r.get("window") != "T-24h":
            continue
        cutoff_date = str(r.get("as_of_utc") or "")[:10]
        rel_utc = event_release_by_id.get(str(r.get("event_id") or ""), "")
        rel_dt = _parse_rfc3339(rel_utc)
        for h in r.get("hits", []):
            u = str(h.get("url") or "")
            pub = str(h.get("published_at") or "")
            if not u or not pub:
                continue
            url_date = _extract_url_encoded_date(u)
            pub_dt = _parse_rfc3339(pub)
            kind = None
            note = None
            if url_date and url_date > cutoff_date:
                kind = "future_url_date_with_older_pdf_metadata"
                note = f"URL encodes release date {url_date} (> cutoff {cutoff_date}), but metadata published_at={pub}"
            elif (
                u.lower().endswith("/news.release/pdf/empsit.pdf")
                and rel_dt is not None
                and pub_dt is not None
                and datetime.timedelta(0) < (rel_dt - pub_dt) <= datetime.timedelta(days=5)
            ):
                kind = "pre_embargo_pdf_creation_date"
                hrs = round((rel_dt - pub_dt).total_seconds() / 3600.0, 1)
                note = f"Mutable latest PDF CreationDate precedes embargo {rel_utc} by {hrs}h"
            if kind is not None:
                akey = (str(r["event_id"]), u, pub)
                if akey not in seen_anom_keys:
                    seen_anom_keys.add(akey)
                    verified_anomalies.append({
                        "event_id": r["event_id"],
                        "window": r["window"],
                        "as_of_utc": r["as_of_utc"],
                        "release_utc": rel_utc,
                        "url": u,
                        "url_encoded_date": url_date,
                        "published_at": pub,
                        "anomaly_kind": kind,
                        "note": note,
                    })

    by_window: dict[str, dict] = {}
    for w_label, _ in WINDOW_OFFSETS:
        w_rows = [r for r in search_calls if r.get("window") == w_label]
        w_raw = sum(int(r.get("raw_hit_count", 0)) for r in w_rows)
        w_dated = sum(int(r.get("dated_hit_count", 0)) for r in w_rows)
        w_undated = sum(int(r.get("undated_hit_count", 0)) for r in w_rows)
        w_comp_date = sum(int(r.get("compliant_date_count", 0)) for r in w_rows)
        w_comp_rfc = sum(int(r.get("compliant_rfc3339_count", 0)) for r in w_rows)
        w_adm = sum(int(r.get("airlock_admitted_count", 0)) for r in w_rows)
        w_adm_comp = sum(int(r.get("airlock_admitted_compliant_date_count", 0)) for r in w_rows)
        by_window[w_label] = {
            "calls": len(w_rows),
            "raw_hits": w_raw,
            "dated_hits": w_dated,
            "undated_hits": w_undated,
            "raw_date_compliant_rate_of_dated": round(w_comp_date / w_dated, 4) if w_dated else None,
            "raw_rfc3339_compliant_rate_of_dated": round(w_comp_rfc / w_dated, 4) if w_dated else None,
            "airlock_admitted_hits": w_adm,
            "airlock_date_isolation_rate": round(w_adm_comp / w_adm, 4) if w_adm else 1.0,
        }

    # Metric 2: Zero-SSRF Index-Only (max_age_hours: -1) Coverage & Latency
    def _fetch_bucket(rows: list[dict]) -> dict:
        n = len(rows)
        stored_rows = [r for r in rows if r.get("fetch_outcome") in {"admitted", "sanitized", "quarantined"}]
        admitted_rows = [r for r in rows if r.get("fetch_outcome") in {"admitted", "sanitized"}]
        not_stored = sum(1 for r in rows if r.get("fetch_outcome") == "not_stored")
        quarantined = sum(1 for r in rows if r.get("fetch_outcome") == "quarantined")
        sanitized = sum(1 for r in rows if r.get("fetch_outcome") == "sanitized")
        errors = sum(1 for r in rows if r.get("fetch_outcome") in {"error", "empty"})
        lat_all = [float(r["latency_ms"]) for r in rows if r.get("latency_ms") is not None]
        lat_hit = [float(r["latency_ms"]) for r in stored_rows if r.get("latency_ms") is not None]
        return {
            "probes": n,
            "index_hits_total": len(stored_rows),
            "index_coverage_rate": round(len(stored_rows) / n, 4) if n else None,
            "airlock_admitted_count": len(admitted_rows),
            "airlock_sanitized_count": sanitized,
            "airlock_quarantined_count": quarantined,
            "not_stored_404_count": not_stored,
            "other_error_count": errors,
            "latency_all_p50_ms": _percentile(lat_all, 50),
            "latency_all_p95_ms": _percentile(lat_all, 95),
            "latency_hit_p50_ms": _percentile(lat_hit, 50),
            "latency_hit_p95_ms": _percentile(lat_hit, 95),
        }

    gov_fetches = [r for r in fetch_calls if r.get("domain_class") == "gov"]
    open_fetches = [r for r in fetch_calls if r.get("domain_class") == "open_web"]

    # Metric 3: Primary-Origin Syndication Collapse Ratio via frontier/research/origin.py
    event_collapse: list[dict] = []
    total_open_articles = 0
    total_canonical_origins_raw = 0
    total_events_with_secondary = 0

    for ev in EVENTS:
        ev_open_rows = [r for r in open_searches if r.get("event_id") == ev.event_id]
        ev_gov_rows = [r for r in gov_searches if r.get("event_id") == ev.event_id]
        seen_open_urls: dict[str, dict] = {}
        seen_gov_urls: set[str] = set()
        for r in ev_gov_rows:
            for h in r.get("hits", []):
                if h.get("url") and h.get("is_gov"):
                    seen_gov_urls.add(h["url"])
        for r in ev_open_rows:
            for h in r.get("hits", []):
                u = h.get("url") or ""
                if not u:
                    continue
                if h.get("is_gov"):
                    seen_gov_urls.add(u)
                else:
                    seen_open_urls.setdefault(u, h)

        # Build KeenableRecords using frontier/research/origin.py; compact >200-char wild URLs via SHA-256
        # to satisfy ResearchSource's 200-char origin_id contract while preserving exact uniqueness.
        open_records_unlinked: list[KeenableRecord] = []
        open_records_linked: list[KeenableRecord] = []
        long_url_count = 0
        for i, (u, h) in enumerate(sorted(seen_open_urls.items()), 1):
            pub_d = (
                h["published_at"][:10]
                if h.get("published_at") and re.match(r"^\d{4}-\d{2}-\d{2}", h["published_at"])
                else None
            )
            probe_rec = KeenableRecord(
                record_id=f"P{i:03d}",
                url=u,
                title=f"open_{i}",
                snippet="",
                role="supporting",
                published_date=pub_d,
            )
            raw_oid = canonical_origin_id(probe_rec)
            if len(raw_oid) > 200:
                long_url_count += 1
                compact_oid = f"urlsha256:{hashlib.sha256(raw_oid.encode('utf-8')).hexdigest()[:32]}"
            else:
                compact_oid = raw_oid
            open_records_unlinked.append(
                KeenableRecord(
                    record_id=f"U{i:03d}",
                    url=u[:2000],
                    title=f"open_{i}",
                    snippet="",
                    role="supporting",
                    published_date=pub_d,
                    origin_id=compact_oid,
                )
            )
            open_records_linked.append(
                KeenableRecord(
                    record_id=f"L{i:03d}",
                    url=u[:2000],
                    title=f"open_{i}",
                    snippet="",
                    role="supporting",
                    published_date=pub_d,
                    origin_url=ev.canonical_gov_url,
                )
            )
        dedup_unlinked = deduplicate_sources(ev.event_id, open_records_unlinked) if open_records_unlinked else ()
        dedup_linked = deduplicate_sources(ev.event_id, open_records_linked) if open_records_linked else ()
        canonical_gov_id = canonical_origin_id(
            KeenableRecord(record_id="G001", url=ev.canonical_gov_url, title=ev.title, snippet="")
        )

        distinct_open = len(dedup_unlinked)
        collapsed_to = len(dedup_linked)
        if distinct_open > 0:
            total_events_with_secondary += 1
            total_open_articles += distinct_open
            total_canonical_origins_raw += collapsed_to

        event_collapse.append({
            "event_id": ev.event_id,
            "agency": ev.agency,
            "canonical_origin_id": canonical_gov_id,
            "distinct_gov_urls_observed": len(seen_gov_urls),
            "distinct_open_web_articles": distinct_open,
            "long_open_urls_gt_200_chars": long_url_count,
            "collapsed_origin_count_via_origin_py": collapsed_to,
            "syndication_collapse_ratio": round(distinct_open / collapsed_to, 2) if collapsed_to else 0.0,
        })

    avg_collapse_ratio = (
        round(total_open_articles / total_canonical_origins_raw, 2) if total_canonical_origins_raw else 0.0
    )

    # Metric 4: Airlock Ingress Hygiene across search snippets + full-page index fetches
    snippet_quarantined = sum(int(r.get("raw_ingress_quarantined", 0)) for r in search_calls)
    snippet_sanitized = sum(int(r.get("raw_ingress_sanitized", 0)) for r in search_calls)
    fetch_inspected = sum(1 for r in fetch_calls if r.get("fetch_outcome") in {"admitted", "sanitized", "quarantined"})
    fetch_quarantined = sum(1 for r in fetch_calls if r.get("fetch_outcome") == "quarantined")
    fetch_sanitized = sum(1 for r in fetch_calls if r.get("fetch_outcome") == "sanitized")

    finding_counts: dict[str, int] = {}
    for r in search_calls:
        for h in r.get("hits", []):
            for f in h.get("findings", []):
                finding_counts[f] = finding_counts.get(f, 0) + 1
    for r in fetch_calls:
        for f in r.get("findings", []):
            finding_counts[f] = finding_counts.get(f, 0) + 1

    total_items_inspected = raw_hits_total + fetch_inspected
    total_quarantined = snippet_quarantined + fetch_quarantined
    total_sanitized = snippet_sanitized + fetch_sanitized

    return {
        "schema_version": "1.0",
        "audit_jsonl_sha256": jsonl_sha256,
        "call_accounting": {
            "total_keyed_calls": total_calls,
            "billed_calls": billed_calls,
            "unbilled_calls": total_calls - billed_calls,
            "time_machine_capability_probes": len(tm_probes),
            "temporal_gov_search_calls": len(gov_searches),
            "temporal_open_search_calls": len(open_searches),
            "index_only_fetch_calls": len(fetch_calls),
            "total_cost_usd": total_cost_usd,
            "balance_usd_start": balance_usd_start,
            "balance_usd_end": balance_usd_end,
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
            "raw_hits_total": raw_hits_total,
            "raw_dated_hits": raw_dated_total,
            "raw_undated_hits": raw_undated_total,
            "raw_compliant_date_hits": raw_compliant_date,
            "raw_compliant_rfc3339_hits": raw_compliant_rfc3339,
            "raw_post_cutoff_date_hits": raw_post_cutoff_date,
            "raw_post_cutoff_rfc3339_hits": raw_post_cutoff_rfc3339,
            "raw_date_compliance_rate_of_dated": (
                round(raw_compliant_date / raw_dated_total, 4) if raw_dated_total else None
            ),
            "raw_rfc3339_compliance_rate_of_dated": (
                round(raw_compliant_rfc3339 / raw_dated_total, 4) if raw_dated_total else None
            ),
            "raw_dated_coverage_rate": round(raw_dated_total / raw_hits_total, 4) if raw_hits_total else None,
            "post_airlock_admitted_hits": airlock_admitted_total,
            "post_airlock_dropped_hits": airlock_dropped_total,
            "post_airlock_date_isolation_rate": (
                round(airlock_admitted_compliant / airlock_admitted_total, 4) if airlock_admitted_total else 1.0
            ),
            "post_airlock_rfc3339_isolation_rate": (
                round(airlock_admitted_compliant_rfc3339 / airlock_admitted_total, 4)
                if airlock_admitted_total else 1.0
            ),
            "verified_metadata_anomalies_count": len(verified_anomalies),
            "verified_metadata_anomalies": verified_anomalies,
            "by_window": by_window,
        },
        "metric_2_zero_ssrf_index_only_fetch": {
            "overall": _fetch_bucket(fetch_calls),
            "gov_primary": _fetch_bucket(gov_fetches),
            "open_web_secondary": _fetch_bucket(open_fetches),
        },
        "metric_3_primary_origin_syndication_collapse": {
            "events_with_open_web_coverage": total_events_with_secondary,
            "total_distinct_open_web_articles": total_open_articles,
            "total_collapsed_canonical_gov_origins": total_canonical_origins_raw,
            "mean_syndication_collapse_ratio": avg_collapse_ratio,
            "by_event": event_collapse,
        },
        "metric_4_airlock_ingress_hygiene": {
            "search_snippets_inspected": raw_hits_total,
            "search_snippets_sanitized": snippet_sanitized,
            "search_snippets_quarantined": snippet_quarantined,
            "index_fetches_inspected": fetch_inspected,
            "index_fetches_sanitized": fetch_sanitized,
            "index_fetches_quarantined": fetch_quarantined,
            "total_items_inspected": total_items_inspected,
            "total_sanitized": total_sanitized,
            "total_quarantined": total_quarantined,
            "quarantine_rate": round(total_quarantined / total_items_inspected, 4) if total_items_inspected else 0.0,
            "sanitization_rate": round(total_sanitized / total_items_inspected, 4) if total_items_inspected else 0.0,
            "finding_histogram": dict(sorted(finding_counts.items())),
        },
    }


def poll_monitors_receipt(*, key_file: str = DEFAULT_KEENABLE_KEY_FILE) -> dict:
    """Poll armed Keenable monitors through Castle Gate KeenableAirlockBackend and persist sanitized receipt."""
    api_key = load_keenable_api_key(key_file=key_file)
    if not api_key:
        raise RuntimeError("Missing Keenable API key (load_keenable_api_key returned empty)")
    extra_secrets = (api_key,)
    AUDIT_DIR.mkdir(parents=True, exist_ok=True)
    airlock = KeenableAirlockBackend(api_key=api_key)
    monitors_list = airlock.list_monitors()
    stats = airlock.monitor_stats()
    diffs: list[dict] = []
    for mon in monitors_list:
        mid = mon["id"]
        diff = airlock.get_monitor_diff(mid)
        diffs.append({
            "monitor": mon,
            "poll_diff": diff,
        })
    mon_receipt = {
        "schema_version": "1.0",
        "polled_utc": _format_rfc3339(datetime.datetime.now(datetime.timezone.utc)),
        "stats": stats,
        "monitors": diffs,
    }
    mon_text = json.dumps(mon_receipt, indent=2, sort_keys=True) + "\n"
    if _contains_leaked_secret_or_canary(mon_text, extra_secrets) or _SECRET_LEAK_RE.search(mon_text):
        raise RuntimeError("Aborting write: secret pattern detected in monitors_receipt.json")
    if _FORBIDDEN_PATH_RE.search(mon_text):
        raise RuntimeError("Aborting write: forbidden /tmp/ path detected in monitors_receipt.json")
    MONITORS_RECEIPT.write_text(mon_text, encoding="utf-8")
    return mon_receipt


def recompute_summary_file() -> dict:
    """Recompute AUDIT_SUMMARY.json deterministically from committed audit_results.jsonl ($0.00)."""
    jsonl_bytes = AUDIT_JSONL.read_bytes()
    jsonl_sha = hashlib.sha256(jsonl_bytes).hexdigest()
    records = [json.loads(line) for line in jsonl_bytes.decode("utf-8").splitlines() if line.strip()]
    summary = compute_summary_from_records(records, jsonl_sha256=jsonl_sha)
    summary["generated_utc"] = _format_rfc3339(datetime.datetime.now(datetime.timezone.utc))
    summary_text = json.dumps(summary, indent=2, sort_keys=True) + "\n"
    if _SECRET_LEAK_RE.search(summary_text) or _FORBIDDEN_PATH_RE.search(summary_text):
        raise RuntimeError("Aborting write: forbidden secret or /tmp/ path detected in AUDIT_SUMMARY.json")
    AUDIT_SUMMARY.write_text(summary_text, encoding="utf-8")
    return summary


def run_live_audit(*, key_file: str = DEFAULT_KEENABLE_KEY_FILE, fetch_budget: int = 120) -> dict:
    """Execute the live ~217-call Keenable field audit and write sanitized committed receipts."""
    api_key = load_keenable_api_key(key_file=key_file)
    if not api_key:
        raise RuntimeError("Missing Keenable API key (load_keenable_api_key returned empty)")
    extra_secrets = (api_key,)
    AUDIT_DIR.mkdir(parents=True, exist_ok=True)

    now_utc = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    records: list[dict] = []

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
    records.append({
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
                raw_results = data.get("results", []) if isinstance(data, dict) and isinstance(data.get("results"), list) else []

                temporal = _inspect_search_hits_temporal(
                    raw_results,
                    as_of_utc=as_of_utc,
                    release_utc=ev.release_utc,
                    window_label=w_label,
                    extra_secrets=extra_secrets,
                )

                # Run exact Castle Gate Airlock admission (Time Machine fallback mode: require_dated_for_cutoff=True)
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

                # Collect distinct real URLs for Phase 3 Index-Only Fetch probes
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

                records.append({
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

    # Phase 3: Stratified Zero-SSRF Index-Only Fetch probes (max_age_hours: -1), target 60 .gov + 60 open_web = 120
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
        records.append({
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

    # Write JSONL and guard against any secret or /tmp/ path before saving
    jsonl_lines = [json.dumps(rec, sort_keys=True) for rec in records]
    jsonl_text = "\n".join(jsonl_lines) + "\n"
    if _contains_leaked_secret_or_canary(jsonl_text, extra_secrets) or _SECRET_LEAK_RE.search(jsonl_text):
        raise RuntimeError("Aborting write: secret pattern detected in audit_results.jsonl")
    if _FORBIDDEN_PATH_RE.search(jsonl_text):
        raise RuntimeError("Aborting write: forbidden /tmp/ path detected in audit_results.jsonl")
    AUDIT_JSONL.write_text(jsonl_text, encoding="utf-8")
    jsonl_sha = hashlib.sha256(AUDIT_JSONL.read_bytes()).hexdigest()

    summary = compute_summary_from_records(records, jsonl_sha256=jsonl_sha)
    summary["generated_utc"] = _format_rfc3339(datetime.datetime.now(datetime.timezone.utc))
    summary_text = json.dumps(summary, indent=2, sort_keys=True) + "\n"
    if _contains_leaked_secret_or_canary(summary_text, extra_secrets) or _SECRET_LEAK_RE.search(summary_text):
        raise RuntimeError("Aborting write: secret pattern detected in AUDIT_SUMMARY.json")
    AUDIT_SUMMARY.write_text(summary_text, encoding="utf-8")

    # Phase 4: Poll armed Keenable monitors through Castle Gate KeenableAirlockBackend and persist receipt
    poll_monitors_receipt(key_file=key_file)
    return summary


def verify_bls_fixtures() -> dict:
    """Verify authentic Nov 6 BLS and Aug 28 benchmark files, SHA-256 digests, and Dissent falsifier math."""
    if not BLS_MANIFEST.is_file():
        raise AssertionError(f"Missing BLS manifest: {BLS_MANIFEST}")
    manifest = json.loads(BLS_MANIFEST.read_text(encoding="utf-8"))
    files_info = manifest.get("files", [])
    if len(files_info) != 2:
        raise AssertionError(f"Expected 2 files in {BLS_MANIFEST}, found {len(files_info)}")

    verified_files: dict[str, str] = {}
    for entry in files_info:
        fname = entry["filename"]
        path = BLS_DIR / fname
        if path.is_symlink() or not path.is_file():
            raise AssertionError(f"Missing non-symlink BLS fixture: {path}")
        raw = path.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        if digest != entry["sha256"]:
            raise AssertionError(f"SHA-256 mismatch for {fname}: {digest} != {entry['sha256']}")
        if len(raw) != int(entry["bytes"]):
            raise AssertionError(f"Byte-length mismatch for {fname}: {len(raw)} != {entry['bytes']}")
        verified_files[fname] = digest

    # Dynamically verify verbatim Nov 6 BLS revision math against Flagship #5 Dissent's falsifier
    nov_txt = " ".join((BLS_DIR / "nov_2026_empsit_11062026.txt").read_text(encoding="utf-8").split())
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

    # Flagship #5 Dissent falsifier: August >= +122,000 AND September upward revision >= +30,000
    dissent_falsifier_cleared = aug_to >= 122000 and sep_delta >= 30000
    if not dissent_falsifier_cleared:
        raise AssertionError("Flagship #5 Dissent falsifier check unexpectedly failed")

    # Dynamically verify Aug 28 preliminary benchmark revision (-79,000 / -0.1 percent)
    prebmk_txt = " ".join((BLS_DIR / "aug28_2026_prebmk_08282026.txt").read_text(encoding="utf-8").split())
    bmk_m = re.search(
        r"total nonfarm employment for March 2026 was ([+-]?\d[\d,]*) \(([+-]?\d+\.\d+) percent\)",
        prebmk_txt,
    )
    if not bmk_m:
        raise AssertionError("Failed to parse verbatim Aug 28 March 2026 preliminary benchmark revision")
    if _to_int(bmk_m.group(1)) != -79000 or float(bmk_m.group(2)) != -0.1:
        raise AssertionError(f"Unexpected March 2026 benchmark revision: {bmk_m.groups()}")

    return {
        "files_verified": verified_files,
        "october_2026_initial_payrolls": oct_init,
        "august_finalized_payrolls": aug_to,
        "september_revision_delta": sep_delta,
        "dissent_falsifier_cleared": dissent_falsifier_cleared,
        "dissent_falsifier_september_margin_jobs": sep_delta - 30000,
        "march_2026_prebmk_revision": -79000,
    }


def verify_offline() -> dict:
    """$0.00 offline verifier: validates SHA-256 digests, secret/path hygiene, BLS facts, and recomputes all metrics."""
    t0 = time.monotonic()
    bls_check = verify_bls_fixtures()

    for path in (AUDIT_JSONL, AUDIT_SUMMARY, MONITORS_RECEIPT, BLS_MANIFEST):
        if path.is_symlink() or not path.is_file():
            raise AssertionError(f"Missing required audit artifact: {path}")
        raw_text = path.read_text(encoding="utf-8")
        if _FORBIDDEN_PATH_RE.search(raw_text):
            raise AssertionError(f"Forbidden /tmp/ path leaked in {path.name}")
        if _SECRET_LEAK_RE.search(raw_text):
            raise AssertionError(f"Secret pattern leaked in {path.name}")

    jsonl_bytes = AUDIT_JSONL.read_bytes()
    actual_sha = hashlib.sha256(jsonl_bytes).hexdigest()
    records = [json.loads(line) for line in jsonl_bytes.decode("utf-8").splitlines() if line.strip()]
    committed_summary = json.loads(AUDIT_SUMMARY.read_text(encoding="utf-8"))
    recomputed = compute_summary_from_records(records, jsonl_sha256=actual_sha)

    if committed_summary.get("audit_jsonl_sha256") != actual_sha:
        raise AssertionError(
            f"AUDIT_SUMMARY.json sha256 mismatch: {committed_summary.get('audit_jsonl_sha256')} != {actual_sha}"
        )

    # Compare every computed metric section identically (ignoring generated_utc timestamp)
    for key in (
        "call_accounting",
        "time_machine_capability",
        "metric_1_temporal_airlock_hindsight_isolation",
        "metric_2_zero_ssrf_index_only_fetch",
        "metric_3_primary_origin_syndication_collapse",
        "metric_4_airlock_ingress_hygiene",
    ):
        if committed_summary.get(key) != recomputed.get(key):
            raise AssertionError(f"Offline recomputation mismatch in section {key!r}")

    total_calls = recomputed["call_accounting"]["total_keyed_calls"]
    if not (192 <= total_calls <= 260):
        raise AssertionError(f"Expected 192-260 keyed audit calls, found {total_calls}")
    balance_end = recomputed["call_accounting"]["balance_usd_end"]
    credits_end = recomputed["call_accounting"]["estimated_credits_remaining_end"]
    if balance_end is None or balance_end <= 598.0 or credits_end is None or credits_end <= 149500:
        raise AssertionError(
            f"Expected remaining Keenable balance > $598 / >149500 credits, got ${balance_end} ({credits_end})"
        )

    mon_receipt = json.loads(MONITORS_RECEIPT.read_text(encoding="utf-8"))
    monitors = mon_receipt.get("monitors", [])
    if len(monitors) < 2:
        raise AssertionError(f"Expected at least 2 live monitors in monitors_receipt.json, found {len(monitors)}")

    elapsed = round(time.monotonic() - t0, 3)
    return {
        "ok": True,
        "cost_usd": 0.0,
        "elapsed_sec": elapsed,
        "audit_jsonl_sha256": actual_sha,
        "total_keyed_calls_verified": total_calls,
        "live_audit_cost_usd": recomputed["call_accounting"]["total_cost_usd"],
        "balance_usd_end": balance_end,
        "estimated_credits_remaining_end": credits_end,
        "monitors_verified": len(monitors),
        "bls_fixtures": bls_check,
        "metric_1_post_airlock_date_isolation_rate": (
            recomputed["metric_1_temporal_airlock_hindsight_isolation"]["post_airlock_date_isolation_rate"]
        ),
        "metric_1_verified_metadata_anomalies": (
            recomputed["metric_1_temporal_airlock_hindsight_isolation"]["verified_metadata_anomalies_count"]
        ),
        "metric_2_overall_index_coverage_rate": (
            recomputed["metric_2_zero_ssrf_index_only_fetch"]["overall"]["index_coverage_rate"]
        ),
        "metric_3_mean_syndication_collapse_ratio": (
            recomputed["metric_3_primary_origin_syndication_collapse"]["mean_syndication_collapse_ratio"]
        ),
        "metric_4_items_inspected": recomputed["metric_4_airlock_ingress_hygiene"]["total_items_inspected"],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Keenable Engineering Field Audit runner & $0.00 offline verifier.")
    mode_group = parser.add_mutually_exclusive_group(required=True)
    mode_group.add_argument("--verify-offline", action="store_true", help="Recompute & verify all receipts at $0.00")
    mode_group.add_argument("--run-live", action="store_true", help="Execute live ~217-call Keenable field audit")
    mode_group.add_argument(
        "--finalize-from-jsonl",
        action="store_true",
        help="Recompute AUDIT_SUMMARY.json from existing audit_results.jsonl and refresh monitors_receipt.json",
    )
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON summary")
    parser.add_argument("--key-file", default=DEFAULT_KEENABLE_KEY_FILE, help="Path to mode-600 Keenable key file")
    parser.add_argument("--fetch-budget", type=int, default=120, help="Number of index-only fetch probes (default: 120)")
    args = parser.parse_args(argv)

    try:
        if args.verify_offline:
            result = verify_offline()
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
                f"live_cost=${result['live_audit_cost_usd']:.4f} · "
                f"balance=${result['balance_usd_end']:.3f} (~{result['estimated_credits_remaining_end']} credits)"
            )
        else:
            ca = result["call_accounting"]
            print(
                f"DONE · live audit calls={ca['total_keyed_calls']} · "
                f"cost=${ca['total_cost_usd']:.4f} · "
                f"balance=${ca['balance_usd_end']:.3f} (~{ca['estimated_credits_remaining_end']} credits)"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
