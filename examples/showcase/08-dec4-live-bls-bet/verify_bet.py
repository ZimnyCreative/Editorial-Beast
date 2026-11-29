#!/usr/bin/env python3
"""Resolve the pre-registered December 4, 2026 BLS payroll bet, failing closed.

Order of operations: verify the predicate hash against the stored digest and the digest pinned in this file, check
the embargo, and only then read or fetch evidence. Before the embargo no release file is read and no network
request is made.

Network modes (``--live``, ``--use-gather``) are gated on the real UTC clock and refuse ``--as-of``. They also
refuse any predicate other than the registered one, any concession override, and a bet file that already carries
observations, and never run before the embargo pinned in this file. They verify the registered concession before
fetching anything. A local release must be pinned with ``--expected-sha256`` or explicitly marked as a
``--simulate`` replay.

Every receipt then selects one pre-committed text from ``sealed_concession.json`` by lookup, with no model call.
The concession must match the digest pinned in this file; on the registered bet, a missing or altered concession
makes the receipt ``DATA_INVALID``.

Works under ``python3`` and ``python3 -I`` from any working directory, using only the repository checkout.
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import math
import re
import sys
import tempfile
import urllib.error
import urllib.request
from collections.abc import Callable, Iterable
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path
from urllib.parse import urljoin, urlsplit, urlunsplit

sys.dont_write_bytecode = True

BET_DIR = Path(__file__).resolve().parent
REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from frontier._files import strict_json  # noqa: E402
from frontier.falsifier import (  # noqa: E402
    BLSReleaseError,
    CompositeFalsifier,
    EvidenceRecord,
    FalsifierEvaluation,
    FalsifierVerdict,
    SealedConcession,
    SealedConcessionEvaluation,
    decimal_str,
    evaluate_falsifier,
    evaluate_sealed_concession,
    format_utc,
    is_authorized_domain,
    normalize_release_text,
    parse_bls_employment_situation,
    parse_utc_timestamp,
)
from frontier.safety.audit import redact_secrets  # noqa: E402

DEFAULT_BET_FILE = BET_DIR / "bet_falsifier.json"
DEFAULT_SOURCE_URL = "https://www.bls.gov/news.release/empsit.nr0.htm"
# Pinned independently of the bet file, so resealing the bet file alone cannot change what is judged.
REGISTERED_BET_PREDICATE_SHA256 = "24edc6a527af9d294439889dc18e4d7c685607287e927d317c6a1a256be00f03"
# No bet file or flag can move a network request earlier than this instant.
REGISTERED_BET_EMBARGO_UTC = "2026-12-04T13:30:00Z"
DEFAULT_CONCESSION_FILE = BET_DIR / "sealed_concession.json"
# Pinned independently of the concession file, so resealing that file alone cannot change what gets published.
EXPECTED_CONCESSION_SHA256 = "e54e3261ae157f98fce283592fbd8932b3cd19ce9fdc6390bffb148dc6ae61eb"
# The predicate the pinned concession was written for. A receipt for this predicate always requires the concession,
# whatever the concession file itself claims to be bound to.
CONCESSION_BOUND_PREDICATE_SHA256 = "24edc6a527af9d294439889dc18e4d7c685607287e927d317c6a1a256be00f03"
MAX_CONCESSION_BYTES = 64 * 1024
# Working values carried on a receipt until it is sealed; neither is ever returned.
_SPEC_KEY = "_bet_spec"
_EVALUATION_KEY = "_evaluation"
AUTHORITY_DOMAIN = "bls.gov"
BLS_AUTHORITY_MARKER = "Bureau of Labor Statistics"
EXPECTED_RELEASE_MONTH = ("NOVEMBER", 2026)
PUBLICATION_GRID = Decimal("1000")
MAX_RELEASE_BYTES = 5 * 1024 * 1024
MAX_REDIRECTS = 5
REDIRECT_STATUSES = (301, 302, 303, 307, 308)
FETCH_TIMEOUT_SEC = 15.0
USER_AGENT = "frontier-writer-bet-verifier/1.0 (read-only check of a pre-registered public bet)"
GATHER_QUERY = "BLS Employment Situation November 2026 nonfarm payroll employment revisions"
UNSAFE_URL_PLACEHOLDER = "<redacted-url>"
REDACTED_PATH = "/<redacted-path>"
UNAUTHENTICATED_HINT = (
    "Pass --expected-sha256 <64-hex> for an archived official release, "
    "or --simulate for an offline counterfactual replay."
)

# metric_id -> (index into the release's two revisions, revised month, publication pass at that position)
METRIC_BINDINGS = {
    "bls_ces_sep2026_second_revision_delta": (0, "SEPTEMBER", "second_final_pass"),
    "bls_ces_oct2026_first_revision_delta": (1, "OCTOBER", "first_revision_pass"),
}
METRIC_YEAR = 2026

_SHA256_RE = re.compile(r"[0-9a-f]{64}")
# A dotted hostname with an optional port. Anything else could be a misparsed credential, so it is not echoed.
_SAFE_NETLOC_RE = re.compile(
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+\.?"
    r"(?::\d{1,5})?"
)
# Canonical BLS Employment Situation paths only. Every other path is withheld so opaque filenames cannot leak.
_RECORDABLE_PATH_RES = (
    re.compile(r"/news\.release/empsit(?:\.nr0)?\.(?:htm|html|txt|pdf)"),
    re.compile(r"/news\.release/archives/empsit_\d{8}\.(?:htm|html|txt|pdf)"),
    re.compile(r"/schedule/news_release/empsit\.(?:htm|html)"),
)
_SENSITIVE_PATH_WORD_RE = re.compile(r"token|secret|key|auth|pass|cred", re.IGNORECASE)
_OPAQUE_PATH_PIECE_CHARS = 24


class FetchError(RuntimeError):
    """A refused or failed fetch; ``code`` is a stable reason code."""

    def __init__(self, code: str, message: str = ""):
        super().__init__(f"{code}: {message}" if message else code)
        self.code = code


def _real_utc_now() -> datetime:
    """Return the real UTC time. Network modes are gated on this clock, and no CLI flag can replace it."""
    return datetime.now(timezone.utc)


def _has_unsafe_url_chars(url: str) -> bool:
    return not url.isascii() or "\\" in url or any(ord(char) <= 32 or ord(char) == 127 for char in url)


def _is_recordable_path(path: str) -> bool:
    """Whether a path has a standard BLS shape and no part that looks like a credential."""
    if not any(pattern.fullmatch(path) for pattern in _RECORDABLE_PATH_RES):
        return False
    if _SENSITIVE_PATH_WORD_RE.search(path):
        return False
    # Dots separate the pieces, so a file extension cannot excuse a long opaque name.
    return all(len(piece) < _OPAQUE_PATH_PIECE_CHARS for piece in re.split(r"[/.]", path))


def _sanitize_url(url: str) -> str:
    """Return a URL that is safe to record: no userinfo, query, or fragment, and no unrecognized path.

    The path is kept only for HTTPS on the authority domain with a standard BLS release path shape. A URL that
    cannot be split unambiguously, or has no clean HTTP(S) hostname, is replaced by a placeholder.
    """
    if not isinstance(url, str) or _has_unsafe_url_chars(url):
        return UNSAFE_URL_PLACEHOLDER
    try:
        parts = urlsplit(url)
    except ValueError:
        return UNSAFE_URL_PLACEHOLDER
    host = parts.netloc.rpartition("@")[2]
    # An "@" outside the authority can mean a delimiter inside a credential split the URL in the wrong place.
    if "@" in parts.path + parts.query + parts.fragment or not _SAFE_NETLOC_RE.fullmatch(host):
        return UNSAFE_URL_PLACEHOLDER
    if parts.scheme not in ("http", "https"):
        return UNSAFE_URL_PLACEHOLDER
    # The unmodified URL is authorized here, so one that carried userinfo never keeps its path.
    keep_path = _is_authorized_https(url, AUTHORITY_DOMAIN) and _is_recordable_path(parts.path)
    return redact_secrets(urlunsplit((parts.scheme, host, parts.path if keep_path else REDACTED_PATH, "", "")))


def _is_authorized_https(url: object, authority_domain: str) -> bool:
    if not isinstance(url, str) or not is_authorized_domain(url, authority_domain):
        return False
    return url.lower().startswith("https://") and urlsplit(url).scheme.lower() == "https"


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Hand every 3xx reply back to the caller unread.

    The inherited redirect loop drains each intermediate body with an unbounded read, so it is never used.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        """Never build a follow-up request."""
        return None

    def _hand_back(self, req, fp, code, msg, headers):
        return fp

    http_error_301 = _hand_back
    http_error_302 = _hand_back
    http_error_303 = _hand_back
    http_error_307 = _hand_back
    http_error_308 = _hand_back


def _request_once(
    opener: urllib.request.OpenerDirector, url: str, authority_domain: str, timeout: float, max_bytes: int
) -> tuple[bytes | None, str | None]:
    """Send one request and return ``(body, None)``, or ``(None, location)`` for an unread redirect."""
    request = urllib.request.Request(
        url,
        headers={"User-Agent": USER_AGENT, "Accept": "text/html,text/plain;q=0.9", "Accept-Encoding": "identity"},
    )
    try:
        response = opener.open(request, timeout=timeout)
        try:
            if not _is_authorized_https(response.geturl(), authority_domain):
                raise FetchError("FETCH_REDIRECT_REJECTED", "Final URL left HTTPS on the authority domain")
            status = response.status
            if status in REDIRECT_STATUSES:
                location = response.headers.get("Location") or ""
                response.close()
                return None, location
            if status != 200:
                raise FetchError("FETCH_HTTP_ERROR", f"HTTP {status}")
            data = response.read(max_bytes + 1)
        finally:
            response.close()
    except urllib.error.HTTPError as exc:
        exc.close()
        raise FetchError("FETCH_HTTP_ERROR", f"HTTP {exc.code}") from None
    except (OSError, http.client.HTTPException, ValueError) as exc:
        raise FetchError("FETCH_TRANSPORT_ERROR", type(exc).__name__) from None
    if len(data) > max_bytes:
        raise FetchError("FETCH_TOO_LARGE", f"Response exceeds {max_bytes} bytes")
    if not data:
        raise FetchError("FETCH_EMPTY", "Response body is empty")
    return data, None


def _redirect_target(current: str, location: str, authority_domain: str) -> str:
    """Resolve a ``Location`` header and authorize it before any request is sent to it."""
    if not location or _has_unsafe_url_chars(location):
        raise FetchError("FETCH_REDIRECT_REJECTED", "Redirect has a missing or malformed Location")
    try:
        target = urljoin(current, location)
    except ValueError:
        raise FetchError("FETCH_REDIRECT_REJECTED", "Redirect Location cannot be resolved") from None
    if not _is_authorized_https(target, authority_domain):
        raise FetchError("FETCH_REDIRECT_REJECTED", "Redirect left HTTPS on the authority domain")
    return target


def fetch_authorized_https(
    url: str,
    *,
    authority_domain: str = AUTHORITY_DOMAIN,
    timeout: float = FETCH_TIMEOUT_SEC,
    max_bytes: int = MAX_RELEASE_BYTES,
    max_redirects: int = MAX_REDIRECTS,
    opener: urllib.request.OpenerDirector | None = None,
) -> tuple[bytes, str]:
    """Fetch one HTTPS URL on the authority domain with bounded redirects and a bounded read.

    Args:
        url: HTTPS URL on ``authority_domain`` or a subdomain of it.
        authority_domain: Domain that the request and every redirect must stay within.
        timeout: Socket timeout in seconds.
        max_bytes: Largest accepted response body.
        max_redirects: Largest number of redirects followed.
        opener: Optional opener for tests; it must include ``_NoRedirectHandler``.

    Returns:
        The response bytes and the final URL.

    Raises:
        FetchError: On an unauthorized URL or redirect, too many redirects, a transport failure, or an empty or
            oversized body.
    """
    if not _is_authorized_https(url, authority_domain):
        raise FetchError("FETCH_URL_UNAUTHORIZED", "URL is not HTTPS on the authority domain")
    if opener is None:
        opener = urllib.request.build_opener(_NoRedirectHandler())
    current = url
    for _ in range(max_redirects + 1):
        data, location = _request_once(opener, current, authority_domain, timeout, max_bytes)
        if location is None:
            return data, current
        current = _redirect_target(current, location, authority_domain)
    raise FetchError("FETCH_TOO_MANY_REDIRECTS", f"More than {max_redirects} redirects")


def gather_bls_candidates(timeout: float = FETCH_TIMEOUT_SEC) -> list[str]:
    """Discover candidate ``bls.gov`` URLs through the keyless public airlock tier.

    The API key is passed as empty, so no environment variable or key file is consulted. Only URLs are returned.
    Indexed text and snippets are never judged; each URL must still be fetched directly from ``bls.gov``.
    """
    from frontier.research.airlock import UserQuery
    from frontier.research.gather import gather_corpus

    with tempfile.TemporaryDirectory(prefix="dec4-bet-gather-") as scratch:
        result = gather_corpus(
            out_dir=Path(scratch) / "gather",
            queries=[UserQuery(text=GATHER_QUERY, include_domains=(AUTHORITY_DOMAIN,))],
            search_backend="keenable-public",
            fetch_top=3,
            keenable_api_key="",
            timeout_sec=timeout,
        )
        found = [
            record["url"]
            for record in result.receipt["documents"]
            if _is_authorized_https(record.get("url"), AUTHORITY_DOMAIN)
        ]
    return list(dict.fromkeys(found))


def _clause_summaries(spec: CompositeFalsifier, evaluated: list[dict] | None = None) -> list[dict]:
    by_id = {item["metric_id"]: item for item in evaluated or []}
    summaries = []
    for clause in spec.clauses:
        outcome = by_id.get(clause.metric_id, {})
        summaries.append(
            {
                "metric_id": clause.metric_id,
                "comparator": clause.comparator,
                "threshold": decimal_str(clause.threshold),
                "baseline_value": decimal_str(clause.baseline_value),
                "required_pass": clause.required_pass,
                "observed_value": outcome.get("observed_value"),
                "margin": outcome.get("margin"),
                "verdict": outcome.get("verdict"),
                "reason_codes": outcome.get("reason_codes", []),
                "flip_distance": outcome.get("flip_distance"),
            }
        )
    return summaries


def _invalid(result: dict, *reason_codes: str) -> dict:
    result["verdict"] = FalsifierVerdict.DATA_INVALID.value
    result["reason_codes"] = list(reason_codes)
    return result


def _new_receipt() -> dict:
    return {
        "verdict": None,
        "reason_codes": [],
        "falsifier_id": None,
        "logic": None,
        "predicate_sha256": None,
        "expected_predicate_sha256": None,
        "predicate_pin_overridden": False,
        "embargo_utc": None,
        "evaluated_at_utc": None,
        "cost_usd": 0.0,
        "mode": "embargo_check",
        "network_fetch_attempted": False,
        "provenance_mode": None,
        "definitive_judgment": False,
        "evidence_authenticated": False,
        "clause_results": [],
        "evidence": None,
        "release": None,
        "fetch_attempts": [],
        "concession_verified": False,
        "concession_sha256": None,
        "expected_concession_sha256": None,
        "sealed_concession": None,
        "flip_distance": None,
    }


def _is_sha256(value: object) -> bool:
    return isinstance(value, str) and _SHA256_RE.fullmatch(value) is not None


def _load_concession(path: str | Path) -> SealedConcession | None:
    """Read and parse a concession document; ``None`` means it cannot be used."""
    try:
        source = Path(path)
        if not source.is_file():
            return None
        with source.open("rb") as handle:
            raw = handle.read(MAX_CONCESSION_BYTES + 1)
        if len(raw) > MAX_CONCESSION_BYTES:
            return None
        document = strict_json(raw)
        # A published document states its own schema and digest; neither may be missing or filled in by a default.
        if not isinstance(document, dict) or any(
            document.get(key) is None for key in ("schema_version", "commitment_sha256")
        ):
            return None
        return SealedConcession.from_dict(document)
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        return None


def _unevaluated(
    spec: CompositeFalsifier, verdict: FalsifierVerdict, reason_codes: Iterable[str], evaluated_at: str
) -> FalsifierEvaluation:
    """Describe a pending or halted bet that has no observations."""
    reasons = tuple(reason_codes)
    clauses = tuple(
        FalsifierEvaluation(
            verdict=verdict,
            predicate_sha256=clause.predicate_sha256(),
            evaluated_at_utc=evaluated_at,
            reason_codes=reasons,
            metric_id=clause.metric_id,
            comparator=clause.comparator,
            threshold=clause.threshold,
            baseline_value=clause.baseline_value,
            unit=clause.unit,
            required_pass=clause.required_pass,
        )
        for clause in spec.clauses
    )
    return FalsifierEvaluation(
        verdict=verdict,
        predicate_sha256=spec.predicate_sha256(),
        evaluated_at_utc=evaluated_at,
        reason_codes=reasons,
        falsifier_id=spec.falsifier_id,
        logic=spec.logic,
        clause_results=clauses,
    )


def _receipt_evaluation(
    result: dict, spec: CompositeFalsifier, evaluation: FalsifierEvaluation | None
) -> FalsifierEvaluation:
    """Return the evaluation that matches the receipt, so a receipt without a decision never inherits one."""
    if evaluation is not None and evaluation.verdict.value == result["verdict"]:
        return evaluation
    pending = result["verdict"] == FalsifierVerdict.PRE_EMBARGO_PENDING.value
    verdict = FalsifierVerdict.PRE_EMBARGO_PENDING if pending else FalsifierVerdict.DATA_INVALID
    return _unevaluated(spec, verdict, result["reason_codes"], result["evaluated_at_utc"] or "")


def _refused_concession(
    result: dict, outcome: SealedConcessionEvaluation | None, code: str, flip_distance: dict
) -> dict:
    """Describe a concession that selects nothing."""
    return {
        "verified": False,
        "verdict": FalsifierVerdict.DATA_INVALID.value,
        "commitment_sha256": None if outcome is None else outcome.commitment_sha256,
        "declared_commitment_sha256": None if outcome is None else outcome.declared_commitment_sha256,
        "expected_commitment_sha256": result["expected_concession_sha256"],
        "predicate_sha256": result["predicate_sha256"],
        "selected_outcome": None,
        "selected_text": None,
        "flip_distance": flip_distance,
        "reason_codes": [code],
        "llm_calls": 0,
        "cost_usd": 0.0,
    }


def _is_other_bet(predicate_sha256: str, concession: SealedConcession | None) -> bool:
    """Whether the concession was never written for the judged predicate, which is not the registered one."""
    return predicate_sha256 != CONCESSION_BOUND_PREDICATE_SHA256 and (
        concession is None or concession.predicate_sha256 != predicate_sha256
    )


def _registered_seal_failure(spec: CompositeFalsifier, evaluated_at: str) -> str | None:
    """Return why the registered concession cannot seal this bet, so a network mode can halt before any request."""
    concession = _load_concession(DEFAULT_CONCESSION_FILE)
    code = "CONCESSION_FILE_INVALID"
    if concession is not None:
        # Every check depends on the bet and the document alone, so it can run before there is any evidence.
        unobserved = _unevaluated(spec, FalsifierVerdict.PRE_EMBARGO_PENDING, ("PRE_EMBARGO",), evaluated_at)
        outcome = evaluate_sealed_concession(
            concession, unobserved, expected_commitment_sha256=EXPECTED_CONCESSION_SHA256
        )
        if outcome.verified:
            return None
        code = outcome.reason_codes[0]
    return None if _is_other_bet(spec.predicate_sha256(), concession) else code


def _seal_receipt(result: dict, concession_file: str | Path, expected_concession_sha256: str | None) -> dict:
    """Attach the flip distance and the sealed concession; every public receipt passes through here.

    A concession that cannot be verified makes the receipt ``DATA_INVALID``, keeping any earlier reason codes. The
    one exception is a different bet judged with the default concession, which was never written for it: that
    receipt keeps its own verdict and only records that no concession applies.
    """
    spec = result.pop(_SPEC_KEY, None)
    evaluation = result.pop(_EVALUATION_KEY, None)
    pin = EXPECTED_CONCESSION_SHA256 if expected_concession_sha256 is None else expected_concession_sha256
    result["expected_concession_sha256"] = pin if _is_sha256(pin) else None
    if spec is None:
        return result
    judged = _receipt_evaluation(result, spec, evaluation)
    result["flip_distance"] = judged.flip_distance.to_dict()

    concession = _load_concession(concession_file)
    outcome = None
    code = "CONCESSION_FILE_INVALID"
    if concession is not None:
        outcome = evaluate_sealed_concession(concession, judged, expected_commitment_sha256=pin)
        if outcome.verified:
            result["concession_verified"] = True
            result["concession_sha256"] = outcome.commitment_sha256
            result["sealed_concession"] = outcome.to_dict()
            if pin != EXPECTED_CONCESSION_SHA256:
                result["definitive_judgment"] = False
            return result
        code = outcome.reason_codes[0]

    explicit = expected_concession_sha256 is not None or concession_file is not DEFAULT_CONCESSION_FILE
    if _is_other_bet(result["predicate_sha256"], concession) and not explicit:
        if concession is not None:
            code = "CONCESSION_PREDICATE_MISMATCH"
        result["sealed_concession"] = _refused_concession(result, outcome, code, result["flip_distance"])
        return result

    if result["verdict"] != FalsifierVerdict.DATA_INVALID.value:
        _invalid(result, code)
    result["definitive_judgment"] = False
    result["flip_distance"] = _receipt_evaluation(result, spec, None).flip_distance.to_dict()
    result["sealed_concession"] = _refused_concession(result, outcome, code, result["flip_distance"])
    return result


def _load_bet(
    result: dict, bet_file: str | Path, expected_predicate_sha256: str | None
) -> tuple[CompositeFalsifier, dict, datetime] | None:
    """Load the bet and enforce computed == stored == pinned; return ``None`` after marking ``result`` invalid."""
    try:
        document = strict_json(Path(bet_file).read_bytes())
        spec = CompositeFalsifier.from_dict(document)
        computed = spec.predicate_sha256()
        embargo = max(parse_utc_timestamp(clause.embargo_utc) for clause in spec.clauses)
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        _invalid(result, "BET_FILE_INVALID")
        return None
    pinned = REGISTERED_BET_PREDICATE_SHA256 if expected_predicate_sha256 is None else expected_predicate_sha256
    well_formed = _is_sha256(pinned)
    result[_SPEC_KEY] = spec
    result.update(
        falsifier_id=spec.falsifier_id,
        logic=spec.logic,
        predicate_sha256=computed,
        expected_predicate_sha256=pinned if well_formed else None,
        predicate_pin_overridden=pinned != REGISTERED_BET_PREDICATE_SHA256,
        embargo_utc=format_utc(embargo),
        clause_results=_clause_summaries(spec),
    )
    if document.get("predicate_sha256") != computed:
        _invalid(result, "PREDICATE_HASH_MISMATCH")
        return None
    if computed != pinned:
        _invalid(result, "REGISTERED_PREDICATE_HASH_MISMATCH")
        return None
    return spec, document, embargo


def _resolve_clock(as_of: str | datetime | None) -> datetime | None:
    if as_of is None:
        return _real_utc_now()
    if isinstance(as_of, datetime):
        return None if as_of.utcoffset() is None else as_of.astimezone(timezone.utc)
    try:
        return parse_utc_timestamp(as_of)
    except ValueError:
        return None


def _override_requested(result: dict, expected_predicate_sha256: str | None) -> bool:
    """Whether the caller's pin, or the loaded bet's computed digest, differs from the registered predicate."""
    supplied = (expected_predicate_sha256, result["predicate_sha256"])
    return any(digest is not None and digest != REGISTERED_BET_PREDICATE_SHA256 for digest in supplied)


def _pending(result: dict, spec: CompositeFalsifier, now: datetime, embargo: datetime) -> dict:
    pending = evaluate_falsifier(spec, None, now_utc=now)
    if pending.verdict == FalsifierVerdict.PRE_EMBARGO_PENDING:
        result["verdict"] = pending.verdict.value
        result["reason_codes"] = list(pending.reason_codes)
        result["clause_results"] = _clause_summaries(
            spec, [item.to_dict(include_flip_distance=True) for item in pending.clause_results]
        )
        result[_EVALUATION_KEY] = pending
    else:
        # The registered floor is later than the spec's own embargo, so the clauses stay unevaluated.
        result["verdict"] = FalsifierVerdict.PRE_EMBARGO_PENDING.value
        result["reason_codes"] = ["PRE_EMBARGO"]
    result["seconds_until_embargo"] = math.ceil((embargo - now).total_seconds())
    return result


def _judge_release(
    spec: CompositeFalsifier,
    raw: bytes,
    *,
    source_url: str,
    now: datetime,
    result: dict,
    provenance_mode: str,
    authenticated: bool,
) -> dict:
    """Judge one candidate release and return a completed copy of ``result``."""
    result = dict(result)
    result["provenance_mode"] = provenance_mode
    result["evidence_authenticated"] = authenticated
    if len(raw) > MAX_RELEASE_BYTES:
        return _invalid(result, "RELEASE_TOO_LARGE")
    digest = hashlib.sha256(raw).hexdigest()
    result["evidence"] = {
        "sha256_evidence": digest,
        "source_url": _sanitize_url(source_url),
        "byte_length": len(raw),
        "provenance": provenance_mode,
    }
    if not all(is_authorized_domain(source_url, clause.source_authority_domain) for clause in spec.clauses):
        return _invalid(result, "SOURCE_AUTHORITY_MISMATCH")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return _invalid(result, "RELEASE_DECODE_ERROR")
    try:
        release = parse_bls_employment_situation(
            text, expected_release_month=EXPECTED_RELEASE_MONTH, grid_step=PUBLICATION_GRID
        )
        normalized = normalize_release_text(text)
    except BLSReleaseError as exc:
        return _invalid(result, exc.code)
    except (ValueError, ArithmeticError):
        return _invalid(result, "RELEASE_PARSE_ERROR")
    result["release"] = release.to_dict()
    # Release identity must come from the release itself; the judging clock is never substituted for it.
    if not release.usdl_id:
        return _invalid(result, "USDL_ID_MISSING")
    if not release.release_datetime_utc:
        return _invalid(result, "RELEASE_TIMESTAMP_MISSING")
    if BLS_AUTHORITY_MARKER not in normalized:
        return _invalid(result, "BLS_AUTHORITY_MARKER_MISSING")

    records = []
    for clause in spec.clauses:
        binding = METRIC_BINDINGS.get(clause.metric_id)
        if binding is None:
            return _invalid(result, "UNSUPPORTED_METRIC")
        index, month, observed_pass = binding
        revision = release.revisions[index]
        if (revision.month, revision.year) != (month, METRIC_YEAR):
            return _invalid(result, "REVISION_MONTH_MISMATCH")
        if clause.baseline_value is None or revision.previous != clause.baseline_value:
            return _invalid(result, "BASELINE_MISMATCH")
        records.append(
            EvidenceRecord(
                metric_id=clause.metric_id,
                observed_value=revision.delta,
                sha256_evidence=digest,
                source_url=source_url,
                observed_at_utc=release.release_datetime_utc,
                observed_pass=observed_pass,
                evidence_bytes=raw,
            )
        )
    evaluation = evaluate_falsifier(spec, records, now_utc=now)
    result["verdict"] = evaluation.verdict.value
    result["reason_codes"] = list(evaluation.reason_codes)
    result["clause_results"] = _clause_summaries(
        spec, [item.to_dict(include_flip_distance=True) for item in evaluation.clause_results]
    )
    result[_EVALUATION_KEY] = evaluation
    decided = evaluation.verdict in (FalsifierVerdict.FALSIFIER_MET, FalsifierVerdict.NO_NEW_EDITION_HELD)
    result["definitive_judgment"] = decided and authenticated and not result["predicate_pin_overridden"]
    return result


def _local_mode_problem(expected_sha256: str | None, simulate: bool) -> str | None:
    """Return why local evidence cannot be judged as requested, before any of it is read."""
    if expected_sha256 is not None and simulate:
        return "CONFLICTING_EVIDENCE_MODES"
    if expected_sha256 is None:
        return None if simulate else "UNAUTHENTICATED_LOCAL_FILE"
    if not isinstance(expected_sha256, str) or not _SHA256_RE.fullmatch(expected_sha256.lower()):
        return "EXPECTED_SHA256_INVALID"
    return None


def _refuse_local_mode(result: dict, problem: str) -> dict:
    if problem == "UNAUTHENTICATED_LOCAL_FILE":
        result["message"] = UNAUTHENTICATED_HINT
    return _invalid(result, problem)


def _judge_local_bytes(
    spec: CompositeFalsifier,
    raw: bytes,
    *,
    source_url: str,
    now: datetime,
    result: dict,
    expected_sha256: str | None,
) -> dict:
    """Judge local bytes as a pinned archive when a digest is given, otherwise as a simulation."""
    if not isinstance(raw, bytes):
        return _invalid(result, "RELEASE_BYTES_INVALID")
    if len(raw) > MAX_RELEASE_BYTES:
        return _invalid(result, "RELEASE_TOO_LARGE")
    pinned = expected_sha256 is not None
    if pinned:
        digest = hashlib.sha256(raw).hexdigest()
        if digest != expected_sha256.lower():
            result["evidence"] = {"sha256_evidence": digest, "byte_length": len(raw)}
            return _invalid(result, "EXPECTED_SHA256_MISMATCH")
    return _judge_release(
        spec,
        raw,
        source_url=source_url,
        now=now,
        result=result,
        provenance_mode="offline_pinned_release_file" if pinned else "offline_simulation",
        authenticated=pinned,
    )


def evaluate_bet_release_bytes(
    raw_bytes: bytes,
    *,
    bet_path: str | Path = DEFAULT_BET_FILE,
    as_of_utc: str | datetime | None = None,
    source_url: str = DEFAULT_SOURCE_URL,
    expected_sha256: str | None = None,
    simulate: bool = False,
    expected_predicate_sha256: str | None = None,
    concession_file: str | Path = DEFAULT_CONCESSION_FILE,
    expected_concession_sha256: str | None = None,
) -> dict:
    """Judge in-memory release bytes offline, with the same gates as ``--release-file`` and no filesystem writes.

    Args:
        raw_bytes: Release ``.txt`` or ``.htm`` bytes.
        bet_path: Bet document containing the composite falsifier and its stored hash.
        as_of_utc: Evaluation instant (UTC); defaults to the current time.
        source_url: Declared provenance of the bytes.
        expected_sha256: Digest of an archived official release that the bytes must match.
        simulate: Mark the evaluation as a non-definitive offline replay.
        expected_predicate_sha256: Predicate digest to require; defaults to the registered pin.
        concession_file: Sealed concession document.
        expected_concession_sha256: Concession digest to require; defaults to the registered pin. A receipt made
            with a different value is never a definitive judgment.

    Returns:
        The receipt. Exactly one of ``expected_sha256`` and ``simulate`` is required after the embargo.
    """
    result = _resolve_release_bytes(
        raw_bytes,
        bet_path=bet_path,
        as_of_utc=as_of_utc,
        source_url=source_url,
        expected_sha256=expected_sha256,
        simulate=simulate,
        expected_predicate_sha256=expected_predicate_sha256,
    )
    return _seal_receipt(result, concession_file, expected_concession_sha256)


def _resolve_release_bytes(
    raw_bytes: bytes,
    *,
    bet_path: str | Path,
    as_of_utc: str | datetime | None,
    source_url: str,
    expected_sha256: str | None,
    simulate: bool,
    expected_predicate_sha256: str | None,
) -> dict:
    result = _new_receipt()
    loaded = _load_bet(result, bet_path, expected_predicate_sha256)
    if loaded is None:
        return result
    spec, _, embargo = loaded
    now = _resolve_clock(as_of_utc)
    if now is None:
        return _invalid(result, "AS_OF_INVALID")
    result["evaluated_at_utc"] = format_utc(now)
    if now < embargo:
        return _pending(result, spec, now, embargo)
    result["mode"] = "release_bytes"
    problem = _local_mode_problem(expected_sha256, simulate)
    if problem is not None:
        return _refuse_local_mode(result, problem)
    return _judge_local_bytes(
        spec, raw_bytes, source_url=source_url, now=now, result=result, expected_sha256=expected_sha256
    )


def _read_release_file(path: Path) -> bytes:
    if not path.is_file():
        raise OSError("Release file is not a regular file")
    with path.open("rb") as handle:
        return handle.read(MAX_RELEASE_BYTES + 1)


def _try_candidate(
    spec: CompositeFalsifier,
    url: object,
    channel: str,
    *,
    now: datetime,
    result: dict,
    fetcher: Callable[[str], tuple[bytes, str]],
) -> tuple[dict | None, bool]:
    """Fetch and judge one URL; return ``(decision or None, whether primary bytes were received)``."""
    attempt = {"url": _sanitize_url(url) if isinstance(url, str) else None, "channel": channel}
    result["fetch_attempts"].append(attempt)
    if not _is_authorized_https(url, AUTHORITY_DOMAIN):
        attempt["status"] = "FETCH_URL_UNAUTHORIZED"
        return None, False
    result["network_fetch_attempted"] = True
    try:
        raw, final_url = fetcher(url)
    except FetchError as exc:
        attempt["status"] = exc.code
        return None, False
    if not _is_authorized_https(final_url, AUTHORITY_DOMAIN):
        attempt["status"] = "FETCH_REDIRECT_REJECTED"
        return None, False
    judged = _judge_release(
        spec, raw, source_url=final_url, now=now, result=result,
        provenance_mode="direct_https_fetch", authenticated=True,
    )
    if judged["verdict"] == FalsifierVerdict.DATA_INVALID.value:
        attempt["status"] = judged["reason_codes"][0]
        return None, True
    attempt["status"] = "NOVEMBER_2026_RELEASE"
    return judged, True


def _run_live(
    spec: CompositeFalsifier,
    urls: object,
    *,
    now: datetime,
    result: dict,
    fetcher: Callable[[str], tuple[bytes, str]],
    gatherer: Callable[[], Iterable[str]] | None,
) -> dict:
    """Return the first candidate that yields a decision; report invalid only after every candidate fails."""
    attempts: list[dict] = []
    result["fetch_attempts"] = attempts
    if not isinstance(urls, list) or not urls:
        urls = []
        attempts.append({"url": None, "channel": "direct_https", "status": "NO_OFFICIAL_URLS"})

    for url in urls:
        decided, _ = _try_candidate(spec, url, "direct_https", now=now, result=result, fetcher=fetcher)
        if decided is not None:
            return decided

    if gatherer is not None:
        result["network_fetch_attempted"] = True
        try:
            discovered = list(gatherer())
        except Exception as exc:  # Any airlock, transport, or configuration failure means no decision.
            discovered = []
            attempts.append(
                {"url": None, "channel": "gather", "status": "GATHER_UNAVAILABLE", "error_type": type(exc).__name__}
            )
        received_bytes = False
        for item in discovered:
            # Discovery yields URLs only. Any indexed text that arrives with a URL is discarded unread.
            url = item[0] if isinstance(item, tuple) and item else item
            decided, received = _try_candidate(
                spec, url, "gather_discovered_https", now=now, result=result, fetcher=fetcher
            )
            received_bytes = received_bytes or received
            if decided is not None:
                decided["evidence"]["discovered_by"] = "keyless_gather"
                return decided
        if not received_bytes:
            attempts.append({"url": None, "channel": "gather", "status": "GATHER_NO_DIRECT_GOV_BYTES"})

    return _invalid(result, *dict.fromkeys(["LIVE_FETCH_FAILED", *(item["status"] for item in attempts)]))


def verify_bet(
    *,
    bet_file: str | Path = DEFAULT_BET_FILE,
    as_of: str | datetime | None = None,
    live: bool = False,
    release_file: str | Path | None = None,
    source_url: str = DEFAULT_SOURCE_URL,
    use_gather: bool = False,
    expected_sha256: str | None = None,
    simulate: bool = False,
    expected_predicate_sha256: str | None = None,
    fetcher: Callable[[str], tuple[bytes, str]] | None = None,
    gatherer: Callable[[], Iterable[str]] | None = None,
    concession_file: str | Path = DEFAULT_CONCESSION_FILE,
    expected_concession_sha256: str | None = None,
) -> dict:
    """Resolve the bet and return a JSON-serializable receipt.

    Args:
        bet_file: Bet document containing the composite falsifier and its stored hash.
        as_of: Offline replay instant (UTC); forbidden with ``live`` or ``use_gather``.
        live: Fetch the official URLs once the real UTC clock reaches the embargo.
        release_file: Local release to judge after the embargo.
        source_url: Declared provenance of ``release_file``.
        use_gather: Allow keyless URL discovery if direct fetches fail; implies the live gates.
        expected_sha256: Digest of an archived official release that ``release_file`` must match.
        simulate: Judge ``release_file`` as a non-definitive offline replay.
        expected_predicate_sha256: Predicate digest to require; defaults to the registered pin. With ``live`` or
            ``use_gather``, only the registered digest is accepted.
        fetcher: Replacement for the direct HTTPS fetch, for tests.
        gatherer: Replacement for URL discovery, for tests.
        concession_file: Offline only: sealed concession document. ``live`` and ``use_gather`` refuse any other.
        expected_concession_sha256: Offline only: concession digest to require; defaults to the registered pin. A
            receipt made with a different value is never a definitive judgment. ``live`` and ``use_gather`` refuse
            any value, including the registered pin.

    Returns:
        The receipt. Every unverifiable input produces ``DATA_INVALID``.
    """
    concession_override = concession_file is not DEFAULT_CONCESSION_FILE or expected_concession_sha256 is not None
    result = _resolve_bet(
        bet_file=bet_file,
        as_of=as_of,
        live=live,
        release_file=release_file,
        source_url=source_url,
        use_gather=use_gather,
        expected_sha256=expected_sha256,
        simulate=simulate,
        expected_predicate_sha256=expected_predicate_sha256,
        fetcher=fetcher,
        gatherer=gatherer,
        concession_override=concession_override,
    )
    if live or use_gather:
        # A network receipt is sealed with the registered concession only, so a refused override is never read.
        concession_file, expected_concession_sha256 = DEFAULT_CONCESSION_FILE, None
    return _seal_receipt(result, concession_file, expected_concession_sha256)


def _resolve_bet(
    *,
    bet_file: str | Path,
    as_of: str | datetime | None,
    live: bool,
    release_file: str | Path | None,
    source_url: str,
    use_gather: bool,
    expected_sha256: str | None,
    simulate: bool,
    expected_predicate_sha256: str | None,
    fetcher: Callable[[str], tuple[bytes, str]] | None,
    gatherer: Callable[[], Iterable[str]] | None,
    concession_override: bool,
) -> dict:
    network = bool(live or use_gather)
    result = _new_receipt()
    loaded = _load_bet(result, bet_file, expected_predicate_sha256)
    # An alternate predicate carries its own embargo, so it must never reach a network mode.
    if network and _override_requested(result, expected_predicate_sha256):
        return _invalid(result, "PREDICATE_OVERRIDE_FORBIDDEN_WITH_LIVE")
    if network and concession_override:
        return _invalid(result, "CONCESSION_OVERRIDE_FORBIDDEN_WITH_LIVE")
    if loaded is None:
        return result
    spec, document, embargo = loaded
    # The predicate hash does not cover observation fields, and a network decision takes them from fetched bytes only.
    if network and any(
        clause.sha256_evidence is not None or clause.observed_value is not None for clause in spec.clauses
    ):
        return _invalid(result, "BET_OBSERVATION_FORBIDDEN_WITH_LIVE")
    if network:
        embargo = max(embargo, parse_utc_timestamp(REGISTERED_BET_EMBARGO_UTC))
        result["embargo_utc"] = format_utc(embargo)

    if network and as_of is not None:
        return _invalid(result, "AS_OF_FORBIDDEN_WITH_LIVE")
    now = _resolve_clock(as_of)
    if now is None:
        return _invalid(result, "AS_OF_INVALID")
    result["evaluated_at_utc"] = format_utc(now)

    if now < embargo:
        return _pending(result, spec, now, embargo)

    if network and (release_file is not None or expected_sha256 is not None or simulate):
        return _invalid(result, "CONFLICTING_EVIDENCE_MODES")
    if release_file is not None:
        result["mode"] = "release_file"
        problem = _local_mode_problem(expected_sha256, simulate)
        if problem is not None:
            return _refuse_local_mode(result, problem)
        try:
            raw = _read_release_file(Path(release_file))
        except (OSError, ValueError):
            return _invalid(result, "RELEASE_FILE_UNREADABLE")
        return _judge_local_bytes(
            spec, raw, source_url=source_url, now=now, result=result, expected_sha256=expected_sha256
        )
    if network:
        result["mode"] = "live"
        # A decision that could not be sealed is never fetched.
        seal_failure = _registered_seal_failure(spec, result["evaluated_at_utc"])
        if seal_failure is not None:
            return _invalid(result, seal_failure)
        if fetcher is None:
            fetcher = fetch_authorized_https
        if use_gather and gatherer is None:
            gatherer = gather_bls_candidates
        return _run_live(
            spec,
            document.get("official_urls"),
            now=now,
            result=result,
            fetcher=fetcher,
            gatherer=gatherer if use_gather else None,
        )
    result["mode"] = "none"
    return _invalid(result, "LIVE_FETCH_OR_RELEASE_FILE_REQUIRED")


def exit_code_for(result: dict) -> int:
    """Return 2 for ``DATA_INVALID`` and 0 for every other verdict."""
    return 2 if result["verdict"] == FalsifierVerdict.DATA_INVALID.value else 0


def render_receipt(result: dict) -> str:
    """Render the human-readable receipt."""
    lines = [
        "DECEMBER 4, 2026 BLS PRE-REGISTERED BET",
        f"verdict={result['verdict']}",
        f"reason_codes={','.join(result['reason_codes'])}",
        f"predicate_sha256={result['predicate_sha256']}",
        f"expected_predicate_sha256={result['expected_predicate_sha256']}",
        f"predicate_pin_overridden={str(result['predicate_pin_overridden']).lower()}",
        f"embargo_utc={result['embargo_utc']}",
        f"evaluated_at_utc={result['evaluated_at_utc']}",
        f"cost_usd={result['cost_usd']}",
        f"mode={result['mode']}",
        f"network_fetch_attempted={str(result['network_fetch_attempted']).lower()}",
        f"provenance_mode={result['provenance_mode']}",
        f"definitive_judgment={str(result['definitive_judgment']).lower()}",
        f"evidence_authenticated={str(result['evidence_authenticated']).lower()}",
        f"concession_verified={str(result['concession_verified']).lower()}",
        f"concession_sha256={result['concession_sha256']}",
        f"expected_concession_sha256={result['expected_concession_sha256']}",
    ]
    if result["flip_distance"]:
        lines.append(f"flip_distance={result['flip_distance']['summary']}")
    sealed = result["sealed_concession"]
    if sealed:
        lines.append(f"concession_selected_outcome={sealed['selected_outcome'] or 'none'}")
        lines.append(f"concession_reason_codes={','.join(sealed['reason_codes'])}")
        lines.append(f"concession_llm_calls={sealed['llm_calls']}")
        if sealed["selected_text"] is not None:
            lines.append(f"concession_text={sealed['selected_text']}")
    if "message" in result:
        lines.append(f"message={result['message']}")
    if "seconds_until_embargo" in result:
        lines.append(f"seconds_until_embargo={result['seconds_until_embargo']}")
    if result["evidence"]:
        for key in ("sha256_evidence", "source_url", "provenance", "discovered_by"):
            if key in result["evidence"]:
                lines.append(f"{key}={result['evidence'][key]}")
    lines.append(f"clauses (logic={result['logic']}):")
    for clause in result["clause_results"]:
        observed = clause["observed_value"]
        lines.append(
            f"  {clause['metric_id']}: delta {clause['comparator']} {clause['threshold']} "
            f"(prior {clause['baseline_value']}, pass {clause['required_pass']}) "
            f"observed={'none' if observed is None else observed} "
            f"verdict={clause['verdict'] or 'NOT_EVALUATED'}"
        )
        if clause["flip_distance"]:
            lines.append(f"    flip: {clause['flip_distance']['summary']}")
    for attempt in result["fetch_attempts"]:
        lines.append(f"fetch[{attempt['channel']}] {attempt['url']}: {attempt['status']}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    """Run the command-line verifier."""
    parser = argparse.ArgumentParser(description="Resolve the pre-registered December 4, 2026 BLS payroll bet.")
    parser.add_argument("--bet-file", default=str(DEFAULT_BET_FILE), help="Bet JSON document.")
    parser.add_argument("--as-of", help="Offline replay time as ISO-8601 UTC; refused with network modes.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--live", action="store_true", help="Fetch official bls.gov URLs (real clock past embargo).")
    mode.add_argument("--release-file", help="Judge a saved .txt or .htm release (only after the embargo).")
    parser.add_argument("--source-url", default=DEFAULT_SOURCE_URL, help="Declared source of --release-file.")
    local = parser.add_mutually_exclusive_group()
    local.add_argument("--expected-sha256", help="SHA-256 that an archived official --release-file must match.")
    local.add_argument("--simulate", action="store_true", help="Non-definitive offline replay of --release-file.")
    parser.add_argument(
        "--expected-predicate-sha256",
        help="Offline replay only: predicate digest to require; defaults to the registered pin.",
    )
    parser.add_argument(
        "--concession-file",
        help="Offline only: sealed concession JSON; defaults to the registered document. Refused in network modes.",
    )
    parser.add_argument(
        "--expected-concession-sha256",
        help="Offline only: concession digest to require; any value but the registered pin makes the receipt "
        "non-definitive. Refused in network modes.",
    )
    parser.add_argument(
        "--use-gather", action="store_true",
        help="Network mode: keyless bls.gov URL discovery if direct fetches fail; evidence is still fetched directly.",
    )
    parser.add_argument("--json", action="store_true", help="Emit the receipt as JSON.")
    args = parser.parse_args(argv)

    result = verify_bet(
        bet_file=args.bet_file,
        as_of=args.as_of,
        live=args.live,
        release_file=args.release_file,
        source_url=args.source_url,
        use_gather=args.use_gather,
        expected_sha256=args.expected_sha256,
        simulate=args.simulate,
        expected_predicate_sha256=args.expected_predicate_sha256,
        # Identity with the default object is how an explicitly supplied path is recognized.
        concession_file=DEFAULT_CONCESSION_FILE if args.concession_file is None else args.concession_file,
        expected_concession_sha256=args.expected_concession_sha256,
    )
    print(json.dumps(result, indent=2, sort_keys=True) if args.json else render_receipt(result))
    return exit_code_for(result)


if __name__ == "__main__":
    raise SystemExit(main())
