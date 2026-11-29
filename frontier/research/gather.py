"""Unified Castle Gate research acquisition primitive (`frontier gather` & pipeline intake).

Accepts ONLY explicit operator ``UserQuery`` objects constructed at CLI/operator boundaries,
enforces backend historical ``--as-of`` capability allowlists fail-closed, dispatches
searches through airlocked backends (Keenable keyed/public, Federal Register, or Google
Search Grounding), optionally performs Index-Only (``max_age_hours=-1``) fetches with
strict ``--as-of`` protections, and writes sanitized Markdown corpus documents exclusively
into a new/empty directory alongside portable ``GATHER_RECEIPT.json`` and
``SOURCE_MANIFEST.sha256``.
"""

from __future__ import annotations

import hashlib
import os
import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace

from frontier._files import assert_non_symlink_dir, atomic_write, canonical_json
from frontier.config import DEFAULT_MODEL
from frontier.research.airlock import (
    AirlockAdmissionReport,
    AirlockFetchedDocument,
    AirlockViolation,
    FederalRegisterSearchBackend,
    GoogleGroundingAirlockBackend,
    KeenableAirlockBackend,
    TAINT_EXTERNAL_WEB,
    UserQuery,
    _host_excluded,
    _host_matches_site,
    normalize_as_of_rfc3339,
)
from frontier.research.origin import canonical_origin_id
from frontier.safety.audit import AuditTrail, redact_secrets, utc_now
from frontier.safety.budget import BudgetController, BudgetExceededError
from frontier.safety.guardrails import FirewallBlocked
from frontier.safety.killswitch import KillSwitch, KillSwitchTripped
from frontier.search import SearchBackend, SearchHit, SearchQuery, _KEENABLE_API_BASE

GATHER_BACKENDS = (
    "keenable-airlock",
    "keenable-public",
    "federal-register",
    "google",
    "google-grounding",
)
_HISTORICAL_AS_OF_BACKENDS = frozenset({"keenable-airlock", "federal-register"})
_FETCH_FATAL_MARKERS = (
    "http 402",
    "payment required",
    "invalid keenable usage",
    "usage cost metadata",
    "spend ledger",
    "corrupt",
)
_FETCH_QUARANTINE_MARKERS = (
    "quarantined",
    "unsafe",
    "secret or canary",
    "data integrity",
    "surrogate",
    "castle gate",
    "oversized",
    "invalid published_at",
    "invalid acquired_at",
)
_MAX_GATHER_QUERIES = 32
_MAX_FETCH_TOP = 20
_SLUG_RE = re.compile(r"[^a-z0-9]+")


def normalize_gather_backend(kind: str) -> str:
    """Normalize CLI gather backend aliases (`google` -> `google-grounding`) fail-closed."""
    cleaned = (kind or "").strip().lower()
    if cleaned == "google":
        return "google-grounding"
    if cleaned not in GATHER_BACKENDS:
        raise ValueError(
            f"Unsupported gather search backend {kind!r}; choose from {', '.join(GATHER_BACKENDS)}"
        )
    return cleaned


@dataclass(frozen=True)
class GatherResult:
    """Immutable outcome of a Castle Gate `gather_corpus()` acquisition run."""

    out_dir: Path
    sources_dir: Path
    receipt_path: Path
    manifest_path: Path
    receipt_sha256: str
    manifest_sha256: str
    backend: str
    search_queries: int
    admitted_count: int
    quarantined_count: int
    deduplicated_count: int
    fetched_count: int
    estimated_cost_usd: float
    credits_remaining: float | None
    as_of: str | None
    document_paths: tuple[Path, ...]
    receipt: dict


def _safe_slug(text: str, *, max_len: int = 48) -> str:
    slug = _SLUG_RE.sub("-", (text or "").casefold()).strip("-")
    return (slug[:max_len].strip("-") or "source")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def _render_gathered_markdown(
    *,
    title: str,
    url: str,
    source_backend: str,
    published_at: str,
    acquired_at: str,
    origin_id: str,
    body: str,
    fetched_full_body: bool,
    doc_number: str = "",
    correction_of: str = "",
) -> str:
    """Render a sanitized external hit/fetch into clean Markdown readable by `ingest_corpus()`."""
    clean_title = " ".join((title or "External Source").splitlines()).strip()[:200] or "External Source"
    lines = [
        f"# {clean_title}",
        "",
        f"Published: {published_at or 'unknown'}",
        f"Source-URL: {url}",
        f"Source-Backend: {source_backend}",
        f"Acquired-At: {acquired_at or 'unknown'}",
        f"Origin-ID: {origin_id}",
        f"Retrieval-Mode: {'index-only-fetch' if fetched_full_body else 'search-snippet'}",
        f"Taint: {TAINT_EXTERNAL_WEB}",
    ]
    if doc_number:
        lines.append(f"Document-Number: {doc_number}")
    if correction_of:
        lines.append(f"Correction-Of: {correction_of}")
    lines.extend(["", body.strip(), ""])
    return "\n".join(lines)


def _create_gather_backend(
    kind: str,
    *,
    as_of_rfc3339: str | None,
    keenable_api_key: str,
    gemini_api_key: str,
    model: str,
    base_url: str | None,
    budget: BudgetController | None,
    killswitch: KillSwitch | None,
    audit: AuditTrail | None,
    timeout_sec: float,
    workspace_root: Path | None,
    env_file: Path | None,
) -> SearchBackend:
    normalized = normalize_gather_backend(kind)
    if normalized == "keenable-airlock":
        return KeenableAirlockBackend(
            api_key=keenable_api_key if keenable_api_key else None,
            env_file=env_file,
            workspace_root=workspace_root,
            allow_public_fallback=not bool(as_of_rfc3339),
            base_url=base_url or _KEENABLE_API_BASE,
            budget=budget,
            killswitch=killswitch,
            audit=audit,
            timeout_sec=timeout_sec,
        )
    if normalized == "keenable-public":
        return KeenableAirlockBackend(
            api_key="",
            allow_public_fallback=True,
            base_url=base_url or _KEENABLE_API_BASE,
            budget=budget,
            killswitch=killswitch,
            audit=audit,
            timeout_sec=timeout_sec,
        )
    if normalized == "federal-register":
        return FederalRegisterSearchBackend(
            base_url=base_url or "https://www.federalregister.gov",
            killswitch=killswitch,
            audit=audit,
            timeout_sec=timeout_sec,
        )
    if normalized == "google-grounding":
        return GoogleGroundingAirlockBackend(
            api_key=gemini_api_key,
            model=model,
            base_url=base_url,
            budget=budget,
            killswitch=killswitch,
            audit=audit,
            timeout_sec=timeout_sec,
        )
    raise ValueError(f"Unsupported gather backend: {kind!r}")


def _supports_historical_as_of(normalized_kind: str, active_backend: SearchBackend) -> bool:
    """Allowlist backends that cryptographically/structurally enforce historical as_of cutoffs."""
    if isinstance(active_backend, KeenableAirlockBackend):
        return active_backend.tier == "keyed"
    if isinstance(active_backend, FederalRegisterSearchBackend):
        return True
    if isinstance(active_backend, GoogleGroundingAirlockBackend):
        return False
    return normalized_kind in _HISTORICAL_AS_OF_BACKENDS


def _classify_fetch_error(exc: Exception) -> str:
    """Classify fetch errors into 'fatal', 'quarantine', or 'skip' (keep snippet)."""
    if isinstance(exc, (KillSwitchTripped, BudgetExceededError, FirewallBlocked)):
        return "fatal"
    msg = str(exc).casefold()
    if any(marker in msg for marker in _FETCH_FATAL_MARKERS):
        return "fatal"
    if any(marker in msg for marker in _FETCH_QUARANTINE_MARKERS):
        return "quarantine"
    # Temporary HTTP errors (429/500/502/503/504), transport failures, not_stored,
    # and historical policy refusals (non-archive URL / missing fetch acquired_at)
    # preserve the already-verified search snippet rather than dropping clean evidence.
    return "skip"


def gather_corpus(
    *,
    out_dir: Path,
    queries: Sequence[UserQuery],
    search_backend: str = "keenable-airlock",
    as_of: str | None = None,
    fetch_top: int = 0,
    allow_immutable_archive_fetch: bool = False,
    include_domains: Sequence[str] = (),
    exclude_domains: Sequence[str] = (),
    max_results: int = 8,
    mode: str = "pro",
    corrections_only: bool = False,
    keenable_api_key: str = "",
    gemini_api_key: str = "",
    model: str = DEFAULT_MODEL,
    base_url: str | None = None,
    budget: BudgetController | None = None,
    killswitch: KillSwitch | None = None,
    audit: AuditTrail | None = None,
    timeout_sec: float = 30.0,
    workspace_root: Path | None = None,
    env_file: Path | None = None,
    backend: SearchBackend | None = None,
) -> GatherResult:
    """Gather sanitized external sources through Castle Gate airlocks into a new/empty directory."""
    if not queries:
        raise ValueError("gather_corpus requires at least one explicit operator UserQuery")
    if len(queries) > _MAX_GATHER_QUERIES:
        raise ValueError(f"gather_corpus accepts at most {_MAX_GATHER_QUERIES} queries per run")
    if type(fetch_top) is not int or not (0 <= fetch_top <= _MAX_FETCH_TOP):
        raise ValueError(f"fetch_top must be an integer between 0 and {_MAX_FETCH_TOP}")
    if type(max_results) is not int or not (1 <= max_results <= 50):
        raise ValueError("max_results must be an integer between 1 and 50")

    raw_out = Path(out_dir)
    if ".." in raw_out.parts:
        raise ValueError("Parent traversal is not allowed in gather out_dir")
    resolved_out = assert_non_symlink_dir(raw_out)
    # P1-1: Refuse non-empty out_dir so prior gathers or sealed artifacts can never be mixed or overwritten.
    if resolved_out.exists() and any(resolved_out.iterdir()):
        raise ValueError("gather out_dir must be a new or empty directory")

    as_of_rfc3339, as_of_date = normalize_as_of_rfc3339(as_of)
    if as_of_rfc3339 and fetch_top > 0 and not allow_immutable_archive_fetch:
        raise AirlockViolation(
            "Historical --as-of gather stays snippet-only by default; pass "
            "--allow-immutable-archive-fetch to allow Index-Only fetches of dated archive URLs"
        )

    clean_includes = tuple(
        dict.fromkeys(str(d).strip().rstrip(".").lower() for d in include_domains if str(d).strip().rstrip("."))
    )
    clean_excludes = tuple(
        dict.fromkeys(str(d).strip().rstrip(".").lower() for d in exclude_domains if str(d).strip().rstrip("."))
    )

    # P2-5: Enforce UserQuery strictly from CLI/operator boundaries; never accept raw strings below CLI.
    operator_queries: list[UserQuery] = []
    for raw_q in queries:
        if not isinstance(raw_q, UserQuery):
            raise AirlockViolation(
                "gather_corpus queries must be UserQuery instances constructed at a CLI/operator boundary"
            )
        if not isinstance(raw_q.text, str) or not raw_q.text.strip():
            raise ValueError("Each UserQuery must contain non-empty text")
        merged_inc = tuple(dict.fromkeys((*raw_q.include_domains, *clean_includes)))
        merged_exc = tuple(dict.fromkeys((*raw_q.exclude_domains, *clean_excludes)))
        operator_queries.append(
            UserQuery(
                text=raw_q.text.strip(),
                site=raw_q.site,
                include_domains=merged_inc,
                exclude_domains=merged_exc,
                published_after=raw_q.published_after,
                published_before=raw_q.published_before,
            )
        )

    normalized_kind = normalize_gather_backend(search_backend) if backend is None else getattr(backend, "name", search_backend)
    # P0-1: Reject historical --as-of BEFORE instantiating or calling backends that cannot enforce it.
    if as_of_rfc3339 and backend is None and normalized_kind not in _HISTORICAL_AS_OF_BACKENDS:
        raise AirlockViolation(
            f"Backend {normalized_kind!r} cannot enforce historical --as-of={as_of_rfc3339}; refusing live search"
        )

    active_backend = backend or _create_gather_backend(
        normalized_kind,
        as_of_rfc3339=as_of_rfc3339,
        keenable_api_key=keenable_api_key,
        gemini_api_key=gemini_api_key,
        model=model,
        base_url=base_url,
        budget=budget,
        killswitch=killswitch,
        audit=audit,
        timeout_sec=timeout_sec,
        workspace_root=workspace_root,
        env_file=env_file,
    )

    if as_of_rfc3339 and not _supports_historical_as_of(normalized_kind, active_backend):
        raise AirlockViolation(
            f"Backend {normalized_kind!r} cannot enforce historical --as-of={as_of_rfc3339}; refusing live search"
        )
    # P2-6: Fail closed if --fetch-top is requested on a backend that has no fetch_with_receipt.
    if fetch_top > 0 and not hasattr(active_backend, "fetch_with_receipt"):
        raise ValueError(f"--fetch-top is not supported for backend {normalized_kind!r}")

    extra_secrets = tuple(s for s in (keenable_api_key, gemini_api_key) if s)
    if killswitch is not None:
        killswitch.assert_alive("gather", "start gather_corpus")

    query_records: list[dict] = []
    unique_hits: list[tuple[str, SearchHit, UserQuery]] = []
    seen_origins: set[str] = set()
    total_quarantined = 0
    total_deduplicated = 0
    total_cost_usd = 0.0
    total_search_queries = 0
    credits_remaining: float | None = None

    for idx, uq in enumerate(operator_queries, start=1):
        if killswitch is not None:
            killswitch.assert_alive("gather", f"search_query:{idx}")
        sq = SearchQuery(
            query=uq,  # type: ignore[arg-type]
            max_results=max_results,
            site=uq.site,
            include_domains=uq.include_domains,
            exclude_domains=uq.exclude_domains,
            published_after=uq.published_after,
            published_before=uq.published_before,
            as_of_date=as_of_rfc3339 if isinstance(active_backend, (KeenableAirlockBackend, FederalRegisterSearchBackend)) else as_of_date,
            mode=mode,
        )
        if isinstance(active_backend, FederalRegisterSearchBackend):
            report: AirlockAdmissionReport = active_backend.search_with_report(
                sq, corrections_only=corrections_only, as_of_date=as_of_rfc3339,
            )
        elif hasattr(active_backend, "search_with_report"):
            report = active_backend.search_with_report(sq)
        else:
            raise ValueError(
                f"Backend {type(active_backend).__name__} does not implement Castle Gate search_with_report()"
            )

        q_cost = 0.0
        q_reported_searches = 1
        if isinstance(active_backend, KeenableAirlockBackend):
            q_cost = float(active_backend.last_usage.get("cost_usd") or 0.0)
            if active_backend.last_usage.get("credits_remaining") is not None:
                credits_remaining = float(active_backend.last_usage["credits_remaining"])
        elif isinstance(active_backend, GoogleGroundingAirlockBackend):
            # P2-7: Record true Gemini grounding spend & reported webSearchQueries even when 0 hits admitted.
            q_cost = float(getattr(active_backend, "last_cost_usd", 0.0) or 0.0)
            q_reported_searches = max(1, int(getattr(active_backend, "last_search_queries", 0) or 0))
        elif report.hits:
            q_cost = float(report.hits[0].cost_usd or 0.0)

        total_cost_usd += q_cost
        total_search_queries += q_reported_searches
        total_quarantined += int(report.quarantined_count)
        total_deduplicated += int(report.deduplicated_count)

        admitted_new = 0
        for hit in report.hits:
            origin_id = str(hit.metadata.get("origin_id") or canonical_origin_id(SimpleNamespace(url=hit.url)))
            if origin_id in seen_origins:
                total_deduplicated += 1
                continue
            seen_origins.add(origin_id)
            unique_hits.append((origin_id, hit, uq))
            admitted_new += 1

        query_records.append({
            "index": idx,
            "query_sha256": _sha256_text(uq.text),
            "reported_searches": q_reported_searches,
            "admitted": int(report.admitted_count),
            "admitted_unique": admitted_new,
            "quarantined": int(report.quarantined_count),
            "deduplicated": int(report.deduplicated_count),
            "cost_usd": round(q_cost, 6),
            "as_of": as_of_rfc3339,
        })

    if killswitch is not None:
        killswitch.assert_alive("gather", "after_searches")

    fetched_by_origin: dict[str, AirlockFetchedDocument] = {}
    quarantined_origins: set[str] = set()
    fetch_events: list[dict] = []
    if fetch_top > 0 and hasattr(active_backend, "fetch_with_receipt"):
        for origin_id, hit, uq in unique_hits[:fetch_top]:
            if killswitch is not None:
                killswitch.assert_alive("gather", f"fetch:{origin_id[:24]}")
            if isinstance(active_backend, KeenableAirlockBackend):
                active_backend.last_usage = {
                    "cost_usd": 0.0,
                    "credits_remaining": credits_remaining,
                }
            try:
                doc: AirlockFetchedDocument = active_backend.fetch_with_receipt(
                    hit.url,
                    max_age_hours=-1,
                    as_of_date=as_of_rfc3339,
                    allow_immutable_archive_fetch=allow_immutable_archive_fetch,
                )
            except Exception as exc:
                # P2-C: Account for any remote usage billed before an inbound quarantine/error!
                err_cost = 0.0
                if isinstance(active_backend, KeenableAirlockBackend):
                    err_cost = float(active_backend.last_usage.get("cost_usd") or 0.0)
                    if active_backend.last_usage.get("credits_remaining") is not None:
                        credits_remaining = float(active_backend.last_usage["credits_remaining"])
                    total_cost_usd += err_cost
                kind = _classify_fetch_error(exc)
                if kind == "fatal":
                    raise
                safe_reason = redact_secrets(str(exc), extra_secrets=extra_secrets)[:240]
                if kind == "quarantine":
                    quarantined_origins.add(origin_id)
                    total_quarantined += 1
                    fetch_events.append({
                        "url": hit.url,
                        "origin_id": origin_id,
                        "status": "quarantined",
                        "max_age_hours": -1,
                        "cost_usd": round(err_cost, 6),
                        "reason": safe_reason,
                    })
                else:
                    fetch_events.append({
                        "url": hit.url,
                        "origin_id": origin_id,
                        "status": "skipped",
                        "max_age_hours": -1,
                        "cost_usd": round(err_cost, 6),
                        "reason": safe_reason,
                    })
                continue

            # P2-C: Always record billed fetch cost & credits_remaining before post-fetch domain filtering!
            total_cost_usd += float(doc.cost_usd or 0.0)
            if doc.credits_remaining is not None:
                credits_remaining = float(doc.credits_remaining)

            # P2-2: Re-check returned fetch URL against domain filters.
            domain_ok = True
            if uq.site and not _host_matches_site(doc.url, False, uq.site):
                domain_ok = False
            if uq.include_domains and not any(_host_matches_site(doc.url, False, d) for d in uq.include_domains):
                domain_ok = False
            if _host_excluded(doc.url, False, uq.exclude_domains):
                domain_ok = False
            if not domain_ok:
                quarantined_origins.add(origin_id)
                total_quarantined += 1
                fetch_events.append({
                    "url": doc.url,
                    "origin_id": origin_id,
                    "status": "quarantined",
                    "max_age_hours": doc.max_age_hours,
                    "cost_usd": round(float(doc.cost_usd or 0.0), 6),
                    "reason": "Returned fetch URL violated domain allow/exclude filter",
                })
                continue

            fetched_by_origin[origin_id] = doc
            fetch_events.append({
                "url": doc.url,
                "origin_id": origin_id,
                "status": "fetched",
                "index_only": doc.index_only,
                "max_age_hours": doc.max_age_hours,
                "content_sha256": doc.content_sha256,
                "acquired_at": doc.acquired_at,
                "cost_usd": round(float(doc.cost_usd or 0.0), 6),
            })

    if killswitch is not None:
        killswitch.assert_alive("gather", "before_write_outputs")

    os.makedirs(resolved_out, mode=0o700, exist_ok=True)
    sources_dir = assert_non_symlink_dir(resolved_out / "sources")
    os.makedirs(sources_dir, mode=0o700, exist_ok=True)

    doc_paths: list[Path] = []
    doc_records: list[dict] = []
    manifest_entries: list[tuple[str, str]] = []
    seen_final_origins: set[str] = set()

    doc_idx = 0
    for origin_id, hit, _uq in unique_hits:
        if origin_id in quarantined_origins:
            continue
        if killswitch is not None:
            killswitch.assert_alive("gather", f"write_source:{origin_id[:24]}")
        fetched = fetched_by_origin.get(origin_id)
        doc_url = fetched.url if fetched is not None else hit.url
        final_origin = canonical_origin_id(SimpleNamespace(url=doc_url))
        if final_origin in seen_final_origins:
            total_deduplicated += 1
            continue
        seen_final_origins.add(final_origin)

        doc_idx += 1
        doc_title = fetched.title if fetched is not None else hit.title
        doc_body = fetched.text if fetched is not None else hit.snippet
        doc_pub = (fetched.published_at if fetched is not None and fetched.published_at else hit.published_at) or ""
        doc_acq = (fetched.acquired_at if fetched is not None and fetched.acquired_at else hit.acquired_at) or ""
        slug = _safe_slug(doc_title)
        rel_path = f"sources/{doc_idx:02d}_{slug}.md"
        file_path = sources_dir / f"{doc_idx:02d}_{slug}.md"
        rendered = _render_gathered_markdown(
            title=doc_title,
            url=doc_url,
            source_backend=hit.source_backend or normalized_kind,
            published_at=doc_pub,
            acquired_at=doc_acq,
            origin_id=final_origin,
            body=doc_body,
            fetched_full_body=fetched is not None,
            doc_number=str(hit.metadata.get("document_number") or ""),
            correction_of=str(hit.metadata.get("correction_of") or ""),
        )
        raw_bytes = rendered.encode("utf-8")
        atomic_write(file_path, raw_bytes, exclusive=True)
        file_sha = _sha256_bytes(raw_bytes)
        doc_paths.append(file_path)
        manifest_entries.append((rel_path, file_sha))
        doc_records.append({
            "rel_path": rel_path,
            "sha256": file_sha,
            "url": doc_url,
            "origin_id": final_origin,
            "title": doc_title,
            "published_at": doc_pub,
            "acquired_at": doc_acq,
            "source_backend": hit.source_backend or normalized_kind,
            "fetched_full_body": fetched is not None,
            "max_age_hours": fetched.max_age_hours if fetched is not None else None,
            "taint": TAINT_EXTERNAL_WEB,
        })

    if killswitch is not None:
        killswitch.assert_alive("gather", "before_write_receipt")

    receipt: dict = {
        "schema_version": "m14a.gather_receipt.v1",
        "captured_at_utc": utc_now(),
        "backend": normalized_kind,
        "tier": getattr(active_backend, "tier", "public"),
        "as_of": as_of_rfc3339,
        "include_domains": list(clean_includes),
        "exclude_domains": list(clean_excludes),
        "search_queries": total_search_queries,
        "operator_queries": len(query_records),
        "queries": query_records,
        "admitted_count": len(doc_records),
        "quarantined_count": total_quarantined,
        "deduplicated_count": total_deduplicated,
        "fetched_count": len(fetched_by_origin),
        "estimated_cost_usd": round(total_cost_usd, 6),
        "credits_remaining": credits_remaining,
        "sources_dir": "sources",
        "documents": doc_records,
        "fetch_events": fetch_events,
    }
    receipt_bytes = canonical_json(receipt) + b"\n"
    receipt_sha256 = _sha256_bytes(receipt_bytes)
    receipt_path = resolved_out / "GATHER_RECEIPT.json"
    atomic_write(receipt_path, receipt_bytes, exclusive=True)
    manifest_entries.append(("GATHER_RECEIPT.json", receipt_sha256))

    manifest_entries.sort(key=lambda item: item[0])
    manifest_bytes = "".join(f"{digest}  {rel}\n" for rel, digest in manifest_entries).encode("utf-8")
    manifest_sha256 = _sha256_bytes(manifest_bytes)
    manifest_path = resolved_out / "SOURCE_MANIFEST.sha256"
    atomic_write(manifest_path, manifest_bytes, exclusive=True)

    if killswitch is not None:
        killswitch.assert_alive("gather", "after_write_manifest")

    if audit is not None:
        audit.append(
            "research_gather",
            "gather_completed",
            "gather",
            {
                "backend": normalized_kind,
                "search_queries": total_search_queries,
                "admitted_count": len(doc_records),
                "quarantined_count": total_quarantined,
                "fetched_count": len(fetched_by_origin),
                "estimated_cost_usd": round(total_cost_usd, 6),
                "as_of": as_of_rfc3339,
                "receipt_sha256": receipt_sha256,
                "manifest_sha256": manifest_sha256,
            },
        )

    return GatherResult(
        out_dir=resolved_out,
        sources_dir=sources_dir,
        receipt_path=receipt_path,
        manifest_path=manifest_path,
        receipt_sha256=receipt_sha256,
        manifest_sha256=manifest_sha256,
        backend=normalized_kind,
        search_queries=total_search_queries,
        admitted_count=len(doc_records),
        quarantined_count=total_quarantined,
        deduplicated_count=total_deduplicated,
        fetched_count=len(fetched_by_origin),
        estimated_cost_usd=round(total_cost_usd, 6),
        credits_remaining=credits_remaining,
        as_of=as_of_rfc3339,
        document_paths=tuple(doc_paths),
        receipt=receipt,
    )
