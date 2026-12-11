"""Single unattended trigger-to-disposition loop for a sealed claims lockfile ($0.00 stdlib).

``run_reconcile`` runs the lexical falsifier watchdog (a lead only), the Tier 3 filing recheck, and any
operator-supplied typed predicates, then synthesizes one fail-closed disposition. While anything is
still unresolved it writes an Evidence Warrant (``warrant.json``) listing each blocker. The warrant lifts
only after every blocker is positively resolved. Every step is appended to a hash-chained local
``AuditTrail``.

The report and warrant seals are unkeyed SHA-256 digests. They detect edits to a record; they do not
authenticate who wrote it.

A typed predicate result never rewrites a per-claim disposition: claim rows come from the filing recheck
only. The top-level ``disposition`` carries the typed result, and ``typed_affected_claim_ids`` and
``warrant_blocking_claim_ids`` name the claims it reaches. ``carried_reversed_claim_ids`` names claims that an
earlier recheck disproved and that neither this run's claim rows nor a typed predicate account for.

A per-lock state file in ``<state_dir>/warrants/`` numbers each completed decision and holds any proven
reversal. A reversal stays in force until a later run evaluates the same typed predicate over every claim it
reaches and holds it, or rechecks the disproved claims and finds them HELD. A run that proves no reversal of
its own fails closed if a newer reversal was recorded while it was executing. The state file also records the
digests of lifted warrants, so an old ``--warrant-out`` copy cannot reopen a lifted halt. A copy whose digest
has aged out of that history stays settled only if it carries the state's ``state_id`` and this state resolved
every one of its blockers.

Typed evidence comes from the airlock-admitted intake snapshot or from files the operator names beside
``--evidence-json``. Nothing in the feed or challenge directories can declare its own evidence records.
"""

from __future__ import annotations

import contextlib
import errno
import hashlib
import inspect
import json
import os
import re
import stat
import tempfile
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import asdict, fields
from datetime import date, datetime, timezone
from pathlib import Path
from types import MappingProxyType
from typing import Any, NamedTuple, NoReturn
from uuid import uuid4

from frontier._files import (
    assert_non_symlink_dir,
    assert_path_within,
    atomic_write,
    canonical_json,
    directory_fd,
    file_lock,
    open_regular_at,
    read_file,
    resolve_trusted_root,
    safe_component,
    strict_json,
)
from frontier.falsifier import (
    CompositeFalsifier,
    EvidenceRecord,
    FalsifierPredicate,
    decimal_str,
    evaluate_falsifier,
    format_utc,
    lint_draft_arithmetic,
    parse_bls_employment_situation,
    to_decimal,
)
from frontier.freshness import extract_published_at, normalize_as_of_utc
from frontier.learning import record_lesson
from frontier.memory import EditorialMemory
from frontier.pipeline import _resolve_audit_trace, verify_packet
from frontier.publish import publish_packets
from frontier.redline import (
    _assert_safe_output_path,
    _ingest_receipts_safely,
    render_correction_box_html,
    run_recheck,
    verify_claims_lock,
)
from frontier.research.docket import (
    DocketCommitment,
    evaluate_docket_falsifier,
    evaluation_to_dict,
    parse_federal_register_filing,
)
from frontier.safety.audit import AuditTrail, redact_secrets, utc_now
from frontier.safety.killswitch import KillSwitch
from frontier.watchdog import BLOCKED_PREDICATE_REDACTION, run_check_falsifiers

RECONCILE_SCHEMA_VERSION = "frontier-reconcile-v1"
WARRANT_SCHEMA_VERSION = "frontier-evidence-warrant-v1"
STATE_SCHEMA_VERSION = "frontier-reconcile-state-v1"
EXIT_HELD = 0
EXIT_ERROR = 1
EXIT_REVISED = 3
EXIT_UNDER_REVIEW = 4
EXIT_BUDGET = 42
EXIT_KILLED = 130
DISPROVED_RECHECK_STATUSES = frozenset({"SIGN_FLIP", "MAGNITUDE_DRIFT", "QUOTE_DRIFTED"})
UNRESOLVED_RECHECK_STATUSES = frozenset({"UNVERIFIABLE", "SOURCE_QUARANTINED"})

_DISPOSITIONS = frozenset({"HELD", "REVISED", "SPIKED", "UNDER_REVIEW", "HALTED"})
_REVERSALS = ("REVISED", "SPIKED")
_TYPED_KINDS = ("typed_falsifier", "typed_docket")
_SUPERSEDED_MESSAGE = (
    "Concurrent newer REVISED/SPIKED decision superseded this stale snapshot; rerun against latest filings"
)
_TYPED_UNRESOLVED_VERDICTS = frozenset({"PRE_EMBARGO_PENDING", "DATA_INVALID"})
_THEN_VS_NOW_CLASSES = ("CHANGED_MIND", "ORIGINAL_ERROR", "UNDATED_SOURCE_UNRESOLVED")
_CLAIM_ID_LIST_FIELDS = ("typed_affected_claim_ids", "carried_reversed_claim_ids", "warrant_blocking_claim_ids")
# Blocked-claim entries that name every claim rather than one. They are accepted only where they block.
_BROAD_BLOCK_SENTINELS = frozenset({"*", "TYPED_PREDICATE", "WATCHDOG_TRIGGER"})
# State fields listing warrant digests: those issued or read since the last lift, and those already lifted.
_WARRANT_HISTORY_FIELDS = ("open_warrant_shas", "lifted_warrant_shas")
# The oldest digests drop off first. A forgotten copy reopens its halt, which fails closed.
_MAX_WARRANT_HISTORY = 256
_BLOCKER_KINDS = frozenset(
    {
        "claim_unresolved",
        "typed_falsifier",
        "typed_docket",
        "watchdog_trigger",
        "arithmetic_lint",
        "feed_intake_error",
    }
)
_WATCHDOG_QUIET_STATUSES = frozenset({"CLEAR", "WATCH"})
_MAX_FILE_BYTES = 4 * 1024 * 1024
# Half of the read limit, which leaves room for the report that embeds a written warrant.
_MAX_WARRANT_WRITE_BYTES = _MAX_FILE_BYTES // 2
_MAX_INTAKE_FILES = 2000
_MAX_INTAKE_BYTES = 64 * 1024 * 1024
# ``verify_packet`` reads an evidence packet up to this size, so a publication snapshot copies up to it too.
_MAX_PACKET_FILE_BYTES = 16 * 1024 * 1024
_CHALLENGE_PREFIX = "challenge__"
_MANIFEST_NAME = "SOURCE_MANIFEST.sha256"
_PACKET_LOCK_NAME = "draft.claims.lock"
_SITE_LOCK_SUFFIX = ".frontier-publish.lock"
_REPORT_LOCK_SUFFIX = ".frontier-report.lock"
_BLS_TEXT_EXTS = frozenset({".txt", ".md", ".html", ".htm"})
_DOCKET_TEXT_EXTS = frozenset({".txt", ".md"})
_HEX64_RE = re.compile(r"[0-9a-f]{64}")
_STATE_ID_RE = re.compile(r"[0-9a-f]{32}")
_RUN_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
_MANIFEST_LINE_RE = re.compile(r"^([0-9a-fA-F]{64})[ \t]+\*?(?:\./)?(\S.*?)[ \t]*$")
_BLS_METRIC_RE = re.compile(
    r"bls_ces_(?P<mon>[a-z]{3})(?P<year>20\d{2})_"
    r"(?P<kind>second_revision_delta|first_revision_delta|headline_change)"
)
# The same header names as ``frontier.freshness._HEADER_DATE``; ``\r?`` also admits CRLF line endings.
_PRECISE_HEADER_DATE_RE = re.compile(
    r"(?im)^(?:published(?:_at|_date)?|date|updated|last[-_ ]updated|issued)[ \t]*:[ \t]*([^\r\n]{4,80})\r?$"
)
# The same leading date headers that ``extract_published_at`` reads, in the same order of preference.
_PRECISE_DATE_HEADER_RES = (
    _PRECISE_HEADER_DATE_RE,
    re.compile(r'"(?:published_at|published_date|date|updated)"\s*:\s*"([^"]{8,40})"'),
    re.compile(r"<(?:pubDate|published|updated)>([^<]{8,60})</(?:pubDate|published|updated)>", re.I),
)
_PRECISE_STAMP_RE = re.compile(r"(?<![\w-])\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})(?!\w)")
_SOURCE_URL_HEADER_RE = re.compile(r"(?im)^Source-URL:[ \t]*(\S+)[ \t]*\r?$")
# Matches a bare or "www." bls.gov host (also after "@"), never look-alikes such as notbls.gov or bls.gov.example.
_BLS_HOST_RE = re.compile(r"(?<![A-Za-z0-9.-])(?:www\.)?bls\.gov(?![A-Za-z0-9-]|\.[A-Za-z0-9])", re.I)


def _is_hex64(value: object) -> bool:
    return isinstance(value, str) and _HEX64_RE.fullmatch(value) is not None


def _is_state_id(value: object) -> bool:
    return isinstance(value, str) and _STATE_ID_RE.fullmatch(value) is not None


def _is_text_list(value: object) -> bool:
    return isinstance(value, list) and all(isinstance(item, str) and item for item in value)


def compute_reconcile_seal(report: dict[str, Any]) -> str:
    """Canonical SHA-256 of ``report`` excluding ``reconcile_seal_sha256``."""
    payload = {key: value for key, value in report.items() if key != "reconcile_seal_sha256"}
    return hashlib.sha256(canonical_json(payload)).hexdigest()


def compute_warrant_sha256(warrant: dict[str, Any]) -> str:
    """Canonical SHA-256 of ``warrant`` excluding ``warrant_sha256``."""
    payload = {key: value for key, value in warrant.items() if key != "warrant_sha256"}
    return hashlib.sha256(canonical_json(payload)).hexdigest()


def _unknown_claim_id_errors(decision: dict[str, Any], valid_claim_ids: set[str] | frozenset[str]) -> list[str]:
    """Name every field that cites a claim the bound claims lock does not have.

    A reversal or blocked list counts as an explanation of the top-level disposition, so an unknown ID in one
    could otherwise clear every real claim. Offending values are never echoed.
    """
    blockable = valid_claim_ids | _BROAD_BLOCK_SENTINELS
    rows = decision.get("claim_dispositions")
    cited: list[tuple[str, Any, set[str] | frozenset[str]]] = [(
        "claim_dispositions",
        [row.get("claim_id") for row in rows if isinstance(row, dict)] if isinstance(rows, list) else [],
        valid_claim_ids,
    )]
    cited += [
        (name, decision.get(name), blockable if name == "warrant_blocking_claim_ids" else valid_claim_ids)
        for name in _CLAIM_ID_LIST_FIELDS
    ]
    warrant = decision.get("warrant")
    if isinstance(warrant, dict) and warrant.get("status") != "LIFTED":
        cited.append(("warrant.blocking_claim_ids", warrant.get("blocking_claim_ids"), blockable))
    # Values of the wrong type are reported by the structural checks, or block every claim.
    return [
        f"{name} names a claim ID that is not in the claims lock"
        for name, values, allowed in cited
        if isinstance(values, list) and any(isinstance(item, str) and item not in allowed for item in values)
    ]


def verify_reconcile_decision(
    decision: Any, *, expect_lock_seal: str = "", valid_claim_ids: set[str] | frozenset[str] | None = None,
) -> tuple[bool, list[str]]:
    """Fail-closed structural and seal check of a reconcile decision record.

    With ``valid_claim_ids``, every claim the record cites must be one of the bound claims lock's own.
    """
    if not isinstance(decision, dict):
        return False, ["reconcile decision root must be a JSON object"]
    errors: list[str] = []
    if decision.get("schema_version") != RECONCILE_SCHEMA_VERSION:
        errors.append("unexpected reconcile schema_version")
    seal = decision.get("reconcile_seal_sha256")
    if not _is_hex64(seal):
        errors.append("reconcile_seal_sha256 must be a 64-character lowercase hex digest")
    else:
        try:
            expected = compute_reconcile_seal(decision)
        except (TypeError, ValueError, RecursionError):
            errors.append("reconcile decision is not canonically serializable")
        else:
            if seal != expected:
                errors.append("reconcile_seal_sha256 mismatch (decision modified)")
    lock_seal = decision.get("lock_seal_sha256")
    if not _is_hex64(lock_seal):
        errors.append("lock_seal_sha256 must be a 64-character lowercase hex digest")
    elif expect_lock_seal and lock_seal != expect_lock_seal:
        errors.append("reconcile decision is bound to a different claims lock seal")
    disposition = decision.get("disposition")
    if not isinstance(disposition, str) or disposition not in _DISPOSITIONS:
        errors.append("unknown top-level disposition")
    rows = decision.get("claim_dispositions")
    if not isinstance(rows, list):
        errors.append("claim_dispositions must be a list")
    else:
        seen: set[str] = set()
        for index, row in enumerate(rows):
            claim_id = row.get("claim_id") if isinstance(row, dict) else None
            row_disposition = row.get("disposition") if isinstance(row, dict) else None
            if not isinstance(claim_id, str) or not claim_id:
                errors.append(f"claim_dispositions[{index}] has no claim_id")
                continue
            if claim_id in seen:
                errors.append(f"claim_dispositions[{index}] repeats a claim_id")
            seen.add(claim_id)
            if not isinstance(row_disposition, str) or row_disposition not in _DISPOSITIONS:
                errors.append(f"claim_dispositions[{index}] has an unknown disposition")
    for name in _CLAIM_ID_LIST_FIELDS:
        if name in decision and not _is_text_list(decision[name]):
            errors.append(f"{name} must be a list of claim ID strings")
    if valid_claim_ids is not None:
        errors += _unknown_claim_id_errors(decision, valid_claim_ids)
    head = decision.get("audit_head")
    if not isinstance(head, str) or not head:
        errors.append("audit_head must be a non-empty string")
    return not errors, errors


def _parse_utc_instant(value: str) -> datetime:
    """Parse an ISO-8601 date or timestamp at full precision; a value without an offset is read as UTC."""
    parsed = datetime.fromisoformat(re.sub(r"[zZ]$", "+00:00", value.strip()))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _canonical_utc(value: str) -> str:
    """Render an instant with a ``Z`` suffix, keeping any fraction of a second."""
    return _parse_utc_instant(value).isoformat().replace("+00:00", "Z")


def _extract_precise_published_at(text: str) -> str | None:
    """Return a leading ISO-8601 publication stamp in UTC with its fraction of a second intact.

    Date-only, RFC, and embargo headers fall back to ``extract_published_at``.
    """
    head = text[:4096]
    for pattern in _PRECISE_DATE_HEADER_RES:
        # Every match is tried in order of preference, so a placeholder header cannot hide a later timestamp.
        for header in pattern.finditer(head):
            stamp = _PRECISE_STAMP_RE.search(header.group(1))
            if stamp is None:
                continue
            try:
                return format_utc(datetime.fromisoformat(stamp.group(0).replace("Z", "+00:00")))
            except (ValueError, OverflowError):
                continue
    try:
        return extract_published_at(text)
    except (ValueError, OverflowError):
        # An out-of-range header date (e.g. year 9999 with a negative offset) is undated, not a crash.
        return None


def classify_then_vs_now(published_at: str | None, as_of_utc: str | None) -> str:
    """Say whether contradicting evidence postdates the original judgment or was already published."""
    for value in (published_at, as_of_utc):
        if not isinstance(value, str) or not value.strip():
            return "UNDATED_SOURCE_UNRESOLVED"
    published = published_at.strip()
    try:
        judged_at = _parse_utc_instant(as_of_utc)
        if "T" in published:
            postdates = _parse_utc_instant(published) > judged_at
        else:
            postdates = date.fromisoformat(published) > judged_at.date()
    except (TypeError, ValueError, OverflowError):
        return "UNDATED_SOURCE_UNRESOLVED"
    return "CHANGED_MIND" if postdates else "ORIGINAL_ERROR"


# --- Confined input helpers ---


def _input_file(path: Path, label: str) -> Path:
    raw = Path(path)
    if ".." in raw.parts or raw.is_symlink():
        raise ValueError(f"Unsafe {label} path: {path}")
    # The parent chain is checked as written, before resolution can follow a symlinked directory.
    try:
        assert_non_symlink_dir(raw.parent)
    except OSError as exc:
        raise ValueError(f"Unsafe {label} parent directory: {path} ({type(exc).__name__})") from None
    resolved = resolve_trusted_root(raw)
    if not resolved.is_file():
        raise ValueError(f"{label} file does not exist: {resolved}")
    return resolved


def _input_dir(path: Path, label: str) -> Path:
    resolved = assert_non_symlink_dir(Path(path))
    if not resolved.is_dir():
        raise ValueError(f"{label} directory does not exist: {resolved}")
    return resolved


def _canonical_unreachable_path(path: Path) -> Path:
    """Normalize an unreachable path (collapsing leading '//' and resolving nearest reachable ancestor)."""
    raw = str(Path(path).absolute())
    while raw.startswith("//"):
        raw = raw[1:]
    norm = Path(os.path.normpath(raw))
    cur = norm
    tail: list[str] = []
    while cur != cur.parent:
        try:
            resolved = cur.resolve(strict=True)
            for part in reversed(tail):
                resolved = resolved / part
            return resolved
        except (OSError, TimeoutError):
            tail.append(cur.name)
            cur = cur.parent
    return norm


def _assert_outside_warrants(path: Path, warrants_dir: Path) -> None:
    """Refuse an output inside ``<state_dir>/warrants/``, which holds every seal's lockfile, state, and warrant.

    ``path`` must already be resolved by ``_assert_safe_output_path``.
    """
    if path == warrants_dir or path.is_relative_to(warrants_dir):
        raise ValueError(f"Output path ({path}) must not lie inside the per-lock warrants dir ({warrants_dir})")


def _reserve_log_paths(path: Path, **guards: Any) -> Path:
    """Validate a hash-chained log and claim its ``.head`` and ``.lock`` sidecars along with it."""
    safe = _assert_safe_output_path(path, **guards)
    for suffix in (".head", ".lock"):
        _assert_safe_output_path(safe.with_name(safe.name + suffix), **guards)
    return safe


def _read_bounded(path: Path, label: str) -> bytes:
    with read_file(path) as handle:
        data = handle.read(_MAX_FILE_BYTES + 1)
    if len(data) > _MAX_FILE_BYTES:
        raise ValueError(f"{label} exceeds {_MAX_FILE_BYTES}-byte limit")
    return data


def _load_json(path: Path, label: str) -> Any:
    try:
        return strict_json(_read_bounded(path, label))
    except (ValueError, RecursionError) as exc:
        raise ValueError(f"Malformed {label} JSON: {redact_secrets(str(exc))}") from None


class _FeedIntakeLimitError(ValueError):
    """Feed directory exceeded the bounded intake cap; fails closed as UNDER_REVIEW with a warrant."""


def _collect_files(
    root: Path,
    origin: str,
    assert_alive,
    *,
    intake_meta: dict[str, set[str]] | None = None,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Read every regular non-hidden file under ``root`` without following a symlink."""
    files: list[dict[str, Any]] = []
    skipped: list[str] = []
    total = 0
    pending: list[tuple[str, ...]] = [()]
    while pending:
        parts = pending.pop()
        try:
            dir_ctx = directory_fd(root.joinpath(*parts))
            dir_fd = dir_ctx.__enter__()
        except (TimeoutError, OSError):
            if origin == "feed" and parts:
                rel_dir = "/".join(parts)
                skipped.append(f"{origin}:{rel_dir}")
                if intake_meta is not None:
                    intake_meta["dirs"].discard(rel_dir)
                    intake_meta["dir_failed"].add(rel_dir)
                continue
            raise
        try:
            try:
                names = sorted(os.listdir(dir_fd))
            except (TimeoutError, OSError):
                if origin == "feed" and parts:
                    rel_dir = "/".join(parts)
                    skipped.append(f"{origin}:{rel_dir}")
                    if intake_meta is not None:
                        intake_meta["dirs"].discard(rel_dir)
                        intake_meta["dir_failed"].add(rel_dir)
                    continue
                raise
            for name in names:
                if name.startswith("."):
                    continue
                rel = "/".join((*parts, name))
                assert_alive("intake")
                try:
                    info = os.lstat(name, dir_fd=dir_fd)
                except (TimeoutError, OSError):
                    if origin == "feed":
                        skipped.append(f"{origin}:{rel}")
                        continue
                    raise
                if origin == "feed" and parts == () and name == _MANIFEST_NAME and stat.S_ISDIR(info.st_mode):
                    # A directory in the manifest's place is a withheld entry that can vouch for nothing.
                    skipped.append(f"{origin}:{rel}")
                    continue
                if stat.S_ISDIR(info.st_mode):
                    if intake_meta is not None:
                        intake_meta["dirs"].add(rel)
                    pending.append((*parts, name))
                    continue
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                    skipped.append(f"{origin}:{rel}")
                    continue
                try:
                    file_fd = open_regular_at(dir_fd, name, os.O_RDONLY)
                    with os.fdopen(file_fd, "rb") as handle:
                        raw = handle.read(_MAX_FILE_BYTES + 1)
                except (TimeoutError, OSError):
                    if origin == "feed":
                        skipped.append(f"{origin}:{rel}")
                        if intake_meta is not None:
                            intake_meta["reg_failed"].add(rel)
                        continue
                    raise
                if len(raw) > _MAX_FILE_BYTES:
                    if origin == "feed":
                        skipped.append(f"{origin}:{rel}")
                        if intake_meta is not None:
                            intake_meta["reg_failed"].add(rel)
                        continue
                    raise ValueError(f"{origin} file exceeds {_MAX_FILE_BYTES}-byte limit: {redact_secrets(rel)}")
                total += len(raw)
                if len(files) >= _MAX_INTAKE_FILES or total > _MAX_INTAKE_BYTES:
                    if origin == "feed":
                        raise _FeedIntakeLimitError(f"{origin} directory exceeds the bounded intake limit")
                    raise ValueError(f"{origin} directory exceeds the bounded intake limit")
                text = raw.decode("utf-8", errors="replace")
                files.append(
                    {
                        "rel_path": rel,
                        "sha256": hashlib.sha256(raw).hexdigest(),
                        "published_at": _extract_precise_published_at(text),
                        "text": text,
                        "bytes": raw,
                        "origin": origin,
                    }
                )
        finally:
            dir_ctx.__exit__(None, None, None)
    files.sort(key=lambda item: item["rel_path"])
    return files, skipped


def _stage_intake(
    stage_root: Path, feed_files: list[dict], challenge_files: list[dict], skipped_feed: list[str],
) -> None:
    """Copy feed and prefixed challenge files into one private directory for the Castle Gate airlock.

    Each staged item records its ``staged_rel`` name. A skipped (non-regular) feed entry is staged as an
    empty file, which the airlock quarantines, so the recheck still sees that its name was withheld.
    """
    staged: set[str] = set()
    folded: dict[str, str] = {}

    def place(rel_path: str, origin: str, data: bytes) -> str:
        rel = Path(rel_path)
        name = _CHALLENGE_PREFIX + rel.name if origin == "challenge" else rel.name
        target = (rel.parent / name).as_posix()
        if target in staged or folded.setdefault(target.casefold(), origin) != origin:
            raise ValueError("Feed and challenge filenames collide after challenge prefixing")
        staged.add(target)
        atomic_write(assert_path_within(Path(target), stage_root), data, exclusive=True)
        return target

    for item in (*feed_files, *challenge_files):
        item["staged_rel"] = place(item["rel_path"], item["origin"], item["bytes"])
    for rel_path in skipped_feed:
        rel_obj = Path(rel_path)
        target_path = assert_path_within(rel_obj, stage_root)
        ancestors = [p.as_posix() for p in rel_obj.parents if p != Path(".")]
        ancestor_is_file = any(anc in staged or anc.casefold() in folded for anc in ancestors)
        if ancestor_is_file:
            place(f"__withheld_entry_{uuid4().hex[:8]}.txt", "feed", b"")
        elif target_path.is_dir():
            place(f"{rel_path}/__withheld_dir_{uuid4().hex[:8]}.txt", "feed", b"")
        elif rel_path in staged or rel_path.casefold() in folded:
            parent_dir = rel_obj.parent
            prefix = f"{parent_dir.as_posix()}/" if parent_dir != Path(".") else ""
            place(f"{prefix}__withheld_entry_{uuid4().hex[:8]}.txt", "feed", b"")
        else:
            place(rel_path, "feed", b"")


# --- Typed predicate evidence ---


def _evidence_items(payload: Any) -> list[Any]:
    """Normalize a record, a list, a ``{metric_id: record}`` mapping, or an ``{"evidence": ...}`` wrapper."""
    if isinstance(payload, dict) and "evidence" in payload:
        payload = payload["evidence"]
    if isinstance(payload, list):
        return [dict(item) if isinstance(item, dict) else item for item in payload]
    if isinstance(payload, dict):
        if "sha256_evidence" in payload:
            return [dict(payload)]
        if payload and all(isinstance(item, dict) for item in payload.values()):
            return [{"metric_id": key, **item} for key, item in payload.items()]
    raise ValueError("Evidence JSON must be a record, a list of records, or a metric_id mapping")


def _read_confined(base: Path, rel: str, untrusted_roots: tuple[Path, ...]) -> bytes | None:
    candidate = Path(rel)
    if not rel or candidate.is_absolute() or ".." in candidate.parts or "\0" in rel:
        return None
    try:
        target = assert_path_within(candidate, base)
        # Feed and challenge bytes are reachable only through the airlock-admitted snapshot.
        if any(target.is_relative_to(root) for root in untrusted_roots):
            return None
        # read_file opens every path component with O_NOFOLLOW, so a symlink anywhere fails here.
        return _read_bounded(target, "evidence file")
    except (OSError, ValueError):
        return None


def _bind_evidence_bytes(
    items: list[Any],
    base: Path,
    admitted_by_sha: dict[str, dict],
    blocked_shas: set[str],
    untrusted_roots: tuple[Path, ...],
) -> list[Any]:
    """Attach the real bytes behind each operator-declared digest; an unbound record fails evaluation."""
    for item in items:
        if not isinstance(item, dict):
            continue
        item.pop("evidence_bytes", None)
        data: bytes | None = None
        rel = item.get("evidence_path")
        if isinstance(rel, str):
            data = _read_confined(base, rel, untrusted_roots)
        digest = item.get("sha256_evidence")
        if data is None and isinstance(digest, str) and digest in admitted_by_sha:
            data = admitted_by_sha[digest]["bytes"]
        if data is not None and hashlib.sha256(data).hexdigest() not in blocked_shas:
            item["evidence_bytes"] = data
    return items


def _evidence_path_files(items: list[Any], base: Path, untrusted_roots: tuple[Path, ...]) -> list[Path]:
    """Return the confined files that evidence records name by ``evidence_path``, so no output may replace one."""
    targets: list[Path] = []
    for item in items:
        rel = item.get("evidence_path") if isinstance(item, dict) else None
        if not isinstance(rel, str):
            continue
        candidate = Path(rel)
        if not rel or candidate.is_absolute() or ".." in candidate.parts or "\0" in rel:
            continue
        try:
            target = assert_path_within(candidate, base)
            if not target.is_symlink() and not any(target.is_relative_to(root) for root in untrusted_roots):
                targets.append(target)
        except (OSError, ValueError):
            continue
    return targets


def _declared_bls_provenance(text: str, usdl_id: str | None) -> tuple[str | None, str | None]:
    """Return ``(source_url, source_domain)`` only as the filing's own header declares them."""
    head = text[:4096]
    urls = set(_SOURCE_URL_HEADER_RE.findall(head))
    if urls:
        return (urls.pop(), None) if len(urls) == 1 else (None, None)
    if usdl_id and _BLS_HOST_RE.search(head):
        return None, "bls.gov"
    return None, None


def _bls_records(
    clauses: tuple, item: dict, captured_manifests: _CapturedManifests, parse_errors: list[str],
) -> list[EvidenceRecord]:
    # Typed parsers only ever see the text that came out of Castle Gate.
    text = item["clean_text"]
    try:
        release = parse_bls_employment_situation(text)
    except (ValueError, ArithmeticError) as exc:
        code = getattr(exc, "code", type(exc).__name__)
        if code != "RELEASE_TITLE_MISSING":
            parse_errors.append(f"{item['origin']}:{item['rel_path']}: {code}")
        return []
    if item["status"] != "CLEAN":
        # Sanitized text is not the filing as published, so it can neither meet nor hold a typed predicate.
        parse_errors.append(f"{item['origin']}:{item['rel_path']}: SANITIZED_SOURCE_NOT_ADMITTED")
        return []
    source_url, source_domain = _declared_bls_provenance(text, release.usdl_id)
    observed_at = release.release_datetime_utc
    if not observed_at:
        published = _extract_precise_published_at(text)
        if published:
            observed_at = published if "T" in published else normalize_as_of_utc(published)

    records: list[EvidenceRecord] = []
    for clause in clauses:
        match = _BLS_METRIC_RE.fullmatch(clause.metric_id)
        if match is None:
            continue
        wanted = (match["mon"], int(match["year"]))
        value = None
        observed_pass = None
        if match["kind"] == "headline_change":
            if (release.release_month[:3].lower(), release.release_year) == wanted:
                value = release.headline_change
        else:
            index, observed_pass = (
                (0, "second_final_pass")
                if match["kind"] == "second_revision_delta"
                else (1, "first_revision_pass")
            )
            revision = release.revisions[index]
            if (revision.month[:3].lower(), revision.year) == wanted:
                value = revision.delta
        if value is None:
            continue
        records.append(
            EvidenceRecord(
                metric_id=clause.metric_id,
                observed_value=value,
                sha256_evidence=item["sha256"],
                source_url=source_url,
                source_domain=source_domain,
                observed_at_utc=observed_at,
                observed_pass=observed_pass,
                evidence_bytes=item["bytes"],
                evidence_path=item["rel_path"],
            )
        )
    if not records:
        return []
    if item["origin"] != "feed":
        # An untrusted submission cannot name its own issuer.
        parse_errors.append(f"{item['origin']}:{item['rel_path']}: UNTRUSTED_ISSUER_NOT_ADMITTED")
        return []
    digests = captured_manifests.digests
    if digests is not None and digests.get(item["rel_path"]) != item["sha256"]:
        parse_errors.append(f"{item['origin']}:{item['rel_path']}: SOURCE_MANIFEST_UNBOUND")
        return []
    return records


def _record_fields(record: Any) -> dict[str, Any]:
    if isinstance(record, EvidenceRecord):
        return record.to_dict()
    return record if isinstance(record, dict) else {}


def _dedupe_records(records: list[Any]) -> list[Any]:
    """Drop exact restatements only; conflicting records stay and fail evaluation as duplicates."""
    seen: set[tuple[str, ...]] = set()
    unique: list[Any] = []
    for record in records:
        data = _record_fields(record)
        try:
            value = decimal_str(to_decimal(data.get("observed_value"), field="observed_value"))
        except (TypeError, ValueError, ArithmeticError):
            unique.append(record)
            continue
        key = tuple(
            str(part)
            for part in (data.get("metric_id"), value, data.get("sha256_evidence"), data.get("observed_pass"))
        )
        if key not in seen:
            seen.add(key)
            unique.append(record)
    return unique


def _auto_evidence(
    clauses: tuple, admitted: list[dict], captured_manifests: _CapturedManifests, parse_errors: list[str],
) -> list[Any]:
    """Derive records only by parsing admitted BLS releases. JSON files in the intake are never evidence."""
    records: list[Any] = []
    for item in admitted:
        if Path(item["rel_path"]).suffix.casefold() in _BLS_TEXT_EXTS:
            records.extend(_bls_records(clauses, item, captured_manifests, parse_errors))
    return _dedupe_records(records)


def _declared_claim_ids(declared: Any, locked_ids: list[str], label: str) -> list[str]:
    """Return the claims a typed predicate reaches: its declared subset, or every locked claim."""
    if declared is None:
        return list(locked_ids)
    if not _is_text_list(declared) or not declared or not set(declared) <= set(locked_ids):
        raise ValueError(f"{label} claim_ids must be a non-empty list of claim IDs from the claims lock")
    return sorted(set(declared))


def _load_falsifier_spec(path: Path) -> tuple[FalsifierPredicate | CompositeFalsifier, Any]:
    spec_obj = _load_json(path, "falsifier spec")
    if not isinstance(spec_obj, dict):
        raise ValueError("Falsifier spec must be a JSON object")
    # The claim mapping is operator routing, not part of the hashed predicate.
    declared_claims = spec_obj.pop("claim_ids", None)
    if "clauses" in spec_obj:
        spec: FalsifierPredicate | CompositeFalsifier = CompositeFalsifier.from_dict(spec_obj)
    else:
        spec = FalsifierPredicate.from_dict(
            {key: value for key, value in spec_obj.items() if key != "predicate_sha256"}
        )
    if "predicate_sha256" in spec_obj and spec_obj["predicate_sha256"] != spec.predicate_sha256():
        raise ValueError("Falsifier spec predicate_sha256 mismatch")
    return spec, declared_claims


def _load_docket_commitment(path: Path) -> tuple[DocketCommitment, Any]:
    payload = _load_json(path, "docket commitment")
    declared_claims = payload.get("claim_ids") if isinstance(payload, dict) else None
    if isinstance(payload, dict) and isinstance(payload.get("commitment"), dict):
        payload = payload["commitment"]
        inner_claims = payload.get("claim_ids")
        if declared_claims is not None and inner_claims is not None and declared_claims != inner_claims:
            raise ValueError("Docket commitment declares two different claim_ids lists")
        declared_claims = declared_claims if declared_claims is not None else inner_claims
    names = [item.name for item in fields(DocketCommitment)]
    if not isinstance(payload, dict) or not all(isinstance(payload.get(name), str) for name in names):
        raise ValueError(f"Docket commitment requires string fields: {', '.join(names)}")
    return DocketCommitment(**{name: payload[name] for name in names}), declared_claims


class _ManifestRows(list):
    """Parsed ``(name, digest)`` rows carrying strict syntax and UTF-8 flags from the single read."""

    def __init__(
        self,
        rows: Sequence[tuple[str, str]] = (),
        *,
        strict_valid: bool = False,
        has_malformed: bool = False,
        invalid_utf8: bool = False,
    ) -> None:
        super().__init__(rows)
        self.strict_valid = strict_valid
        self.has_malformed = has_malformed
        self.invalid_utf8 = invalid_utf8


def _parse_manifest_bytes(raw: bytes) -> list[tuple[str, str]]:
    """Return the ``(name, digest)`` rows of a source manifest. Bytes that are not UTF-8 raise."""
    text = raw.decode("utf-8", errors="strict")
    matches = (_MANIFEST_LINE_RE.match(line) for line in text.splitlines())
    return [(match.group(2), match.group(1).lower()) for match in matches if match is not None]


def _parse_manifest_bytes_checked(raw: bytes) -> _ManifestRows:
    """Decode and validate a source manifest in one pass without raising on invalid UTF-8."""
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return _ManifestRows((), strict_valid=False, has_malformed=True, invalid_utf8=True)
    rows: list[tuple[str, str]] = []
    has_malformed = False
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = _MANIFEST_LINE_RE.match(line)
        if match is None:
            has_malformed = True
        else:
            rows.append((match.group(2), match.group(1).lower()))
    return _ManifestRows(rows, strict_valid=(bool(rows) and not has_malformed), has_malformed=has_malformed)


def _is_valid_manifest_bytes(raw: bytes) -> bool:
    """Strictly verify a source manifest has UTF-8 text, >=1 valid checksum line, and zero malformed lines."""
    return _parse_manifest_bytes_checked(raw).strict_valid


def _manifest_entries(path: Path) -> list[tuple[str, str]] | None:
    """Return ``(name, digest)`` rows (as ``_ManifestRows``), or ``None`` when nothing exists at ``path``.

    Something that exists but is not a regular file yields no rows, so it can vouch for nothing.
    """
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(info.st_mode):
        return _ManifestRows((), strict_valid=False, has_malformed=False)
    return _parse_manifest_bytes_checked(_read_bounded(path, _MANIFEST_NAME))


class _CapturedManifests(NamedTuple):
    """Both source manifests as they stood at intake. Typed adjudication never reads the live files again."""

    parent_present: bool
    feed_present: bool
    # Read-only feed file name to digest map: ``None`` when neither manifest exists, empty on a conflict.
    digests: Mapping[str, str] | None
    conflict: bool
    parent_valid: bool = False
    in_feed_valid: bool = False
    parent_invalid_utf8: bool = False
    in_feed_invalid_utf8: bool = False


def _inspect_source_manifests(
    feed_dir: Path, feed_files: Sequence[dict[str, Any]], feed_skipped: Sequence[str] = (),
) -> _CapturedManifests:
    """Capture parent and in-feed manifests once, returning digests, conflict status, and strict syntax flags."""
    parent = _manifest_entries(feed_dir.parent / _MANIFEST_NAME) if feed_dir.parent != feed_dir else None
    parent_valid = bool(getattr(parent, "strict_valid", bool(parent))) if parent is not None else False
    parent_malformed = bool(getattr(parent, "has_malformed", False)) if parent is not None else False
    parent_invalid_utf8 = bool(getattr(parent, "invalid_utf8", False)) if parent is not None else False
    feed_manifest = next((item for item in feed_files if item["rel_path"] == _MANIFEST_NAME), None)
    if feed_manifest is not None:
        in_feed = _parse_manifest_bytes_checked(feed_manifest["bytes"])
        in_feed_valid = in_feed.strict_valid
        in_feed_malformed = in_feed.has_malformed
        in_feed_invalid_utf8 = in_feed.invalid_utf8
    elif f"feed:{_MANIFEST_NAME}" in feed_skipped:
        in_feed = _ManifestRows()
        in_feed_valid = False
        in_feed_malformed = False
        in_feed_invalid_utf8 = False
    else:
        in_feed = None
        in_feed_valid = False
        in_feed_malformed = False
        in_feed_invalid_utf8 = False
    if parent is None:
        if in_feed is None:
            return _CapturedManifests(False, False, None, False, False, False, False, False)
        authoritative = in_feed
    else:
        prefix = f"{feed_dir.name}/"
        authoritative = [(name.removeprefix(prefix), digest) for name, digest in parent if name.startswith(prefix)]
    digests: dict[str, str] = {}
    conflict = parent_malformed or in_feed_malformed
    for name, digest in authoritative:
        conflict = digests.setdefault(name, digest) != digest or conflict
    if parent is not None:
        conflict = (
            conflict
            or f"feed:{_MANIFEST_NAME}" in feed_skipped
            or any(digests.get(name) != digest for name, digest in in_feed or [])
        )
    return _CapturedManifests(
        parent is not None,
        in_feed is not None,
        MappingProxyType({} if conflict else digests),
        conflict,
        parent_valid,
        in_feed_valid,
        parent_invalid_utf8,
        in_feed_invalid_utf8,
    )


def _load_source_manifests(
    feed_dir: Path, feed_files: Sequence[dict[str, Any]], feed_skipped: Sequence[str] = (),
) -> _CapturedManifests:
    """Combine the parent and in-feed manifests and map feed file names to their digests.

    A manifest beside the feed directory is authoritative, and only its entries under the feed directory's
    name apply. A manifest inside the feed is used only when there is no parent manifest. An in-feed entry
    that the parent does not repeat exactly, or two digests for one name, voids all manifest provenance.

    Only the parent manifest is read from disk. The in-feed one comes from ``feed_files`` and ``feed_skipped``,
    the intake snapshot, so it matches the filing bytes captured with it.
    """
    return _inspect_source_manifests(feed_dir, feed_files, feed_skipped)


def _docket_filings(
    admitted: list[dict], captured_manifests: _CapturedManifests, parse_errors: list[str], *,
    require_provenance: bool,
) -> list:
    digests = captured_manifests.digests or {}
    filings = []
    for item in admitted:
        if Path(item["rel_path"]).suffix.casefold() not in _DOCKET_TEXT_EXTS:
            continue
        clean = item["status"] == "CLEAN"
        # Without the provenance gate nothing downstream would hold a sanitized filing back, so drop it here.
        if not clean and not require_provenance:
            parse_errors.append(f"{item['origin']}:{item['rel_path']}: SANITIZED_SOURCE_NOT_ADMITTED")
            continue
        text = item["clean_text"]
        # Only unmodified operator feed files inherit manifest provenance, never challenge submissions.
        verified = (
            clean
            and item["origin"] == "feed"
            and digests.get(item["rel_path"]) == item["sha256"]
            and hashlib.sha256(text.encode("utf-8")).hexdigest() == item["sha256"]
        )
        try:
            filings.append(
                parse_federal_register_filing(
                    text,
                    source_path=item["rel_path"],
                    source_sha256=item["sha256"] if verified else "",
                    provenance_verified=None if verified else False,
                )
            )
        except ValueError as exc:
            parse_errors.append(f"{item['origin']}:{item['rel_path']}: {type(exc).__name__}")
    return filings


def _typed_then_vs_now(
    spec_evaluation: dict | None,
    records: list[Any],
    docket_evaluation: dict | None,
    as_of_utc: str,
) -> list[str]:
    """Classify the decisive evidence behind each met typed predicate."""
    observed: list[str | None] = []
    if spec_evaluation is not None and spec_evaluation["verdict"] == "FALSIFIER_MET":
        clause_results = spec_evaluation["clause_results"] or [spec_evaluation]
        met = {row.get("metric_id") for row in clause_results if row["verdict"] == "FALSIFIER_MET"}
        for record in records:
            data = _record_fields(record)
            if data.get("metric_id") in met:
                observed.append(data.get("observed_at_utc"))
    if docket_evaluation is not None and docket_evaluation["verdict"] == "FALSIFIER_MET":
        observed.append(docket_evaluation.get("decisive_publication_date"))
    return [classify_then_vs_now(value, as_of_utc) for value in observed]


def _typed_correction_rows(
    claims: list[dict[str, Any]],
    typed_results: dict[str, dict],
    spec: FalsifierPredicate | CompositeFalsifier | None,
    commitment: DocketCommitment | None,
    falsifier_evaluation: dict | None,
    records: list[Any],
    docket_evaluation: dict | None,
) -> list[dict[str, Any]]:
    """Describe each met typed predicate as correction-page rows, one for every claim it reaches."""
    sentences = {claim["claim_id"]: claim.get("sentence", "") for claim in claims}
    rows: list[dict[str, Any]] = []

    def add(kind: str, **described: str) -> None:
        rows.extend(
            {"claim_id": claim_id, "status": "FALSIFIER_MET", "sentence": sentences.get(claim_id, ""), **described}
            for claim_id in typed_results[kind]["claim_ids"]
        )

    if spec is not None and falsifier_evaluation is not None and falsifier_evaluation["verdict"] == "FALSIFIER_MET":
        clauses = spec.clauses if isinstance(spec, CompositeFalsifier) else (spec,)
        results = falsifier_evaluation["clause_results"] or [falsifier_evaluation]
        # Clause results follow the order of the clauses; only the met ones are decisive.
        for clause, result in zip(clauses, results):
            if result["verdict"] != "FALSIFIER_MET":
                continue
            decisive = next(
                (
                    data for data in map(_record_fields, records)
                    if data.get("metric_id") == clause.metric_id
                    and data.get("sha256_evidence") == result.get("sha256_evidence")
                ),
                {},
            )
            predicate = f"{clause.metric_id} {clause.comparator} {decimal_str(clause.threshold)} {clause.unit}".strip()
            summary = f"Typed falsifier met: {clause.metric_id} observed {result.get('observed_value')}."
            add(
                "typed_falsifier",
                detail=summary,
                new_quote=summary,
                new_source_id=str(
                    decisive.get("evidence_path") or decisive.get("source_url")
                    or decisive.get("source_domain") or ""
                ),
                new_source_sha256=str(result.get("sha256_evidence") or ""),
                falsifier=f"{predicate} (authority {clause.source_authority_domain})",
            )
    if commitment is not None and docket_evaluation is not None and docket_evaluation["verdict"] == "FALSIFIER_MET":
        detail = f"Typed docket falsifier met on {commitment.docket_id}: {docket_evaluation.get('reason', '')}"
        add(
            "typed_docket",
            detail=detail,
            new_quote=str(docket_evaluation.get("decisive_quote") or ""),
            new_source_id=str(docket_evaluation.get("decisive_doc_number") or ""),
            new_source_sha256=str(docket_evaluation.get("decisive_source_sha256") or ""),
            falsifier=f"{commitment.falsifier_statement} (docket {commitment.docket_id})",
        )
    return redact_secrets(rows)


def _carried_correction_rows(
    claims: list[dict[str, Any]],
    carried_proofs: list[dict[str, Any]],
    typed_results: dict[str, dict],
) -> list[dict[str, Any]]:
    """Describe carried typed reversals as correction-page rows, from what the per-lock state recorded.

    A claim that this run's own met predicate already describes under the same identity gets no second row.
    """
    sentences = {claim["claim_id"]: claim.get("sentence", "") for claim in claims}
    shown = {
        (_blocker_key({"kind": kind, "id": result["id"], **result["extra"]}), claim_id)
        for kind, result in typed_results.items() if result["verdict"] == "FALSIFIER_MET"
        for claim_id in result["claim_ids"]
    }
    rows: list[dict[str, Any]] = []
    for proof in carried_proofs:
        if proof["kind"] == "typed_falsifier":
            name = f"typed falsifier predicate_sha256 {proof['id']}"
        else:
            name = f"typed docket {proof['id']} (commitment_sha256 {proof.get('commitment_sha256', '')})"
        summary = f"Carried typed reversal: an earlier run met {name}, and this run did not refute it."
        key = _blocker_key(proof)
        rows.extend(
            {
                "claim_id": claim_id,
                "status": "FALSIFIER_MET",
                "sentence": sentences.get(claim_id, ""),
                "detail": summary,
                "new_quote": summary,
                "falsifier": name,
            }
            for claim_id in proof["claim_ids"] if (key, claim_id) not in shown
        )
    return redact_secrets(rows)


# --- Evidence Warrant ---


def _is_blocker(value: object) -> bool:
    return (
        isinstance(value, dict)
        and isinstance(value.get("kind"), str)
        and value["kind"] in _BLOCKER_KINDS
        and isinstance(value.get("id"), str)
        and isinstance(value.get("commitment_sha256", ""), str)
        and isinstance(value.get("falsifier_sha256", ""), str)
        and isinstance(value.get("predicate_sha256", ""), str)
        and isinstance(value.get("draft_sha256", ""), str)
        and _is_text_list(value.get("claim_ids"))
    )


def _falsifier_digest(alert: dict[str, Any]) -> str:
    """SHA-256 of the falsifier text exactly as the watchdog reported it, before any redaction."""
    return hashlib.sha256(str(alert.get("falsifier", "")).encode("utf-8")).hexdigest()


def _watchdog_predicate_sha256(alert: dict[str, Any]) -> str:
    """SHA-256 over every field behind a watchdog score, as reported, before any redaction."""
    payload = {
        "falsifier": str(alert.get("falsifier", "")),
        "topic": str(alert.get("topic", "")),
        "title": str(alert.get("title", "")),
        "terms": list((alert.get("predicate") or {}).get("terms") or ()),
    }
    return hashlib.sha256(canonical_json(payload)).hexdigest()


def _blocker_key(blocker: dict[str, Any]) -> tuple[str, str, str, str, str, str]:
    """Identify one requirement.

    One docket ID under two commitments is two separate requirements, and so is one watchdog ``run_id`` over
    two falsifier texts or two scored predicates, or one draft filename over two sets of bytes.
    """
    watchdog = blocker["kind"] == "watchdog_trigger"
    return (
        blocker["kind"],
        blocker["id"],
        blocker.get("commitment_sha256", ""),
        blocker.get("falsifier_sha256", "") if watchdog else "",
        blocker.get("predicate_sha256", "") if watchdog else "",
        blocker.get("draft_sha256", "") if blocker["kind"] == "arithmetic_lint" else "",
    )


def _blocker_resolution_id(blocker: dict[str, Any]) -> str:
    """Identify what resolving one blocker settled: its requirement, claims, and provenance term."""
    payload = {
        "key": list(_blocker_key(blocker)),
        "claim_ids": sorted(set(blocker.get("claim_ids") or ())),
        "require_verified_provenance": (
            bool(blocker.get("require_verified_provenance")) if blocker["kind"] == "typed_docket" else False
        ),
    }
    return hashlib.sha256(canonical_json(payload)).hexdigest()


def _load_prior_warrant(path: Path, lock_seal: str) -> dict[str, Any]:
    return _verify_prior_warrant(_load_json(path, "evidence warrant"), lock_seal)


def _verify_prior_warrant(warrant: Any, lock_seal: str) -> dict[str, Any]:
    if not isinstance(warrant, dict) or warrant.get("schema_version") != WARRANT_SCHEMA_VERSION:
        raise ValueError("Existing warrant file is not a frontier evidence warrant")
    if warrant.get("warrant_sha256") != compute_warrant_sha256(warrant):
        raise ValueError("Existing evidence warrant failed its warrant_sha256 check")
    if warrant.get("lock_seal_sha256") != lock_seal:
        raise ValueError("Existing evidence warrant is bound to a different claims lock")
    if not (warrant.get("state_id") is None or _is_state_id(warrant["state_id"])):
        raise ValueError("Existing evidence warrant carries a malformed state_id")
    if warrant.get("status") != "LIFTED":
        blockers = warrant.get("blockers")
        if not isinstance(blockers, list) or not blockers or not all(_is_blocker(item) for item in blockers):
            raise ValueError("Active evidence warrant carries no verifiable blockers, so it cannot be lifted")
    return warrant


def _latest_instant(*values: object) -> str | None:
    """Return the latest readable ISO-8601 instant among ``values``, as written, or ``None``."""
    latest: tuple[datetime, str] | None = None
    for value in values:
        if not isinstance(value, str):
            continue
        try:
            parsed = _parse_utc_instant(value)
        except (ValueError, OverflowError):
            continue
        if latest is None or parsed > latest[0]:
            latest = (parsed, value)
    return None if latest is None else latest[1]


def _issued_at_or_after(warrant: dict[str, Any], instant_utc: str) -> bool:
    """Whether ``warrant`` was issued at or after ``instant_utc``. An unreadable issue time counts as after."""
    try:
        return _parse_utc_instant(warrant["issued_at_utc"]) >= _parse_utc_instant(instant_utc)
    except (KeyError, TypeError, AttributeError, ValueError, OverflowError):
        return True


def _lifted_at(warrant: dict[str, Any] | None) -> object:
    """Return when a LIFTED warrant was lifted, or ``None`` for any other warrant."""
    return warrant.get("lifted_at_utc") if warrant is not None and warrant.get("status") == "LIFTED" else None


def _merge_resolved_times(*maps: Mapping[str, str] | None) -> dict[str, str]:
    """Keep the latest instant per blocker resolution ID, for at most the newest ``_MAX_WARRANT_HISTORY``.

    A dropped entry can no longer supersede a copy, which fails closed.
    """
    latest: dict[str, str] = {}
    for times in maps:
        for key, value in (times or {}).items():
            instant = _latest_instant(latest.get(key), value)
            if _is_hex64(key) and instant is not None:
                latest[key] = instant
    ordered = sorted(latest.items(), key=lambda pair: (_parse_utc_instant(pair[1]), pair[0]))
    return dict(ordered[-_MAX_WARRANT_HISTORY:])


def _compact_resolved_blocker(blocker: dict[str, Any], resolved_at_utc: str) -> dict[str, Any]:
    """Keep only what ``_blocker_resolution_id`` reads, plus when this one blocker was resolved."""
    compact: dict[str, Any] = {
        "kind": blocker["kind"],
        "id": blocker["id"],
        "claim_ids": sorted(set(blocker.get("claim_ids") or ())),
        "resolved_at_utc": resolved_at_utc,
    }
    if blocker["kind"] == "typed_docket":
        compact["commitment_sha256"] = blocker.get("commitment_sha256", "")
        compact["require_verified_provenance"] = bool(blocker.get("require_verified_provenance"))
    elif blocker["kind"] == "watchdog_trigger":
        compact["falsifier_sha256"] = blocker.get("falsifier_sha256", "")
        compact["predicate_sha256"] = blocker.get("predicate_sha256", "")
    elif blocker["kind"] == "arithmetic_lint":
        compact["draft_sha256"] = blocker.get("draft_sha256", "")
    return compact


def _earlier_resolved_blockers(canonical: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Compact what an ACTIVE canonical warrant already resolved, each under its own recorded time.

    No other copy is read here. An entry without a readable time is kept without one, so it can supersede nothing.
    """
    if canonical is None or canonical.get("status") == "LIFTED":
        return []
    resolved = canonical.get("resolved_blockers")
    if not isinstance(resolved, list):
        return []
    earlier: list[dict[str, Any]] = []
    for item in resolved:
        if not _is_blocker(item):
            continue
        compact = _compact_resolved_blocker(item, item.get("resolved_at_utc"))
        if _latest_instant(compact["resolved_at_utc"]) is None:
            del compact["resolved_at_utc"]
        earlier.append(compact)
    return earlier


def _bounded_resolved_blockers(
    entries: list[dict[str, Any]], active_keys: set[tuple[str, str, str, str, str, str]],
) -> list[dict[str, Any]]:
    """Keep the last entry per inactive requirement, oldest first, for at most ``_MAX_WARRANT_HISTORY``.

    An entry without a resolution time counts as oldest.
    """
    latest: dict[tuple[str, str, str, str, str, str], dict[str, Any]] = {}
    for item in entries:
        key = _blocker_key(item)
        latest.pop(key, None)
        latest[key] = item
    unknown = datetime.min.replace(tzinfo=timezone.utc)
    ordered = sorted(
        (item for key, item in latest.items() if key not in active_keys),
        key=lambda item: _parse_utc_instant(item["resolved_at_utc"]) if "resolved_at_utc" in item else unknown,
    )
    return ordered[-_MAX_WARRANT_HISTORY:]


def _resolution_times(blockers: list[dict[str, Any]]) -> dict[str, str]:
    """Map each blocker that carries a readable ``resolved_at_utc`` of its own to that time."""
    return {
        _blocker_resolution_id(item): item["resolved_at_utc"]
        for item in blockers
        if _is_blocker(item) and _latest_instant(item.get("resolved_at_utc")) is not None
    }


def _canonical_resolved_times(canonical: dict[str, Any] | None) -> dict[str, str]:
    """Return the resolution times that a LIFTED canonical warrant records, or ``{}`` for any other.

    The lift time is never used in their place: a blocker may have been resolved long before the lift.
    """
    if canonical is None or canonical.get("status") != "LIFTED":
        return {}
    resolved = canonical.get("resolved_blockers")
    return _resolution_times(resolved) if isinstance(resolved, list) else {}


def _recorded_state_id(state: dict[str, Any], canonical: dict[str, Any] | None) -> str | None:
    """Return the lock's lineage ID from its state, else from its canonical warrant."""
    return state.get("state_id") or (canonical or {}).get("state_id")


def _is_superseded_copy(
    copy: dict[str, Any],
    canonical: dict[str, Any] | None,
    lifted_shas: list[str],
    last_lifted_at_utc: str | None,
    state_id: str | None,
    resolved_blocker_times: Mapping[str, str] | None,
) -> bool:
    """Whether a copy outside the canonical path holds a warrant that has already been lifted.

    A copy whose digest is in the lifted history is superseded. That history is bounded, so a forgotten copy is
    also superseded when all of the following hold: it carries this lock state's ``state_id``; it was issued no
    later than a recorded lift; and this state resolved every one of its blockers no earlier than it was issued.
    The lift is read from a LIFTED canonical warrant and from the lock state, which still holds it after a later
    ACTIVE warrant replaces the canonical one. A lift alone says nothing about an independently issued warrant.
    Anything missing or unreadable leaves the copy active, which fails closed.
    """
    if copy["warrant_sha256"] in lifted_shas:
        return True
    if not _is_state_id(state_id) or copy.get("state_id") != state_id:
        return False
    latest_lift = _latest_instant(_lifted_at(canonical), last_lifted_at_utc)
    blockers = copy.get("blockers")
    if latest_lift is None or not isinstance(blockers, list) or not blockers:
        return False
    if not all(_is_blocker(item) for item in blockers):
        return False
    try:
        resolved = _merge_resolved_times(resolved_blocker_times, _canonical_resolved_times(canonical))
        issued = _parse_utc_instant(copy["issued_at_utc"])
        return issued <= _parse_utc_instant(latest_lift) and all(
            _parse_utc_instant(resolved[_blocker_resolution_id(item)]) >= issued for item in blockers
        )
    except (KeyError, TypeError, AttributeError, ValueError, OverflowError):
        return False


def _load_active_warrants(
    paths: tuple[Path, ...],
    lock_seal: str,
    lifted_shas: list[str],
    last_lifted_at_utc: str | None,
    state_id: str | None,
    resolved_blocker_times: Mapping[str, str] | None,
) -> list[dict[str, Any]]:
    """Return the unlifted warrants at ``paths``. Any file there that fails verification fails closed.

    The first path is the canonical warrant. A later path holding a copy of an already lifted warrant is stale.
    """
    active: list[dict[str, Any]] = []
    canonical: dict[str, Any] | None = None
    for path in paths:
        if not os.path.lexists(path):
            continue
        warrant = _load_prior_warrant(path, lock_seal)
        if path == paths[0]:
            canonical = warrant
        if warrant.get("status") == "LIFTED" or (
            path != paths[0] and _is_superseded_copy(
                warrant, canonical, lifted_shas, last_lifted_at_utc, state_id, resolved_blocker_times
            )
        ):
            continue
        active.append(warrant)
    return active


def _sha_history(*groups) -> list[str]:
    """Deduplicate warrant digests in first-seen order, keeping at most the newest ``_MAX_WARRANT_HISTORY``."""
    return list(dict.fromkeys(item for group in groups for item in group if _is_hex64(item)))[-_MAX_WARRANT_HISTORY:]


def _combine_warrants(warrants: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Fold active warrants into one that keeps every blocker and blocked claim. The first one leads.

    Resolved blockers are never merged. ``_earlier_resolved_blockers`` takes them from the canonical warrant only.
    """
    if not warrants:
        return None
    combined = dict(warrants[0])
    for other in warrants[1:]:
        if other["warrant_sha256"] == combined["warrant_sha256"]:
            continue
        combined["blockers"] = _merge_blockers(combined["blockers"], other["blockers"])
        for name in ("blocking_claim_ids", "falsifier_predicates", "expected_authorities", "reasons"):
            combined[name] = _unique_text([*(combined.get(name) or []), *(other.get(name) or [])])
    return combined


def _prior_blocker_resolved(
    blocker: dict[str, Any],
    *,
    row_dispositions: dict[str, str],
    typed_results: dict[str, dict],
    watchdog_report: dict[str, Any] | None,
    memory_run_ids: set[str],
    draft_checked_clean: bool,
    lock_draft_sha256: str = "",
    superseding_draft_sha256: str = "",
    feed_intake_failed: bool = False,
    checked_feed_rels: set[str] | frozenset[str] = frozenset(),
    checked_feed_dirs: set[str] | frozenset[str] = frozenset(),
    parent_manifest_verified: bool = False,
    in_feed_manifest_verified: bool = False,
    feed_scope_hash: str = "",
) -> bool:
    """Whether this run positively resolved one blocker of an active warrant. Absence of a check never does."""
    kind, blocker_id = blocker["kind"], blocker["id"]
    if kind == "claim_unresolved":
        return row_dispositions.get(blocker_id) in ("HELD", "REVISED", "SPIKED")
    if kind in ("typed_falsifier", "typed_docket"):
        result = typed_results.get(kind)
        if result is None or result["id"] != blocker_id or not result["settled"]:
            return False
        # The claim mapping is outside the predicate's identity, so a rerun mapped elsewhere must not release
        # a claim this blocker holds.
        if not set(blocker.get("claim_ids", ())).issubset(result["claim_ids"]):
            return False
        if kind == "typed_docket":
            # One docket ID can carry different watched dates or provenance terms; neither may weaken.
            if blocker.get("commitment_sha256") != result["extra"]["commitment_sha256"]:
                return False
            if blocker.get("require_verified_provenance") and not result["extra"]["require_verified_provenance"]:
                return False
        return True
    if kind == "watchdog_trigger":
        # Require complete feed intake so an empty/partial timeout snapshot can never clear a live trigger.
        if feed_intake_failed:
            return False
        # Without the digest of what was scored, nothing shows that a later check covers the same predicate.
        predicate_sha = blocker.get("predicate_sha256")
        if not _is_hex64(predicate_sha):
            return False
        # A typed predicate is never bound to a scored position, so only the memory scan can settle this.
        if watchdog_report is None or blocker_id not in memory_run_ids:
            return False
        # A scan that quarantined feed material cannot show that the lead went quiet.
        if watchdog_report["quarantined_feed_sources"]:
            return False
        # The scan must have reported on this position. A skipped position, such as a reversed one, has no
        # alert and so shows nothing. Nor does another memory that reuses the run_id for a different topic, title,
        # falsifier, or term list.
        matching_alerts = [
            alert for alert in watchdog_report["alerts"]
            if alert["run_id"] == blocker_id and _watchdog_predicate_sha256(alert) == predicate_sha
        ]
        return bool(matching_alerts) and all(
            alert["status"] in _WATCHDOG_QUIET_STATUSES for alert in matching_alerts
        )
    if kind == "arithmetic_lint":
        defective_sha = blocker.get("draft_sha256")
        # Without the defective draft's digest, nothing shows that it was not the locked draft.
        if not draft_checked_clean or not _is_hex64(defective_sha):
            return False
        # A different clean draft never repairs the locked one, which needs a corrected draft and a new lock.
        return defective_sha != lock_draft_sha256 or superseding_draft_sha256 == lock_draft_sha256
    if kind == "feed_intake_error":
        if feed_intake_failed or not feed_scope_hash:
            return False
        prefix = f"feed:{feed_scope_hash}:"
        if not blocker_id.startswith(prefix):
            return False
        target = blocker_id.removeprefix(prefix)
        if target == "all":
            if not checked_feed_rels:
                return False
        elif target == "manifest:parent":
            if not parent_manifest_verified:
                return False
        elif target.startswith("file:"):
            target_rel = target.removeprefix("file:")
            if target_rel == _MANIFEST_NAME:
                if not in_feed_manifest_verified:
                    return False
            elif target_rel not in checked_feed_rels:
                return False
        elif target.startswith("dir:"):
            target_rel = target.removeprefix("dir:")
            if target_rel not in checked_feed_dirs:
                return False
        elif target.startswith("entry:"):
            # Unknown-type metadata failure (or legacy R4 entry blocker): must verify at least one real filing
            # at or inside target_rel (or the restored in-feed manifest itself); an empty directory can never lift.
            target_rel = target.removeprefix("entry:")
            dir_prefix = f"{target_rel}/"
            if target_rel == _MANIFEST_NAME:
                if not in_feed_manifest_verified:
                    return False
            elif not (
                target_rel in checked_feed_rels
                or any(rel.startswith(dir_prefix) for rel in checked_feed_rels)
            ):
                return False
        else:
            return False
        return all(
            row_dispositions.get(cid) in ("HELD", "REVISED", "SPIKED")
            for cid in blocker.get("claim_ids", ())
        )
    return False


def _merge_blockers(current: list[dict], carried: list[dict]) -> list[dict]:
    """Combine this run's blockers with unresolved prior ones so no requirement or claim can be shed."""
    merged: dict[tuple[str, str, str, str, str, str], dict] = {}
    for blocker in current:
        key = _blocker_key(blocker)
        if key not in merged:
            merged[key] = dict(blocker)
        else:
            merged[key]["claim_ids"] = sorted(set(merged[key]["claim_ids"]) | set(blocker["claim_ids"]))
    for blocker in carried:
        key = _blocker_key(blocker)
        if key not in merged:
            merged[key] = dict(blocker)
            continue
        entry = merged[key]
        entry["claim_ids"] = sorted(set(entry["claim_ids"]) | set(blocker["claim_ids"]))
        if blocker["kind"] == "typed_docket":
            entry["require_verified_provenance"] = bool(
                blocker.get("require_verified_provenance") or entry.get("require_verified_provenance")
            )
    return list(merged.values())


# --- Per-lock decision state and proven reversals ---


def _is_typed_proof(value: object) -> bool:
    """A met typed predicate. ``id`` is its predicate_sha256 or docket_id."""
    return _is_blocker(value) and value["kind"] in _TYPED_KINDS and bool(value["claim_ids"])


def _is_proven_reversal(value: object) -> bool:
    if not isinstance(value, dict) or value.get("disposition") not in _REVERSALS:
        return False
    proofs = value.get("typed_proofs")
    if not isinstance(proofs, list) or not all(_is_typed_proof(item) for item in proofs):
        return False
    lists = ("typed_affected_claim_ids", "disproved_claim_ids", "then_vs_now")
    if not all(_is_text_list(value.get(name)) for name in lists):
        return False
    # A record that names nothing could never be refuted or applied to a claim.
    return bool(proofs or value["disproved_claim_ids"])


def _load_state(path: Path, lock_seal: str) -> dict[str, Any]:
    """Return the lock's decision state, or ``{}`` when none has been written. Anything malformed fails closed."""
    if not os.path.lexists(path):
        return {}
    state = _load_json(path, "reconcile state")
    if (
        not isinstance(state, dict)
        or state.get("schema_version") != STATE_SCHEMA_VERSION
        or state.get("lock_seal_sha256") != lock_seal
        or type(state.get("seq")) is not int
        or state["seq"] < 1
        or not isinstance(state.get("disposition"), str)
        or state["disposition"] not in _DISPOSITIONS
        or "proven_reversal" not in state
        or not (state["proven_reversal"] is None or _is_proven_reversal(state["proven_reversal"]))
        or not all(
            isinstance(state.get(name, []), list) and all(_is_hex64(item) for item in state.get(name, []))
            for name in _WARRANT_HISTORY_FIELDS
        )
        or not (
            state.get("last_lifted_at_utc") is None
            or _latest_instant(state["last_lifted_at_utc"]) is not None
        )
        or not (state.get("state_id") is None or _is_state_id(state["state_id"]))
        or not (state.get("updated_at_utc") is None or _latest_instant(state["updated_at_utc"]) is not None)
        or not (state.get("warrant_overflow") is None or isinstance(state["warrant_overflow"], bool))
        or not (
            "resolved_blocker_times" not in state
            or (
                isinstance(state["resolved_blocker_times"], dict)
                and all(
                    _is_hex64(key) and _latest_instant(value) is not None
                    for key, value in state["resolved_blocker_times"].items()
                )
            )
        )
    ):
        raise ValueError("Existing reconcile state file is malformed or bound to a different claims lock")
    return state


def lock_publication_halted(state_root: Path, lock_seal: str) -> bool:
    """Whether the lock has an unlifted canonical warrant, a latched warrant overflow, or a non-HELD decision.

    The caller must hold the per-lock ``<state_root>/warrants/<lock_seal>.lock`` until publication is done.
    A state or warrant file that cannot be verified raises, which fails closed.
    """
    warrants = state_root / "warrants"
    state = _load_state(warrants / f"{lock_seal}.state.json", lock_seal)
    warrant_file = warrants / f"{lock_seal}.warrant.json"
    warrant_open = (
        os.path.lexists(warrant_file) and _load_prior_warrant(warrant_file, lock_seal).get("status") != "LIFTED"
    )
    return warrant_open or bool(state and (state["disposition"] != "HELD" or state.get("warrant_overflow")))


def _report_snapshot(path: Path | None) -> tuple[str, bytes]:
    """Return ``(sha256, bytes)`` of the report now at ``path``, or ``("", b"")`` when there is none."""
    if path is None or not os.path.lexists(path):
        return "", b""
    with read_file(path) as handle:
        data = handle.read(_MAX_PACKET_FILE_BYTES + 1)
    if len(data) > _MAX_PACKET_FILE_BYTES:
        raise ValueError(f"Existing report exceeds {_MAX_PACKET_FILE_BYTES}-byte limit")
    return hashlib.sha256(data).hexdigest(), data


def _parse_report_generation(raw: bytes, lock_path: Path) -> int:
    text = raw.strip()
    if len(raw) <= 64:
        if not text:
            return 0
        if text.isascii() and text.isdigit():
            return int(text)
    raise ValueError(f"Corrupted report lock generation counter in {lock_path}")


def _read_report_generation(lock_path: Path) -> int:
    """Return the generation counter stored in a report lockfile. An empty lockfile counts as ``0``."""
    with read_file(lock_path) as handle:
        return _parse_report_generation(handle.read(65), lock_path)


def _bump_report_generation(lock_path: Path) -> int:
    """Advance the generation counter in place. The caller must already hold ``file_lock(lock_path)``.

    The lockfile is never unlinked or replaced, so every holder keeps locking the same inode. Closing this
    separate open file description does not release the caller's ``flock``.
    """
    with directory_fd(lock_path.parent) as parent:
        fd = open_regular_at(parent, lock_path.name, os.O_RDWR)
        with os.fdopen(fd, "r+b") as handle:
            next_gen = _parse_report_generation(handle.read(65), lock_path) + 1
            handle.seek(0)
            handle.write(f"{next_gen}\n".encode("ascii"))
            handle.truncate()
            handle.flush()
            os.fsync(handle.fileno())
            return next_gen


def _report_changed(path: Path | None, initial_sha: str, initial_gen: int, *, lock_path: Path | None) -> bool:
    """Whether ``path`` or its report-lock generation changed since this run started.

    The caller holds ``file_lock(lock_path)``, the report lock. The generation catches a report that was
    written and then retired in between, which leaves the same bytes, or the same absence, that this run first
    saw. ``lock_path`` is ``None`` only when ``path`` is.
    """
    if path is None:
        return False
    current_sha, _ = _report_snapshot(path)
    if current_sha != initial_sha:
        return True
    return _read_report_generation(lock_path) != initial_gen


def _is_held_report_for_lock(data: bytes | None, lock_seal: str) -> bool:
    """Whether ``data`` is a verified HELD reconcile decision for this lock."""
    if data is None:
        return False
    try:
        decision = strict_json(data)
    except (ValueError, RecursionError):
        return False
    valid, _ = verify_reconcile_decision(decision, expect_lock_seal=lock_seal)
    return valid and decision["disposition"] == "HELD"


@contextlib.contextmanager
def _retire_report_on_failure(path: Path, superseded: bytes | None, lock_path: Path) -> Iterator[None]:
    """On any failure in the block, advance the report generation and retire the ``superseded`` report.

    The generation advances even with nothing to unlink, so a run that first saw no report cannot create one
    after this reversal or halt failed. ``path`` is unlinked only if it still holds the ``superseded`` bytes.
    The caller holds ``file_lock(lock_path)``.
    """
    try:
        yield
    except BaseException:
        # No cleanup step may replace the original error, and a failed bump must not skip the unlink.
        with contextlib.suppress(Exception):
            _bump_report_generation(lock_path)
        if superseded is not None:
            with contextlib.suppress(Exception):
                if not path.is_symlink() and path.is_file() and _report_snapshot(path)[1] == superseded:
                    path.unlink(missing_ok=True)
        raise


def _unrefuted_reversal(
    record: dict[str, Any] | None,
    *,
    may_refute: bool,
    row_dispositions: dict[str, str],
    typed_results: dict[str, dict],
) -> dict[str, Any] | None:
    """Return what is left of a recorded reversal after this run, or ``None`` when nothing is.

    A typed proof is refuted only by holding the same predicate or commitment on usable inputs, and a
    disproved claim only by a HELD recheck row. Not running a check never refutes anything.
    """
    if record is None:
        return None
    proofs = [
        proof for proof in record["typed_proofs"]
        if not (
            may_refute
            and typed_results.get(proof["kind"], {}).get("verdict") == "NO_NEW_EDITION_HELD"
            and _prior_blocker_resolved(
                proof,
                row_dispositions=row_dispositions,
                typed_results=typed_results,
                watchdog_report=None,
                memory_run_ids=set(),
                draft_checked_clean=False,
            )
        )
    ]
    disproved_ids = [
        claim_id for claim_id in record["disproved_claim_ids"]
        if not (may_refute and row_dispositions.get(claim_id) == "HELD")
    ]
    if not proofs and not disproved_ids:
        return None
    return {
        **record,
        "typed_proofs": proofs,
        "typed_affected_claim_ids": sorted({claim_id for proof in proofs for claim_id in proof["claim_ids"]}),
        "disproved_claim_ids": disproved_ids,
    }


def _proven_reversal_record(
    disposition: str,
    open_reversal: dict[str, Any] | None,
    typed_results: dict[str, dict],
    disproved_ids: list[str],
    attributions: list[str],
) -> dict[str, Any] | None:
    """Combine this run's proofs with the still-open recorded ones."""
    earlier = open_reversal or {"typed_proofs": [], "disproved_claim_ids": [], "then_vs_now": []}
    met = [
        {"kind": kind, "id": result["id"], "claim_ids": list(result["claim_ids"]), **result["extra"]}
        for kind, result in typed_results.items() if result["verdict"] == "FALSIFIER_MET"
    ]
    proofs = _merge_blockers(met, earlier["typed_proofs"])
    claim_ids = sorted(set(disproved_ids) | set(earlier["disproved_claim_ids"]))
    if not proofs and not claim_ids:
        return None
    return {
        "disposition": disposition,
        "typed_proofs": proofs,
        "typed_affected_claim_ids": sorted({claim_id for proof in proofs for claim_id in proof["claim_ids"]}),
        "disproved_claim_ids": claim_ids,
        "then_vs_now": sorted(set(attributions) | set(earlier["then_vs_now"])),
    }


# --- Publication binding ---


def _check_publishable_packet(packet_dir: Path, draft_sha256: str) -> None:
    """Require one packet to be audit-verified and to carry the locked draft, free of arithmetic findings."""
    label = redact_secrets(packet_dir.name)
    try:
        verify_packet(packet_dir)
        draft_bytes = _read_bounded(packet_dir / "draft.md", "packet draft")
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RuntimeError) as exc:
        raise ValueError(
            f"Publication refused: packet {label} failed verification ({redact_secrets(str(exc))})"
        ) from None
    if hashlib.sha256(draft_bytes).hexdigest() != draft_sha256:
        raise ValueError(f"Publication refused: packet {label} draft.md is not the draft sealed in the claims lock")
    # Sealing a draft does not check its arithmetic, and this run may have linted no draft or a different one.
    if lint_draft_arithmetic(draft_bytes.decode("utf-8")):
        raise ValueError(f"Publication refused: packet {label} draft.md has arithmetic lint findings")


class SidecarObservation(NamedTuple):
    """What preflight keeps of one packet's ``draft.claims.lock``: two digests, never the file's bytes."""

    sidecar_sha256: str  # "" when the file was present but unreadable, which no staged file can match.
    lock_seal_sha256: str  # "" when the file did not verify as a claims lock.


def observe_packet_sidecar(packet_dir: Path) -> SidecarObservation | None:
    """Validate and digest a packet's own ``draft.claims.lock``, or return ``None`` when nothing is there.

    An invalid lock is not refused here. Staging refuses it with its own reason.
    """
    sidecar = packet_dir / _PACKET_LOCK_NAME
    if not os.path.lexists(sidecar):
        return None
    try:
        data = _read_bounded(sidecar, "packet claims lock")
    except (OSError, ValueError):
        # Present but unreadable. It still counts as present.
        return SidecarObservation("", "")
    try:
        parsed = strict_json(data)
        valid, _ = verify_claims_lock(parsed)
        lock_seal = parsed["lock_seal_sha256"] if valid else ""
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        lock_seal = ""
    return SidecarObservation(hashlib.sha256(data).hexdigest(), lock_seal)


def assert_staged_sidecar(staged_dir: Path, expected: SidecarObservation | None) -> None:
    """Require the staged ``draft.claims.lock`` to hash to the digest that preflight observed.

    A sidecar that disappeared would otherwise detach the staged copy from a halted claims lock.
    """
    sidecar = staged_dir / _PACKET_LOCK_NAME
    staged_sha = (
        hashlib.sha256(_read_bounded(sidecar, "packet claims lock")).hexdigest()
        if os.path.lexists(sidecar) else None
    )
    if staged_sha != (None if expected is None else expected.sidecar_sha256):
        raise ValueError(f"Packet {_PACKET_LOCK_NAME} appeared, disappeared, or changed between preflight and staging")


def _verify_publishable_packets(output_dir: Path, draft_sha256: str) -> dict[Path, SidecarObservation | None]:
    """Require every packet that could be published to pass the publication check.

    Returns each packet with the ``draft.claims.lock`` observation made before that check.
    """
    if (output_dir / "receipt.json").is_file():
        packet_dirs = [output_dir]
    elif output_dir.is_dir():
        packet_dirs = [
            child for child in sorted(output_dir.iterdir())
            if child.is_dir() and (child / "receipt.json").is_file() and (child / "draft.md").is_file()
        ]
    else:
        packet_dirs = []
    if not packet_dirs:
        raise ValueError("Publication refused: output_dir holds no editorial packet for the cleared claims lock")
    sidecars = {packet_dir: observe_packet_sidecar(packet_dir) for packet_dir in packet_dirs}
    for packet_dir in packet_dirs:
        _check_publishable_packet(packet_dir, draft_sha256)
    return sidecars


def _copy_packet_files(source: Path, target: Path) -> None:
    """Copy every regular, singly linked file under ``source`` byte for byte without following a symlink.

    Anything else is left out, except at the packet's own ``draft.claims.lock``: leaving that out would detach
    the copy from its lock, so it fails closed.
    """
    count = total = 0
    pending: list[tuple[str, ...]] = [()]
    while pending:
        parts = pending.pop()
        with directory_fd(source.joinpath(*parts)) as dir_fd:
            for name in sorted(os.listdir(dir_fd)):
                info = os.lstat(name, dir_fd=dir_fd)
                regular = stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                if not parts and name == _PACKET_LOCK_NAME and not regular:
                    raise ValueError(f"Packet {_PACKET_LOCK_NAME} must be a regular, singly linked file")
                if stat.S_ISDIR(info.st_mode):
                    pending.append((*parts, name))
                    continue
                if not regular:
                    continue
                with read_file(source.joinpath(*parts, name)) as handle:
                    data = handle.read(_MAX_PACKET_FILE_BYTES + 1)
                count += 1
                total += len(data)
                if len(data) > _MAX_PACKET_FILE_BYTES or count > _MAX_INTAKE_FILES or total > _MAX_INTAKE_BYTES:
                    raise ValueError("Packet exceeds the bounded snapshot limit")
                atomic_write(target.joinpath(*parts, name), data, exclusive=True)


def _copy_packet_trace(packet_dir: Path, staged_dir: Path, traces_dir: Path) -> None:
    """Copy the live packet's audit trace privately and point the staged receipt at that copy.

    A recorded absolute ``audit_path`` would otherwise send staged verification back to the live trace.
    """
    receipt = strict_json(_read_bounded(staged_dir / "receipt.json", "packet receipt"))
    trace = _resolve_audit_trace(packet_dir, receipt["audit_path"])
    staged_trace_path = traces_dir / f"{packet_dir.name}.jsonl"
    for suffix in ("", ".head"):
        with read_file(trace.with_name(trace.name + suffix)) as handle:
            data = handle.read(_MAX_PACKET_FILE_BYTES + 1)
        if len(data) > _MAX_PACKET_FILE_BYTES:
            raise ValueError("Packet audit trace exceeds the bounded snapshot limit")
        atomic_write(staged_trace_path.with_name(staged_trace_path.name + suffix), data, exclusive=True)
    atomic_write(staged_dir / "receipt.json", _pretty_bytes({**receipt, "audit_path": str(staged_trace_path)}))


def stage_packet(packet_dir: Path, stage_root: Path) -> Path:
    """Copy one packet and its audit trace under ``stage_root`` and return the staged packet directory.

    The caller must verify the returned copy, because the copy is what ships.
    """
    staged_dir = stage_root / "output" / packet_dir.name
    _copy_packet_files(packet_dir, staged_dir)
    _copy_packet_trace(packet_dir, staged_dir, stage_root / "traces")
    return staged_dir


def _snapshot_publishable_packets(
    sidecars: dict[Path, SidecarObservation | None], stage_root: Path, draft_sha256: str,
) -> Path:
    """Copy the verified packets into a private directory and return the root that publication may read.

    A packet added to the live directory afterwards is not in this root, so it cannot be published.
    """
    for packet_dir, observed_sidecar in sidecars.items():
        try:
            staged_dir = stage_packet(packet_dir, stage_root)
            assert_staged_sidecar(staged_dir, observed_sidecar)
        except (OSError, ValueError, KeyError, TypeError, AttributeError, RuntimeError) as exc:
            raise ValueError(
                f"Publication refused: packet {redact_secrets(packet_dir.name)} could not be snapshotted "
                f"({redact_secrets(str(exc))})"
            ) from None
        # The copy is what ships, so it has to pass the same check as the packet it came from.
        _check_publishable_packet(staged_dir, draft_sha256)
    return stage_root / "output"


def _staged_lock_seal(staged_dir: Path) -> str:
    """Return the verified seal of a staged packet's own ``draft.claims.lock``, or ``""`` when it has none."""
    sidecar = staged_dir / _PACKET_LOCK_NAME
    if not os.path.lexists(sidecar):
        return ""
    try:
        data = strict_json(_read_bounded(sidecar, "packet claims lock"))
        valid, errors = verify_claims_lock(data)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
        valid, errors = False, [str(exc)]
    if not valid:
        raise ValueError(
            f"Publication refused: packet {redact_secrets(staged_dir.name)} {_PACKET_LOCK_NAME} failed "
            f"verification ({redact_secrets('; '.join(errors))})"
        )
    return data["lock_seal_sha256"]


def _hold_packet_locks(
    publish_root: Path, state_root: Path, lock_seal: str, held_locks: contextlib.ExitStack, *,
    may_wait: bool = True,
) -> None:
    """Refuse publication when a staged packet carries another claims lock that is halted.

    Each such lock is entered on ``held_locks``, so no halt can land on it before publication is done. The
    caller already holds the lock for ``lock_seal``. A caller that also holds a report lock passes
    ``may_wait=False``: claims locks come before report locks, so it must not wait for one.
    """
    labels: dict[str, str] = {}
    for staged_dir in sorted(publish_root.iterdir()):
        seal = _staged_lock_seal(staged_dir)
        if seal and seal != lock_seal:
            labels.setdefault(seal, redact_secrets(staged_dir.name))
    for seal, label in sorted(labels.items()):
        try:
            # Waiting is deadlock-free only in ascending seal order, which ``publish`` also follows. A seal
            # below the one already held is therefore tried without waiting.
            held_locks.enter_context(
                file_lock(state_root / "warrants" / f"{seal}.lock", blocking=may_wait and seal > lock_seal)
            )
        except BlockingIOError:
            raise ValueError(
                f"Publication refused: another run holds claims lock {seal} carried by packet {label}; rerun"
            ) from None
        if lock_publication_halted(state_root, seal):
            raise ValueError(
                f"Publication refused: packet {label} is blocked by active warrant or non-HELD reconcile state "
                f"for claims lock {seal}"
            )


def site_publish_lock_path(site_dir: Path) -> Path:
    """Return the lockfile that serializes every publisher of ``site_dir``, whatever its state directory.

    It sits beside the site. Take it only after every claims lock is held: that one order keeps publishers
    from deadlocking.
    """
    resolved = resolve_trusted_root(site_dir)
    if resolved == resolved.parent or not resolved.name:
        raise ValueError("Site directory must not be the filesystem root")
    return _sibling_lock_path(resolved, _SITE_LOCK_SUFFIX)


def _sibling_lock_path(resolved: Path, suffix: str) -> Path:
    # The name is hashed to a fixed length, so any valid basename has a lockfile within the filename limit.
    return resolved.parent / f".{hashlib.sha256(os.fsencode(resolved.name)).hexdigest()}{suffix}"


def report_lock_path(path: Path) -> Path:
    """Return the lockfile that serializes every writer and reader of the report at ``path``.

    It sits beside the report, so runs under different state directories share it. The lock order is always
    claims lock, then report lock, then site lock. Its content is the report's generation counter.
    """
    resolved = resolve_trusted_root(path)
    if resolved == resolved.parent or not resolved.name:
        raise ValueError("Report path must name a file inside a directory")
    return _sibling_lock_path(resolved, _REPORT_LOCK_SUFFIX)


def _assert_not_site_lock(path: Path) -> None:
    """Refuse an output named like a site publish lockfile or a report lockfile.

    Replacing one would give later holders a different inode to lock. The name alone decides, since this run
    need not know which site or report the lockfile serves.
    """
    if not path.name.startswith("."):
        return
    for suffix, kind in ((_SITE_LOCK_SUFFIX, "site publish"), (_REPORT_LOCK_SUFFIX, "report")):
        if path.name.endswith(suffix):
            raise ValueError(f"Output path ({path}) must not target a {kind} lockfile")


def _publish_with_killswitch(
    stage_pub_root: Path,
    safe_site_dir: Path,
    publish_kwargs: dict[str, Any],
    killswitch: KillSwitch,
    checkpoint: int,
    *,
    render: Callable[..., dict[str, Any]] | None = None,
    before_commit: Callable[[dict[str, Any]], None] | None = None,
    after_site_commit: Callable[[dict[str, Any]], None] | None = None,
    site_lock_path: Path | None = None,
) -> dict[str, Any]:
    """Render into a private directory and commit to ``safe_site_dir`` only while the kill switch stays clear.

    A trip during rendering leaves the live site untouched. The switch is checked again before each file and
    after the last one, and ``index.html`` goes last, so an interrupted commit never installs an index ahead of
    its articles. ``render`` defaults to ``publish_packets`` and receives only the keyword arguments its
    signature names. Every live destination is validated first. Both callbacks receive the final summary:
    ``before_commit`` runs before anything is written to ``safe_site_dir``, and ``after_site_commit`` runs once
    every file is written. A failure during the site writes, in the final switch check, or in
    ``after_site_commit`` rolls the live site back, best effort. ``site_lock_path`` is held from live-site
    validation through any rollback. A file that no longer holds the bytes this call wrote is not rolled back.
    """
    engine = render if render is not None else publish_packets
    supported = inspect.signature(engine).parameters

    def assert_alive(action: str) -> None:
        killswitch.assert_alive("publish", action, since=checkpoint)

    assert_alive("before_render")
    with (
        tempfile.TemporaryDirectory(prefix="frontier-publish-site-") as tmp,
        contextlib.ExitStack() as site_locks,
    ):
        stage_site_root = resolve_trusted_root(Path(tmp)) / "site"
        summary = engine(
            stage_pub_root,
            stage_site_root,
            **{name: value for name, value in publish_kwargs.items() if name in supported},
        )
        pages = sorted(stage_site_root.glob("articles/*.html"))
        index_page = stage_site_root / "index.html"
        if index_page.is_file():
            pages.append(index_page)
        # Held until this call returns or has rolled back. Any claims lock is already held by the caller.
        if site_lock_path is not None:
            site_locks.enter_context(file_lock(site_lock_path))
        # Every destination is confined before the first write.
        site_root = resolve_trusted_root(safe_site_dir)
        commits = [
            (page, assert_path_within(site_root / page.relative_to(stage_site_root), site_root)) for page in pages
        ]

        def live_path(value: object) -> object:
            if not isinstance(value, (str, Path)) or not Path(value).is_relative_to(stage_site_root):
                return value
            return str(site_root / Path(value).relative_to(stage_site_root))

        committed = {**summary}
        for name in ("index_path", "site_dir"):
            if name in committed:
                committed[name] = live_path(committed[name])
        if "articles" in committed:
            committed["articles"] = [
                {**article, "html_path": live_path(article["html_path"])} if "html_path" in article else article
                for article in committed["articles"]
            ]

        # A destination of the wrong type is refused before ``before_commit`` records anything.
        def require_type(path: Path, is_expected: Callable[[Path], bool], kind: str) -> None:
            if os.path.lexists(path) and (path.is_symlink() or not is_expected(path)):
                raise ValueError(f"Live site path must be a real {kind}: {redact_secrets(str(path))}")

        require_type(site_root, Path.is_dir, "directory")
        has_articles = (stage_site_root / "articles").is_dir()
        if has_articles:
            articles_dir = assert_path_within(site_root / "articles", site_root)
            require_type(articles_dir, Path.is_dir, "directory")
        for _, target in commits:
            require_type(target, Path.is_file, "file")
        assert_alive("before_commit_site")
        if before_commit is not None:
            before_commit(committed)

        backups: dict[Path, bytes | None] = {}
        for _, target in commits:
            backups[target] = None
            if os.path.lexists(target):
                with read_file(target) as handle:
                    backups[target] = handle.read()
        created_site_root = not os.path.lexists(site_root)
        created_articles_dir = has_articles and not os.path.lexists(articles_dir)
        written_bytes: dict[Path, bytes] = {}
        try:
            if has_articles:
                assert_alive("commit_site_file")
                articles_dir.mkdir(parents=True, exist_ok=True)
            for page, target in commits:
                with read_file(page) as handle:
                    data = handle.read()
                assert_alive("commit_site_file")
                # Recorded first: a write can fail after it has already replaced the file.
                written_bytes[target] = data
                atomic_write(target, data)
            # A trip during the last write must stop the run before anything records it as complete.
            assert_alive("after_commit_site")
            if after_site_commit is not None:
                after_site_commit(committed)
        except BaseException:
            # One failed restore must not stop the others or replace the original error.
            for target in reversed(written_bytes):
                with contextlib.suppress(Exception):
                    # Compare before restoring. Publishers of this site share its lock, but whatever any other
                    # writer has since put here must stay.
                    if target.is_symlink() or not target.is_file():
                        continue
                    with read_file(target) as handle:
                        if handle.read() != written_bytes[target]:
                            continue
                    previous = backups[target]
                    if previous is None:
                        target.unlink(missing_ok=True)
                    else:
                        atomic_write(target, previous)
            # ``rmdir`` removes only an empty directory. The inner one goes first.
            if created_articles_dir:
                with contextlib.suppress(OSError):
                    articles_dir.rmdir()
            if created_site_root:
                with contextlib.suppress(OSError):
                    site_root.rmdir()
            raise
    return committed


def _unique_text(values) -> list[str]:
    return list(dict.fromkeys(value for value in values if isinstance(value, str) and value.strip()))


def _newest_text(values) -> list[str]:
    """Return the newest ``_MAX_WARRANT_HISTORY`` unique values, oldest first.

    A repeated value takes its latest position, so restating an old value keeps it from aging out.
    """
    return _unique_text(reversed(list(values)))[:_MAX_WARRANT_HISTORY][::-1]


def _json_ready(value: dict[str, Any]) -> dict[str, Any]:
    return json.loads(canonical_json(redact_secrets(value)))


def _pretty_bytes(value: dict[str, Any]) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("utf-8")


def _fit_warrant_to_size_budget(
    warrant: dict[str, Any], max_bytes: int = _MAX_WARRANT_WRITE_BYTES,
) -> dict[str, Any]:
    """Return ``warrant`` trimmed so that, once sealed, it serializes to at most ``max_bytes``.

    Only history and display lists lose entries, oldest first. Active ``blockers`` are never touched, so a
    warrant that is still too large raises instead of being written in a form no later run could load.
    """
    fitted = dict(warrant)

    def serialized_len() -> int:
        return len(_pretty_bytes({**fitted, "warrant_sha256": "0" * 64}))

    size = serialized_len()
    for name in ("resolved_blockers", "falsifier_predicates", "expected_authorities", "reasons"):
        entries = fitted.get(name)
        if size <= max_bytes or not entries:
            continue
        # Binary search for the fewest oldest entries to drop. Dropping all of them is the upper bound.
        low, high = 1, len(entries)
        while low < high:
            middle = (low + high) // 2
            fitted[name] = entries[middle:]
            if serialized_len() <= max_bytes:
                high = middle
            else:
                low = middle + 1
        fitted[name] = entries[low:]
        size = serialized_len()
    if size > max_bytes:
        raise ValueError(f"Evidence warrant exceeds {max_bytes}-byte limit")
    return fitted


def _fit_state_to_size_budget(state: dict[str, Any], max_bytes: int = _MAX_FILE_BYTES) -> dict[str, Any]:
    """Return ``state`` trimmed to serialize to at most ``max_bytes``, dropping the oldest history first.

    A forgotten resolution time or warrant digest can no longer release a copy, which fails closed.
    """
    fitted = dict(state)
    size = len(_pretty_bytes(fitted))
    for name in ("resolved_blocker_times", "lifted_warrant_shas", "open_warrant_shas"):
        while size > max_bytes and fitted.get(name):
            history = fitted[name]
            drop = (len(history) + 1) // 2
            # ``resolved_blocker_times`` is keyed by digest, so its age comes from its values, not its key order.
            fitted[name] = (
                dict(sorted(history.items(), key=lambda pair: (_parse_utc_instant(pair[1]), pair[0]))[drop:])
                if isinstance(history, dict) else history[drop:]
            )
            size = len(_pretty_bytes(fitted))
    if size > max_bytes:
        raise ValueError(f"Reconcile state exceeds {max_bytes}-byte limit")
    return fitted


def _state_bytes(state: dict[str, Any]) -> bytes:
    return _pretty_bytes(_fit_state_to_size_budget(_json_ready(state)))


def run_reconcile(
    lock_path: Path,
    feed_dir: Path,
    *,
    memory_dir: Path | None = None,
    challenge_dir: Path | None = None,
    falsifier_spec_path: Path | None = None,
    evidence_json_path: Path | None = None,
    docket_commitment_path: Path | None = None,
    expect_seal: str = "",
    as_of_utc: str | None = None,
    now_utc: str | None = None,
    warrant_path: Path | None = None,
    out_path: Path | None = None,
    correction_html_path: Path | None = None,
    superseding_draft_path: Path | None = None,
    lessons_path: Path | None = None,
    record_lessons: bool = False,
    site_dir: Path | None = None,
    output_dir: Path | None = None,
    audit_out: Path | None = None,
    state_dir: Path | None = None,
    killswitch: KillSwitch | None = None,
    run_id: str = "",
    require_verified_docket_provenance: bool | None = None,
) -> dict[str, Any]:
    """Run one trigger-to-disposition pass over a verified claims lock and return the sealed report."""
    op_ks = killswitch if killswitch is not None else KillSwitch(state_dir or Path("state"), Path.cwd())
    checkpoint = op_ks.checkpoint("reconcile", "start")

    def assert_alive(stage_name: str) -> None:
        op_ks.assert_alive("reconcile", stage_name, since=checkpoint)

    # --- Inputs and outputs are all validated before any work or write ---
    resolved_lock = _input_file(lock_path, "claims lock")
    feed_lookup_error = ""
    try:
        resolved_feed = _input_dir(feed_dir, "feed")
    except TimeoutError as exc:
        feed_lookup_error = f"feed_lookup_error: {redact_secrets(str(exc) or type(exc).__name__)}"
        resolved_feed = _canonical_unreachable_path(Path(feed_dir))
    except OSError as exc:
        if exc.errno in {
            errno.EACCES, errno.EPERM, errno.ETIMEDOUT, errno.EIO, errno.ESTALE,
            errno.EHOSTUNREACH, errno.ENETUNREACH, errno.EAGAIN, errno.EBUSY,
        }:
            feed_lookup_error = f"feed_lookup_error: {redact_secrets(str(exc) or type(exc).__name__)}"
            resolved_feed = _canonical_unreachable_path(Path(feed_dir))
        else:
            raise
    resolved_memory = _input_dir(memory_dir, "memory") if memory_dir is not None else None
    resolved_challenge = _input_dir(challenge_dir, "challenge") if challenge_dir is not None else None
    if resolved_challenge is not None and (
        resolved_challenge.is_relative_to(resolved_feed) or resolved_feed.is_relative_to(resolved_challenge)
    ):
        raise ValueError("Feed and challenge directories must not overlap or nest")
    resolved_spec = (
        _input_file(falsifier_spec_path, "falsifier spec") if falsifier_spec_path is not None else None
    )
    resolved_evidence = (
        _input_file(evidence_json_path, "evidence JSON") if evidence_json_path is not None else None
    )
    resolved_docket = (
        _input_file(docket_commitment_path, "docket commitment") if docket_commitment_path is not None else None
    )
    resolved_draft = (
        _input_file(superseding_draft_path, "superseding draft") if superseding_draft_path is not None else None
    )
    if resolved_evidence is not None and resolved_spec is None:
        raise ValueError("Evidence JSON requires a falsifier spec")

    # The manifest beside the feed vouches for filings, so no output may replace it or create one.
    parent_manifest = resolved_feed.parent / _MANIFEST_NAME if resolved_feed.parent != resolved_feed else None
    parent_manifest_stat_ok = False
    feed_manifest_lookup_error = ""
    if parent_manifest is not None and not feed_lookup_error:
        try:
            os.lstat(parent_manifest)
            parent_manifest_stat_ok = True
        except FileNotFoundError:
            parent_manifest_stat_ok = True
        except (TimeoutError, OSError) as exc:
            feed_manifest_lookup_error = f"feed_manifest_error: {redact_secrets(str(exc) or type(exc).__name__)}"
    input_dirs = tuple(
        path for path in (None if feed_lookup_error else resolved_feed, resolved_challenge) if path is not None
    )
    # Direct evidence reads must ALWAYS stay barred from both feed and challenge roots, even on feed lookup timeout.
    evidence_untrusted_roots = tuple(path for path in (resolved_feed, resolved_challenge) if path is not None)
    if resolved_evidence is not None and any(
        resolved_evidence.is_relative_to(root) for root in evidence_untrusted_roots
    ):
        raise ValueError("Evidence JSON must be kept outside the untrusted feed and challenge directories")
    input_files = tuple(
        path for path in (
            resolved_lock,
            resolved_spec,
            resolved_evidence,
            resolved_docket,
            resolved_draft,
            parent_manifest if parent_manifest_stat_ok else None,
        )
        if path is not None
    )

    try:
        lock_bytes = _read_bounded(resolved_lock, "claims lock")
        lock_data = strict_json(lock_bytes)
    except (ValueError, RecursionError) as exc:
        raise ValueError(f"Malformed claims lockfile JSON: {redact_secrets(str(exc))}") from None
    valid, lock_errors = verify_claims_lock(lock_data, expect_seal=expect_seal)
    if not valid:
        raise ValueError(f"Invalid or tampered claims lockfile: {'; '.join(lock_errors)}")
    lock_seal = lock_data["lock_seal_sha256"]
    locked_ids = [claim["claim_id"] for claim in lock_data["claims"]]

    resolved_run_id = run_id.strip() or f"reconcile-{uuid4().hex[:12]}"
    if not _RUN_ID_RE.fullmatch(resolved_run_id) or redact_secrets(resolved_run_id) != resolved_run_id:
        raise ValueError("run_id must be a short plain identifier")
    state_root = resolve_trusted_root(state_dir if state_dir is not None else Path("state"))
    if audit_out is not None:
        if ".." in Path(audit_out).parts:
            raise ValueError("Parent traversal in audit path")
        audit_target = resolve_trusted_root(Path(audit_out).parent) / Path(audit_out).name
    else:
        audit_target = state_root / "reconcile_traces" / f"{safe_component(resolved_run_id)}.jsonl"

    safe_site = assert_non_symlink_dir(Path(site_dir)) if site_dir is not None else None
    safe_packets = assert_non_symlink_dir(Path(output_dir)) if output_dir is not None else None
    canonical_dir = state_root / "warrants"
    if safe_site is not None:
        # Check site directory against protected directories (including warrants/) before reserving canonical files.
        for other in (*input_files, *input_dirs, resolved_memory, safe_packets, canonical_dir):
            if other is not None and (safe_site.is_relative_to(other) or other.is_relative_to(safe_site)):
                raise ValueError(f"Site directory overlaps a protected input or output: {other}")

    # Editorial memory is read-only here: no output, log, or sidecar may land inside it. Nor may one land
    # among the packets or in the site, where it could overwrite what is verified and published.
    read_only_dirs = (*input_dirs, resolved_memory) if resolved_memory is not None else input_dirs
    publication_dirs = tuple(path for path in (safe_packets, safe_site) if path is not None)
    seen_outputs: set[Path] = set()
    guards: dict[str, Any] = {
        "forbidden_inputs": input_files,
        "forbidden_dirs": (*read_only_dirs, *publication_dirs),
        "seen_outputs": seen_outputs,
    }

    def _assert_not_feed_or_manifest(target: Path) -> None:
        if target == resolved_feed or target.is_relative_to(resolved_feed):
            raise ValueError(f"Output path ({target}) must not lie inside receipts/filings dir ({resolved_feed})")
        if parent_manifest is not None and (
            target == parent_manifest
            or target.is_relative_to(parent_manifest)
            or (target.name == _MANIFEST_NAME and target.parent == resolved_feed.parent)
        ):
            raise ValueError(f"Output path ({target}) must not overwrite input file ({parent_manifest})")

    def safe_output(path: Path) -> Path:
        safe = _assert_safe_output_path(path, **guards)
        _assert_not_feed_or_manifest(safe)
        return safe

    def reserve_log(path: Path) -> Path:
        safe = _reserve_log_paths(path, **guards)
        for suffix in ("", ".head", ".lock"):
            _assert_not_feed_or_manifest(safe.with_name(safe.name + suffix))
        return safe

    if safe_site is not None:
        if safe_site == resolved_feed or safe_site.is_relative_to(resolved_feed) or resolved_feed.is_relative_to(safe_site):
            raise ValueError(f"Site directory overlaps a protected input or output: {resolved_feed}")
        if parent_manifest is not None and (
            safe_site == parent_manifest or safe_site.is_relative_to(parent_manifest) or parent_manifest.is_relative_to(safe_site)
        ):
            raise ValueError(f"Site directory overlaps a protected input or output: {parent_manifest}")

    # Both hash-chained logs and their sidecars are claimed before any other output is considered.
    audit_path = reserve_log(audit_target)
    safe_lessons = reserve_log(lessons_path) if lessons_path is not None else None
    safe_out = safe_output(out_path) if out_path is not None else None
    safe_correction = safe_output(correction_html_path) if correction_html_path is not None else None
    # The lockfile, state, and warrant of one lock always live at canonical paths. Neither --out nor
    # --warrant-out moves them, so redirecting an output cannot detach an active halt.
    canonical_lock = safe_output(canonical_dir / f"{lock_seal}.lock")
    state_path = safe_output(canonical_dir / f"{lock_seal}.state.json")
    canonical_warrant = safe_output(canonical_dir / f"{lock_seal}.warrant.json")
    # --warrant-out names an additional copy, which is also read for blockers.
    safe_warrant = canonical_warrant
    if warrant_path is not None:
        unclaimed = {**guards, "seen_outputs": None}
        if _assert_safe_output_path(Path(warrant_path), **unclaimed) != canonical_warrant:
            safe_warrant = safe_output(Path(warrant_path))
    warrant_paths = tuple(dict.fromkeys((canonical_warrant, safe_warrant)))
    # No other output may land anywhere in the warrants directory, where it could replace another seal's files.
    # This follows the claims above, so a hit on this lock's own files is still reported as a collision.
    redirected = [safe_out, safe_correction, safe_warrant if safe_warrant != canonical_warrant else None]
    for log_path in (audit_path, safe_lessons):
        if log_path is not None:
            redirected += [log_path.with_name(log_path.name + suffix) for suffix in ("", ".head", ".lock")]
    for target in redirected:
        if target is not None:
            _assert_outside_warrants(target, canonical_dir)
    # Checked even without --site-dir: another run may be publishing any site right now.
    for target in (*redirected, safe_site):
        if target is not None:
            _assert_not_site_lock(target)

    report_lock: Path | None = None
    if safe_out is not None:
        # Claimed like any other output, so no input, output, log, or sidecar can be this report's lockfile.
        report_lock = safe_output(report_lock_path(safe_out))
        _assert_outside_warrants(report_lock, canonical_dir)

    site_lock: Path | None = None
    if safe_site is not None:
        # Claimed like any other output, so no output, log, or sidecar can be this site's lockfile.
        site_lock = safe_output(site_publish_lock_path(safe_site))
        # The whole warrants directory is protected, since it also holds every other seal's files.
        protected = (
            *input_files, *input_dirs, resolved_memory, safe_packets, audit_path, *warrant_paths, canonical_lock,
            state_path, canonical_dir, site_lock, safe_out, report_lock, safe_correction, safe_lessons,
        )
        for other in protected:
            if other is not None and (safe_site.is_relative_to(other) or other.is_relative_to(safe_site)):
                raise ValueError(f"Site directory overlaps a protected input or output: {other}")

    # The initial snapshot is frozen before any evidence byte is read (evidence JSON, memory, feed, challenge,
    # superseding draft). Every writer holds this lock from before it samples its decision time until its last
    # write, so no snapshot can see half of a commit. A blocker this run resolves is dated at intake, so a halt
    # issued at or after that instant is never older than the observation that resolved it.
    # With evidence JSON, the files it names are not yet known, and a missing lockfile may be one of them, so
    # this snapshot does not create a missing report lock or claims lock. Any state or warrant is still read.
    lock_canonical_now = resolved_evidence is None or os.path.lexists(canonical_lock)
    lock_report_now = safe_out is not None and (resolved_evidence is None or os.path.lexists(report_lock))
    snapshot_error: OSError | ValueError | None = None
    initial_out_sha = ""
    initial_out_gen = 0
    with contextlib.ExitStack() as snapshot_locks:
        if lock_canonical_now:
            snapshot_locks.enter_context(file_lock(canonical_lock))
        try:
            # Recorded to detect a reversal decided while this run executes.
            initial_state = _load_state(state_path, lock_seal)
            initial_seq = initial_state.get("seq", 0)
            initial_canonical = (
                _load_prior_warrant(canonical_warrant, lock_seal) if os.path.lexists(canonical_warrant) else None
            )
            initial_warrants = _load_active_warrants(
                warrant_paths, lock_seal, initial_state.get("lifted_warrant_shas", []),
                initial_state.get("last_lifted_at_utc"), _recorded_state_id(initial_state, initial_canonical),
                initial_state.get("resolved_blocker_times"),
            )
            if safe_out is not None:
                if lock_report_now:
                    snapshot_locks.enter_context(file_lock(report_lock))
                initial_out_sha, _ = _report_snapshot(safe_out)
                # A missing report lock counts as generation 0. A commit or retirement that creates it
                # meanwhile advances the counter, so the check before this run's commit refuses it.
                initial_out_gen = _read_report_generation(report_lock) if lock_report_now else 0
        except (OSError, ValueError) as exc:
            # Raised below. An output that names an evidence file must be reported as that collision first.
            snapshot_error = exc
        intake_started_utc = utc_now()

    # Read once. The files its records name are inputs too, so every claimed output is checked against them
    # before anything is written.
    evidence_items: list[Any] = []
    evidence_files: list[Path] = []
    if resolved_evidence is not None:
        evidence_items = _evidence_items(_load_json(resolved_evidence, "evidence JSON"))
        evidence_files = _evidence_path_files(evidence_items, resolved_evidence.parent, evidence_untrusted_roots)
    for claimed in sorted(seen_outputs):
        _assert_safe_output_path(claimed, forbidden_inputs=tuple(evidence_files))
    if safe_site is not None:
        for other in evidence_files:
            if safe_site.is_relative_to(other) or other.is_relative_to(safe_site):
                raise ValueError(f"Site directory overlaps a protected input or output: {other}")
    if snapshot_error is not None:
        raise snapshot_error
    prior_warrant = _combine_warrants(initial_warrants)
    prior_warrant_active = prior_warrant is not None
    # An ACTIVE warrant found later with another digest is newer than what this run read.
    initial_warrant_shas = {warrant["warrant_sha256"] for warrant in initial_warrants}

    positions = EditorialMemory(resolved_memory).load_positions() if resolved_memory is not None else []
    if as_of_utc is not None and as_of_utc.strip():
        effective_as_of_utc = _canonical_utc(as_of_utc)
    else:
        lock_source_shas = {source["sha256"] for source in lock_data["sources"]}
        # Only a position resting on this lock's own evidence may set its clock.
        bound = [pos for pos in positions if lock_source_shas.intersection(pos.key_evidence_hashes)]
        position_clocks = [_canonical_utc(pos.as_of_utc) for pos in bound if pos.as_of_utc.strip()]
        if position_clocks:
            effective_as_of_utc = max(position_clocks, key=_parse_utc_instant)
        else:
            created_at = lock_data["created_at_utc"]
            effective_as_of_utc = _canonical_utc(created_at if created_at.strip() else utc_now())

    spec: FalsifierPredicate | CompositeFalsifier | None = None
    spec_claim_ids: list[str] = []
    if resolved_spec is not None:
        spec, declared = _load_falsifier_spec(resolved_spec)
        spec_claim_ids = _declared_claim_ids(declared, locked_ids, "Falsifier spec")
    commitment: DocketCommitment | None = None
    docket_claim_ids: list[str] = []
    if resolved_docket is not None:
        commitment, declared = _load_docket_commitment(resolved_docket)
        docket_claim_ids = _declared_claim_ids(declared, locked_ids, "Docket commitment")
    require_provenance = (
        require_verified_docket_provenance if require_verified_docket_provenance is not None else True
    )
    # One evaluation clock for both typed engines. A docket is never evaluated without a cutoff date.
    effective_now_utc = normalize_as_of_utc(now_utc) if now_utc else utc_now()
    docket_as_of_date = effective_now_utc[:10]
    # The falsifier gets an operator-supplied instant verbatim, so no fraction of a second is lost.
    falsifier_now_utc = now_utc if now_utc and now_utc.strip() else effective_now_utc

    audit = AuditTrail(audit_path, resolved_run_id)
    audit.append("reconcile", "reconcile_started", "reconcile", {
        "lock_seal_sha256": lock_seal,
        "as_of_utc": effective_as_of_utc,
        "has_memory": resolved_memory is not None,
        "has_challenge": resolved_challenge is not None,
        "has_falsifier_spec": spec is not None,
        "has_docket_commitment": commitment is not None,
        "prior_warrant_active": prior_warrant_active,
    })

    feed_intake_error = feed_lookup_error
    feed_manifest_error = feed_manifest_lookup_error
    feed_intake_meta: dict[str, set[str]] = {"dirs": set(), "reg_failed": set(), "dir_failed": set()}
    with tempfile.TemporaryDirectory(prefix="frontier-reconcile-intake-") as tmp:
        private_root = resolve_trusted_root(Path(tmp))
        # The live feed is read exactly once. The watchdog and the recheck both see these bytes.
        assert_alive("watchdog")
        if feed_lookup_error:
            feed_files, feed_skipped = [], []
            audit.append("reconcile", "feed_intake_failed", "reconcile", {
                "error_type": "OSError",
                "detail": feed_lookup_error,
            })
        else:
            try:
                if "intake_meta" in inspect.signature(_collect_files).parameters:
                    feed_files, feed_skipped = _collect_files(
                        resolved_feed, "feed", assert_alive, intake_meta=feed_intake_meta,
                    )
                else:
                    feed_files, feed_skipped = _collect_files(resolved_feed, "feed", assert_alive)
            except (TimeoutError, OSError, _FeedIntakeLimitError) as exc:
                feed_intake_error = f"feed_intake_error: {redact_secrets(str(exc) or type(exc).__name__)}"
                feed_files, feed_skipped = [], []
                audit.append("reconcile", "feed_intake_failed", "reconcile", {
                    "error_type": type(exc).__name__,
                    "detail": feed_intake_error,
                })
        # Part of the same snapshot: the source manifests are captured here, once, for both typed engines.
        needs_manifest = commitment is not None or (spec is not None and resolved_evidence is None)
        manifest_snapshot = _CapturedManifests(False, False, MappingProxyType({}), True, False, False)
        feed_in_manifest_error = ""
        if not needs_manifest:
            captured_manifests = None
            if not feed_lookup_error and not feed_intake_error and not feed_manifest_error:
                try:
                    manifest_snapshot = _inspect_source_manifests(resolved_feed, feed_files, feed_skipped)
                except (TimeoutError, OSError, ValueError) as exc:
                    feed_manifest_error = f"feed_manifest_error: {redact_secrets(str(exc) or type(exc).__name__)}"
                    audit.append("reconcile", "feed_intake_failed", "reconcile", {
                        "error_type": type(exc).__name__,
                        "detail": feed_manifest_error,
                    })
        elif feed_intake_error or feed_manifest_error:
            captured_manifests = _CapturedManifests(False, False, MappingProxyType({}), True, False, False)
            manifest_snapshot = captured_manifests
        else:
            try:
                captured_manifests = _load_source_manifests(resolved_feed, feed_files, feed_skipped)
                manifest_snapshot = captured_manifests
            except (TimeoutError, OSError, ValueError) as exc:
                feed_manifest_error = f"feed_manifest_error: {redact_secrets(str(exc) or type(exc).__name__)}"
                captured_manifests = _CapturedManifests(False, False, MappingProxyType({}), True, False, False)
                manifest_snapshot = captured_manifests
                audit.append("reconcile", "feed_intake_failed", "reconcile", {
                    "error_type": type(exc).__name__,
                    "detail": feed_manifest_error,
                })
        if manifest_snapshot.parent_invalid_utf8 and not feed_manifest_error:
            feed_manifest_error = "feed_manifest_error: parent SOURCE_MANIFEST.sha256 is not valid UTF-8"
            audit.append("reconcile", "feed_intake_failed", "reconcile", {
                "error_type": "UnicodeDecodeError",
                "detail": feed_manifest_error,
            })
        if manifest_snapshot.in_feed_invalid_utf8:
            feed_in_manifest_error = "feed_manifest_error: in-feed SOURCE_MANIFEST.sha256 is not valid UTF-8"
            audit.append("reconcile", "feed_intake_failed", "reconcile", {
                "error_type": "UnicodeDecodeError",
                "detail": feed_in_manifest_error,
            })
        parent_manifest_verified = bool(
            manifest_snapshot.parent_present
            and manifest_snapshot.parent_valid
            and not manifest_snapshot.conflict
        )
        skipped_rels = [entry.removeprefix("feed:") for entry in feed_skipped]
        stage_feed_dir = private_root / "feed"
        stage_feed_dir.mkdir(mode=0o700)
        _stage_intake(stage_feed_dir, feed_files, [], skipped_rels)

        # --- Step 1: lexical candidate discovery (a lead, never proof) ---
        watchdog_report: dict[str, Any] | None = None
        if resolved_memory is not None:
            watchdog_report = run_check_falsifiers(
                memory_dir=resolved_memory, feed_dir=stage_feed_dir, killswitch=op_ks, state_dir=state_dir
            )
            # A skipped entry is only an empty placeholder in the snapshot, which the scan need not quarantine
            # (an unsupported extension is merely listed). It was withheld all the same.
            quarantined_feed = watchdog_report["quarantined_feed_sources"]
            listed = {item.get("rel_path") for item in quarantined_feed}
            quarantined_feed.extend(
                {
                    "source_id": f"SKIPPED-{index:03d}",
                    "rel_path": redact_secrets(rel_path),
                    "findings": [],
                    "anomalies": ["corpus_unsafe_path: feed entry is not a regular, singly linked file"],
                }
                for index, rel_path in enumerate(skipped_rels, 1)
                if redact_secrets(rel_path) not in listed
            )
            # The report names the operator's feed, not the private snapshot that is about to be deleted.
            watchdog_report["feed_dir"] = str(resolved_feed)
            # Defense in depth: a blocked position may hold a secret, and this report is saved to disk.
            for alert in watchdog_report.get("alerts", []):
                if alert.get("status") == "BLOCKED_PREDICATE":
                    alert["topic"] = alert["title"] = alert["falsifier"] = BLOCKED_PREDICATE_REDACTION
                    alert["predicate"]["topic"] = BLOCKED_PREDICATE_REDACTION
        triggered_alerts = [
            alert for alert in (watchdog_report or {}).get("alerts", []) if alert["status"] == "TRIGGER_CANDIDATE"
        ]
        watchdog_triggers = int((watchdog_report or {}).get("trigger_candidates", 0))
        audit.append("reconcile", "watchdog_scanned", "reconcile", {
            "ran": watchdog_report is not None,
            "trigger_candidates": watchdog_triggers,
            "triggered_run_ids": [alert["run_id"] for alert in triggered_alerts],
            "lead_only": True,
        })

        # --- Step 2: add the challenge files, then run the filing recheck and the airlock admission list ---
        assert_alive("recheck")
        challenge_files: list[dict[str, Any]] = []
        if resolved_challenge is not None:
            # Non-regular challenge entries are simply never staged.
            challenge_files, _ = _collect_files(resolved_challenge, "challenge", assert_alive)
        snapshot_dir = private_root / "intake"
        snapshot_dir.mkdir(mode=0o700)
        _stage_intake(snapshot_dir, feed_files, challenge_files, skipped_rels)
        # The recheck reads the bytes verified above, so a lockfile swapped on disk cannot reach it.
        snapshot_lock_path = private_root / "lock" / "verified.claims.lock"
        atomic_write(snapshot_lock_path, lock_bytes, exclusive=True)
        recheck_report = run_recheck(
            snapshot_lock_path,
            snapshot_dir,
            # The correction page is written later, under the warrant lock, so a stale run cannot replace it.
            correction_html_path=None,
            expect_seal=lock_seal,
            killswitch=op_ks,
        )
        if recheck_report["lock_seal_sha256"] != lock_seal:
            raise ValueError("Recheck ran against a different claims lock than the one verified")
        _, eligible_sources, quarantined_sources = _ingest_receipts_safely(
            snapshot_dir,
            killswitch=op_ks,
            exclude_sha=str(lock_data["draft_sha256"]),
            exclude_norm_sha=str(lock_data["draft_norm_sha256"]),
            exclude_shingles=frozenset(lock_data["draft_shingles"]),
        )
    blocked_shas = {source.sha256 for source in quarantined_sources if source.sha256}
    gate_results = {(source.rel_path, source.sha256): source for source in eligible_sources}
    admitted: list[dict[str, Any]] = []
    for item in (*feed_files, *challenge_files):
        source = gate_results.get((item["staged_rel"], item["sha256"]))
        if source is not None and item["sha256"] not in blocked_shas:
            admitted.append({**item, "status": source.status, "clean_text": source.clean_text})
    by_sha: dict[str, dict[str, Any]] = {}
    unmodified_by_sha: dict[str, dict[str, Any]] = {}
    for item in admitted:
        by_sha.setdefault(item["sha256"], item)
        if item["status"] == "CLEAN":
            unmodified_by_sha.setdefault(item["sha256"], item)
    audit.append("reconcile", "recheck_completed", "reconcile", {
        "held_count": recheck_report["held_count"],
        "stale_count": recheck_report["stale_count"],
        "status_counts": recheck_report["status_counts"],
        "quarantined_sources_count": recheck_report["quarantined_sources_count"],
        "challenge_files": len(challenge_files),
    })

    # --- Step 3: typed predicate adjudication over airlock-admitted or operator-named bytes only ---
    assert_alive("typed_adjudication")
    parse_errors: list[str] = []
    falsifier_evaluation: dict[str, Any] | None = None
    evidence_records: list[Any] = []
    if captured_manifests is not None and captured_manifests.conflict:
        parse_errors.append(f"feed:{_MANIFEST_NAME}: SOURCE_MANIFEST_CONFLICT")
    if spec is not None:
        clauses = spec.clauses if isinstance(spec, CompositeFalsifier) else (spec,)
        if resolved_evidence is not None:
            evidence_records = _bind_evidence_bytes(
                evidence_items,
                resolved_evidence.parent,
                unmodified_by_sha,
                blocked_shas,
                evidence_untrusted_roots,
            )
        else:
            evidence_records = _auto_evidence(clauses, admitted, captured_manifests, parse_errors)
        evaluation = evaluate_falsifier(spec, evidence_records or None, now_utc=falsifier_now_utc)
        falsifier_evaluation = evaluation.to_dict()
        audit.append("reconcile", "falsifier_evaluated", "reconcile", {
            "verdict": evaluation.verdict.value,
            "predicate_sha256": evaluation.predicate_sha256,
            "reason_codes": list(evaluation.reason_codes),
        })

    docket_evaluation: dict[str, Any] | None = None
    if commitment is not None:
        filings = _docket_filings(admitted, captured_manifests, parse_errors, require_provenance=require_provenance)
        docket_eval = evaluate_docket_falsifier(
            commitment, filings, as_of_date=docket_as_of_date, require_verified_provenance=require_provenance
        )
        docket_evaluation = evaluation_to_dict(docket_eval)
        audit.append("reconcile", "docket_evaluated", "reconcile", {
            "verdict": docket_eval.verdict,
            "docket_id": docket_eval.docket_id,
            "reason": docket_eval.reason,
        })

    arithmetic_findings: list[dict[str, Any]] = []
    superseding_draft_sha256 = ""
    if resolved_draft is not None:
        draft_bytes = _read_bounded(resolved_draft, "superseding draft")
        superseding_draft_sha256 = hashlib.sha256(draft_bytes).hexdigest()
        arithmetic_findings = [finding.to_dict() for finding in lint_draft_arithmetic(draft_bytes.decode("utf-8"))]

    # --- Step 4: fail-closed disposition synthesis ---
    claim_types = {claim["claim_id"]: claim["claim_type"] for claim in lock_data["claims"]}
    claim_dispositions: list[dict[str, Any]] = []
    for row in recheck_report["claims"]:
        status = row["status"]
        if status == "HELD":
            claim_disposition = "HELD"
        elif status in ("SIGN_FLIP", "MAGNITUDE_DRIFT"):
            claim_disposition = "REVISED"
        elif status == "QUOTE_DRIFTED":
            claim_disposition = "SPIKED"
        else:
            claim_disposition = "UNDER_REVIEW"
        published_at = None
        then_vs_now_class = None
        if claim_disposition in ("REVISED", "SPIKED"):
            published_at = by_sha.get(row.get("new_source_sha256"), {}).get("published_at")
            then_vs_now_class = classify_then_vs_now(published_at, effective_as_of_utc)
        claim_dispositions.append({
            "claim_id": row["claim_id"],
            "claim_type": claim_types.get(row["claim_id"], ""),
            "disposition": claim_disposition,
            "recheck_status": status,
            "detail": row.get("detail", ""),
            "sentence": row.get("sentence", ""),
            "new_source_sha256": row.get("new_source_sha256", ""),
            "new_source_published_at": published_at,
            "then_vs_now": then_vs_now_class,
        })

    has_typed_falsifier = spec is not None or commitment is not None
    falsifier_verdict = (falsifier_evaluation or {}).get("verdict")
    docket_verdict = (docket_evaluation or {}).get("verdict")
    typed_met = "FALSIFIER_MET" in (falsifier_verdict, docket_verdict)
    typed_unresolved = (
        falsifier_verdict in _TYPED_UNRESOLVED_VERDICTS or docket_verdict == "INSUFFICIENT_PRIMARY_EVIDENCE"
    )
    # A typed hold is only trustworthy when no operator feed input was withheld from the adjudication.
    integrity_gaps: list[str] = []
    if has_typed_falsifier:
        integrity_gaps += [
            f"feed:{item['rel_path']}: QUARANTINED"
            for item in feed_files if item["sha256"] in blocked_shas
        ]
        integrity_gaps += [f"{entry}: SKIPPED_NON_REGULAR" for entry in feed_skipped]
        integrity_gaps += [entry for entry in parse_errors if entry.startswith("feed:")]
    typed_unresolved = typed_unresolved or bool(integrity_gaps)

    typed_results: dict[str, dict[str, Any]] = {}
    if spec is not None:
        typed_results["typed_falsifier"] = {
            "id": spec.predicate_sha256(),
            "verdict": falsifier_verdict,
            "claim_ids": spec_claim_ids,
            "extra": {},
        }
    if commitment is not None:
        commitment_sha256 = hashlib.sha256(canonical_json(asdict(commitment))).hexdigest()
        typed_results["typed_docket"] = {
            "id": commitment.docket_id,
            "verdict": docket_verdict,
            "claim_ids": docket_claim_ids,
            "extra": {
                "commitment_sha256": commitment_sha256,
                "require_verified_provenance": bool(require_provenance),
            },
        }
    for result in typed_results.values():
        result["settled"] = result["verdict"] == "FALSIFIER_MET" or (
            result["verdict"] == "NO_NEW_EDITION_HELD" and not integrity_gaps
        )
    # Only a met predicate affects a claim. An unsettled one is a blocker, so its claims are held through
    # ``warrant_blocking_claim_ids``.
    typed_affected_claim_ids = sorted({
        claim_id
        for result in typed_results.values()
        if result["verdict"] == "FALSIFIER_MET"
        for claim_id in result["claim_ids"]
    })
    # A typed hold never silences a lexical lead: every TRIGGER_CANDIDATE stays open.
    open_leads = list(triggered_alerts)

    disproved = [row for row in claim_dispositions if row["disposition"] in ("REVISED", "SPIKED")]
    unresolved = [row for row in claim_dispositions if row["disposition"] == "UNDER_REVIEW"]
    fresh_reversal = typed_met or bool(disproved)
    reasons: list[str] = []
    if typed_met:
        disposition, exit_code = "REVISED", EXIT_REVISED
        reasons.append("TYPED_FALSIFIER_MET")
    elif disproved:
        held_numeric = any(
            row["disposition"] == "HELD" and row["claim_type"] == "numeric" for row in claim_dispositions
        )
        all_spiked = all(row["disposition"] == "SPIKED" for row in claim_dispositions)
        only_quote_drift = all(row["disposition"] == "SPIKED" for row in disproved)
        disposition = "SPIKED" if all_spiked or (only_quote_drift and not held_numeric) else "REVISED"
        exit_code = EXIT_REVISED
        reasons.append("RECHECK_DISPROVED")
    elif typed_unresolved or unresolved or arithmetic_findings:
        disposition, exit_code = "UNDER_REVIEW", EXIT_UNDER_REVIEW
        if typed_unresolved:
            reasons.append("TYPED_PREDICATE_UNRESOLVED")
        if unresolved:
            reasons.append("RECHECK_UNRESOLVED")
        if arithmetic_findings:
            reasons.append("SUPERSEDING_DRAFT_ARITHMETIC")
    elif open_leads:
        disposition, exit_code = "UNDER_REVIEW", EXIT_UNDER_REVIEW
        reasons.append("LEXICAL_TRIGGER_UNADJUDICATED")
    else:
        disposition, exit_code = "HELD", EXIT_HELD
        reasons.append("ALL_CHECKS_HELD")
    feed_intake_failed = (
        bool(feed_intake_error)
        or bool(feed_manifest_error)
        or bool(feed_in_manifest_error)
        or bool(feed_skipped)
    )
    if feed_intake_failed:
        if disposition == "HELD":
            disposition = "UNDER_REVIEW"
        # Always surface feed fetch/intake/manifest failures via exit 4 (while preserving any proven disproof in disposition).
        exit_code = EXIT_UNDER_REVIEW
        reasons.append("FEED_FETCH_OR_INTAKE_ERROR")
        if feed_intake_error:
            reasons.append(feed_intake_error)
        if feed_manifest_error:
            reasons.append(feed_manifest_error)
        if feed_in_manifest_error:
            reasons.append(feed_in_manifest_error)
        reasons += [f"FEED_SKIPPED {entry}" for entry in feed_skipped]
    reasons += [f"TYPED_INPUT_GAP {gap}" for gap in integrity_gaps]

    # Everything this run leaves open, whatever the top-level disposition says.
    current_blockers: list[dict[str, Any]] = [
        {
            "kind": "claim_unresolved",
            "id": row["claim_id"],
            "status": row["recheck_status"],
            "claim_ids": [row["claim_id"]],
        }
        for row in unresolved
    ]
    checked_feed_rels = {item["rel_path"] for item in admitted if item["origin"] == "feed"}
    # An in-feed SOURCE_MANIFEST.sha256 is validated strictly (including conflict checks) separately from filings.
    in_feed_manifest_verified = bool(
        manifest_snapshot.feed_present
        and manifest_snapshot.in_feed_valid
        and not manifest_snapshot.conflict
    )
    checked_feed_dirs = set(feed_intake_meta["dirs"])
    reg_failed_rels = feed_intake_meta["reg_failed"]
    dir_failed_rels = feed_intake_meta["dir_failed"]
    feed_scope_hash = hashlib.sha256(str(resolved_feed).encode("utf-8")).hexdigest()[:16]
    if feed_intake_error:
        current_blockers.append({
            "kind": "feed_intake_error",
            "id": f"feed:{feed_scope_hash}:all",
            "claim_ids": list(locked_ids),
        })
    if feed_manifest_error:
        current_blockers.append({
            "kind": "feed_intake_error",
            "id": f"feed:{feed_scope_hash}:manifest:parent",
            "claim_ids": list(locked_ids),
        })
    if feed_in_manifest_error:
        current_blockers.append({
            "kind": "feed_intake_error",
            "id": f"feed:{feed_scope_hash}:file:{_MANIFEST_NAME}",
            "claim_ids": list(locked_ids),
        })
    for rel_path in skipped_rels:
        kind_tag = (
            "file" if rel_path in reg_failed_rels
            else "dir" if rel_path in dir_failed_rels
            else "entry"
        )
        current_blockers.append({
            "kind": "feed_intake_error",
            "id": f"feed:{feed_scope_hash}:{kind_tag}:{rel_path}",
            "claim_ids": list(locked_ids),
        })
    current_blockers += [
        {
            "kind": kind,
            "id": result["id"],
            "verdict": result["verdict"],
            "claim_ids": list(result["claim_ids"]),
            **result["extra"],
        }
        for kind, result in typed_results.items() if not result["settled"]
    ]
    current_blockers += [
        {
            "kind": "watchdog_trigger",
            "id": alert["run_id"],
            "topic": alert["topic"],
            "title": alert["title"],
            "falsifier": alert["falsifier"],
            "falsifier_sha256": _falsifier_digest(alert),
            "predicate_sha256": _watchdog_predicate_sha256(alert),
            "claim_ids": list(locked_ids),
        }
        for alert in open_leads
    ]
    if arithmetic_findings:
        current_blockers.append({
            "kind": "arithmetic_lint",
            "id": str(resolved_draft.name),
            "draft_sha256": superseding_draft_sha256,
            "count": len(arithmetic_findings),
            "claim_ids": list(locked_ids),
        })

    # The warrant is re-read and settled under its lock, which stays held until any publication is done and
    # the report is written, so a halt that another reconcile of this lock records cannot be overwritten or
    # published past, and an older report cannot replace a newer one at a shared ``--out``.
    with (
        file_lock(canonical_lock),
        tempfile.TemporaryDirectory(prefix="frontier-reconcile-publish-") as pub_tmp,
        contextlib.ExitStack() as held_locks,
    ):
        # Runs under other state directories share only this lock for ``--out``. It is held from the reversal
        # check through the commit and any rollback, so no run or reader sees a report that may be taken back.
        # Lock order: claims lock, then report lock, then site lock.
        if safe_out is not None:
            held_locks.enter_context(file_lock(report_lock))
        live_state = _load_state(state_path, lock_seal)
        # The overflowing blockers were never written to a warrant, so no later run can show it resolved them.
        if live_state.get("warrant_overflow"):
            raise ValueError(
                "Prior reconcile hit warrant overflow on this claims lock; issue a fresh claims lock or clear the "
                "oversized blockers before retrying"
            )
        live_seq = live_state.get("seq", 0)
        state_advanced = live_seq > initial_seq
        # A state dated at or after intake counts even if its seq did not advance past the initial snapshot.
        state_at_or_after_intake = False
        if live_state.get("updated_at_utc") is not None:
            try:
                state_at_or_after_intake = (
                    _parse_utc_instant(live_state["updated_at_utc"]) >= _parse_utc_instant(intake_started_utc)
                )
            except (TypeError, AttributeError, ValueError, OverflowError):
                state_at_or_after_intake = True
        stale_state = state_advanced or state_at_or_after_intake
        # An older snapshot must not replace a newer one: nothing is written. A report that changed at ``--out``
        # refuses every run, since a reversal of this run's own may not cover what the newer report holds. A
        # newer reversal in the state refuses only a run without one.
        if _report_changed(safe_out, initial_out_sha, initial_out_gen, lock_path=report_lock) or (
            not fresh_reversal and stale_state and live_state.get("disposition") in _REVERSALS
        ):
            audit.append("reconcile", "stale_snapshot_refused", "reconcile", {
                "lock_seal_sha256": lock_seal, "initial_seq": initial_seq, "live_seq": live_seq,
            })
            raise ValueError(_SUPERSEDED_MESSAGE)

        lifted_shas: list[str] = live_state.get("lifted_warrant_shas", [])
        open_shas: list[str] = live_state.get("open_warrant_shas", [])
        # Read before any write below can replace a LIFTED canonical warrant. That file also covers a lift
        # whose run stopped before saving its final state, or whose state file is gone.
        live_canonical = (
            _load_prior_warrant(canonical_warrant, lock_seal) if os.path.lexists(canonical_warrant) else None
        )
        state_id = _recorded_state_id(live_state, live_canonical) or uuid4().hex
        resolved_blocker_times = _merge_resolved_times(
            live_state.get("resolved_blocker_times"), _canonical_resolved_times(live_canonical)
        )
        last_lifted_at = _latest_instant(live_state.get("last_lifted_at_utc"), _lifted_at(live_canonical))
        live_warrants = _load_active_warrants(
            warrant_paths, lock_seal, lifted_shas, live_state.get("last_lifted_at_utc"),
            state_id, resolved_blocker_times,
        )
        live_warrant = _combine_warrants(live_warrants)
        # A halt that another run issued or updated while this one was executing. One dated at or after intake
        # counts even if the initial snapshot already saw it: this run's evidence may have been read before it.
        concurrent_halt = any(
            item["warrant_sha256"] not in initial_warrant_shas or _issued_at_or_after(item, intake_started_utc)
            for item in live_warrants
        )
        # Only what is on disk now counts. A warrant read at startup and lifted since must not be reissued.
        prior_warrant, prior_warrant_active = live_warrant, live_warrant is not None

        # The instant of this commit, when its warrant is issued or lifted. Resolutions are dated at intake.
        decision_utc = utc_now()
        # An active halt lifts only when each of its blockers is positively resolved.
        row_dispositions = {row["claim_id"]: row["disposition"] for row in claim_dispositions}
        resolved_now: list[dict[str, Any]] = []
        carried: list[dict[str, Any]] = []
        if prior_warrant_active:
            for blocker in prior_warrant["blockers"]:
                # This run's snapshot predates a concurrent halt, so it can resolve none of its blockers.
                resolved = not concurrent_halt and _prior_blocker_resolved(
                    blocker,
                    row_dispositions=row_dispositions,
                    typed_results=typed_results,
                    watchdog_report=watchdog_report,
                    memory_run_ids={pos.run_id for pos in positions},
                    draft_checked_clean=resolved_draft is not None and not arithmetic_findings,
                    lock_draft_sha256=lock_data["draft_sha256"],
                    superseding_draft_sha256=superseding_draft_sha256,
                    feed_intake_failed=feed_intake_failed,
                    checked_feed_rels=checked_feed_rels,
                    checked_feed_dirs=checked_feed_dirs,
                    parent_manifest_verified=parent_manifest_verified,
                    in_feed_manifest_verified=in_feed_manifest_verified,
                    feed_scope_hash=feed_scope_hash,
                )
                if resolved:
                    resolved_now.append(_compact_resolved_blocker(blocker, intake_started_utc))
                else:
                    carried.append(blocker)
            if carried:
                names = ",".join(f"{item['kind']}:{item['id']}" for item in carried)
                reasons.append(f"ACTIVE_WARRANT_BLOCKERS_UNRESOLVED {names}")
                if disposition == "HELD":
                    disposition, exit_code = "UNDER_REVIEW", EXIT_UNDER_REVIEW

        # Lifting a warrant does not retract a proven reversal. A stale or incomplete snapshot cannot refute one either.
        carried_reversed_claim_ids: list[str] = []
        open_reversal = _unrefuted_reversal(
            live_state.get("proven_reversal"),
            may_refute=not (concurrent_halt or stale_state or feed_intake_failed),
            row_dispositions=row_dispositions,
            typed_results=typed_results,
        )
        if open_reversal is not None:
            if not fresh_reversal:
                disposition = open_reversal["disposition"]
                if not feed_intake_failed:
                    exit_code = EXIT_REVISED
                reasons.append("PROVEN_REVERSAL_CARRIED")
            elif open_reversal["disposition"] == "REVISED":
                disposition = "REVISED"
            typed_affected_claim_ids = sorted(
                {*typed_affected_claim_ids, *open_reversal["typed_affected_claim_ids"]}
            )
            # A carried recheck disproof with no disproved row in this run and no typed verdict is named
            # separately, so recall still halts it.
            carried_reversed_claim_ids = sorted(
                set(open_reversal["disproved_claim_ids"])
                - {row["claim_id"] for row in disproved}
                - set(typed_affected_claim_ids)
            )

        if concurrent_halt:
            # Every blocker of that halt stays, and this run's own blockers are merged in beside them. A
            # reversal is never downgraded: it already halts what it reaches.
            if disposition not in _REVERSALS:
                disposition, exit_code = "UNDER_REVIEW", EXIT_UNDER_REVIEW
            reasons.append("CONCURRENT_WARRANT_PRESERVED")
        if feed_intake_failed:
            exit_code = EXIT_UNDER_REVIEW
        active_blockers = _merge_blockers(current_blockers, carried)
        active_keys = {_blocker_key(item) for item in active_blockers}
        resolved_blockers = _bounded_resolved_blockers(
            [*_earlier_resolved_blockers(live_canonical), *resolved_now], active_keys
        )
        blocked_ids = {claim_id for item in active_blockers for claim_id in item["claim_ids"]}
        if concurrent_halt:
            # The merged warrant also blocks what this run's typed predicates reach, and merging must not
            # release a claim that the other run's halt already blocked.
            blocked_ids.update(typed_affected_claim_ids)
            blocked_ids.update(carried_reversed_claim_ids)
            blocked_ids.update(prior_warrant.get("blocking_claim_ids") or [])
        warrant_blocking_claim_ids = sorted(blocked_ids & set(locked_ids))

        # The disposition is now final. From here on, a failed reversal or halt must not leave the HELD report it
        # supersedes at ``--out``, nor let an older run write one there. Entered after the report lock, so it
        # runs while that lock is still held.
        if disposition != "HELD" and safe_out is not None:
            prior_out = _report_snapshot(safe_out)[1] if os.path.lexists(safe_out) else None
            # Only a HELD report for this lock is ever unlinked. The generation advances either way.
            prior_held_out_bytes = prior_out if _is_held_report_for_lock(prior_out, lock_seal) else None
            held_locks.enter_context(_retire_report_on_failure(safe_out, prior_held_out_bytes, report_lock))

        # Nothing is released or published unless every publishable packet matches the cleared lock.
        wants_publish = safe_site is not None and safe_packets is not None
        stage_pub_root: Path | None = None
        if wants_publish and disposition == "HELD":
            assert_alive("verify_packets")
            packet_sidecars = _verify_publishable_packets(safe_packets, lock_data["draft_sha256"])
            stage_pub_root = _snapshot_publishable_packets(
                packet_sidecars, resolve_trusted_root(Path(pub_tmp)), lock_data["draft_sha256"]
            )
            _hold_packet_locks(stage_pub_root, state_root, lock_seal, held_locks, may_wait=safe_out is None)

        # --- Step 5: Then-vs-Now attribution ---
        attributions = [row["then_vs_now"] for row in disproved]
        if typed_met:
            attributions += _typed_then_vs_now(
                falsifier_evaluation, evidence_records, docket_evaluation, effective_as_of_utc
            )
        proven_reversal = _proven_reversal_record(
            disposition, open_reversal, typed_results, [row["claim_id"] for row in disproved], attributions
        )
        # Every write short of the committed one keeps each recorded proof: a refutation counts only once it is
        # committed. A fresh reversal adds this run's proofs to the whole record, never to what is left of it.
        recorded_reversal = live_state.get("proven_reversal")
        uncommitted_reversal = recorded_reversal
        if fresh_reversal:
            uncommitted_reversal = _proven_reversal_record(
                "REVISED" if (recorded_reversal or {}).get("disposition") == "REVISED" else disposition,
                recorded_reversal, typed_results, [row["claim_id"] for row in disproved], attributions,
            )
        if open_reversal is not None and not fresh_reversal:
            attributions = list(open_reversal["then_vs_now"])
        then_vs_now_counts = {name: attributions.count(name) for name in _THEN_VS_NOW_CLASSES}
        if disposition not in ("REVISED", "SPIKED"):
            then_vs_now = "NOT_APPLICABLE"
        elif len(set(attributions)) > 1:
            then_vs_now = "MIXED"
        else:
            then_vs_now = attributions[0] if attributions else "UNDATED_SOURCE_UNRESOLVED"

        # --- Step 6: correction page, then the Evidence Warrant ---
        assert_alive("write_outputs")
        # Written before any state, warrant, or report is committed: if this write fails, none of them records
        # this run's decision.
        write_correction = safe_correction is not None
        if write_correction and open_reversal is not None:
            unshown = set(open_reversal["disproved_claim_ids"]) - {row["claim_id"] for row in disproved}
            if unshown or not fresh_reversal:
                # This run's recheck cannot describe the carried reversal, so any existing page is left alone.
                write_correction = False
                reasons.append("PROVEN_REVERSAL_CORRECTION_NOT_REWRITTEN")
        if write_correction:
            correction_report = recheck_report
            # Rows exist only for met typed predicates, this run's and any still carried from earlier runs.
            # They sit beside whatever the recheck itself disproved.
            typed_rows = _typed_correction_rows(
                lock_data["claims"], typed_results, spec, commitment,
                falsifier_evaluation, evidence_records, docket_evaluation,
            )
            if open_reversal is not None:
                typed_rows += _carried_correction_rows(
                    lock_data["claims"], open_reversal["typed_proofs"], typed_results
                )
            if typed_rows:
                reversed_ids = {row["claim_id"] for row in typed_rows}
                correction_report = {
                    **recheck_report,
                    "stale_claims": [*(recheck_report.get("stale_claims") or []), *typed_rows],
                    "held_count": sum(
                        1 for row in claim_dispositions
                        if row["disposition"] == "HELD" and row["claim_id"] not in reversed_ids
                    ),
                }
            atomic_write(safe_correction, render_correction_box_html(correction_report).encode("utf-8"))
            recheck_report["correction_html_path"] = str(safe_correction)
        state_record: dict[str, Any] = {
            "schema_version": STATE_SCHEMA_VERSION,
            "seq": live_seq + 1,
            "lock_seal_sha256": lock_seal,
            "disposition": disposition,
            "reconcile_seal_sha256": "",
            "proven_reversal": uncommitted_reversal,
            "open_warrant_shas": open_shas,
            "lifted_warrant_shas": lifted_shas,
            "last_lifted_at_utc": last_lifted_at,
            "state_id": state_id,
            "resolved_blocker_times": resolved_blocker_times,
            "updated_at_utc": decision_utc,
        }
        # What a LIFTED canonical warrant may be the only record of.
        lift_record = {name: state_record[name] for name in (
            "state_id", "last_lifted_at_utc", "resolved_blocker_times",
        )}
        replaces_lifted = live_canonical is not None and live_canonical.get("status") == "LIFTED"
        if fresh_reversal:
            # Persisted before the warrant changes, so a run that dies later cannot lose what it proved.
            atomic_write(state_path, _state_bytes(state_record))
        elif active_blockers and (
            last_lifted_at != live_state.get("last_lifted_at_utc")
            or (replaces_lifted and any(live_state.get(name) != value for name, value in lift_record.items()))
        ):
            # The ACTIVE warrant below may replace the only record of this lift, a LIFTED canonical warrant, so
            # the lift record is saved first. Nothing else in an existing state changes yet.
            recovered = {**live_state, **lift_record} if live_state else state_record
            atomic_write(state_path, _state_bytes(recovered))
        # What stays recorded if this run cannot write its warrant.
        times_before_this_run = resolved_blocker_times
        # Recorded whether the halt stays open or lifts. It is saved with the final state.
        if resolved_now:
            resolved_blocker_times = _merge_resolved_times(resolved_blocker_times, _resolution_times(resolved_now))
            state_record["resolved_blocker_times"] = resolved_blocker_times
        warrant: dict[str, Any] | None = None
        warrant_lifted = False
        # A lift is only prepared below. Nothing records it until the report is known to be readable.
        lift_updates: dict[str, Any] = {}
        lift_event: dict[str, Any] = {}
        if active_blockers:
            clauses = ()
            if spec is not None:
                clauses = spec.clauses if isinstance(spec, CompositeFalsifier) else (spec,)
            prior_open = prior_warrant if prior_warrant_active else {}
            predicates = list(prior_open.get("falsifier_predicates") or [])
            predicates += [claim.get("falsifier", "") for claim in lock_data["claims"]]
            predicates += [
                f"{clause.metric_id} {clause.comparator} {decimal_str(clause.threshold)} {clause.unit} "
                f"(authority {clause.source_authority_domain})"
                for clause in clauses
            ]
            if commitment is not None:
                predicates.append(commitment.falsifier_statement)
            predicates += [alert["falsifier"] for alert in triggered_alerts]
            authorities = list(prior_open.get("expected_authorities") or [])
            authorities += [source.get("origin", "") for source in lock_data["sources"]]
            authorities += [clause.source_authority_domain for clause in clauses]
            if commitment is not None:
                authorities += [commitment.agency, commitment.docket_id]
            settlement = [
                "To lift this halt, rerun reconcile on the same claims lock and warrant file. Every listed blocker "
                "must be positively resolved and the run must raise no new one: an unresolved claim must become "
                "HELD, REVISED, or SPIKED; a typed blocker needs the same predicate_sha256 or docket_id evaluated "
                "to FALSIFIER_MET or NO_NEW_EDITION_HELD on usable inputs, with claim_ids covering every claim it "
                "blocks; a watchdog_trigger blocker must clear (CLEAR or WATCH, with no quarantined feed sources) "
                "on a scan of the memory holding the exact same run_id and predicate_sha256; an arithmetic blocker "
                "needs a superseding draft with no findings, except that one raised on the locked draft itself needs "
                "a corrected draft sealed in a new claims lock (a separate clean superseding draft clears only a "
                "superseding-draft arithmetic blocker). Neither a lexical TRIGGER_CANDIDATE nor a typed predicate "
                "alone settles a watchdog_trigger blocker."
            ]
            for item in active_blockers:
                if item["kind"] == "typed_falsifier":
                    settlement.append(
                        f"The typed falsifier with predicate_sha256 {item['id']} must be evaluated on "
                        "hash-bound, in-window evidence."
                    )
                elif item["kind"] == "typed_docket":
                    settlement.append(
                        f"Docket {item['id']} must resolve from primary filings under the same commitment."
                    )
            warrant = {
                "schema_version": WARRANT_SCHEMA_VERSION,
                "status": "ACTIVE",
                "issued_at_utc": decision_utc,
                "run_id": resolved_run_id,
                "lock_seal_sha256": lock_seal,
                "state_id": state_id,
                "disposition": disposition,
                "blocking_claim_ids": warrant_blocking_claim_ids or ["*"],
                "blockers": active_blockers,
                "resolved_blockers": resolved_blockers,
                "prior_warrant_sha256": prior_open.get("warrant_sha256", ""),
                "falsifier_predicates": _newest_text(predicates),
                "expected_authorities": _newest_text(authorities),
                "settlement_rule": " ".join(settlement),
                "reasons": _newest_text(
                    [*(prior_open.get("reasons") or []), *reasons] if concurrent_halt else reasons
                ),
            }
            try:
                warrant = _fit_warrant_to_size_budget(_json_ready(warrant))
            except ValueError:
                # The state alone must now hold the halt. Its empty seal also retires every earlier decision.
                atomic_write(state_path, _state_bytes({
                    **state_record,
                    "disposition": "UNDER_REVIEW" if disposition == "HELD" else disposition,
                    "resolved_blocker_times": times_before_this_run,
                    # Latched: a rerun that omits the inputs behind these blockers must not reset the lock to HELD.
                    "warrant_overflow": True,
                }))
                raise
            warrant["warrant_sha256"] = compute_warrant_sha256(warrant)
            state_record["open_warrant_shas"] = _sha_history(
                open_shas,
                (item["warrant_sha256"] for item in live_warrants),
                (prior_open.get("warrant_sha256"), prior_open.get("prior_warrant_sha256")),
                (warrant["warrant_sha256"],),
            )
            # The canonical halt is recorded first.
            for target in warrant_paths:
                atomic_write(target, _pretty_bytes(warrant))
            audit.append("reconcile", "evidence_warrant_issued", "reconcile", {
                "warrant_sha256": warrant["warrant_sha256"],
                "blocking_claim_ids": warrant["blocking_claim_ids"],
                "blockers": [{"kind": item["kind"], "id": item["id"]} for item in active_blockers],
                "resolved_blockers": resolved_blockers,
                "prior_warrant_sha256": warrant["prior_warrant_sha256"],
                "concurrent_merge": concurrent_halt,
            })
        elif prior_warrant_active:
            warrant_lifted = True
            prior_sha = prior_warrant["warrant_sha256"]
            warrant = {
                **prior_warrant,
                "state_id": state_id,
                "status": "LIFTED",
                "blockers": [],
                "resolved_blockers": resolved_blockers,
                "prior_warrant_sha256": prior_sha,
                "lifted_at_utc": decision_utc,
                "lifted_by_disposition": disposition,
                "lifted_by_run_id": resolved_run_id,
            }
            for name in ("falsifier_predicates", "expected_authorities", "reasons"):
                warrant[name] = _newest_text(warrant.get(name) or [])
            warrant = _fit_warrant_to_size_budget(_json_ready(warrant))
            warrant["warrant_sha256"] = compute_warrant_sha256(warrant)
            lift_updates = {
                # Every warrant this lift settles or supersedes.
                "lifted_warrant_shas": _sha_history(
                    lifted_shas,
                    open_shas,
                    (prior_warrant.get("prior_warrant_sha256"),),
                    (item["warrant_sha256"] for item in (*live_warrants, prior_warrant)),
                ),
                "last_lifted_at_utc": _latest_instant(last_lifted_at, warrant["lifted_at_utc"]),
                # Each blocker keeps its own resolution time. The lift time is never stamped onto an earlier one.
                "resolved_blocker_times": _merge_resolved_times(
                    resolved_blocker_times, _resolution_times(warrant["resolved_blockers"])
                ),
                "open_warrant_shas": [],
            }
            lift_event = {
                "warrant_lifted": True,
                "prior_warrant_sha256": prior_sha,
                "lifted_by_disposition": disposition,
                "resolved_blockers": resolved_blockers,
            }
        elif safe_warrant != canonical_warrant and os.path.lexists(safe_warrant):
            # No halt is open here, so a custom copy of an already lifted warrant takes the canonical record.
            stale_copy = _load_prior_warrant(safe_warrant, lock_seal)
            # Read once: the bytes verified here are the bytes copied. Serializing them again could grow a compact
            # record past the read limit.
            canonical_bytes, released = b"", None
            if os.path.lexists(canonical_warrant):
                canonical_bytes = _read_bounded(canonical_warrant, "evidence warrant")
                released = _verify_prior_warrant(strict_json(canonical_bytes), lock_seal)
            if (
                stale_copy.get("status") != "LIFTED"
                and released is not None
                and _is_superseded_copy(
                    stale_copy, released, lifted_shas, last_lifted_at, state_id, resolved_blocker_times
                )
            ):
                audit.append("reconcile", "stale_warrant_copy_synced", "reconcile", {
                    "stale_warrant_sha256": stale_copy["warrant_sha256"],
                    "canonical_warrant_sha256": released["warrant_sha256"],
                })
                atomic_write(safe_warrant, canonical_bytes)

        # --- Step 7: opt-in lessons and optional publish ---
        recorded_lessons: list[dict[str, Any]] = []
        # A carried reversal was already a lesson for the run that proved it.
        if record_lessons and safe_lessons is not None and fresh_reversal and disposition in _REVERSALS:
            assert_alive("record_lessons")
            recorded_lessons.append(
                record_lesson(
                    safe_lessons,
                    defect_class="falsifier_tripped",
                    signature=f"reconcile:{disposition.lower()}:{lock_seal[:12]}",
                    source_run_id=resolved_run_id,
                    draft_sha256=lock_data["draft_sha256"],
                )
            )
        if record_lessons and safe_lessons is not None:
            audit.append("reconcile", "lessons_recorded", "reconcile", {"count": len(recorded_lessons)})

        # Fixed once, so a report sized with placeholder digests is exactly as long as the one committed.
        checked_at_utc = utc_now()

        def build_report(publish_summary: dict[str, Any] | None, audit_head: str) -> dict[str, Any]:
            return _json_ready({
                "schema_version": RECONCILE_SCHEMA_VERSION,
                "run_id": resolved_run_id,
                "disposition": disposition,
                "exit_code": exit_code,
                "ok": exit_code == EXIT_HELD,
                "cost_usd": 0.0,
                "reasons": reasons,
                "as_of_utc": effective_as_of_utc,
                "checked_at_utc": checked_at_utc,
                "lock_seal_sha256": lock_seal,
                "lock_head_sha256": lock_data["lock_head_sha256"],
                "draft_name": lock_data["draft_name"],
                "draft_sha256": lock_data["draft_sha256"],
                "claim_dispositions": claim_dispositions,
                "typed_affected_claim_ids": typed_affected_claim_ids,
                "carried_reversed_claim_ids": carried_reversed_claim_ids,
                "warrant_blocking_claim_ids": warrant_blocking_claim_ids,
                "recheck": recheck_report,
                "watchdog": watchdog_report,
                "falsifier_evaluation": falsifier_evaluation,
                "docket_evaluation": docket_evaluation,
                "evidence_parse_errors": parse_errors,
                "arithmetic_findings": arithmetic_findings,
                "then_vs_now": then_vs_now,
                "then_vs_now_counts": then_vs_now_counts,
                "warrant": warrant,
                "warrant_path": str(safe_warrant),
                "warrant_lifted": warrant_lifted,
                "recorded_lessons": recorded_lessons,
                "publish_summary": publish_summary,
                "audit_path": str(audit.path),
                "audit_head": audit_head,
            })

        def refuse_oversized_report() -> NoReturn:
            # recall and release-variant cannot read a larger decision, so its seal is never committed.
            if disposition != "HELD":
                # The halt is kept. The still empty seal retires every earlier decision. A refused lift records
                # neither the lift nor this run's resolutions.
                halt_record = (
                    {**state_record, "resolved_blocker_times": times_before_this_run}
                    if warrant_lifted else state_record
                )
                atomic_write(state_path, _state_bytes(halt_record))
            raise ValueError(f"Reconcile report exceeds {_MAX_FILE_BYTES}-byte limit")

        def require_report_fits(publish_summary: dict[str, Any] | None) -> None:
            # Placeholder digests are as long as real ones, so this is the exact size of the committed report.
            preview = {**build_report(publish_summary, "0" * 64), "reconcile_seal_sha256": "0" * 64}
            if len(_pretty_bytes(preview)) > _MAX_FILE_BYTES:
                refuse_oversized_report()

        # The fail-closed state of a decision that is not committed. It retires any earlier seal without claiming
        # HELD or committing this run's resolutions. ``state_record`` already keeps every recorded reversal
        # proof, including any that only this uncommitted run refuted.
        transition_state: dict[str, Any] = {
            **state_record,
            "disposition": "UNDER_REVIEW" if disposition == "HELD" else disposition,
            "reconcile_seal_sha256": "",
            "resolved_blocker_times": times_before_this_run,
        }
        committed_report: dict[str, Any] = {}
        transition_written = False
        decision_prepared = False
        completion_started = False

        def json_summary(summary: dict[str, Any] | None) -> dict[str, Any] | None:
            return None if summary is None else json.loads(json.dumps(summary, default=str))

        # --- Step 8: seal and persist, still under the warrant lock ---
        def prepare_decision(final_publish_summary: dict[str, Any] | None) -> None:
            """Pass every gate, then halt or lift. When publishing, this runs before any live-site write."""
            nonlocal transition_written, decision_prepared

            # Nothing below records a lift, or writes any state, until every gate passes.
            require_report_fits(json_summary(final_publish_summary))
            # A state that cannot be serialized leaves the halt in place.
            _state_bytes({
                **state_record, **lift_updates, "proven_reversal": proven_reversal,
                "reconcile_seal_sha256": "0" * 64,
            })
            # The earlier decision is retired before a lift. With no state file, the open warrant is the only
            # halt, so releasing it needs a state in its place. A HELD commit with a report or a site to write
            # also needs the lock halted until that commit succeeds.
            needs_transition = bool(
                warrant_lifted
                and (
                    not live_state
                    or live_state.get("disposition") == "HELD"
                    or live_state.get("reconcile_seal_sha256")
                )
            ) or (disposition == "HELD" and (not live_state or safe_out is not None or wants_publish))
            transition_bytes = _state_bytes(transition_state) if needs_transition else b""
            assert_alive("seal_report")
            assert_alive("write_report")

            # Written first: a failure from here on cannot bring the earlier decision back or release the lock.
            if needs_transition:
                atomic_write(state_path, transition_bytes)
                transition_written = True
            if warrant_lifted:
                # Canonical first: if that write fails, a --warrant-out copy keeps every blocker it carries.
                for target in warrant_paths:
                    atomic_write(target, _pretty_bytes(warrant))
                audit.append("reconcile", "evidence_warrant_lifted", "reconcile", lift_event)
            decision_prepared = True

        def complete_decision(final_publish_summary: dict[str, Any] | None) -> None:
            """Seal and save the decision. When publishing, this runs only after every live-site write."""
            nonlocal committed_report, completion_started
            completion_started = True
            completed = audit.append("reconcile", "reconcile_completed", "reconcile", {
                "disposition": disposition,
                "exit_code": exit_code,
                "lock_seal_sha256": lock_seal,
                "warrant_lifted": warrant_lifted,
                "then_vs_now": then_vs_now,
            })
            stage = "seal_report"
            report_bytes = state_bytes = b""
            prior_out_bytes: bytes | None = None
            state_attempted = wrote_state = False
            out_attempted = False
            try:
                # Read before anything else can fail, so recovery knows what --out held.
                if safe_out is not None and os.path.lexists(safe_out):
                    stage = "write_report"
                    prior_out_bytes = _report_snapshot(safe_out)[1]
                stage = "seal_report"
                report = build_report(json_summary(final_publish_summary), completed["entry_hash"])
                report["reconcile_seal_sha256"] = compute_reconcile_seal(report)
                report_bytes = _pretty_bytes(report)
                state_bytes = _state_bytes({
                    **state_record, **lift_updates, "proven_reversal": proven_reversal,
                    "reconcile_seal_sha256": report["reconcile_seal_sha256"],
                })
                # The state goes first. A sealed report must never be readable before its state is saved, since
                # recall would accept it against a state directory that holds nothing to contradict it.
                stage = "write_state"
                state_attempted = True
                atomic_write(state_path, state_bytes)
                wrote_state = True
                # The last switch check. Writing --out is the commit point: a reader of another state directory
                # can act on the report as soon as it exists, so no later check may take it back.
                assert_alive("after_commit_state")
                if safe_out is not None:
                    stage = "write_report"
                    # Advanced first, so no report is ever written under a generation an older run still holds.
                    _bump_report_generation(report_lock)
                    out_attempted = True
                    atomic_write(safe_out, report_bytes)
            except BaseException as exc:
                # No recovery step may replace the original error.
                # A write can fail after it has already replaced the file, so the bytes on disk decide.
                if state_attempted and not wrote_state:
                    with contextlib.suppress(Exception):
                        wrote_state = _report_snapshot(state_path)[1] == state_bytes
                # --out changes only while it holds this run's bytes or, after a reversal or halt, the HELD report
                # that decision supersedes. The report lock holds off other reconcile runs. Anything else that a
                # writer ignoring it has since put here must stay.
                if safe_out is not None:
                    with contextlib.suppress(Exception):
                        if not safe_out.is_symlink() and safe_out.is_file():
                            current = _report_snapshot(safe_out)[1]
                            ours = out_attempted and current == report_bytes
                            if disposition != "HELD":
                                # An earlier HELD report is never put back or left behind: a reader with an empty
                                # state directory would still ship from it.
                                if ours or (
                                    current == prior_out_bytes
                                    and _is_held_report_for_lock(prior_out_bytes, lock_seal)
                                ):
                                    safe_out.unlink(missing_ok=True)
                            elif ours:
                                if prior_out_bytes is None:
                                    safe_out.unlink(missing_ok=True)
                                else:
                                    atomic_write(safe_out, prior_out_bytes)
                if wrote_state:
                    # The saved seal is retired, which halts publication of this lock again.
                    with contextlib.suppress(Exception):
                        atomic_write(state_path, _state_bytes(transition_state))
                elif disposition != "HELD" and not transition_written:
                    # A halt or reversal is still recorded when the commit failed.
                    with contextlib.suppress(Exception):
                        atomic_write(state_path, _state_bytes({**state_record, "reconcile_seal_sha256": ""}))
                with contextlib.suppress(Exception):
                    audit.append("reconcile", "reconcile_commit_failed", "reconcile", {
                        "stage": stage, "error": type(exc).__name__,
                    })
                raise
            committed_report = report

        publish_summary: dict[str, Any] | None = None
        if wants_publish:
            assert_alive("publish")
            if disposition != "HELD":
                publish_summary = {
                    "skipped": True,
                    "reason": f"Normal publication gated on HELD (disposition={disposition})",
                }

        # --- Commit, then the optional publish ---
        if wants_publish and disposition == "HELD":
            publish_kwargs = {
                "require_audit": True,
                "killswitch": op_ks,
                "claims_lock": dict(lock_data),
                "workspace_root": Path.cwd().resolve(),
            }
            # Never the live packet directory: only the snapshot verified above may be published. The decision
            # is sealed only after the live site is written, and a failed commit rolls the site back.
            try:
                _publish_with_killswitch(
                    stage_pub_root, safe_site, publish_kwargs, op_ks, checkpoint,
                    before_commit=prepare_decision, after_site_commit=complete_decision,
                    site_lock_path=site_publish_lock_path(safe_site),
                )
            except BaseException as exc:
                # ``complete_decision`` logs its own failures.
                if decision_prepared and not completion_started:
                    with contextlib.suppress(Exception):
                        audit.append("reconcile", "reconcile_publish_failed", "reconcile", {
                            "error": type(exc).__name__,
                        })
                raise
        else:
            prepare_decision(publish_summary)
            complete_decision(publish_summary)
    return committed_report
