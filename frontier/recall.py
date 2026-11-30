"""Downstream claim pins, hash-sealed local recall manifests, and conditional release variants ($0.00 stdlib).

A document that repeats a locked claim carries ``<!-- eb:pin seal=<lock seal> claim=C001 -->``.
``run_recall`` maps every pin to SHIP, HOLD, or HALT against a sealed reconcile decision, and
``run_release_variant`` picks the first pre-approved artifact whose required claims all resolve to SHIP.

Records here are hash-sealed with unkeyed local SHA-256. That detects edits to a record; it is not a
signature and does not show who produced it.
"""

from __future__ import annotations

import contextlib
import errno
import fcntl
import hashlib
import json
import os
import re
import stat
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any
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
from frontier.reconcile import (
    _BROAD_BLOCK_SENTINELS,
    _assert_not_site_lock,
    _assert_outside_warrants,
    _load_prior_warrant,
    _load_state,
    report_lock_path,
    verify_reconcile_decision,
)
from frontier.redline import _assert_safe_output_path, verify_claims_lock
from frontier.safety.audit import AuditTrail, redact_secrets, utc_now
from frontier.safety.killswitch import KillSwitch

RECALL_MANIFEST_SCHEMA_VERSION = "frontier-recall-manifest-v1"
VARIANT_PLAN_SCHEMA_VERSION = "frontier-variant-plan-v1"
RELEASE_VARIANT_SCHEMA_VERSION = "frontier-release-variant-v1"
EXIT_SHIP = 0
EXIT_ERROR = 1
EXIT_HALT = 3
EXIT_HOLD = 4
EXIT_KILLED = 130

_INTEGRITY_MODE = "hash-sealed-local-sha256"
_MAX_FILE_BYTES = 4 * 1024 * 1024
_MAX_SCAN_FILES = 2000
_MAX_SCAN_BYTES = 64 * 1024 * 1024
_MAX_PINS_PER_FILE = 1000
_MAX_TOTAL_PINS = 10000
_MAX_PIN_BODY_CHARS = 512
_MAX_PIN_RAW_CHARS = 600
_HEX64_RE = re.compile(r"[0-9a-f]{64}")
_RUN_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
_PIN_OPEN_RE = re.compile(r"<!--\s*eb:pin", re.IGNORECASE)
_PIN_ATTR_RE = re.compile(r"([A-Za-z_]+)\s*=\s*([^\s=]+)")
_CLAIM_ID_RE = re.compile(r"C[0-9]+")


def _parse_pin_attrs(body: str) -> list[tuple[str, str]] | None:
    if not body or not body[0].isspace():
        return None
    attrs: list[tuple[str, str]] = []
    pos = 0
    length = len(body)
    while pos < length:
        while pos < length and body[pos].isspace():
            pos += 1
        if pos >= length:
            break
        if not body[pos - 1].isspace():
            return None
        match = _PIN_ATTR_RE.match(body, pos)
        if match is None:
            return None
        attrs.append((match.group(1), match.group(2)))
        pos = match.end()
    return attrs or None


def _is_hex64(value: object) -> bool:
    return isinstance(value, str) and _HEX64_RE.fullmatch(value) is not None


def _seal_without(record: dict[str, Any], key: str) -> str:
    payload = {name: value for name, value in record.items() if name != key}
    return hashlib.sha256(canonical_json(payload)).hexdigest()


def parse_eb_pins(text: str) -> list[dict[str, Any]]:
    """Return every ``eb:pin`` comment; anything that does not parse cleanly is returned as invalid."""
    pins: list[dict[str, Any]] = []
    close = -2
    line_no = 1
    cursor = 0
    for opener in _PIN_OPEN_RE.finditer(text):
        if len(pins) >= _MAX_PINS_PER_FILE:
            raise ValueError(f"File exceeds the limit of {_MAX_PINS_PER_FILE} eb:pin comments")
        # Openers arrive in order, so one forward cursor counts every newline exactly once.
        line_no += text.count("\n", cursor, opener.start())
        cursor = opener.start()
        start = opener.end()
        # Reuse the last closer found so many unterminated openers stay linear.
        if close != -1 and close < start:
            close = text.find("-->", start)
        error = ""
        seal = ""
        claim_id = ""
        body = ""
        attributes: list[tuple[str, str]] | None = None
        if close == -1 or close - start > _MAX_PIN_BODY_CHARS:
            error = "unterminated or oversized eb:pin comment"
            raw = text[opener.start() : opener.start() + _MAX_PIN_RAW_CHARS].split("\n", 1)[0]
        else:
            body = text[start:close]
            raw = text[opener.start() : close + 3][:_MAX_PIN_RAW_CHARS]
            if "<!--" in body:
                error = "unterminated eb:pin comment"
            elif not opener.group(0).endswith("eb:pin"):
                error = "eb:pin comment does not match 'seal=<64 hex> claim=C<digits>'"
            else:
                attributes = _parse_pin_attrs(body)
                if attributes is None:
                    error = "eb:pin comment does not match 'seal=<64 hex> claim=C<digits>'"
        if not error:
            assert attributes is not None
            values = dict(attributes)
            if len(attributes) != 2 or set(values) != {"seal", "claim"}:
                error = "eb:pin requires exactly one seal and one claim"
            elif not _is_hex64(values["seal"]):
                error = "eb:pin seal must be 64 lowercase hex characters"
            elif not _CLAIM_ID_RE.fullmatch(values["claim"]):
                error = "eb:pin claim must look like C001"
            else:
                seal, claim_id = values["seal"], values["claim"]
        pins.append(
            {
                "line_no": line_no,
                "raw": redact_secrets(raw),
                "valid": not error,
                "seal": seal,
                "claim_id": claim_id,
                "error": error,
            }
        )
    return pins


def compute_recall_manifest_sha256(manifest: dict[str, Any]) -> str:
    """Canonical SHA-256 of ``manifest`` excluding ``manifest_sha256``."""
    return _seal_without(manifest, "manifest_sha256")


def verify_recall_manifest(manifest: Any) -> tuple[bool, list[str]]:
    """Fail-closed structural and seal check of a recall manifest."""
    if not isinstance(manifest, dict):
        return False, ["recall manifest root must be a JSON object"]
    errors: list[str] = []
    if manifest.get("schema_version") != RECALL_MANIFEST_SCHEMA_VERSION:
        errors.append("unexpected recall manifest schema_version")
    if manifest.get("integrity_mode") != _INTEGRITY_MODE:
        errors.append(f"integrity_mode must be {_INTEGRITY_MODE}")
    if manifest.get("asymmetric_signature") is not False:
        errors.append("asymmetric_signature must be false")
    try:
        expected = compute_recall_manifest_sha256(manifest)
    except (TypeError, ValueError, RecursionError):
        errors.append("recall manifest is not canonically serializable")
    else:
        if manifest.get("manifest_sha256") != expected:
            errors.append("manifest_sha256 mismatch (manifest modified)")
    for key in ("lock_seal_sha256", "reconcile_seal_sha256"):
        if not _is_hex64(manifest.get(key)):
            errors.append(f"{key} must be a 64-character lowercase hex digest")
    head = manifest.get("audit_head")
    if not isinstance(head, str) or not head:
        errors.append("audit_head must be a non-empty string")
    return not errors, errors


# --- Shared fail-closed loading ---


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


def _read_bounded(path: Path, label: str) -> bytes:
    with read_file(path) as handle:
        data = handle.read(_MAX_FILE_BYTES + 1)
    if len(data) > _MAX_FILE_BYTES:
        raise ValueError(f"{label} exceeds {_MAX_FILE_BYTES}-byte limit")
    return data


def _parse_json(data: bytes, label: str) -> Any:
    try:
        return strict_json(data)
    except (ValueError, RecursionError) as exc:
        raise ValueError(f"Malformed {label} JSON: {redact_secrets(str(exc))}") from None


@contextlib.contextmanager
def _lock_report_for_read(decision_path: Path):
    """Wait out any reconcile that is committing or rolling back the report at ``decision_path``.

    The usual lock opens the lockfile for writing. When that is refused with ``EACCES``, ``EROFS``, or
    ``EPERM``, the existing lockfile is opened read-only and locked shared, which still waits for a reconcile
    that locks the same inode through a writable mount. The report is never read unlocked: a missing or
    unlockable lockfile fails closed, as does every other failure.
    """
    lock_path = report_lock_path(decision_path)
    with contextlib.ExitStack() as locks:
        # Only taking the lock is guarded, so an error raised under it is never mistaken for a refusal.
        try:
            locks.enter_context(file_lock(lock_path))
        except OSError as refusal:
            if refusal.errno not in (errno.EACCES, errno.EROFS, errno.EPERM):
                raise
            try:
                with directory_fd(lock_path.parent) as parent:
                    fd = open_regular_at(parent, lock_path.name, os.O_RDONLY)
            except FileNotFoundError:
                raise refusal from None
            locks.callback(os.close, fd)
            fcntl.flock(fd, fcntl.LOCK_SH)
        yield


def _assert_decision_unchanged(decision_path: Path, reconcile_seal: str) -> None:
    """Refuse to commit once the report no longer holds the decision that was evaluated.

    The caller holds the report lock until its own commit is done.
    """
    message = "Reconcile decision changed or disappeared before commit"
    try:
        current = _parse_json(_read_bounded(decision_path, "reconcile decision"), "reconcile decision")
    except (OSError, ValueError) as exc:
        raise ValueError(message) from exc
    if not isinstance(current, dict) or current.get("reconcile_seal_sha256") != reconcile_seal:
        raise ValueError(message)


def _load_bound_decision(lock_path: Path, decision_path: Path, expect_seal: str) -> dict[str, Any]:
    """Verify a claims lock and the reconcile decision bound to its seal."""
    lock_data = _parse_json(_read_bounded(lock_path, "claims lock"), "claims lockfile")
    valid, errors = verify_claims_lock(lock_data, expect_seal=expect_seal)
    if not valid:
        raise ValueError(f"Invalid or tampered claims lockfile: {'; '.join(errors)}")
    lock_seal = lock_data["lock_seal_sha256"]
    lock_claim_ids = {str(claim["claim_id"]) for claim in lock_data.get("claims", [])}
    with _lock_report_for_read(decision_path):
        decision_bytes = _read_bounded(decision_path, "reconcile decision")
    decision = _parse_json(decision_bytes, "reconcile decision")
    valid, errors = verify_reconcile_decision(decision, expect_lock_seal=lock_seal, valid_claim_ids=lock_claim_ids)
    if not valid:
        raise ValueError(f"Invalid or tampered reconcile decision: {'; '.join(errors)}")
    return _bind_decision(decision, lock_seal, lock_claim_ids)


def _bind_decision(decision: dict[str, Any], lock_seal: str, lock_claim_ids: set[str] | None = None) -> dict[str, Any]:
    """Index a verified decision for ``_claim_outcome``; ``lock_claim_ids`` drops rows the lock does not have."""
    dispositions = {
        row["claim_id"]: row["disposition"]
        for row in decision["claim_dispositions"]
        if lock_claim_ids is None or row["claim_id"] in lock_claim_ids
    }
    return {
        "lock_seal": lock_seal,
        "decision": decision,
        "dispositions": dispositions,
        "typed_affected": frozenset(decision.get("typed_affected_claim_ids", ())),
        "carried_reversed": frozenset(decision.get("carried_reversed_claim_ids", ())),
        "blocked": _blocked_claim_ids(decision),
        "has_disproved_row": any(value in ("REVISED", "SPIKED") for value in dispositions.values()),
    }


def _check_lock_freshness(state_dir: Path | None, lock_seal: str, decision: dict[str, Any]) -> None:
    """Refuse any decision that the lock's own reconcile state or canonical warrant has overtaken.

    When a state file exists, only the latest committed decision passes, whatever its disposition. An
    unlifted warrant refuses a HELD decision, and any decision that would ship a claim the warrant blocks.
    A state directory holding neither file has nothing to contradict. A file that is there but cannot be
    read or verified fails closed.
    """
    warrants = resolve_trusted_root(state_dir if state_dir is not None else Path("state")) / "warrants"
    state = _load_state(warrants / f"{lock_seal}.state.json", lock_seal)
    if state and state.get("reconcile_seal_sha256") != decision["reconcile_seal_sha256"]:
        raise ValueError("Supplied reconcile decision is stale relative to the latest per-lock state")
    warrant_file = warrants / f"{lock_seal}.warrant.json"
    if not os.path.lexists(warrant_file):
        return
    warrant = _load_prior_warrant(warrant_file, lock_seal)
    if warrant.get("status") == "LIFTED":
        return
    if decision["disposition"] == "HELD":
        raise ValueError("Supplied HELD decision conflicts with an ACTIVE warrant for this lock")
    bound = _bind_decision(decision, lock_seal)
    named = warrant.get("blocking_claim_ids")
    if not isinstance(named, list) or not named or not all(isinstance(item, str) and item for item in named):
        named = ["*"]
    # A broad entry blocks every claim. A claim with no row in the decision can only HALT.
    if not _BROAD_BLOCK_SENTINELS.isdisjoint(named):
        named = list(bound["dispositions"])
    if any(_claim_outcome(lock_seal, claim_id, bound)[0] == "SHIP" for claim_id in named):
        raise ValueError("Supplied reconcile decision would clear a claim blocked by the ACTIVE warrant for this lock")


def _reserve_lock_paths(state_dir: Path | None, lock_seal: str, **guards: Any) -> Path:
    """Claim the per-lock lockfile, state, and warrant, so no output or audit sidecar can be one of them.

    Returns the lockfile path, which reconcile holds while it commits.
    """
    warrants = resolve_trusted_root(state_dir if state_dir is not None else Path("state")) / "warrants"
    canonical_lock = _assert_safe_output_path(warrants / f"{lock_seal}.lock", **guards)
    for suffix in (".state.json", ".warrant.json"):
        _assert_safe_output_path(warrants / f"{lock_seal}{suffix}", **guards)
    return canonical_lock


def _blocked_claim_ids(decision: dict[str, Any]) -> frozenset[str]:
    """Claims named by ``warrant_blocking_claim_ids`` or by a warrant that has not been lifted."""
    blocked = set(decision.get("warrant_blocking_claim_ids", ()))
    warrant = decision.get("warrant")
    if warrant is None or (isinstance(warrant, dict) and warrant.get("status") == "LIFTED"):
        return frozenset(blocked)
    named = warrant.get("blocking_claim_ids") if isinstance(warrant, dict) else None
    if isinstance(named, list) and named and all(isinstance(item, str) and item for item in named):
        blocked.update(named)
    else:
        # An open warrant that does not say what it blocks blocks everything.
        blocked.add("*")
    return frozenset(blocked)


def _names_claim(claim_ids: frozenset[str], claim_id: str) -> bool:
    return claim_id in claim_ids or not claim_ids.isdisjoint(_BROAD_BLOCK_SENTINELS)


def _claim_outcome(seal: str, claim_id: str, bound: dict[str, Any]) -> tuple[str, str, str]:
    """Return ``(SHIP | HOLD | HALT, reason, observed_status)`` for one claim reference.

    ``observed_status`` is the per-claim row. The top-level disposition and the warrant can only make the
    outcome stricter than that row, never looser. Every HALT test runs before any HOLD test.
    """
    if seal != bound["lock_seal"]:
        return "HALT", "UNKNOWN_OR_MISMATCHED_SEAL", "UNKNOWN"
    observed = bound["dispositions"].get(claim_id)
    if observed is None:
        return "HALT", "UNKNOWN_CLAIM_ID", "MISSING"
    if observed in ("REVISED", "SPIKED"):
        return "HALT", "CLAIM_DISPROVED", observed
    if observed not in ("HELD", "UNDER_REVIEW", "HALTED"):
        return "HALT", "UNKNOWN_DISPOSITION", observed
    top = bound["decision"]["disposition"]
    # The typed list names only claims that a met predicate or a proven reversal reaches. Claims waiting on
    # an unsettled predicate are in the blocked list, so they are held, not halted.
    if _names_claim(bound["typed_affected"], claim_id) or _names_claim(bound["carried_reversed"], claim_id):
        return "HALT", "TOP_LEVEL_REVERSAL", observed
    # A reversal that no claim row, typed list, or carried list explains reaches every claim.
    explained = bound["has_disproved_row"] or bound["typed_affected"] or bound["carried_reversed"]
    if top in ("REVISED", "SPIKED") and not explained:
        return "HALT", "TOP_LEVEL_REVERSAL", observed
    if observed in ("UNDER_REVIEW", "HALTED"):
        return "HOLD", "CLAIM_UNDER_REVIEW", observed
    if _names_claim(bound["blocked"], claim_id):
        return "HOLD", "WARRANT_BLOCKS_CLAIM", observed
    if top in ("UNDER_REVIEW", "HALTED") and not bound["blocked"]:
        return "HOLD", "DECISION_UNDER_REVIEW", observed
    return "SHIP", "CLAIM_HELD", observed


def _resolve_run_id(run_id: str, prefix: str) -> str:
    resolved = run_id.strip() or f"{prefix}-{uuid4().hex[:12]}"
    if not _RUN_ID_RE.fullmatch(resolved) or redact_secrets(resolved) != resolved:
        raise ValueError("run_id must be a short plain identifier")
    return resolved


def _audit_target(audit_out: Path | None, state_dir: Path | None, folder: str, run_id: str) -> Path:
    if audit_out is not None:
        if ".." in Path(audit_out).parts:
            raise ValueError("Parent traversal in audit path")
        return resolve_trusted_root(Path(audit_out).parent) / Path(audit_out).name
    state_root = resolve_trusted_root(state_dir if state_dir is not None else Path("state"))
    return state_root / folder / f"{safe_component(run_id)}.jsonl"


def _json_ready(value: dict[str, Any]) -> dict[str, Any]:
    return json.loads(canonical_json(redact_secrets(value)))


def _scan_tree(scan_root: Path, assert_alive, skipped: list[dict[str, str]]) -> Iterator[tuple[str, bytes, str]]:
    """Yield every non-hidden UTF-8 text file under ``scan_root`` one at a time, within fixed limits.

    The extension does not matter. Any symlink or special file fails the whole scan. Binary and non-UTF-8
    files are appended to ``skipped``, and one that carries an eb:pin fails the scan.
    """
    scanned_files = 0
    scanned_bytes = 0
    pending: list[tuple[str, ...]] = [()]
    while pending:
        parts = pending.pop()
        with directory_fd(scan_root.joinpath(*parts)) as dir_fd:
            for name in sorted(os.listdir(dir_fd)):
                rel = "/".join((*parts, name))
                assert_alive(f"scan:{redact_secrets(rel)}")
                info = os.lstat(name, dir_fd=dir_fd)
                if stat.S_ISLNK(info.st_mode):
                    raise ValueError(f"Symlink encountered inside scan_dir: {redact_secrets(rel)}")
                if stat.S_ISDIR(info.st_mode):
                    if name != ".git":
                        pending.append((*parts, name))
                    continue
                if not stat.S_ISREG(info.st_mode):
                    raise ValueError(f"Special file encountered inside scan_dir: {redact_secrets(rel)}")
                if name.startswith("."):
                    continue
                if scanned_files >= _MAX_SCAN_FILES:
                    raise ValueError(f"scan_dir exceeds the limit of {_MAX_SCAN_FILES} scannable files")
                file_fd = open_regular_at(dir_fd, name, os.O_RDONLY)
                with os.fdopen(file_fd, "rb") as handle:
                    raw = handle.read(_MAX_FILE_BYTES + 1)
                if len(raw) > _MAX_FILE_BYTES:
                    raise ValueError(f"File in scan_dir exceeds {_MAX_FILE_BYTES}-byte limit: {redact_secrets(rel)}")
                scanned_files += 1
                scanned_bytes += len(raw)
                if scanned_bytes > _MAX_SCAN_BYTES:
                    raise ValueError(f"scan_dir exceeds the {_MAX_SCAN_BYTES}-byte total scan limit")
                reason = "BINARY" if b"\x00" in raw else ""
                text = ""
                if not reason:
                    try:
                        text = raw.decode("utf-8")
                    except UnicodeDecodeError:
                        reason = "NOT_UTF8"
                if reason:
                    # An unreadable file must not be able to hide a pin (for example UTF-16 or a stray NUL).
                    if b"eb:pin" in raw.replace(b"\x00", b"").lower():
                        raise ValueError(f"Unreadable file carries an eb:pin ({reason}): {redact_secrets(rel)}")
                    skipped.append({"rel_path": rel, "reason": reason})
                    continue
                yield rel, raw, text


def run_recall(
    reconcile_path: Path,
    lock_path: Path,
    scan_dir: Path,
    *,
    manifest_path: Path | None = None,
    expect_seal: str = "",
    state_dir: Path | None = None,
    audit_out: Path | None = None,
    killswitch: KillSwitch | None = None,
    run_id: str = "",
    on_committed: Callable[[dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    """Map every downstream claim pin to SHIP, HOLD, or HALT and return a hash-sealed manifest.

    ``on_committed`` receives the manifest while the per-lock lock is still held, so what it emits cannot be
    overtaken by a newer reconcile decision for this lock.
    """
    op_ks = killswitch if killswitch is not None else KillSwitch(state_dir or Path("state"), Path.cwd())
    checkpoint = op_ks.checkpoint("recall", "start")

    def assert_alive(action: str) -> None:
        op_ks.assert_alive("recall", action, since=checkpoint)

    resolved_lock = _input_file(lock_path, "claims lock")
    resolved_reconcile = _input_file(reconcile_path, "reconcile decision")
    resolved_scan = assert_non_symlink_dir(Path(scan_dir))
    if not resolved_scan.is_dir():
        raise ValueError(f"scan_dir does not exist: {resolved_scan}")

    inputs = (resolved_lock, resolved_reconcile)
    seen_outputs: set[Path] = set()
    resolved_run_id = _resolve_run_id(run_id, "recall")
    bound = _load_bound_decision(resolved_lock, resolved_reconcile, expect_seal)
    # The lock's own files are claimed before any output, so no output or audit sidecar can replace one.
    canonical_lock = _reserve_lock_paths(
        state_dir, bound["lock_seal"], forbidden_inputs=inputs, seen_outputs=seen_outputs
    )
    audit_guards: dict[str, Any] = {
        "forbidden_inputs": inputs,
        # The default trace is written after the scan and holds no pins, so only an explicit audit path is kept
        # out of the tree. That lets the default state directory sit inside scan_dir.
        "forbidden_dirs": (resolved_scan,) if audit_out is not None else (),
        "seen_outputs": seen_outputs,
    }
    # The audit log and its sidecars are claimed next, so no later output can overwrite its checkpoint.
    audit_path = _assert_safe_output_path(
        _audit_target(audit_out, state_dir, "recall_traces", resolved_run_id), **audit_guards
    )
    # No output may land anywhere in the warrants directory, where it could replace another seal's files. Each
    # check follows the claim, so a hit on this lock's own files is still reported as a collision.
    warrants_dir = canonical_lock.parent
    _assert_not_site_lock(audit_path)
    _assert_outside_warrants(audit_path, warrants_dir)
    for suffix in (".head", ".lock"):
        sidecar = _assert_safe_output_path(audit_path.with_name(audit_path.name + suffix), **audit_guards)
        _assert_not_site_lock(sidecar)
        _assert_outside_warrants(sidecar, warrants_dir)
    safe_manifest = None
    if manifest_path is not None:
        safe_manifest = _assert_safe_output_path(
            manifest_path, forbidden_inputs=inputs, forbidden_dirs=(resolved_scan,), seen_outputs=seen_outputs
        )
        _assert_not_site_lock(safe_manifest)
        _assert_outside_warrants(safe_manifest, warrants_dir)

    decision = bound["decision"]
    _check_lock_freshness(state_dir, bound["lock_seal"], decision)

    files: list[dict[str, Any]] = []
    unpinned: list[str] = []
    skipped: list[dict[str, str]] = []
    scanned_count = 0
    total_pins = 0
    # Each file is reduced to its digest and pin rows before the next one is read.
    for rel, raw, text in _scan_tree(resolved_scan, assert_alive, skipped):
        assert_alive("evaluate_pins")
        scanned_count += 1
        try:
            pins = parse_eb_pins(text)
        except ValueError as exc:
            raise ValueError(f"{exc}: {redact_secrets(rel)}") from None
        total_pins += len(pins)
        if total_pins > _MAX_TOTAL_PINS:
            raise ValueError(f"scan_dir exceeds the limit of {_MAX_TOTAL_PINS} total eb:pin comments")
        if not pins:
            unpinned.append(rel)
            continue
        pin_rows: list[dict[str, Any]] = []
        for pin in pins:
            if pin["valid"]:
                status, reason, observed = _claim_outcome(pin["seal"], pin["claim_id"], bound)
            else:
                status, reason, observed = "HALT", "MALFORMED_PIN", "UNKNOWN"
            pin_rows.append({**pin, "status": status, "reason": reason, "claim_disposition": observed})
        statuses = {row["status"] for row in pin_rows}
        file_status = "HALT" if "HALT" in statuses else "HOLD" if "HOLD" in statuses else "SHIP"
        digest = hashlib.sha256(raw).hexdigest()
        files.append({"rel_path": rel, "sha256": digest, "status": file_status, "pins": pin_rows})
    files.sort(key=lambda item: item["rel_path"])
    skipped.sort(key=lambda item: item["rel_path"])

    counts = {name: sum(1 for item in files if item["status"] == name) for name in ("HALT", "HOLD", "SHIP")}
    exit_code = EXIT_HALT if counts["HALT"] else EXIT_HOLD if counts["HOLD"] else EXIT_SHIP
    summary = {
        "total_scanned": scanned_count,
        "pinned_files": len(files),
        "unpinned_files": len(unpinned),
        "skipped_binary_files": len(skipped),
        "halt_count": counts["HALT"],
        "hold_count": counts["HOLD"],
        "ship_count": counts["SHIP"],
    }
    coverage = {
        "files_scanned": scanned_count,
        "files_skipped": len(skipped),
        "pins_evaluated": total_pins,
        "coverage_complete": len(skipped) == 0,
    }

    # Reconcile holds the claims lock while it commits, and the report lock whatever its state directory, so
    # no newer decision can land between these final checks and the manifest write.
    with file_lock(canonical_lock), _lock_report_for_read(resolved_reconcile):
        _check_lock_freshness(state_dir, bound["lock_seal"], decision)
        _assert_decision_unchanged(resolved_reconcile, decision["reconcile_seal_sha256"])
        # The audit log starts only after the whole scan has passed.
        audit = AuditTrail(audit_path, resolved_run_id)
        audit.append("recall", "recall_started", "recall", {
            "lock_seal_sha256": bound["lock_seal"],
            "reconcile_seal_sha256": decision["reconcile_seal_sha256"],
            "scanned_files": scanned_count,
        })
        for item in files:
            assert_alive("record_pins")
            audit.append("recall", "pinned_file_evaluated", "recall", {
                "rel_path": item["rel_path"], "sha256": item["sha256"], "status": item["status"],
            })
        assert_alive("seal_manifest")
        completed = audit.append("recall", "recall_completed", "recall", {**summary, "exit_code": exit_code})
        manifest = _json_ready({
            "schema_version": RECALL_MANIFEST_SCHEMA_VERSION,
            "integrity_mode": _INTEGRITY_MODE,
            "asymmetric_signature": False,
            "run_id": resolved_run_id,
            "generated_at_utc": utc_now(),
            "lock_seal_sha256": bound["lock_seal"],
            "reconcile_seal_sha256": decision["reconcile_seal_sha256"],
            "reconcile_disposition": decision["disposition"],
            "scan_dir": resolved_scan.name,
            "files": files,
            "unpinned_files": sorted(unpinned),
            "skipped_files": skipped,
            "skipped_binary_files": [item["rel_path"] for item in skipped],
            "summary": summary,
            "coverage": coverage,
            "exit_code": exit_code,
            "ok": exit_code == EXIT_SHIP,
            "cost_usd": 0.0,
            "audit_path": str(audit.path),
            "audit_head": completed["entry_hash"],
        })
        manifest["manifest_sha256"] = compute_recall_manifest_sha256(manifest)
        if safe_manifest is not None:
            assert_alive("write_manifest")
            atomic_write(safe_manifest, (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8"))
        if on_committed is not None:
            on_committed(manifest)
    return manifest


# --- Conditional release variants ---


def _read_artifact(plan_dir: Path, artifact_path: str) -> tuple[Path, bytes]:
    relative = Path(artifact_path)
    if relative.is_absolute() or ".." in relative.parts or not relative.parts or "\0" in artifact_path:
        raise ValueError(f"artifact_path must be a relative path inside the plan directory: {artifact_path!r}")
    current = plan_dir
    for part in relative.parts:
        current = current / part
        if current.is_symlink():
            raise ValueError(f"artifact_path must not traverse a symlink: {artifact_path!r}")
    target = assert_path_within(relative, plan_dir)
    try:
        return target, _read_bounded(target, "variant artifact")
    except OSError as exc:
        raise ValueError(f"Variant artifact is missing or unreadable: {artifact_path!r} ({type(exc).__name__})") from None


def _load_variants(plan: Any, plan_dir: Path) -> tuple[list[dict[str, Any]], list[Path]]:
    """Validate and hash-check every variant up front, including fallbacks that would never be selected."""
    if not isinstance(plan, dict) or plan.get("schema_version") != VARIANT_PLAN_SCHEMA_VERSION:
        raise ValueError(f"Variant plan schema_version must be {VARIANT_PLAN_SCHEMA_VERSION}")
    raw_variants = plan.get("variants")
    if not isinstance(raw_variants, list) or not raw_variants:
        raise ValueError("Variant plan requires a non-empty variants list")
    variants: list[dict[str, Any]] = []
    paths: list[Path] = []
    seen_ids: set[str] = set()
    for raw in raw_variants:
        if not isinstance(raw, dict) or not all(
            isinstance(raw.get(key), str) and raw[key].strip()
            for key in ("variant_id", "label", "artifact_path", "artifact_sha256")
        ):
            raise ValueError("Each variant requires variant_id, label, artifact_path, and artifact_sha256")
        if raw["variant_id"] in seen_ids:
            raise ValueError(f"Duplicate variant_id: {raw['variant_id']!r}")
        seen_ids.add(raw["variant_id"])
        required = raw.get("required_claims")
        # An empty requirement list would make a variant eligible without checking any claim.
        if not isinstance(required, list) or not required or not all(
            isinstance(item, dict)
            and _is_hex64(item.get("lock_seal"))
            and isinstance(item.get("claim_id"), str)
            and _CLAIM_ID_RE.fullmatch(item["claim_id"])
            for item in required
        ):
            raise ValueError(f"Variant {raw['variant_id']!r} requires a non-empty list of lock_seal/claim_id pairs")
        if not _is_hex64(raw["artifact_sha256"]):
            raise ValueError(f"Variant {raw['variant_id']!r} artifact_sha256 must be 64 lowercase hex characters")
        target, data = _read_artifact(plan_dir, raw["artifact_path"])
        if hashlib.sha256(data).hexdigest() != raw["artifact_sha256"]:
            raise ValueError(f"Variant {raw['variant_id']!r} artifact SHA-256 mismatch (artifact modified)")
        paths.append(target)
        variants.append(
            {
                "variant_id": raw["variant_id"],
                "label": raw["label"],
                "artifact_path": raw["artifact_path"],
                "artifact_sha256": raw["artifact_sha256"],
                "required_claims": [
                    {"lock_seal": item["lock_seal"], "claim_id": item["claim_id"]} for item in required
                ],
            }
        )
    return variants, paths


def run_release_variant(
    plan_path: Path,
    decision_path: Path,
    lock_path: Path,
    *,
    expect_seal: str = "",
    state_dir: Path | None = None,
    audit_out: Path | None = None,
    killswitch: KillSwitch | None = None,
    run_id: str = "",
    on_committed: Callable[[dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    """Select the first hash-verified variant whose required claims all resolve to SHIP.

    ``on_committed`` receives the selection while the per-lock lock is still held.
    """
    op_ks = killswitch if killswitch is not None else KillSwitch(state_dir or Path("state"), Path.cwd())
    checkpoint = op_ks.checkpoint("release-variant", "start")

    def assert_alive(action: str) -> None:
        op_ks.assert_alive("release-variant", action, since=checkpoint)

    resolved_plan = _input_file(plan_path, "variant plan")
    resolved_decision = _input_file(decision_path, "reconcile decision")
    resolved_lock = _input_file(lock_path, "claims lock")
    bound = _load_bound_decision(resolved_lock, resolved_decision, expect_seal)
    decision = bound["decision"]
    _check_lock_freshness(state_dir, bound["lock_seal"], decision)
    plan_bytes = _read_bounded(resolved_plan, "variant plan")
    assert_alive("verify_artifacts")
    variants, artifact_paths = _load_variants(_parse_json(plan_bytes, "variant plan"), resolved_plan.parent)

    resolved_run_id = _resolve_run_id(run_id, "release-variant")
    audit_guards: dict[str, Any] = {
        "forbidden_inputs": (resolved_plan, resolved_decision, resolved_lock, *artifact_paths),
        "seen_outputs": set(),
    }
    canonical_lock = _reserve_lock_paths(state_dir, bound["lock_seal"], **audit_guards)
    # The log and the sidecars it writes are all cleared against every input before anything is created.
    audit_path = _assert_safe_output_path(
        _audit_target(audit_out, state_dir, "release_variant_traces", resolved_run_id), **audit_guards
    )
    warrants_dir = canonical_lock.parent
    _assert_not_site_lock(audit_path)
    _assert_outside_warrants(audit_path, warrants_dir)
    for suffix in (".head", ".lock"):
        sidecar = _assert_safe_output_path(audit_path.with_name(audit_path.name + suffix), **audit_guards)
        _assert_not_site_lock(sidecar)
        _assert_outside_warrants(sidecar, warrants_dir)

    evaluations: list[dict[str, Any]] = []
    selected: dict[str, Any] | None = None
    for variant in variants:
        assert_alive("evaluate_variant")
        blocking: list[dict[str, str]] = []
        for required in variant["required_claims"]:
            status, reason, observed = _claim_outcome(required["lock_seal"], required["claim_id"], bound)
            if status != "SHIP":
                blocking.append({**required, "observed_status": observed, "reason": reason})
        evaluations.append({**variant, "eligible": not blocking, "blocking_claims": blocking})
        if selected is None and not blocking:
            selected = {key: variant[key] for key in ("variant_id", "label", "artifact_path", "artifact_sha256")}
    exit_code = EXIT_SHIP if selected is not None else EXIT_HOLD
    selected_id = selected["variant_id"] if selected is not None else None

    # Reconcile holds the claims lock while it commits, and the report lock whatever its state directory, so
    # no newer decision can land between these final checks and the sealed selection.
    with file_lock(canonical_lock), _lock_report_for_read(resolved_decision):
        _check_lock_freshness(state_dir, bound["lock_seal"], decision)
        _assert_decision_unchanged(resolved_decision, decision["reconcile_seal_sha256"])
        audit = AuditTrail(audit_path, resolved_run_id)
        audit.append("release-variant", "variants_evaluated", "release-variant", {
            "lock_seal_sha256": bound["lock_seal"],
            "reconcile_seal_sha256": decision["reconcile_seal_sha256"],
            "evaluations": [
                {key: row[key] for key in ("variant_id", "artifact_sha256", "eligible", "blocking_claims")}
                for row in evaluations
            ],
        })
        assert_alive("seal_selection")
        completed = audit.append("release-variant", "variant_selected", "release-variant", {
            "selected_variant_id": selected_id, "exit_code": exit_code,
        })
        result = _json_ready({
            "schema_version": RELEASE_VARIANT_SCHEMA_VERSION,
            "integrity_mode": _INTEGRITY_MODE,
            "asymmetric_signature": False,
            "run_id": resolved_run_id,
            "generated_at_utc": utc_now(),
            "lock_seal_sha256": bound["lock_seal"],
            "reconcile_seal_sha256": decision["reconcile_seal_sha256"],
            "reconcile_disposition": decision["disposition"],
            "plan_sha256": hashlib.sha256(plan_bytes).hexdigest(),
            "selected": selected,
            "selected_variant_id": selected_id,
            "evaluations": evaluations,
            "exit_code": exit_code,
            "ok": selected is not None,
            "cost_usd": 0.0,
            "audit_path": str(audit.path),
            "audit_head": completed["entry_hash"],
        })
        result["selection_sha256"] = _seal_without(result, "selection_sha256")
        if on_committed is not None:
            on_committed(result)
    return result
