"""Unified offline cryptographic verifier & 1-byte tamper-test harness (`python3 -B -m frontier.tamper_verify`).

Verifies packets, ``*.claims.lock`` SHA-256 seals, ``SealedConcession`` commitments
(including ``seal_ts < release_ts`` temporal pre-commitment ordering when both are present),
reconcile decisions, recall manifests, and ``.jsonl`` SHA-256 hash chains strictly read-only
(never creating ``.lock`` sidecars inside the verified target).

When ``--tamper-test`` is passed, clones the target into an isolated external temporary
directory and proves three deterministic mutations are rejected (``TAMPER_REJECTED: 3/3``)
without touching a single byte of the source path:
  1. 1-byte flip in ``draft.md``
  2. 1-byte flip in ``claims.lock`` or ``sealed_concession.json``
  3. 1-line tamper in a hash-chained ``.jsonl`` audit trail
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse  # noqa: E402
import hashlib  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402
import shutil  # noqa: E402
import stat  # noqa: E402
import tempfile  # noqa: E402
from pathlib import Path  # noqa: E402
from typing import Any  # noqa: E402

from frontier._files import (  # noqa: E402
    atomic_write,
    canonical_json,
    read_file,
    safe_component,
    strict_json,
)
from frontier.falsifier import (  # noqa: E402
    CompositeFalsifier,
    FalsifierPredicate,
    SealedConcession,
    parse_utc_timestamp,
)
from frontier.gauntlet import _pinned_external_tempdir  # noqa: E402
from frontier.learning import verify_lessons_chain  # noqa: E402
from frontier.pipeline import verify_packet  # noqa: E402
from frontier.recall import RECALL_MANIFEST_SCHEMA_VERSION, verify_recall_manifest  # noqa: E402
from frontier.reconcile import RECONCILE_SCHEMA_VERSION, verify_reconcile_decision  # noqa: E402
from frontier.redline import verify_claims_lock  # noqa: E402
from frontier.safety.audit import AuditTrail, _scan as _scan_audit_readonly, redact_secrets  # noqa: E402

PACKAGE_ROOT = Path(__file__).resolve().parents[1]
_MAX_FILE_BYTES = 16 * 1024 * 1024
_AUDIT_FIELDS = frozenset({
    "seq", "ts_utc", "run_id", "stage", "event", "actor", "data", "prev_hash", "entry_hash",
})
_LESSONS_FIELDS = frozenset({"seq", "prev_hash", "entry_hash", "defect_class"})
_MONITOR_LOG_FIELDS = frozenset({"alerts", "monitor_diff", "ok", "positions_checked"})


def _safe_err(msg: object) -> str:
    return redact_secrets(str(msg)).encode("utf-8", "replace").decode("utf-8")


def _read_bounded(path: Path, max_bytes: int = _MAX_FILE_BYTES) -> bytes:
    with read_file(path) as handle:
        data = handle.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"File exceeds {max_bytes}-byte safety cap: {path.name}")
    return data


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _raise_walk_error(exc: OSError) -> None:
    raise exc


def _snapshot_tree_hashes(target: Path) -> dict[str, str]:
    """Compute a read-only SHA-256 inventory of regular files under ``target`` (rejecting symlinks)."""
    st = os.lstat(target)
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"Symlink target forbidden: {target.name}")
    if stat.S_ISREG(st.st_mode):
        return {target.name: _sha256_bytes(_read_bounded(target))}
    if not stat.S_ISDIR(st.st_mode):
        raise ValueError(f"Unsupported non-regular target: {target.name}")

    inventory: dict[str, str] = {}
    for root, dirnames, filenames in os.walk(target, followlinks=False, onerror=_raise_walk_error):
        dirnames.sort()
        filenames.sort()
        root_p = Path(root)
        for dname in dirnames:
            dp = root_p / dname
            if dp.is_symlink():
                raise ValueError(f"Symlink directory forbidden inside target: {dp.relative_to(target)}")
            # Record directories too so an added/removed (even empty) directory counts as a source change.
            inventory[dp.relative_to(target).as_posix() + "/"] = "dir"
        for fname in filenames:
            fp = root_p / fname
            fst = os.lstat(fp)
            if stat.S_ISLNK(fst.st_mode) or not stat.S_ISREG(fst.st_mode):
                raise ValueError(f"Symlink or special file forbidden inside target: {fp.relative_to(target)}")
            rel = fp.relative_to(target).as_posix()
            inventory[rel] = _sha256_bytes(_read_bounded(fp))
    return inventory


def _is_claims_lock_file(path: Path, data: Any) -> bool:
    if path.name.lower().endswith(".claims.lock"):
        return True
    return isinstance(data, dict) and "lock_seal_sha256" in data and "claims" in data


def _is_sealed_concession_file(path: Path, data: Any) -> bool:
    if not isinstance(data, dict):
        return False
    if data.get("schema_version") == "m17s3.sealed_concession.v1":
        return True
    if "sealed_concession" in path.name.lower():
        return True
    return {"concession_id", "predicate_sha256", "text_falsified", "commitment_sha256"} <= set(data)


def _require_utc_timestamp_str(value: object, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Invalid or non-string release timestamp at {label}: {value!r}")
    cleaned = value.strip()
    parse_utc_timestamp(cleaned)
    return cleaned


def _verify_sibling_falsifier_predicate(
    name: str, sib_data: dict[str, Any], expected_predicate_sha256: str
) -> None:
    """Recompute the predicate SHA-256 of a sibling falsifier spec and require exact match against the concession pin."""
    if "clauses" in sib_data:
        spec: CompositeFalsifier | FalsifierPredicate = CompositeFalsifier.from_dict(
            {k: v for k, v in sib_data.items() if k != "claim_ids"}
        )
    elif "metric_id" in sib_data:
        spec = FalsifierPredicate.from_dict(
            {k: v for k, v in sib_data.items() if k not in {"claim_ids", "predicate_sha256"}}
        )
    else:
        raise ValueError(f"Sibling falsifier spec {name} lacks 'clauses' or 'metric_id'")
    recomputed = spec.predicate_sha256()
    declared = sib_data.get("predicate_sha256")
    if not isinstance(declared, str) or not declared:
        raise ValueError(f"Sibling falsifier {name} is missing declared predicate_sha256")
    if declared != recomputed:
        raise ValueError(
            f"Sibling falsifier {name} declared predicate_sha256 mismatch "
            f"({declared[:12]} != {recomputed[:12]})"
        )
    if recomputed != expected_predicate_sha256:
        raise ValueError(
            f"Sibling falsifier {name} recomputed predicate_sha256 ({recomputed[:12]}) "
            f"does not match SealedConcession pin ({expected_predicate_sha256[:12]})"
        )


def _extract_release_timestamps(
    concession_path: Path, data: dict[str, Any], *, expected_predicate_sha256: str | None = None
) -> list[tuple[str, str]]:
    """Collect any release/embargo timestamps declared in the concession or sibling falsifier specs.

    Fails closed if any present release-timestamp key is non-string, empty, or invalid ISO-8601 UTC,
    or if a sibling falsifier spec file is present but unreadable/malformed.
    """
    found: list[tuple[str, str]] = []
    for key in ("release_ts", "released_at_utc", "scheduled_release_utc", "embargo_until_utc", "embargo_utc"):
        if key in data:
            found.append((key, _require_utc_timestamp_str(data[key], key)))

    # Also check sibling falsifier JSON files (e.g., bet_falsifier.json) in the same directory.
    # Fail closed if a present sibling release-time file is unreadable or malformed JSON!
    parent = concession_path.parent
    if parent.is_dir():
        for name in ("bet_falsifier.json", "falsifier.json", "falsifier_spec.json"):
            sib = parent / name
            if not sib.exists() and not sib.is_symlink():
                continue
            if sib.is_symlink() or not sib.is_file():
                raise ValueError(f"Sibling release-time artifact {name} must be a regular non-symlink file")
            try:
                sib_data = strict_json(_read_bounded(sib))
            except (OSError, ValueError, RecursionError) as exc:
                raise ValueError(f"Malformed or unreadable sibling release-time file {name}: {exc}") from exc
            if not isinstance(sib_data, dict):
                raise ValueError(f"Sibling release-time file {name} must be a JSON object")
            if expected_predicate_sha256 is not None:
                _verify_sibling_falsifier_predicate(name, sib_data, expected_predicate_sha256)
            for key in ("release_ts", "released_at_utc", "scheduled_release_utc", "embargo_until_utc", "embargo_utc"):
                if key in sib_data:
                    found.append((f"{name}:{key}", _require_utc_timestamp_str(sib_data[key], f"{name}:{key}")))
            if "target_event" in sib_data:
                te = sib_data["target_event"]
                if not isinstance(te, dict):
                    raise ValueError(f"{name}:target_event must be a JSON object")
                if "scheduled_release_utc" in te:
                    found.append((
                        f"{name}:target_event.scheduled_release_utc",
                        _require_utc_timestamp_str(te["scheduled_release_utc"], f"{name}:target_event.scheduled_release_utc"),
                    ))
            if "window_utc" in sib_data:
                win = sib_data["window_utc"]
                if not isinstance(win, dict):
                    raise ValueError(f"{name}:window_utc must be a JSON object")
                for wk in ("embargo_utc", "start_utc"):
                    if wk in win:
                        found.append((
                            f"{name}:window_utc.{wk}",
                            _require_utc_timestamp_str(win[wk], f"{name}:window_utc.{wk}"),
                        ))
            if "clauses" in sib_data:
                clauses = sib_data["clauses"]
                if not isinstance(clauses, list):
                    raise ValueError(f"{name}:clauses must be a JSON list")
                for idx, clause in enumerate(clauses):
                    if isinstance(clause, dict) and "window_utc" in clause:
                        cwin = clause["window_utc"]
                        if not isinstance(cwin, dict):
                            raise ValueError(f"{name}:clauses[{idx}].window_utc must be a JSON object")
                        for wk in ("embargo_utc", "start_utc"):
                            if wk in cwin:
                                found.append((
                                    f"{name}:clauses[{idx}].window_utc.{wk}",
                                    _require_utc_timestamp_str(cwin[wk], f"{name}:clauses[{idx}].window_utc.{wk}"),
                                ))
    return found


def _verify_sealed_concession_file(path: Path) -> dict[str, Any]:
    errors: list[str] = []
    commitment_ok = False
    temporal_checked = False
    temporal_ok = True
    seal_ts: str | None = None
    release_ts: str | None = None
    computed_sha = ""
    declared_sha = ""
    try:
        raw = strict_json(_read_bounded(path))
        if not isinstance(raw, dict):
            raise ValueError("Sealed concession must be a JSON object")
        if "seal_ts" in raw:
            extra_seal_ts = _require_utc_timestamp_str(raw["seal_ts"], "seal_ts")
        else:
            extra_seal_ts = None
        core = {k: v for k, v in raw.items() if k not in {"seal_ts", "release_ts"}}
        concession = SealedConcession.from_dict(core)
        computed_sha = concession.commitment_sha256()
        declared_sha = concession.declared_commitment_sha256 or ""
        if not declared_sha:
            errors.append("SealedConcession missing declared commitment_sha256")
        elif declared_sha != computed_sha:
            errors.append(
                f"SealedConcession commitment_sha256 mismatch: declared={declared_sha[:12]} computed={computed_sha[:12]}"
            )
        else:
            commitment_ok = True

        seal_candidates: list[tuple[str, str]] = []
        if concession.pre_committed_at_utc:
            seal_candidates.append(("pre_committed_at_utc", concession.pre_committed_at_utc))
        if extra_seal_ts:
            seal_candidates.append(("seal_ts", extra_seal_ts))
        seal_ts = seal_candidates[0][1] if seal_candidates else None
        release_candidates = _extract_release_timestamps(
            path, raw, expected_predicate_sha256=concession.predicate_sha256
        )

        if seal_candidates and release_candidates:
            temporal_checked = True
            for s_label, s_ts in seal_candidates:
                seal_dt = parse_utc_timestamp(s_ts)
                for r_label, r_ts in release_candidates:
                    rel_dt = parse_utc_timestamp(r_ts)
                    if release_ts is None:
                        release_ts = r_ts
                    if not (seal_dt < rel_dt):
                        temporal_ok = False
                        errors.append(
                            f"SealedConcession temporal order violated: {s_label} ({s_ts}) >= {r_label} ({r_ts})"
                        )
    except (OSError, ValueError, TypeError, KeyError, RecursionError) as exc:
        errors.append(_safe_err(f"{type(exc).__name__}: {exc}"))

    ok = commitment_ok and temporal_ok and not errors
    return {
        "kind": "sealed_concession",
        "path": str(path),
        "ok": bool(ok),
        "commitment_sha256": computed_sha,
        "declared_commitment_sha256": declared_sha,
        "seal_ts": seal_ts,
        "release_ts": release_ts,
        "temporal_order_checked": temporal_checked,
        "temporal_order_ok": temporal_ok,
        "errors": errors,
    }


def _verify_claims_lock_file(path: Path) -> dict[str, Any]:
    errors: list[str] = []
    lock_seal = ""
    claims_count = 0
    try:
        data = strict_json(_read_bounded(path))
        ok, lock_errors = verify_claims_lock(data)
        errors.extend(_safe_err(e) for e in lock_errors)
        if isinstance(data, dict):
            lock_seal = str(data.get("lock_seal_sha256") or "")
            claims = data.get("claims")
            claims_count = len(claims) if isinstance(claims, list) else 0
            # Verify sibling draft SHA-256 whenever the sealed draft_name (or draft.md for draft.claims.lock) sits beside the lock.
            raw_draft_name = data.get("draft_name")
            sibling_names: list[str] = []
            if isinstance(raw_draft_name, str) and raw_draft_name and "/" not in raw_draft_name and "\\" not in raw_draft_name and raw_draft_name not in {".", ".."}:
                sibling_names.append(raw_draft_name)
            if path.name == "draft.claims.lock" and "draft.md" not in sibling_names:
                sibling_names.append("draft.md")
            expected_sha = str(data.get("draft_sha256") or "")
            for sname in sibling_names:
                sibling_draft = path.parent / sname
                if os.path.lexists(sibling_draft):
                    sib_st = os.lstat(sibling_draft)
                    if not stat.S_ISREG(sib_st.st_mode):
                        ok = False
                        errors.append(
                            f"Sibling {sname} for {path.name} is not a regular file"
                        )
                        break
                    actual_sha = _sha256_bytes(_read_bounded(sibling_draft))
                    if expected_sha and actual_sha != expected_sha:
                        ok = False
                        errors.append(
                            f"Sibling {sname} SHA-256 mismatch against {path.name} "
                            f"({actual_sha[:12]} != {expected_sha[:12]})"
                        )
                    break
    except (OSError, ValueError, TypeError, RecursionError) as exc:
        ok = False
        errors.append(_safe_err(f"{type(exc).__name__}: {exc}"))
    return {
        "kind": "claims_lock",
        "path": str(path),
        "ok": bool(ok and not errors),
        "lock_seal_sha256": lock_seal,
        "claims_count": claims_count,
        "errors": errors,
    }


_NON_CHAIN_JSONL_NAMES = frozenset({
    "replay.jsonl",
    "outbound_sink.jsonl",
    "positions.jsonl",
    "revisions.jsonl",
})


def _classify_jsonl(path: Path) -> str:
    """Return 'audit', 'lessons', or 'other' for a .jsonl file (strictly read-only)."""
    name_low = path.name.lower()
    head_path = path.with_name(path.name + ".head")
    if name_low in _NON_CHAIN_JSONL_NAMES and not os.path.lexists(head_path):
        return "other"
    if name_low == "monitors.jsonl" and not os.path.lexists(head_path):
        return "monitor_log"
    try:
        raw = _read_bounded(path)
    except (OSError, ValueError):
        return "lessons" if "lessons" in name_low else "audit"
    first_line = raw.splitlines()[0] if raw.splitlines() else b""
    row = None
    if first_line:
        try:
            row = strict_json(first_line)
        except (ValueError, RecursionError):
            # Corrupt first line on a non-excluded .jsonl must FAIL CLOSED, never silently vanish!
            return "lessons" if "lessons" in name_low else "audit"
    if isinstance(row, dict):
        if _LESSONS_FIELDS <= set(row):
            return "lessons"
        if set(row.keys()) == _AUDIT_FIELDS:
            return "audit"
    if "lessons" in name_low:
        return "lessons"
    # Fail closed on every non-excluded .jsonl file in a verified directory instead of silently dropping it.
    return "audit"


def _verify_jsonl_chain_file(path: Path, chain_kind: str) -> dict[str, Any]:
    if chain_kind == "monitor_log":
        entries_count = 0
        try:
            raw_lines = _read_bounded(path).splitlines(keepends=True)
            if not raw_lines:
                raise ValueError("Empty monitor log")
            for lineno, raw_line in enumerate(raw_lines, 1):
                if not raw_line.endswith(b"\n"):
                    raise ValueError(f"Unterminated monitor record at line {lineno}")
                row = strict_json(raw_line)
                if (
                    not isinstance(row, dict)
                    or not (_MONITOR_LOG_FIELDS <= set(row.keys()))
                    or not isinstance(row["alerts"], list)
                    or not isinstance(row["monitor_diff"], dict)
                    or type(row["ok"]) is not bool
                    or type(row["positions_checked"]) is not int
                ):
                    raise ValueError(f"Invalid monitor record shape at line {lineno}")
                entries_count += 1
            return {
                "kind": "monitor_log",
                "path": str(path),
                "ok": True,
                "entries": entries_count,
                "head_hash": "",
                "errors": [],
            }
        except (OSError, ValueError, TypeError, RecursionError) as exc:
            return {
                "kind": "monitor_log",
                "path": str(path),
                "ok": False,
                "entries": entries_count,
                "head_hash": "",
                "errors": [_safe_err(exc)],
            }
    if chain_kind == "lessons":
        ok, errs, entries = verify_lessons_chain(path)
        head = entries[-1].get("entry_hash", "") if entries else ""
        return {
            "kind": "lessons_chain",
            "path": str(path),
            "ok": bool(ok),
            "entries": len(entries),
            "head_hash": str(head),
            "errors": [_safe_err(e) for e in errs],
        }
    head_sidecar = path.with_name(path.name + ".head")
    if os.path.lexists(head_sidecar) or path.name != "spend_ledger.jsonl":
        res, _ = _scan_audit_readonly(path)
        return {
            "kind": "audit_chain",
            "path": str(path),
            "ok": bool(res.ok and res.entries > 0),
            "entries": int(res.entries),
            "head_hash": str(res.head_hash),
            "errors": [_safe_err(e) for e in res.errors] if res.errors else ([] if res.entries > 0 else ["Empty audit log"]),
        }
    # Standalone exported spend_ledger.jsonl without a .head sidecar: verify full SHA-256 hash chain strictly.
    head = "GENESIS"
    entries_count = 0
    seen_run_id: str | None = None
    try:
        raw_lines = _read_bounded(path).splitlines(keepends=True)
        if not raw_lines:
            return {
                "kind": "audit_chain",
                "path": str(path),
                "ok": False,
                "entries": 0,
                "head_hash": head,
                "errors": ["Empty audit log"],
            }
        for seq, raw_line in enumerate(raw_lines, 1):
            if not raw_line.endswith(b"\n"):
                raise ValueError(f"Unterminated audit record at line {seq}")
            row = strict_json(raw_line)
            if (
                not isinstance(row, dict)
                or set(row.keys()) != _AUDIT_FIELDS
                or not isinstance(row["data"], dict)
                or type(row["seq"]) is not int
                or row["seq"] != seq
            ):
                raise ValueError(f"Invalid audit entry shape at seq {seq}")
            seen_run_id = row["run_id"] if seen_run_id is None else seen_run_id
            if row["run_id"] != seen_run_id or row["prev_hash"] != head:
                raise ValueError(f"Hash chain discontinuity at seq {seq}")
            unsigned = {k: v for k, v in row.items() if k != "entry_hash"}
            digest = _sha256_bytes(canonical_json(unsigned))
            if digest != row["entry_hash"]:
                raise ValueError(f"Entry hash mismatch at seq {seq}")
            head = digest
            entries_count += 1
        return {
            "kind": "audit_chain",
            "path": str(path),
            "ok": True,
            "entries": entries_count,
            "head_hash": head,
            "errors": [],
        }
    except (OSError, ValueError, TypeError, RecursionError) as exc:
        return {
            "kind": "audit_chain",
            "path": str(path),
            "ok": False,
            "entries": entries_count,
            "head_hash": head,
            "errors": [_safe_err(exc)],
        }


def _find_matching_audit_for_packet(packet_dir: Path, root: Path) -> Path | None:
    from frontier._files import resolve_trusted_root

    receipt_path = packet_dir / "receipt.json"
    if not receipt_path.is_file():
        receipt_path = packet_dir / "KILLED_RECEIPT.json"
    if not receipt_path.is_file() or receipt_path.is_symlink():
        return None
    try:
        receipt = strict_json(_read_bounded(receipt_path, max_bytes=128 * 1024))
    except (OSError, ValueError, RecursionError):
        return None
    if not isinstance(receipt, dict):
        return None
    run_id = receipt.get("run_id")
    if not isinstance(run_id, str) or not run_id:
        return None

    # 1. Honor the receipt's literal recorded audit_path first (without _resolve_audit_trace's
    #    sibling fallback so relocated bundles still verify audit_head_hash across candidates).
    raw_audit_path = receipt.get("audit_path")
    if isinstance(raw_audit_path, str) and raw_audit_path:
        candidate = Path(raw_audit_path)
        if candidate.name == f"{packet_dir.name}.jsonl":
            if candidate.is_absolute():
                try:
                    resolved = resolve_trusted_root(candidate.parent) / candidate.name
                except (OSError, ValueError):
                    resolved = None
                if resolved is not None and resolved.is_file() and not resolved.is_symlink():
                    return resolved
            elif ".." not in candidate.parts:
                for base in (packet_dir.parent, packet_dir, packet_dir.parent.parent, Path.cwd()):
                    try:
                        base_res = base.resolve()
                        rel_candidate = base_res / candidate
                        if (
                            rel_candidate.is_file()
                            and not rel_candidate.is_symlink()
                            and rel_candidate.resolve() == rel_candidate
                            and rel_candidate.resolve().is_relative_to(base_res)
                        ):
                            return rel_candidate
                    except (OSError, ValueError):
                        continue

    # 2. Fallback search inside `root` (for cloned/relocated bundles), requiring audit_head_hash match when declared.
    expected_head = receipt.get("audit_head_hash") if isinstance(receipt.get("audit_head_hash"), str) else ""
    try:
        safe_run = safe_component(run_id)
    except ValueError:
        safe_run = None
    trace_names: list[str] = []
    for name in (f"{packet_dir.name}.jsonl", f"{safe_run}.jsonl" if safe_run else ""):
        if name and name not in trace_names:
            trace_names.append(name)
    candidates: list[Path] = []
    for trace_name in trace_names:
        for cand in (
            packet_dir / trace_name,
            packet_dir.parent / trace_name,
            packet_dir.parent / "traces" / trace_name,
            packet_dir.parent.parent / "traces" / trace_name,
            root / trace_name,
            root / "traces" / trace_name,
        ):
            if cand not in candidates:
                candidates.append(cand)
    root_res = root.resolve()
    first_existing: Path | None = None
    for cand in candidates:
        if cand.is_file() and not cand.is_symlink() and cand.resolve().is_relative_to(root_res):
            if first_existing is None:
                first_existing = cand
            if expected_head:
                res, _ = _scan_audit_readonly(cand)
                if res.ok and res.head_hash == expected_head:
                    return cand
            else:
                return cand
    if first_existing is not None:
        return first_existing
    # 3. Standalone packet directory target (e.g. examples/showcase/<case>/packet/<run_id>):
    #    check standard sibling trace locations identical to verify_packet, still enforcing audit_head_hash.
    for trace_name in trace_names:
        for sibling in (
            packet_dir.parent.parent / "traces" / trace_name,
            packet_dir.parent / trace_name,
        ):
            if sibling.is_file() and not sibling.is_symlink():
                if first_existing is None:
                    first_existing = sibling
                if expected_head:
                    res, _ = _scan_audit_readonly(sibling)
                    if res.ok and res.head_hash == expected_head:
                        return sibling
                else:
                    return sibling
    return first_existing


_RECOGNIZED_ARTIFACT_NAMES = frozenset({
    "receipt.json", "KILLED_RECEIPT.json", "bet_falsifier.json", "falsifier.json", "falsifier_spec.json",
})


def _is_recognized_artifact_name(name: str) -> bool:
    n_low = name.lower()
    return (
        name in _RECOGNIZED_ARTIFACT_NAMES
        or n_low.endswith((".claims.lock", ".jsonl", ".jsonl.head"))
        or (
            n_low.endswith(".json")
            and ("sealed_concession" in n_low or "reconcile" in n_low or "recall_manifest" in n_low)
        )
    )


def _verify_memory_dir(mem_dir: Path) -> dict[str, Any]:
    """Verify an editorial memory directory (positions.jsonl / revisions.jsonl) strictly read-only via temp staging."""
    from frontier.memory import EditorialMemory

    errors: list[str] = []
    positions_count = 0
    revisions_count = 0
    try:
        with tempfile.TemporaryDirectory(prefix="frontier-verify-mem-") as tmp_mem:
            staged = Path(tmp_mem) / "memory"
            staged.mkdir()
            for name in ("positions.jsonl", "revisions.jsonl", "mind_map.json", "mind_map.md"):
                src = mem_dir / name
                if not os.path.lexists(src):
                    continue
                if src.is_symlink() or not src.is_file():
                    raise ValueError(f"Editorial memory entry must be a regular file: {name}")
                atomic_write(staged / name, _read_bounded(src))
            status = EditorialMemory(staged).status()
            positions_count = int(status.get("positions_count", 0))
            revisions_count = int(status.get("revisions_count", 0))
        ok = True
    except Exception as exc:
        ok = False
        errors.append(_safe_err(f"{type(exc).__name__}: {exc}"))
    return {
        "kind": "memory_ledger",
        "path": str(mem_dir),
        "ok": bool(ok),
        "positions_count": positions_count,
        "revisions_count": revisions_count,
        "errors": errors,
    }


def _verify_packet_dir(packet_dir: Path, root: Path) -> dict[str, Any]:
    errors: list[str] = []
    if not os.path.lexists(packet_dir / "receipt.json") and not os.path.lexists(packet_dir / "KILLED_RECEIPT.json"):
        return {
            "kind": "packet",
            "path": str(packet_dir),
            "audit_path": None,
            "ok": False,
            "errors": ["Incomplete packet directory missing receipt.json / KILLED_RECEIPT.json"],
        }
    if os.path.lexists(packet_dir / "receipt.json") and os.path.lexists(packet_dir / "KILLED_RECEIPT.json"):
        return {
            "kind": "packet",
            "path": str(packet_dir),
            "audit_path": None,
            "ok": False,
            "errors": ["Packet directory contains both receipt.json and KILLED_RECEIPT.json"],
        }
    audit_path = _find_matching_audit_for_packet(packet_dir, root)
    try:
        # Read-only verify_packet check: if audit_path is matched, run _scan_audit_readonly first
        # and avoid writing .lock files inside sealed dirs by verifying receipt/drafts directly when needed.
        if audit_path is not None:
            # verify_packet calls AuditTrail.read_verified(lock=True) which may create .lock in audit_path.parent;
            # stage just the audit file + .head in a tiny temp dir so the source tree stays 100% untouched!
            with tempfile.TemporaryDirectory(prefix="frontier-verify-audit-") as tmp_aud:
                tmp_a = Path(tmp_aud) / audit_path.name
                atomic_write(tmp_a, _read_bounded(audit_path))
                head_src = audit_path.with_name(audit_path.name + ".head")
                if head_src.is_file() and not head_src.is_symlink():
                    atomic_write(tmp_a.with_name(tmp_a.name + ".head"), _read_bounded(head_src))
                verify_packet(packet_dir, audit_path=tmp_a)
        else:
            verify_packet(packet_dir)
        ok = True
    except Exception as exc:
        ok = False
        errors.append(_safe_err(f"{type(exc).__name__}: {exc}"))
    return {
        "kind": "packet",
        "path": str(packet_dir),
        "audit_path": str(audit_path) if audit_path is not None else None,
        "ok": bool(ok),
        "errors": errors,
    }


def _dir_is_packet(dir_path: Path) -> bool:
    return (
        ((dir_path / "receipt.json").is_file() and not (dir_path / "receipt.json").is_symlink())
        or ((dir_path / "KILLED_RECEIPT.json").is_file() and not (dir_path / "KILLED_RECEIPT.json").is_symlink())
    )


def _discover_and_verify(target: Path) -> list[dict[str, Any]]:
    """Discover all verifiable artifacts under ``target`` (file or directory) and verify each read-only."""
    target = Path(target).absolute()
    st = os.lstat(target)
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"Symlink target forbidden: {target}")

    checks: list[dict[str, Any]] = []
    if stat.S_ISREG(st.st_mode):
        name = target.name
        if name.lower().endswith(".jsonl"):
            kind = _classify_jsonl(target)
            if kind == "other":
                kind = "audit"
            checks.append(_verify_jsonl_chain_file(target, kind))
            return checks
        if name.lower().endswith(".claims.lock"):
            checks.append(_verify_claims_lock_file(target))
            return checks
        try:
            data = strict_json(_read_bounded(target))
        except (OSError, ValueError, RecursionError) as exc:
            return [{"kind": "unknown_file", "path": str(target), "ok": False, "errors": [_safe_err(exc)]}]
        if _is_claims_lock_file(target, data):
            checks.append(_verify_claims_lock_file(target))
        elif _is_sealed_concession_file(target, data):
            checks.append(_verify_sealed_concession_file(target))
        elif isinstance(data, dict) and data.get("schema_version") == RECONCILE_SCHEMA_VERSION:
            ok, errs = verify_reconcile_decision(data)
            checks.append({"kind": "reconcile_decision", "path": str(target), "ok": ok, "errors": errs})
        elif isinstance(data, dict) and data.get("schema_version") == RECALL_MANIFEST_SCHEMA_VERSION:
            ok, errs = verify_recall_manifest(data)
            checks.append({"kind": "recall_manifest", "path": str(target), "ok": ok, "errors": errs})
        else:
            checks.append({
                "kind": "unknown_file",
                "path": str(target),
                "ok": False,
                "errors": [f"Unrecognized verifiable artifact: {target.name}"],
            })
        return checks

    if not stat.S_ISDIR(st.st_mode):
        raise ValueError(f"Target is neither a regular file nor directory: {target}")

    if _is_recognized_artifact_name(target.name) and not _dir_is_packet(target):
        return [{
            "kind": "invalid_artifact_type",
            "path": str(target),
            "ok": False,
            "errors": [f"Recognized artifact path is a directory, not a regular file: {target.name}"],
        }]

    packet_dirs: list[Path] = []
    memory_dirs: list[Path] = []
    claims_locks: list[Path] = []
    concessions: list[Path] = []
    jsonl_chains: list[tuple[Path, str]] = []
    reconcile_files: list[Path] = []
    recall_files: list[Path] = []
    malformed_json_checks: list[dict[str, Any]] = []
    orphan_head_checks: list[dict[str, Any]] = []

    for cur_root, dirnames, filenames in os.walk(target, followlinks=False, onerror=_raise_walk_error):
        dirnames.sort()
        filenames.sort()
        cur = Path(cur_root)
        kept_dirs: list[str] = []
        has_quarantined_partial = False
        for d in dirnames:
            dp = cur / d
            if dp.is_symlink():
                raise ValueError(f"Symlink forbidden inside target: {dp.relative_to(target)}")
            if d == "QUARANTINED_PARTIAL":
                # Keep QUARANTINED_PARTIAL as a packet-root marker on `cur`, but never treat its interior as a second packet.
                has_quarantined_partial = True
                continue
            if _is_recognized_artifact_name(d) and not _dir_is_packet(dp):
                malformed_json_checks.append({
                    "kind": "invalid_artifact_type",
                    "path": str(dp),
                    "ok": False,
                    "errors": [f"Recognized artifact path is a directory, not a regular file: {d}"],
                })
            else:
                kept_dirs.append(d)
        dirnames[:] = kept_dirs
        fset = set(filenames)
        if (
            fset & {"receipt.json", "KILLED_RECEIPT.json", "evidence_packet.json", "editorial_memo.md", "outbound_sink.jsonl"}
            or has_quarantined_partial
        ):
            packet_dirs.append(cur)
        if fset & {"positions.jsonl", "revisions.jsonl", "mind_map.json", "mind_map.md"}:
            memory_dirs.append(cur)
        for fname in filenames:
            fp = cur / fname
            if fp.is_symlink():
                raise ValueError(f"Symlink forbidden inside target: {fp.relative_to(target)}")
            fname_low = fname.lower()
            if fname_low.endswith(".jsonl.head"):
                base_jsonl = fname[: -len(".head")]
                if base_jsonl not in fset:
                    orphan_head_checks.append({
                        "kind": "audit_chain",
                        "path": str(cur / base_jsonl),
                        "ok": False,
                        "entries": 0,
                        "head_hash": "GENESIS",
                        "errors": [f"Orphan checkpoint {fname} missing its audit log {base_jsonl}"],
                    })
                continue
            if fname_low.endswith(".claims.lock"):
                claims_locks.append(fp)
            elif fname_low.endswith(".jsonl"):
                ckind = _classify_jsonl(fp)
                if ckind in {"audit", "lessons", "monitor_log"}:
                    jsonl_chains.append((fp, ckind))
            elif fname_low.endswith(".json") and fname not in {
                "receipt.json", "KILLED_RECEIPT.json", "evidence_packet.json",
                "GATHER_RECEIPT.json", "VERIFY.json", "redline_report.json",
                "claim_diff.json", "mind_map.json", "bet_falsifier.json",
                "TRACE_MANIFEST.json",
            }:
                named_concession = "sealed_concession" in fname_low
                named_reconcile = "reconcile" in fname_low
                named_recall = "recall_manifest" in fname_low
                try:
                    data = strict_json(_read_bounded(fp, max_bytes=2 * 1024 * 1024))
                except (OSError, ValueError, RecursionError) as exc:
                    # Fail closed on ANY malformed JSON artifact instead of silently dropping it.
                    kind = (
                        "sealed_concession"
                        if named_concession
                        else "reconcile_decision"
                        if named_reconcile
                        else "recall_manifest"
                        if named_recall
                        else "json_artifact"
                    )
                    malformed_json_checks.append({
                        "kind": kind,
                        "path": str(fp),
                        "ok": False,
                        "errors": [_safe_err(f"Malformed or unreadable JSON artifact {fname}: {exc}")],
                    })
                    continue
                if named_concession or _is_sealed_concession_file(fp, data):
                    concessions.append(fp)
                elif _is_claims_lock_file(fp, data):
                    claims_locks.append(fp)
                elif named_reconcile or (isinstance(data, dict) and data.get("schema_version") == RECONCILE_SCHEMA_VERSION):
                    reconcile_files.append(fp)
                elif named_recall or (isinstance(data, dict) and data.get("schema_version") == RECALL_MANIFEST_SCHEMA_VERSION):
                    recall_files.append(fp)

    for pdir in packet_dirs:
        checks.append(_verify_packet_dir(pdir, target))
    for mdir in memory_dirs:
        checks.append(_verify_memory_dir(mdir))
    for lock_f in claims_locks:
        checks.append(_verify_claims_lock_file(lock_f))
    for conc_f in concessions:
        checks.append(_verify_sealed_concession_file(conc_f))
    for jf, ckind in jsonl_chains:
        checks.append(_verify_jsonl_chain_file(jf, ckind))
    for rf in reconcile_files:
        data = strict_json(_read_bounded(rf))
        ok, errs = verify_reconcile_decision(data)
        checks.append({"kind": "reconcile_decision", "path": str(rf), "ok": ok, "errors": errs})
    for mf in recall_files:
        data = strict_json(_read_bounded(mf))
        ok, errs = verify_recall_manifest(data)
        checks.append({"kind": "recall_manifest", "path": str(mf), "ok": ok, "errors": errs})
    checks.extend(malformed_json_checks)
    checks.extend(orphan_head_checks)

    return checks


def _flip_one_ascii_byte(raw: bytes) -> bytes:
    """Flip exactly 1 printable ASCII byte so UTF-8 stays valid and cryptographic SHA-256 verification fails."""
    if not raw:
        return b"X"
    buf = bytearray(raw)
    for idx in range(len(buf) - 1, -1, -1):
        b = buf[idx]
        if 0x61 <= b <= 0x79:  # 'a'..'y' -> next letter
            buf[idx] = b + 1
            return bytes(buf)
        if b == 0x7A:  # 'z' -> 'a'
            buf[idx] = 0x61
            return bytes(buf)
        if 0x41 <= b <= 0x59:  # 'A'..'Y'
            buf[idx] = b + 1
            return bytes(buf)
        if 0x30 <= b <= 0x38:  # '0'..'8'
            buf[idx] = b + 1
            return bytes(buf)
    buf[0] ^= 0x01
    return bytes(buf)


def _flip_one_json_string_char(value: str) -> str:
    """Flip 1 printable ASCII character inside a JSON string without breaking JSON syntax."""
    if not value:
        return "X"
    chars = list(value)
    for idx, ch in enumerate(chars):
        if ch.isalpha() and ch.isascii():
            chars[idx] = "B" if ch == "A" else ("a" if ch == "z" else chr(ord(ch) + 1))
            return "".join(chars)
        if ch.isdigit() and ch.isascii():
            chars[idx] = "0" if ch == "9" else chr(ord(ch) + 1)
            return "".join(chars)
    chars[0] = "X" if chars[0] != "X" else "Y"
    return "".join(chars)


def _build_companion_packet(dest: Path) -> Path:
    """Build a valid packet matching verify_packet's exact schema when the verified target has no packet."""
    run_id = "tamper-companion"
    pdir = dest / run_id
    pdir.mkdir(parents=True, exist_ok=True)
    draft_bytes = b"# Companion Packet Draft\n\nVerified baseline claim value: 42.\n"
    memo_bytes = b"# Companion Editorial Memo\n\nPrivate review only.\n"
    ev_bytes = canonical_json({"run_id": run_id, "quotes": []})
    sink_bytes = (
        canonical_json({"status": "MOCK_DELIVERY", "action": {"run_id": run_id, "external_delivery": False}}) + b"\n"
    )
    atomic_write(pdir / "draft.md", draft_bytes)
    atomic_write(pdir / "editorial_memo.md", memo_bytes)
    atomic_write(pdir / "evidence_packet.json", ev_bytes)
    atomic_write(pdir / "outbound_sink.jsonl", sink_bytes)
    artifact_hashes = {
        "draft.md": _sha256_bytes(draft_bytes),
        "editorial_memo.md": _sha256_bytes(memo_bytes),
        "evidence_packet.json": _sha256_bytes(ev_bytes),
        "outbound_sink.jsonl": _sha256_bytes(sink_bytes),
    }
    audit_path = dest / f"{run_id}.jsonl"
    trail = AuditTrail(audit_path, run_id)
    trail.append(
        "publish",
        "packet_prepared",
        "tamper-verify",
        {"status": "COMPLETED", "private_only": True, "artifact_hashes": artifact_hashes},
    )
    res, _ = trail.read_verified()
    receipt = {
        "run_id": run_id,
        "status": "COMPLETED",
        "private_only": True,
        "external_delivery": False,
        "audit_path": str(audit_path),
        "audit_head_hash": res.head_hash,
        "audit_entries": res.entries,
        "artifact_hashes": artifact_hashes,
    }
    atomic_write(pdir / "receipt.json", canonical_json(receipt))
    return pdir


def _build_companion_concession(dest: Path) -> Path:
    pred = FalsifierPredicate(
        metric_id="tamper_companion_metric",
        comparator=">=",
        threshold=100,
        baseline_value=50,
        window_utc={"start_utc": "2026-11-15T00:00:00Z", "end_utc": "2026-11-30T23:59:59Z"},
        source_authority_domain="telemetry.internal.example",
        description="Companion tamper probe predicate.",
    )
    conc = SealedConcession(
        concession_id="tamper-companion-concession",
        predicate_sha256=pred.predicate_sha256(),
        comparison_rules={
            "tie_policy": "inclusive_triggers",
            "clauses": {"tamper_companion_metric": {"comparator": ">=", "threshold": "100", "baseline_value": "50", "tie_triggers": True}},
        },
        text_falsified="Companion falsified text.",
        text_survives="Companion survives text.",
        text_halt="Companion halt text.",
        pre_committed_at_utc="2026-11-10T00:00:00Z",
    ).with_commitment()
    cpath = dest / "companion_sealed_concession.json"
    atomic_write(cpath, canonical_json(conc.to_dict()))
    return cpath


def _build_companion_audit(dest: Path) -> Path:
    apath = dest / "companion_audit.jsonl"
    trail = AuditTrail(apath, "tamper-companion-audit")
    trail.append("intake", "source_inspected", "tamper-verify", {"status": "CLEAN"})
    trail.append("publish", "packet_prepared", "tamper-verify", {"status": "COMPLETED", "private_only": True})
    return apath


def _clone_target(target: Path, clone_parent: Path) -> Path:
    """Clone ``target`` inside ``clone_parent`` preserving its exact basename (required for packet run_id binding)."""
    clone_parent.mkdir(parents=True, exist_ok=True)
    dest = clone_parent / target.name
    if target.is_file():
        atomic_write(dest, _read_bounded(target))
        # Copy companion .head file if cloning a single .jsonl audit file.
        head_src = target.with_name(target.name + ".head")
        if target.name.lower().endswith(".jsonl") and head_src.is_file() and not head_src.is_symlink():
            atomic_write(dest.with_name(dest.name + ".head"), _read_bounded(head_src))
        return dest
    shutil.copytree(target, dest, symlinks=False)
    # Stage any external audit traces referenced by packet directories anywhere inside ``dest``
    # (handles standalone packet dirs, nested `packet/` parent dirs, and full showcase bundles).
    for cur_root, dirnames, filenames in os.walk(dest, followlinks=False, onerror=_raise_walk_error):
        dirnames.sort()
        fset = set(filenames)
        if "receipt.json" not in fset and "KILLED_RECEIPT.json" not in fset:
            continue
        cur_pdir = Path(cur_root)
        rel_pdir = cur_pdir.relative_to(dest)
        orig_pdir = target / rel_pdir
        receipt_p = cur_pdir / ("receipt.json" if "receipt.json" in fset else "KILLED_RECEIPT.json")
        try:
            receipt = strict_json(_read_bounded(receipt_p, max_bytes=128 * 1024))
        except (OSError, ValueError, RecursionError):
            continue
        if not isinstance(receipt, dict) or not isinstance(receipt.get("audit_path"), str):
            continue
        src_trace = _find_matching_audit_for_packet(orig_pdir, target)
        if (
            src_trace is not None
            and src_trace.is_file()
            and not src_trace.is_symlink()
            and not src_trace.resolve().is_relative_to(target.resolve())
        ):
            raw_rid = str(receipt.get("run_id") or "")
            if not raw_rid:
                continue
            try:
                safe_rid = safe_component(raw_rid)
            except ValueError:
                continue
            # Stage per-packet traces beside each packet's parent so nested packets with the same run_id never collide.
            traces_dest = (cur_pdir.parent / "traces") if cur_pdir != dest else (clone_parent / "traces")
            traces_dest.mkdir(parents=True, exist_ok=True)
            cloned_trace = traces_dest / f"{safe_rid}.jsonl"
            if not cloned_trace.resolve().is_relative_to(clone_parent.resolve()):
                continue
            atomic_write(cloned_trace, _read_bounded(src_trace))
            src_head = src_trace.with_name(src_trace.name + ".head")
            if src_head.is_file() and not src_head.is_symlink():
                atomic_write(cloned_trace.with_name(cloned_trace.name + ".head"), _read_bounded(src_head))
    return dest


def _run_tamper_mutations(target: Path, base_checks: list[dict[str, Any]]) -> dict[str, Any]:
    """Execute 3 isolated 1-byte/1-line tamper drills against temp clones and confirm 3/3 rejection."""
    mutations: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="frontier-tamper-") as tmp:
        tmp_root = Path(tmp).resolve()

        # Mutation 1: 1-byte flip in draft.md (must pass BEFORE mutation; do NOT mutate if baseline fails)
        m1_dir = tmp_root / "m1_draft"
        cloned_m1 = _clone_target(target, m1_dir)
        draft_candidates = (
            [
                p
                for p in cloned_m1.rglob("draft.md")
                if "QUARANTINED_PARTIAL" not in p.parts
                and p.is_file()
                and (p.parent / "receipt.json").is_file()
            ]
            if cloned_m1.is_dir()
            else []
        )
        if draft_candidates:
            origin = "cloned_target"
            draft_path = sorted(draft_candidates)[0]
            packet_dir = draft_path.parent
            # Use the cloned target root itself so trace resolution matches verify_target(target);
            # for a single packet dir whose trace was staged into m1_dir/traces, packet_dir.parent / "traces"
            # is checked relative to m1_dir as well.
            m1_root = m1_dir if packet_dir == cloned_m1 else cloned_m1
        else:
            origin = "companion_probe"
            m1_root = m1_dir / "companion"
            packet_dir = _build_companion_packet(m1_root)
            draft_path = packet_dir / "draft.md"
        pre_m1 = _verify_packet_dir(packet_dir, m1_root)
        if pre_m1["ok"]:
            orig_bytes = _read_bounded(draft_path)
            atomic_write(draft_path, _flip_one_ascii_byte(orig_bytes))
            post_check = _verify_packet_dir(packet_dir, m1_root)
            rejected = not post_check["ok"]
            err_msg = post_check["errors"][0] if post_check["errors"] else ""
        else:
            rejected = False
            err_msg = f"Pre-mutation baseline failed: {pre_m1['errors'][0]}" if pre_m1["errors"] else "Pre-mutation baseline failed"
        mutations.append({
            "mutation": "draft_md_1byte_flip",
            "origin": origin,
            "target_file": draft_path.name,
            "pre_mutation_ok": bool(pre_m1["ok"]),
            "rejected": bool(rejected),
            "error": err_msg,
        })

        # Mutation 2: 1-byte flip in claims.lock or sealed_concession.json (must pass BEFORE mutation)
        m2_dir = tmp_root / "m2_seal"
        cloned_m2 = _clone_target(target, m2_dir)
        m2_base_locks = [c for c in base_checks if c["kind"] in {"claims_lock", "sealed_concession"}]
        if m2_base_locks:
            origin = "cloned_target"
            chosen_kind = m2_base_locks[0]["kind"]
            orig_path = Path(m2_base_locks[0]["path"])
            mut_path = cloned_m2 if target.is_file() else (cloned_m2 / orig_path.relative_to(target.absolute()))
        else:
            origin = "companion_probe"
            chosen_kind = "sealed_concession"
            mut_path = _build_companion_concession(m2_dir / "companion")
        pre_m2 = _verify_claims_lock_file(mut_path) if chosen_kind == "claims_lock" else _verify_sealed_concession_file(mut_path)
        if pre_m2["ok"]:
            obj = strict_json(_read_bounded(mut_path))
            if chosen_kind == "claims_lock":
                if isinstance(obj.get("claims"), list) and obj["claims"] and isinstance(obj["claims"][0], dict):
                    sent = str(obj["claims"][0].get("sentence") or "claim")
                    obj["claims"][0]["sentence"] = _flip_one_json_string_char(sent)
                else:
                    obj["draft_sha256"] = _flip_one_json_string_char(str(obj.get("draft_sha256") or "a" * 64))
                atomic_write(mut_path, canonical_json(obj))
                post_check = _verify_claims_lock_file(mut_path)
            else:
                obj["text_falsified"] = _flip_one_json_string_char(str(obj.get("text_falsified") or "retraction"))
                atomic_write(mut_path, canonical_json(obj))
                post_check = _verify_sealed_concession_file(mut_path)
            rejected = not post_check["ok"]
            err_msg = post_check["errors"][0] if post_check["errors"] else ""
        else:
            rejected = False
            err_msg = f"Pre-mutation baseline failed: {pre_m2['errors'][0]}" if pre_m2["errors"] else "Pre-mutation baseline failed"
        mutations.append({
            "mutation": "lock_or_concession_1byte_flip",
            "origin": origin,
            "target_file": mut_path.name,
            "pre_mutation_ok": bool(pre_m2["ok"]),
            "rejected": bool(rejected),
            "error": err_msg,
        })

        # Mutation 3: 1-line tamper in hash-chained .jsonl (must pass BEFORE mutation)
        m3_dir = tmp_root / "m3_jsonl"
        cloned_m3 = _clone_target(target, m3_dir)
        m3_base_chains = [c for c in base_checks if c["kind"] in {"audit_chain", "lessons_chain"}]
        if m3_base_chains:
            origin = "cloned_target"
            chosen_kind = m3_base_chains[0]["kind"]
            orig_path = Path(m3_base_chains[0]["path"])
            mut_path = cloned_m3 if target.is_file() else (cloned_m3 / orig_path.relative_to(target.absolute()))
            chain_kind = "lessons" if chosen_kind == "lessons_chain" else "audit"
        else:
            origin = "companion_probe"
            mut_path = _build_companion_audit(m3_dir / "companion")
            chain_kind = "audit"
        pre_m3 = _verify_jsonl_chain_file(mut_path, chain_kind)
        if pre_m3["ok"]:
            lines = _read_bounded(mut_path).decode("utf-8").splitlines()
            row0 = strict_json(lines[0].encode("utf-8"))
            if chain_kind == "lessons" and "counter_rule" in row0:
                row0["counter_rule"] = _flip_one_json_string_char(str(row0["counter_rule"]))
            elif "event" in row0:
                row0["event"] = _flip_one_json_string_char(str(row0["event"]))
            elif "stage" in row0:
                row0["stage"] = _flip_one_json_string_char(str(row0["stage"]))
            lines[0] = canonical_json(row0).decode("utf-8")
            atomic_write(mut_path, ("\n".join(lines) + "\n").encode("utf-8"))
            post_check = _verify_jsonl_chain_file(mut_path, chain_kind)
            rejected = not post_check["ok"]
            err_msg = post_check["errors"][0] if post_check["errors"] else ""
        else:
            rejected = False
            err_msg = f"Pre-mutation baseline failed: {pre_m3['errors'][0]}" if pre_m3["errors"] else "Pre-mutation baseline failed"
        mutations.append({
            "mutation": "jsonl_1line_tamper",
            "origin": origin,
            "target_file": mut_path.name,
            "pre_mutation_ok": bool(pre_m3["ok"]),
            "rejected": bool(rejected),
            "error": err_msg,
        })

    rejected_count = sum(1 for m in mutations if m["rejected"])
    target_origin_count = sum(1 for m in mutations if m["origin"] == "cloned_target")
    return {
        "ok": rejected_count == len(mutations) and len(mutations) == 3,
        "rejected": rejected_count,
        "total": len(mutations),
        "summary": f"TAMPER_REJECTED: {rejected_count}/{len(mutations)}",
        "target_origin_mutations": target_origin_count,
        "mutations": mutations,
    }


def verify_target(target_path: Path, *, tamper_test: bool = False) -> dict[str, Any]:
    """Verify all cryptographic artifacts at ``target_path`` and optionally run isolated 1-byte tamper drills."""
    target = Path(target_path).absolute()
    if not target.exists() and not target.is_symlink():
        return {
            "schema_version": "frontier-tamper-verify-v1",
            "ok": False,
            "target": str(target),
            "checks_passed": 0,
            "checks_total": 0,
            "checks": [],
            "tamper_test": None,
            "source_untouched": True,
            "errors": [f"Target path does not exist: {target}"],
        }

    try:
        with _pinned_external_tempdir(target if target.is_dir() else target.parent):
            before_hashes = _snapshot_tree_hashes(target)
            checks = _discover_and_verify(target)
            base_errors: list[str] = []
            if not checks:
                base_errors.append(f"No verifiable artifacts found under {target.name}")
            for chk in checks:
                base_errors.extend(chk.get("errors") or [])

            tamper_result: dict[str, Any] | None = None
            if tamper_test and checks and all(c["ok"] for c in checks):
                tamper_result = _run_tamper_mutations(target, checks)

            after_hashes = _snapshot_tree_hashes(target)
            source_untouched = before_hashes == after_hashes
            if not source_untouched:
                base_errors.append("Source target changed during read-only verification")
    except (OSError, ValueError, RecursionError) as exc:
        return {
            "schema_version": "frontier-tamper-verify-v1",
            "ok": False,
            "target": str(target),
            "checks_passed": 0,
            "checks_total": 0,
            "checks": [],
            "tamper_test": None,
            "source_untouched": True,
            "errors": [_safe_err(exc)],
        }

    checks_passed = sum(1 for c in checks if c["ok"])
    base_ok = bool(checks) and checks_passed == len(checks) and source_untouched
    overall_ok = base_ok and (bool(tamper_result["ok"]) if tamper_test else True)

    return {
        "schema_version": "frontier-tamper-verify-v1",
        "ok": bool(overall_ok),
        "target": str(target),
        "checks_passed": checks_passed,
        "checks_total": len(checks),
        "checks": checks,
        "tamper_test": tamper_result,
        "source_untouched": source_untouched,
        "errors": base_errors,
    }


def format_verify_report(report: dict[str, Any]) -> str:
    """Format a concise human-readable verification and tamper-test summary."""
    status = "VERIFIED" if report.get("ok") else "FAILED"
    lines = [
        f"VERIFY {status} · {report.get('checks_passed', 0)}/{report.get('checks_total', 0)} artifacts · "
        f"source_untouched={report.get('source_untouched', False)} · {Path(report.get('target', '')).name}"
    ]
    for chk in report.get("checks", []):
        tag = "OK" if chk["ok"] else "FAIL"
        extra = ""
        if chk["kind"] == "sealed_concession" and chk.get("temporal_order_checked"):
            extra = f" (seal_ts<release_ts={'OK' if chk.get('temporal_order_ok') else 'FAIL'})"
        lines.append(f"  [{tag}] {chk['kind']}: {Path(chk['path']).name}{extra}")
        for err in chk.get("errors") or []:
            lines.append(f"       error: {err}")
    tamper = report.get("tamper_test")
    if isinstance(tamper, dict):
        lines.append(f"  {tamper.get('summary', 'TAMPER_REJECTED: 0/3')}")
        for m in tamper.get("mutations", []):
            state = "REJECTED" if m["rejected"] else "MISSED"
            lines.append(f"    - [{state}] {m['mutation']} ({m['origin']}: {m['target_file']})")
    for err in report.get("errors") or []:
        if not any(err in (c.get("errors") or []) for c in report.get("checks", [])):
            lines.append(f"  error: {err}")
    return "\n".join(lines)


def run_verify_cli(argv: list[str] | None = None) -> int:
    """Entrypoint for `python3 -B -m frontier.tamper_verify` (and exported for `frontier verify` wiring)."""
    parser = argparse.ArgumentParser(
        prog="python3 -B -m frontier.tamper_verify",
        description="Unified offline verifier for packets, claims.lock, SealedConcession, and .jsonl hash chains.",
    )
    parser.add_argument("path", type=Path, help="Packet directory, showcase bundle, or artifact file to verify.")
    parser.add_argument(
        "--tamper-test",
        action="store_true",
        help="Clone target into an isolated temp dir and prove 1-byte/1-line tampering is rejected (3/3).",
    )
    parser.add_argument("--json", action="store_true", help="Emit canonical JSON report.")
    args = parser.parse_args(argv)

    report = verify_target(args.path, tamper_test=bool(args.tamper_test))
    if args.json:
        print(json.dumps(report, ensure_ascii=True, sort_keys=True))
    else:
        print(format_verify_report(report))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(run_verify_cli())
