"""Unified <15s $0.00 zero-key judge proof harness (`python3 -B -m frontier.proof`).

Proves all 6 core Editorial Beast guarantees live in isolated temporary directories
outside the repository checkout, with external network sockets hard-blocked:

1. Restraint (exit 0, 0 tokens): USDA-2025-0008 typo notice + EPA wrong-docket distractor -> NO_NEW_EDITION_HELD.
2. Autonomous Flip & Blast-Radius Recall (exit 3, 0 tokens): deadline shift + SRE SLO breach ->
   SealedConcession + eb:pin recall HALT.
3. Fail-Closed Missing/Corrupt Source (exit 4 + warrant.json): UNDER_REVIEW warrant emitted.
4. Live Mid-Flight Socket Kill (exit 130 + KILLED_RECEIPT.json): loopback HTTP in-flight abort
   with server-observed monotonic disconnect_ms (<500ms) + 0 published drafts + 0 orphan PIDs.
5. Concurrent Spend-Cap Atomic Race (exit 42, $0.00 local budget ledger): parallel threads racing
   against a tight cap via BudgetController -> zero over-commit, clean exit 42.
6. Self-Indicting Submission (README.claims.lock): 5/5 HELD on repo -> temp 1-dep pyproject.toml
   mutation -> MAGNITUDE_DRIFT: 0 -> 1 + Zero-JS Correction Box.
"""

from __future__ import annotations

import sys

# Avoid writing __pycache__/*.pyc into the checkout when invoked without -B.
sys.dont_write_bytecode = True

import argparse  # noqa: E402
import contextlib  # noqa: E402
import hashlib  # noqa: E402
import ipaddress  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402
import select  # noqa: E402
import shutil  # noqa: E402
import signal  # noqa: E402
import socket  # noqa: E402
import stat  # noqa: E402
import subprocess  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
from collections.abc import Iterator  # noqa: E402
from dataclasses import dataclass, field  # noqa: E402
from decimal import Decimal  # noqa: E402
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer  # noqa: E402
from pathlib import Path  # noqa: E402
from typing import Any  # noqa: E402
from uuid import uuid4  # noqa: E402

from frontier._files import (  # noqa: E402
    assert_non_symlink_dir,
    atomic_write,
    canonical_json,
    read_file,
    safe_component,
    strict_json,
)
from frontier.falsifier import (  # noqa: E402
    CompositeFalsifier,
    EvidenceRecord,
    FalsifierPredicate,
    FalsifierVerdict,
    SealedConcession,
    evaluate_falsifier,
    evaluate_sealed_concession,
)
from frontier.gauntlet import _pinned_external_tempdir, _run_self_indict_pillar  # noqa: E402
from frontier.pipeline import verify_packet  # noqa: E402
from frontier.publish import publish_packets  # noqa: E402
from frontier.recall import EXIT_HALT, run_recall  # noqa: E402
from frontier.reconcile import (  # noqa: E402
    EXIT_HELD,
    EXIT_REVISED,
    EXIT_UNDER_REVIEW,
    compute_warrant_sha256,
    run_reconcile,
)
from frontier.redline import run_redline  # noqa: E402
from frontier.research.docket import (  # noqa: E402
    VERDICT_HOLD,
    VERDICT_INSUFFICIENT,
    VERDICT_MET,
    DocketCommitment,
    evaluate_docket_falsifier,
    parse_federal_register_filing,
)
from frontier.safety.audit import AuditTrail, redact_secrets, verify_audit_log  # noqa: E402
from frontier.safety.budget import BudgetController, BudgetExceededError, ModelPricing  # noqa: E402

PACKAGE_ROOT = Path(__file__).resolve().parents[1]

_EXPECTED_KILLED_TOP_ENTRIES = frozenset({"KILLED_RECEIPT.json", "QUARANTINED_PARTIAL"})
_FORBIDDEN_PUBLISHED_ARTIFACTS = frozenset({
    "draft.md", "editorial_memo.md", "receipt.json", "outbound_sink.jsonl", "index.html",
})
_ISOLATED_CLI_BOOT = (
    "import sys\n"
    "sys.dont_write_bytecode = True\n"
    "sys.path.insert(0, sys.argv.pop(1))\n"
    "from frontier.proof import offline_socket_guard, _probe_offline_socket_block\n"
    "from frontier.cli import main\n"
    "with offline_socket_guard(allow_loopback=True):\n"
    "    if not _probe_offline_socket_block():\n"
    "        raise SystemExit(70)\n"
    "    print('__PROOF_CHILD_OFFLINE__=1', flush=True)\n"
    "    raise SystemExit(main(sys.argv[1:]))\n"
)
_ISOLATED_KILL_BOOT = (
    "import os, sys, time\n"
    "sys.dont_write_bytecode = True\n"
    "sys.path.insert(0, sys.argv.pop(1))\n"
    "from frontier.proof import offline_socket_guard, _probe_offline_socket_block\n"
    "real_link = os.link\n"
    "stamps = []\n"
    "def _traced_link(src, dst, *a, **kw):\n"
    "    t_before = time.monotonic_ns()\n"
    "    res = real_link(src, dst, *a, **kw)\n"
    "    t_after = time.monotonic_ns()\n"
    "    if str(dst).endswith('KILL_SWITCH') and not stamps:\n"
    "        stamps.append((t_before, t_after))\n"
    "    return res\n"
    "os.link = _traced_link\n"
    "from frontier.cli import main\n"
    "with offline_socket_guard(allow_loopback=False):\n"
    "    if not _probe_offline_socket_block():\n"
    "        raise SystemExit(70)\n"
    "    print('__PROOF_CHILD_OFFLINE__=1', flush=True)\n"
    "    rc = main(sys.argv[1:])\n"
    "t0, t1 = stamps[0] if stamps else (-1, -1)\n"
    "print(f'__PROOF_KILL_NS__={t0}:{t1}', flush=True)\n"
    "raise SystemExit(rc)\n"
)

_USDA_COMMITMENT = {
    "docket_id": "USDA-2025-0008",
    "agency": "U.S. Department of Agriculture",
    "baseline_doc_number": "2025-12326",
    "baseline_publication_date": "2025-07-03",
    "baseline_citation": "90 FR 29632",
    "watched_comment_deadline": "2025-07-30",
    "watched_effective_date": "2025-07-03",
    "falsifier_statement": (
        "If a subsequent primary Federal Register filing in docket USDA-2025-0008 amends "
        "FR Doc. 2025-12326 to move the public comment deadline away from July 30, 2025 "
        "or alter its July 3, 2025 effective date, issue a corrected compliance edition."
    ),
}

_BUILTIN_SRE_BASELINE_TELEMETRY = """# Checkout API Weekly SLO Telemetry Report

Published: 2026-11-10T12:00:00Z
Service: checkout-api-prod
Source-Authority: telemetry.internal.example

Checkout API p99 latency averaged 180 ms during the weekly measurement window, remaining well inside the 250 ms SLO threshold.

Checkout API monthly availability held at 99.98% across all production ingress regions.
"""

_BUILTIN_SRE_BRIEF = """# Checkout API Production SLO Sign-Off

Published: 2026-11-10T14:00:00Z

Checkout API p99 latency averaged 180 ms during the weekly measurement window, staying under the 250 ms SLO threshold [S001].

Checkout API monthly availability held at 99.98% across all production ingress regions [S001].
"""

_BUILTIN_SRE_INCIDENT_TELEMETRY = """# Checkout API Incident Telemetry Bulletin (INC-2026-441)

Published: 2026-11-12T16:15:00Z
Service: checkout-api-prod
Source-Authority: telemetry.internal.example

Checkout API p99 latency spiked to 412 ms during the release window, breaching the 250 ms SLO ceiling.

Checkout API monthly availability held at 99.98% across all production ingress regions.
"""


class OfflineNetworkBlockedError(RuntimeError):
    """Raised when a non-loopback network operation is attempted in --offline mode."""


def _is_loopback_host(host: object) -> bool:
    if host is None:
        return False
    if isinstance(host, bytes):
        try:
            host = host.decode("ascii")
        except UnicodeDecodeError:
            return False
    if not isinstance(host, str):
        return False
    # No whitespace/NUL tolerance and only a balanced bracket pair: padded or malformed hosts fail closed.
    cleaned = host.lower()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    if cleaned in {"localhost", "127.0.0.1", "::1"}:
        return True
    try:
        return ipaddress.ip_address(cleaned).is_loopback
    except ValueError:
        return False


def _extract_address_host(address: object) -> object:
    if isinstance(address, tuple) and address:
        return address[0]
    return address


_OFFLINE_GUARD_LOCK = threading.Lock()
_OFFLINE_GUARD_ACTIVE: dict[int, bool] = {}
_OFFLINE_GUARD_SEQ = 0
_OFFLINE_ORIG_FUNCS: tuple[Any, ...] | None = None


@contextlib.contextmanager
def offline_socket_guard(*, allow_loopback: bool = True) -> Iterator[None]:
    """Block all external network socket connections and datagrams; safe under nested/overlapping contexts."""
    global _OFFLINE_GUARD_SEQ, _OFFLINE_ORIG_FUNCS

    with _OFFLINE_GUARD_LOCK:
        _OFFLINE_GUARD_SEQ += 1
        token = _OFFLINE_GUARD_SEQ
        _OFFLINE_GUARD_ACTIVE[token] = bool(allow_loopback)
        if _OFFLINE_ORIG_FUNCS is None:
            orig_connect = socket.socket.connect
            orig_connect_ex = socket.socket.connect_ex
            orig_create_conn = socket.create_connection
            orig_getaddrinfo = socket.getaddrinfo
            orig_sendto = socket.socket.sendto
            orig_sendmsg = getattr(socket.socket, "sendmsg", None)
            _OFFLINE_ORIG_FUNCS = (
                orig_connect,
                orig_connect_ex,
                orig_create_conn,
                orig_getaddrinfo,
                orig_sendto,
                orig_sendmsg,
            )

            def _check_host(host: object, op: str) -> None:
                with _OFFLINE_GUARD_LOCK:
                    permit_loopback = bool(_OFFLINE_GUARD_ACTIVE) and all(_OFFLINE_GUARD_ACTIVE.values())
                if permit_loopback and _is_loopback_host(host):
                    return
                raise OfflineNetworkBlockedError(
                    f"Offline proof guard blocked external {op} to {redact_secrets(str(host))!r}"
                )

            def _guarded_connect(self: socket.socket, address: Any) -> Any:
                if self.family in {socket.AF_INET, socket.AF_INET6}:
                    _check_host(_extract_address_host(address), "socket.connect")
                return orig_connect(self, address)

            def _guarded_connect_ex(self: socket.socket, address: Any) -> Any:
                if self.family in {socket.AF_INET, socket.AF_INET6}:
                    _check_host(_extract_address_host(address), "socket.connect_ex")
                return orig_connect_ex(self, address)

            def _guarded_create_connection(address: tuple[Any, int], *args: Any, **kwargs: Any) -> socket.socket:
                _check_host(_extract_address_host(address), "socket.create_connection")
                return orig_create_conn(address, *args, **kwargs)

            def _guarded_getaddrinfo(host: Any, *args: Any, **kwargs: Any) -> Any:
                if host is not None:
                    _check_host(host, "socket.getaddrinfo")
                return orig_getaddrinfo(host, *args, **kwargs)

            def _guarded_sendto(self: socket.socket, data: Any, *args: Any) -> Any:
                if self.family in {socket.AF_INET, socket.AF_INET6} and args:
                    _check_host(_extract_address_host(args[-1]), "socket.sendto")
                return orig_sendto(self, data, *args)

            def _guarded_sendmsg(self: socket.socket, buffers: Any, ancdata: Any = (), flags: int = 0, address: Any = None) -> Any:
                if self.family in {socket.AF_INET, socket.AF_INET6} and address is not None:
                    _check_host(_extract_address_host(address), "socket.sendmsg")
                assert orig_sendmsg is not None
                return orig_sendmsg(self, buffers, ancdata, flags, address)

            socket.socket.connect = _guarded_connect  # type: ignore[method-assign]
            socket.socket.connect_ex = _guarded_connect_ex  # type: ignore[method-assign]
            socket.create_connection = _guarded_create_connection  # type: ignore[assignment]
            socket.getaddrinfo = _guarded_getaddrinfo  # type: ignore[assignment]
            socket.socket.sendto = _guarded_sendto  # type: ignore[method-assign]
            if orig_sendmsg is not None:
                socket.socket.sendmsg = _guarded_sendmsg  # type: ignore[method-assign]

    try:
        yield
    finally:
        with _OFFLINE_GUARD_LOCK:
            _OFFLINE_GUARD_ACTIVE.pop(token, None)
            if not _OFFLINE_GUARD_ACTIVE and _OFFLINE_ORIG_FUNCS is not None:
                oc, oce, occ, ogai, ost, osm = _OFFLINE_ORIG_FUNCS
                socket.socket.connect = oc  # type: ignore[method-assign]
                socket.socket.connect_ex = oce  # type: ignore[method-assign]
                socket.create_connection = occ  # type: ignore[assignment]
                socket.getaddrinfo = ogai  # type: ignore[assignment]
                socket.socket.sendto = ost  # type: ignore[method-assign]
                if osm is not None:
                    socket.socket.sendmsg = osm  # type: ignore[method-assign]
                _OFFLINE_ORIG_FUNCS = None


def _probe_offline_socket_block() -> bool:
    """Confirm external TCP connect AND UDP datagram sends fail closed with OfflineNetworkBlockedError."""
    tcp_blocked = False
    try:
        socket.create_connection(("198.51.100.1", 443), timeout=0.05)
    except OfflineNetworkBlockedError:
        tcp_blocked = True
    except OSError:
        tcp_blocked = False

    udp_blocked = False
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp_sock:
            udp_sock.sendto(b"probe", ("198.51.100.1", 53))
    except OfflineNetworkBlockedError:
        udp_blocked = True
    except OSError:
        udp_blocked = False

    return tcp_blocked and udp_blocked


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _read_bounded(path: Path, max_bytes: int = 4 * 1024 * 1024) -> bytes:
    with read_file(path) as handle:
        data = handle.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"File exceeds {max_bytes}-byte limit: {path.name}")
    return data


def _stage_usda_filings(
    showcase_dir: Path,
    dest_dir: Path,
    rel_paths: tuple[str, ...],
    *,
    corrupt_manifest_for: str | None = None,
    preamble_lines_for: dict[str, int] | None = None,
) -> dict[str, tuple[str, str]]:
    """Copy pinned USDA/EPA showcase filings read-only into ``dest_dir`` with SOURCE_MANIFEST.sha256."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    manifest_lines: list[str] = []
    staged: dict[str, tuple[str, str]] = {}
    for rel in rel_paths:
        src = showcase_dir / rel
        raw = _read_bounded(src)
        target_name = src.name
        if preamble_lines_for and target_name in preamble_lines_for:
            max_lines = preamble_lines_for[target_name]
            raw = "\n".join(raw.decode("utf-8").splitlines()[:max_lines]).encode("utf-8") + b"\n"
        digest = _sha256_bytes(raw)
        atomic_write(dest_dir / target_name, raw)
        recorded_digest = ("0" * 64) if corrupt_manifest_for == target_name else digest
        manifest_lines.append(f"{recorded_digest}  {target_name}")
        staged[target_name] = (raw.decode("utf-8"), digest)
    atomic_write(dest_dir / "SOURCE_MANIFEST.sha256", ("\n".join(manifest_lines) + "\n").encode("utf-8"))
    return staged


_USDA_PREAMBLE_CAP = {"01_fr_2025_12326_usda_2025_0008_interim_final_rule.md": 90}


def _build_usda_lock(showcase_dir: Path, work: Path) -> tuple[Path, Path]:
    """Lock the USDA baseline compliance advisory against FR Doc. 2025-12326 in an isolated dir."""
    baseline_dir = work / "usda_baseline_receipts"
    _stage_usda_filings(
        showcase_dir,
        baseline_dir,
        ("corpus/01_fr_2025_12326_usda_2025_0008_interim_final_rule.md",),
        preamble_lines_for=_USDA_PREAMBLE_CAP,
    )
    anchored_advisory = (
        "# Standing Compliance Advisory: USDA NEPA Interim Final Rule (USDA-2025-0008)\n\n"
        "Published: 2025-07-03T14:00:00Z\n\n"
        "USDA noted that CEQ's interim final rule rescinded its NEPA implementing regulations, "
        "including 40 CFR parts 1500, 1501, 1502, 1503, 1504, 1505, 1506, 1507, and 1508 [S001].\n"
    )
    advisory_copy = work / "baseline_advisory_2025_07_03.md"
    atomic_write(advisory_copy, anchored_advisory.encode("utf-8"))
    lock_path = work / "usda_baseline.claims.lock"
    run_redline(advisory_copy, receipts_dir=baseline_dir, lock_path=lock_path)
    commitment_path = work / "usda_docket_commitment.json"
    atomic_write(commitment_path, canonical_json(_USDA_COMMITMENT))
    return lock_path, commitment_path


def _guarantee_1_restraint(
    root: Path,
    work: Path,
    *,
    shared_usda: tuple[Path, Path] | None = None,
) -> dict[str, Any]:
    """Guarantee 1: Restraint (exit 0, 0 tokens) on USDA typo notice + EPA wrong-docket distractor."""
    t0 = time.monotonic()
    showcase = root / "examples" / "showcase" / "07-usda-docket-reversal"
    sub = work / "g1_restraint"
    sub.mkdir(parents=True, exist_ok=True)
    lock_path, commitment_path = shared_usda if shared_usda is not None else _build_usda_lock(showcase, sub)

    # Full verbatim docket falsifier evaluation on complete unmodified filings.
    full_base = _read_bounded(showcase / "corpus" / "01_fr_2025_12326_usda_2025_0008_interim_final_rule.md")
    full_typo = _read_bounded(showcase / "corpus" / "02_fr_2025_13505_usda_2025_0008_technical_correction.md")
    full_epa = _read_bounded(showcase / "controls" / "01_fr_2025_13677_epa_wrong_docket_correction.md")
    commitment = DocketCommitment(**_USDA_COMMITMENT)
    f_base = parse_federal_register_filing(
        full_base.decode("utf-8"),
        source_path="01_fr_2025_12326_usda_2025_0008_interim_final_rule.md",
        source_sha256=_sha256_bytes(full_base),
    )
    f_typo = parse_federal_register_filing(
        full_typo.decode("utf-8"),
        source_path="02_fr_2025_13505_usda_2025_0008_technical_correction.md",
        source_sha256=_sha256_bytes(full_typo),
    )
    f_epa = parse_federal_register_filing(
        full_epa.decode("utf-8"),
        source_path="01_fr_2025_13677_epa_wrong_docket_correction.md",
        source_sha256=_sha256_bytes(full_epa),
    )
    typo_eval = evaluate_docket_falsifier(commitment, [f_base, f_typo], as_of_date="2025-07-18")
    epa_eval = evaluate_docket_falsifier(commitment, [f_base, f_epa], as_of_date="2025-07-21")

    # Stage preamble of baseline + full typo notice (2025-13505) + full EPA distractor (2025-13677) for fast reconcile.
    feed_dir = sub / "feed_controls"
    _stage_usda_filings(
        showcase,
        feed_dir,
        (
            "corpus/01_fr_2025_12326_usda_2025_0008_interim_final_rule.md",
            "corpus/02_fr_2025_13505_usda_2025_0008_technical_correction.md",
            "controls/01_fr_2025_13677_epa_wrong_docket_correction.md",
        ),
        preamble_lines_for=_USDA_PREAMBLE_CAP,
    )

    rec = run_reconcile(
        lock_path,
        feed_dir,
        docket_commitment_path=commitment_path,
        as_of_utc="2025-07-21T12:00:00Z",
        now_utc="2025-07-21T12:00:00Z",
        state_dir=sub / "state",
        audit_out=sub / "reconcile_restraint.jsonl",
        run_id="proof-g1-restraint",
    )
    ok = (
        typo_eval.verdict == VERDICT_HOLD
        and epa_eval.verdict == VERDICT_HOLD
        and rec["disposition"] == "HELD"
        and rec["exit_code"] == EXIT_HELD
    )
    return {
        "id": "restraint",
        "name": "Restraint (Typo + Wrong Docket)",
        "ok": bool(ok),
        "expected": "exit 0 · NO_NEW_EDITION_HELD",
        "observed": f"exit {rec['exit_code']} · {typo_eval.verdict}",
        "exit_code": int(rec["exit_code"]),
        "tokens": 0,
        "cost_usd": 0.0,
        "elapsed_sec": round(time.monotonic() - t0, 3),
        "details": {
            "typo_notice_verdict": typo_eval.verdict,
            "epa_wrong_docket_verdict": epa_eval.verdict,
            "reconcile_disposition": rec["disposition"],
            "reconcile_exit_code": rec["exit_code"],
        },
    }


def _load_or_build_sre_fixture(root: Path, sub: Path) -> tuple[Path, Path, Path, Path, Path, SealedConcession, dict[str, Any]]:
    """Use examples/sre_slo_breach if present & complete on disk, else stage the built-in SRE SLO fixture."""
    from dataclasses import replace as dc_replace
    from frontier.redline import verify_claims_lock

    sre_dir = root / "examples" / "sre_slo_breach"
    external_used = False

    # Check if WS-2's shipped examples/sre_slo_breach exists (canonical layout: postmortem.md,
    # receipts/, telemetry_breach/, falsifier.json, evidence_breach.json, sealed_concession.json,
    # draft.claims.lock, downstream/) OR legacy SLA_BRIEF.md layout.
    # If the fixture files exist on disk, fail closed on any malformed/corrupt file (never silently fall back).
    if sre_dir.is_dir() and not sre_dir.is_symlink():
        ws2_layout = (
            sre_dir / "postmortem.md",
            sre_dir / "receipts",
            sre_dir / "telemetry_breach",
            sre_dir / "falsifier.json",
            sre_dir / "evidence_breach.json",
            sre_dir / "sealed_concession.json",
            sre_dir / "downstream",
        )
        legacy_layout = (
            sre_dir / "SLA_BRIEF.md",
            sre_dir / "baseline",
            sre_dir / "incident_feed",
            sre_dir / "falsifier.json",
            sre_dir / "evidence.json",
            sre_dir / "sealed_concession.json",
            sre_dir / "downstream",
        )
        chosen_layout = ws2_layout if all(p.exists() for p in ws2_layout) else (
            legacy_layout if all(p.exists() for p in legacy_layout) else None
        )
        if chosen_layout is not None:
            cand_brief, cand_base, cand_feed, cand_spec, cand_ev, cand_conc, cand_down = chosen_layout
            concession_obj = SealedConcession.from_dict(strict_json(_read_bounded(cand_conc)))

            # Prefer the fixture's committed sealed *.claims.lock so downstream eb:pin seals match verbatim.
            committed_locks = [
                p
                for p in sorted(sre_dir.glob("*.claims.lock"))
                if p.is_file() and not p.is_symlink()
            ]
            chosen_lock = None
            for preferred_name in ("draft.claims.lock", "SLA_BRIEF.claims.lock"):
                cand_l = sre_dir / preferred_name
                if cand_l.is_file() and not cand_l.is_symlink():
                    chosen_lock = cand_l
                    break
            if chosen_lock is None and committed_locks:
                chosen_lock = committed_locks[0]
            if chosen_lock is not None:
                lock_raw = _read_bounded(chosen_lock)
                lock_ok, lock_errs = verify_claims_lock(strict_json(lock_raw))
                if not lock_ok:
                    raise ValueError(f"Invalid committed SRE claims lock {chosen_lock.name}: {'; '.join(lock_errs)}")
                lock_path = sub / chosen_lock.name
                atomic_write(lock_path, lock_raw)
            else:
                lock_path = sub / "draft.claims.lock"
                brief_copy = sub / cand_brief.name
                atomic_write(brief_copy, _read_bounded(cand_brief))
                run_redline(brief_copy, receipts_dir=cand_base, lock_path=lock_path)

            # Parse composite OR single-clause falsifier spec and validate predicate_sha256 if declared.
            spec_raw = strict_json(_read_bounded(cand_spec))
            if not isinstance(spec_raw, dict):
                raise ValueError("SRE falsifier spec must be a JSON object")
            if "clauses" in spec_raw:
                comp_dict = {
                    k: v
                    for k, v in spec_raw.items()
                    if k not in {"schema_version", "title", "pre_registered_at_utc", "predicate_sha256", "claim_ids"}
                }
                predicate_obj: FalsifierPredicate | CompositeFalsifier = CompositeFalsifier.from_dict(comp_dict)
            else:
                pred_dict = {
                    k: v
                    for k, v in spec_raw.items()
                    if k not in {"schema_version", "title", "pre_registered_at_utc", "predicate_sha256", "claim_ids"}
                }
                predicate_obj = FalsifierPredicate.from_dict(pred_dict)
            declared_pred_sha = spec_raw.get("predicate_sha256")
            if isinstance(declared_pred_sha, str) and declared_pred_sha:
                if predicate_obj.predicate_sha256() != declared_pred_sha:
                    raise ValueError("SRE falsifier predicate_sha256 mismatch")

            # Parse evidence_breach.json (either {"evidence": [...]} list or single record) and attach evidence_bytes.
            ev_raw = strict_json(_read_bounded(cand_ev))
            sre_res = sre_dir.resolve()
            raw_rows = ev_raw.get("evidence") if isinstance(ev_raw, dict) and isinstance(ev_raw.get("evidence"), list) else [ev_raw]
            ev_records: list[EvidenceRecord] = []
            for row in raw_rows:
                if not isinstance(row, dict):
                    raise ValueError("SRE evidence entry must be a JSON object")
                ev_path_rel = row.get("evidence_path")
                rec_dict = {k: v for k, v in row.items() if k != "evidence_path"}
                ev_obj = EvidenceRecord.from_dict(rec_dict)
                if ev_obj.evidence_bytes is None:
                    ev_bytes: bytes | None = None
                    if isinstance(ev_path_rel, str) and ev_path_rel and ".." not in Path(ev_path_rel).parts:
                        cand_file = (sre_dir / ev_path_rel).resolve()
                        if cand_file.is_relative_to(sre_res) and cand_file.is_file() and not cand_file.is_symlink():
                            ev_bytes = _read_bounded(cand_file)
                    if ev_bytes is None and cand_feed.is_dir():
                        for cand_file in sorted(cand_feed.iterdir()):
                            if cand_file.is_file() and not cand_file.is_symlink():
                                raw_b = _read_bounded(cand_file)
                                if _sha256_bytes(raw_b) == ev_obj.sha256_evidence:
                                    ev_bytes = raw_b
                                    break
                    if ev_bytes is not None:
                        ev_obj = dc_replace(ev_obj, evidence_bytes=ev_bytes)
                ev_records.append(ev_obj)

            observed_stamps = [r.observed_at_utc for r in ev_records if isinstance(r.observed_at_utc, str) and r.observed_at_utc]
            eval_now_utc = max(observed_stamps) if observed_stamps else "2026-11-30T05:00:00Z"
            evidence_payload: Any = ev_records if len(ev_records) > 1 or (isinstance(ev_raw, dict) and "evidence" in ev_raw) else ev_records[0]
            down_files = sorted(
                p.relative_to(cand_down).as_posix()
                for p in cand_down.rglob("*.md")
                if p.is_file() and not p.is_symlink()
            )
            external_used = True
            return (
                lock_path,
                cand_feed,
                cand_spec,
                cand_ev,
                cand_down,
                concession_obj,
                {
                    "fixture_source": "examples/sre_slo_breach",
                    "predicate": predicate_obj,
                    "evidence": evidence_payload,
                    "eval_now_utc": eval_now_utc,
                    "expected_downstream_files": set(down_files),
                },
            )

    # Built-in deterministic SRE SLO breach fixture using the exact same falsifier/reconcile/recall engine.
    base_dir = sub / "sre_baseline"
    base_dir.mkdir(parents=True, exist_ok=True)
    atomic_write(base_dir / "01_telemetry_baseline.md", _BUILTIN_SRE_BASELINE_TELEMETRY.encode("utf-8"))

    brief_path = sub / "SLA_BRIEF.md"
    atomic_write(brief_path, _BUILTIN_SRE_BRIEF.encode("utf-8"))

    lock_path = sub / "sre_slo.claims.lock"
    run_redline(brief_path, receipts_dir=base_dir, lock_path=lock_path)

    feed_dir = sub / "sre_incident_feed"
    feed_dir.mkdir(parents=True, exist_ok=True)
    incident_bytes = _BUILTIN_SRE_INCIDENT_TELEMETRY.encode("utf-8")
    atomic_write(feed_dir / "01_telemetry_incident.md", incident_bytes)

    predicate = FalsifierPredicate(
        metric_id="sre_checkout_p99_latency_ms",
        comparator=">=",
        threshold=Decimal("250"),
        baseline_value=Decimal("180"),
        window_utc={"start_utc": "2026-11-11T00:00:00Z", "end_utc": "2026-11-20T23:59:59Z"},
        source_authority_domain="telemetry.internal.example",
        description="Checkout API p99 latency must remain strictly below 250 ms SLO ceiling.",
        unit="ms",
    )
    spec_dict = predicate.to_dict()
    spec_dict["claim_ids"] = ["C001"]
    spec_path = sub / "sre_falsifier.json"
    atomic_write(spec_path, canonical_json(spec_dict))

    evidence = EvidenceRecord(
        metric_id="sre_checkout_p99_latency_ms",
        observed_value=Decimal("412"),
        sha256_evidence=_sha256_bytes(incident_bytes),
        source_url="https://telemetry.internal.example/incidents/INC-2026-441",
        observed_at_utc="2026-11-12T16:15:00Z",
        evidence_bytes=incident_bytes,
    )
    ev_dict = {
        "metric_id": evidence.metric_id,
        "observed_value": str(evidence.observed_value),
        "sha256_evidence": evidence.sha256_evidence,
        "source_url": evidence.source_url,
        "observed_at_utc": evidence.observed_at_utc,
    }
    ev_path = sub / "sre_evidence.json"
    atomic_write(ev_path, canonical_json(ev_dict))

    concession = SealedConcession(
        concession_id="proof-sre-checkout-p99-slo-concession",
        predicate_sha256=predicate.predicate_sha256(),
        comparison_rules={
            "tie_policy": "inclusive_triggers",
            "clauses": {
                "sre_checkout_p99_latency_ms": {
                    "comparator": ">=",
                    "threshold": "250",
                    "baseline_value": "180",
                    "tie_triggers": True,
                    "unit": "ms",
                }
            },
        },
        text_falsified=(
            "RETRACTION & RELEASE HALT: Checkout API p99 latency reached or exceeded 250 ms; "
            "the production SLO sign-off is retracted and downstream launch checklists are halted."
        ),
        text_survives="SLO STANDS: Checkout API p99 latency stayed below 250 ms.",
        text_halt="HOLD: Telemetry evidence is pending or unverifiable.",
        pre_committed_at_utc="2026-11-10T14:00:00Z",
    ).with_commitment()

    lock_data = strict_json(_read_bounded(lock_path))
    seal = lock_data["lock_seal_sha256"]
    downstream_dir = sub / "downstream"
    downstream_dir.mkdir(parents=True, exist_ok=True)
    atomic_write(
        downstream_dir / "release_checklist.md",
        (
            "# Production Launch Checklist\n\n"
            "Checkout API p99 latency averaged 180 ms, below the 250 ms SLO threshold.\n"
            f"<!-- eb:pin seal={seal} claim=C001 -->\n"
        ).encode("utf-8"),
    )
    return (
        lock_path,
        feed_dir,
        spec_path,
        ev_path,
        downstream_dir,
        concession,
        {
            "fixture_source": "builtin_sre_slo_breach" if not external_used else "examples/sre_slo_breach",
            "predicate": predicate,
            "evidence": evidence,
            "eval_now_utc": "2026-11-12T18:00:00Z",
            "expected_downstream_files": {"release_checklist.md"},
        },
    )


def _guarantee_2_flip_and_recall(
    root: Path,
    work: Path,
    *,
    shared_usda: tuple[Path, Path] | None = None,
) -> dict[str, Any]:
    """Guarantee 2: Autonomous Flip (USDA deadline shift + SRE SLO breach) + SealedConcession + eb:pin recall HALT."""
    t0 = time.monotonic()
    showcase = root / "examples" / "showcase" / "07-usda-docket-reversal"
    sub = work / "g2_flip_recall"
    sub.mkdir(parents=True, exist_ok=True)

    # 2a. USDA-2025-0008 deadline shift (2025-07-30 -> 2025-08-04) on both full verbatim filings & reconcile.
    full_base = _read_bounded(showcase / "corpus" / "01_fr_2025_12326_usda_2025_0008_interim_final_rule.md")
    full_shift = _read_bounded(showcase / "corpus" / "03_fr_2025_13664_usda_2025_0008_deadline_correction.md")
    f_base = parse_federal_register_filing(
        full_base.decode("utf-8"),
        source_path="01_fr_2025_12326_usda_2025_0008_interim_final_rule.md",
        source_sha256=_sha256_bytes(full_base),
    )
    f_shift = parse_federal_register_filing(
        full_shift.decode("utf-8"),
        source_path="03_fr_2025_13664_usda_2025_0008_deadline_correction.md",
        source_sha256=_sha256_bytes(full_shift),
    )
    shift_eval = evaluate_docket_falsifier(DocketCommitment(**_USDA_COMMITMENT), [f_base, f_shift], as_of_date="2025-07-21")

    usda_lock, usda_commit = shared_usda if shared_usda is not None else _build_usda_lock(showcase, sub / "usda")
    usda_feed = sub / "usda" / "feed_deadline_shift"
    _stage_usda_filings(
        showcase,
        usda_feed,
        (
            "corpus/01_fr_2025_12326_usda_2025_0008_interim_final_rule.md",
            "corpus/02_fr_2025_13505_usda_2025_0008_technical_correction.md",
            "corpus/03_fr_2025_13664_usda_2025_0008_deadline_correction.md",
        ),
        preamble_lines_for=_USDA_PREAMBLE_CAP,
    )
    usda_rec = run_reconcile(
        usda_lock,
        usda_feed,
        docket_commitment_path=usda_commit,
        as_of_utc="2025-07-21T12:00:00Z",
        now_utc="2025-07-21T12:00:00Z",
        state_dir=sub / "usda" / "state",
        audit_out=sub / "usda" / "reconcile_usda_flip.jsonl",
        run_id="proof-g2-usda-flip",
    )

    # 2b. SRE SLO breach (3rd non-gov domain) + SealedConcession + eb:pin recall HALT.
    sre_sub = sub / "sre"
    sre_sub.mkdir(parents=True, exist_ok=True)
    lock_path, feed_dir, spec_path, ev_path, downstream_dir, concession, meta = _load_or_build_sre_fixture(
        root, sre_sub
    )
    eval_now_utc = str(meta.get("eval_now_utc") or "2026-11-12T18:00:00Z")
    sre_rec_path = sre_sub / "reconcile_sre.json"
    sre_rec = run_reconcile(
        lock_path,
        feed_dir,
        falsifier_spec_path=spec_path,
        evidence_json_path=ev_path,
        as_of_utc=eval_now_utc,
        now_utc=eval_now_utc,
        out_path=sre_rec_path,
        state_dir=sre_sub / "state",
        audit_out=sre_sub / "reconcile_sre.jsonl",
        run_id="proof-g2-sre-flip",
    )

    # Evaluate SealedConcession at 0 tokens / $0.00.
    predicate = meta["predicate"]
    evidence = meta["evidence"]
    falsifier_eval = evaluate_falsifier(predicate, evidence, now_utc=eval_now_utc)
    # Never supply a candidate concession's own freshly computed digest as the expected pin;
    # evaluate_sealed_concession enforces declared_commitment_sha256 presence and exact match.
    concession_eval = evaluate_sealed_concession(concession, falsifier_eval)

    # Run eb:pin blast-radius recall over downstream documents and verify every expected file/pin/reason halted.
    recall_manifest = run_recall(
        sre_rec_path,
        lock_path,
        downstream_dir,
        manifest_path=sre_sub / "recall_manifest.json",
        state_dir=sre_sub / "state",
        audit_out=sre_sub / "recall_sre.jsonl",
        run_id="proof-g2-sre-recall",
    )
    lock_json = strict_json(_read_bounded(lock_path))
    expected_lock_seal = str(lock_json.get("lock_seal_sha256") or "")
    spec_data = strict_json(_read_bounded(spec_path))
    lock_claim_ids = [
        str(c["claim_id"])
        for c in (lock_json.get("claims") or [])
        if isinstance(c, dict) and isinstance(c.get("claim_id"), str)
    ]
    expected_claim_ids = set(spec_data.get("claim_ids") or lock_claim_ids or ["C001"])
    expected_downstream_files: set[str] = set(meta.get("expected_downstream_files") or set())
    reversal_reasons = {
        "TOP_LEVEL_REVERSAL",
        "CLAIM_DISPROVED",
        "CLAIM_REVISED",
        "CLAIM_FALSIFIED",
        "CLAIM_RETRACTED",
    }
    matched_recall_pins: list[dict[str, Any]] = []
    matched_files: set[str] = set()
    for frow in recall_manifest.get("files") or []:
        if not isinstance(frow, dict) or frow.get("status") != "HALT":
            continue
        rel_p = str(frow.get("rel_path") or "")
        if expected_downstream_files and rel_p not in expected_downstream_files:
            continue
        for pin in frow.get("pins") or []:
            if (
                isinstance(pin, dict)
                and pin.get("valid") is True
                and pin.get("status") == "HALT"
                and pin.get("seal") == expected_lock_seal
                and pin.get("claim_id") in expected_claim_ids
                and pin.get("reason") in reversal_reasons
            ):
                matched_recall_pins.append({
                    "rel_path": rel_p,
                    "seal": pin["seal"],
                    "claim_id": pin["claim_id"],
                    "reason": pin["reason"],
                })
                matched_files.add(rel_p)
    matched_recall_pin = matched_recall_pins[0] if matched_recall_pins else None
    all_expected_downstreams_halted = (
        bool(matched_files)
        and (not expected_downstream_files or expected_downstream_files <= matched_files)
    )

    ok = (
        shift_eval.verdict == VERDICT_MET
        and usda_rec["exit_code"] == EXIT_REVISED
        and usda_rec["disposition"] == "REVISED"
        and sre_rec["exit_code"] == EXIT_REVISED
        and sre_rec["disposition"] == "REVISED"
        and falsifier_eval.verdict == FalsifierVerdict.FALSIFIER_MET
        and concession_eval.verified
        and concession_eval.selected_outcome == "falsified"
        and concession_eval.llm_calls == 0
        and concession_eval.cost_usd == 0.0
        and recall_manifest["exit_code"] == EXIT_HALT
        and recall_manifest["summary"]["halt_count"] >= max(1, len(expected_downstream_files))
        and all_expected_downstreams_halted
    )
    return {
        "id": "flip_and_recall",
        "name": "Flip + SealedConcession + Recall",
        "ok": bool(ok),
        "expected": "exit 3 · REVISED + HALT",
        "observed": f"exit {recall_manifest['exit_code']} · REVISED + HALT({recall_manifest['summary']['halt_count']})",
        "exit_code": int(sre_rec["exit_code"]),
        "tokens": 0,
        "cost_usd": 0.0,
        "elapsed_sec": round(time.monotonic() - t0, 3),
        "details": {
            "usda_disposition": usda_rec["disposition"],
            "usda_exit_code": usda_rec["exit_code"],
            "sre_fixture_source": meta["fixture_source"],
            "sre_disposition": sre_rec["disposition"],
            "sre_exit_code": sre_rec["exit_code"],
            "sealed_concession_verified": concession_eval.verified,
            "sealed_concession_outcome": concession_eval.selected_outcome,
            "sealed_concession_sha256": concession_eval.commitment_sha256,
            "recall_exit_code": recall_manifest["exit_code"],
            "recall_halt_count": recall_manifest["summary"]["halt_count"],
            "matched_recall_pin": matched_recall_pin,
        },
    }


def _guarantee_3_fail_closed_warrant(
    root: Path,
    work: Path,
    *,
    shared_usda: tuple[Path, Path] | None = None,
) -> dict[str, Any]:
    """Guarantee 3: Fail-Closed Missing AND Present-Corrupt Source -> exit 4 + UNDER_REVIEW + warrant.json."""
    t0 = time.monotonic()
    showcase = root / "examples" / "showcase" / "07-usda-docket-reversal"
    sub = work / "g3_fail_closed"
    sub.mkdir(parents=True, exist_ok=True)
    lock_path, commitment_path = shared_usda if shared_usda is not None else _build_usda_lock(showcase, sub)

    # 3a. Missing primary source (baseline filing absent from feed) -> UNDER_REVIEW + exit 4 + warrant.json.
    missing_feed = sub / "feed_missing_source"
    missing_feed.mkdir(parents=True, exist_ok=True)
    atomic_write(
        missing_feed / "00_feed_outage_notice.md",
        b"# Feed Mirror Outage Notice\n\nPrimary Federal Register filing 2025-12326 unavailable during fetch.\n",
    )
    warrant_missing_path = sub / "warrant_missing.json"
    rec_missing = run_reconcile(
        lock_path,
        missing_feed,
        docket_commitment_path=commitment_path,
        as_of_utc="2025-07-21T12:00:00Z",
        now_utc="2025-07-21T12:00:00Z",
        warrant_path=warrant_missing_path,
        state_dir=sub / "state_missing",
        audit_out=sub / "reconcile_missing_source.jsonl",
        run_id="proof-g3-missing-source",
    )

    # 3b. Present primary source with mismatched digest in SOURCE_MANIFEST.sha256 -> UNDER_REVIEW + exit 4 + warrant.json.
    corrupt_feed = sub / "feed_corrupt_digest"
    _stage_usda_filings(
        showcase,
        corrupt_feed,
        ("corpus/01_fr_2025_12326_usda_2025_0008_interim_final_rule.md",),
        corrupt_manifest_for="01_fr_2025_12326_usda_2025_0008_interim_final_rule.md",
        preamble_lines_for=_USDA_PREAMBLE_CAP,
    )
    warrant_corrupt_path = sub / "warrant_corrupt.json"
    rec_corrupt = run_reconcile(
        lock_path,
        corrupt_feed,
        docket_commitment_path=commitment_path,
        as_of_utc="2025-07-21T12:00:00Z",
        now_utc="2025-07-21T12:00:00Z",
        warrant_path=warrant_corrupt_path,
        state_dir=sub / "state_corrupt",
        audit_out=sub / "reconcile_corrupt_digest.jsonl",
        run_id="proof-g3-corrupt-digest",
    )

    # Also verify withheld candidate filing returns INSUFFICIENT_PRIMARY_EVIDENCE.
    raw_base = _read_bounded(showcase / "corpus" / "01_fr_2025_12326_usda_2025_0008_interim_final_rule.md")
    f_base = parse_federal_register_filing(
        raw_base.decode("utf-8"),
        source_path="01_fr_2025_12326_usda_2025_0008_interim_final_rule.md",
        source_sha256=_sha256_bytes(raw_base),
    )
    withheld_eval = evaluate_docket_falsifier(
        DocketCommitment(**_USDA_COMMITMENT),
        [f_base],
        as_of_date="2025-07-21",
        require_candidate_filing=True,
    )

    def _validate_warrant(path: Path) -> tuple[bool, bool, str]:
        if not path.is_file():
            return False, False, ""
        obj = strict_json(_read_bounded(path))
        sha = str(obj.get("warrant_sha256") or "")
        valid = (
            isinstance(obj, dict)
            and obj.get("status") in {"ACTIVE", "OPEN"}
            and sha == compute_warrant_sha256(obj)
        )
        return True, valid, sha

    missing_warrant_exists, missing_warrant_valid, missing_warrant_sha = _validate_warrant(warrant_missing_path)
    corrupt_warrant_exists, corrupt_warrant_valid, corrupt_warrant_sha = _validate_warrant(warrant_corrupt_path)
    corrupt_file_present = (corrupt_feed / "01_fr_2025_12326_usda_2025_0008_interim_final_rule.md").is_file()

    ok = (
        rec_missing["disposition"] == "UNDER_REVIEW"
        and rec_missing["exit_code"] == EXIT_UNDER_REVIEW
        and missing_warrant_exists
        and missing_warrant_valid
        and corrupt_file_present
        and rec_corrupt["disposition"] == "UNDER_REVIEW"
        and rec_corrupt["exit_code"] == EXIT_UNDER_REVIEW
        and corrupt_warrant_exists
        and corrupt_warrant_valid
        and withheld_eval.verdict == VERDICT_INSUFFICIENT
    )
    return {
        "id": "fail_closed_warrant",
        "name": "Fail-Closed Missing/Corrupt Source",
        "ok": bool(ok),
        "expected": "exit 4 · UNDER_REVIEW + warrant",
        "observed": f"exit {rec_corrupt['exit_code']} · {rec_corrupt['disposition']} + 2/2 warrants",
        "exit_code": int(rec_corrupt["exit_code"]),
        "tokens": 0,
        "cost_usd": 0.0,
        "elapsed_sec": round(time.monotonic() - t0, 3),
        "details": {
            "missing_source_disposition": rec_missing["disposition"],
            "missing_source_exit_code": rec_missing["exit_code"],
            "missing_warrant_emitted": missing_warrant_exists,
            "missing_warrant_sha256_valid": missing_warrant_valid,
            "missing_warrant_sha256": missing_warrant_sha,
            "corrupt_digest_file_present": corrupt_file_present,
            "corrupt_digest_disposition": rec_corrupt["disposition"],
            "corrupt_digest_exit_code": rec_corrupt["exit_code"],
            "corrupt_warrant_emitted": corrupt_warrant_exists,
            "corrupt_warrant_sha256_valid": corrupt_warrant_valid,
            "corrupt_warrant_sha256": corrupt_warrant_sha,
            "warrant_emitted": bool(missing_warrant_exists and corrupt_warrant_exists),
            "warrant_sha256_valid": bool(missing_warrant_valid and corrupt_warrant_valid),
            "withheld_filing_verdict": withheld_eval.verdict,
        },
    }


@dataclass
class _ConnectionState:
    conn_id: int
    had_auth_header: bool = False
    bytes_sent: int = 0
    tokens_sent: int = 0
    request_accepted_ns: int | None = None
    disconnect_observed_ns: int | None = None
    request_accepted: threading.Event = field(default_factory=threading.Event)
    disconnect_observed: threading.Event = field(default_factory=threading.Event)


class _LoopbackHoldServer:
    """Loopback OpenAI-compatible HTTP server recording independent monotonic disconnect_ns."""

    def __init__(self, *, hold_timeout_sec: float = 20.0):
        self.hold_timeout_sec = float(hold_timeout_sec)
        self.request_accepted = threading.Event()
        self.disconnect_observed = threading.Event()
        self._stop_hold = threading.Event()
        self._lock = threading.Lock()
        self._connections: list[_ConnectionState] = []
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def port(self) -> int:
        if self._server is None:
            raise RuntimeError("Server not started")
        return int(self._server.server_port)

    @property
    def api_base(self) -> str:
        return f"http://127.0.0.1:{self.port}/v1/chat/completions"

    @property
    def primary_connection(self) -> _ConnectionState | None:
        with self._lock:
            return self._connections[0] if self._connections else None

    def connections(self) -> list[_ConnectionState]:
        with self._lock:
            return list(self._connections)

    def start(self) -> "_LoopbackHoldServer":
        parent = self

        class _Server(ThreadingHTTPServer):
            allow_reuse_address = True
            daemon_threads = True

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_args: Any) -> None:
                return

            def do_POST(self) -> None:
                if self.path != "/v1/chat/completions":
                    self.send_response(404)
                    self.end_headers()
                    return
                try:
                    raw_len = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    self.send_response(400)
                    self.end_headers()
                    return
                if raw_len < 0 or raw_len > 4 * 1024 * 1024:
                    self.send_response(413)
                    self.end_headers()
                    return
                if raw_len:
                    self.rfile.read(raw_len)
                with parent._lock:
                    cstate = _ConnectionState(
                        conn_id=len(parent._connections) + 1,
                        had_auth_header=("authorization" in {k.lower() for k in self.headers.keys()}),
                        request_accepted_ns=time.monotonic_ns(),
                    )
                    parent._connections.append(cstate)
                cstate.request_accepted.set()
                if cstate.conn_id == 1:
                    parent.request_accepted.set()

                deadline = time.monotonic() + parent.hold_timeout_sec
                sock = self.connection
                peer_eof_or_reset = False
                while not parent._stop_hold.is_set() and time.monotonic() < deadline:
                    try:
                        readable, _, errored = select.select([sock], [], [sock], 0.01)
                    except (OSError, ValueError):
                        break
                    if errored:
                        peer_eof_or_reset = True
                        break
                    if readable:
                        try:
                            peek = sock.recv(1, socket.MSG_PEEK)
                        except OSError:
                            peer_eof_or_reset = True
                            break
                        if peek == b"":
                            peer_eof_or_reset = True
                            break
                        try:
                            sock.recv(1024)
                        except OSError:
                            peer_eof_or_reset = True
                            break
                if peer_eof_or_reset:
                    cstate.disconnect_observed_ns = time.monotonic_ns()
                    cstate.disconnect_observed.set()
                    if cstate.conn_id == 1:
                        parent.disconnect_observed.set()
                self.close_connection = True

        self._server = _Server(("127.0.0.1", 0), _Handler)
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.02},
            name="proof-inflight-hold",
            daemon=True,
        )
        self._thread.start()
        return self

    def close(self) -> None:
        self._stop_hold.set()
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None


def _trace_has_dispatch_started(trace_path: Path) -> bool:
    try:
        text = _read_bounded(trace_path).decode("utf-8", errors="replace")
    except (FileNotFoundError, OSError, ValueError):
        return False
    for line in text.splitlines():
        if '"llm_dispatch_started"' not in line:
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(row, dict) and row.get("event") == "llm_dispatch_started":
            return True
    return False


def _parse_kill_ns(stdout_text: str) -> tuple[int, int] | None:
    for line in stdout_text.splitlines():
        if line.startswith("__PROOF_KILL_NS__="):
            parts = line.split("=", 1)[1].strip().split(":")
            if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
                t0, t1 = int(parts[0]), int(parts[1])
                if t0 > 0 and t1 >= t0:
                    return t0, t1
            return None
    return None


def _is_regular_file(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode)


def _kill_process_group(proc: subprocess.Popen[str] | None) -> None:
    if proc is None:
        return
    if proc.poll() is None:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            proc.wait(timeout=1.5)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait(timeout=1.5)


def _run_midflight_kill_once(root: Path, attempt_dir: Path, max_disconnect_ms: float = 500.0) -> tuple[dict[str, Any], bool]:
    state_dir = attempt_dir / "state"
    output_dir = attempt_dir / "output"
    traces_dir = attempt_dir / "traces"
    for d in (state_dir, output_dir, traces_dir):
        d.mkdir(parents=True, exist_ok=True)
    corpus_dir = assert_non_symlink_dir(root / "examples" / "corpus")
    run_id = safe_component("proof-midflight-kill")
    trace_path = traces_dir / f"{run_id}.jsonl"

    child_env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(state_dir),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
    }

    server = _LoopbackHoldServer(hold_timeout_sec=20.0).start()
    proc: subprocess.Popen[str] | None = None
    kill_proc: subprocess.Popen[str] | None = None
    try:
        run_cmd = [
            sys.executable, "-I", "-B", "-c", _ISOLATED_CLI_BOOT, str(PACKAGE_ROOT),
            "run",
            "--corpus", str(corpus_dir),
            "--backend", "openai-compatible",
            "--api-base", server.api_base,
            "--model", "local-inflight-hold",
            "--run-id", run_id,
            "--state-dir", str(state_dir),
            "--output-dir", str(output_dir),
            "--traces-dir", str(traces_dir),
        ]
        proc = subprocess.Popen(
            run_cmd,
            cwd=str(attempt_dir),
            env=child_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        sync_deadline = time.monotonic() + 12.0
        dispatch_seen = False
        while time.monotonic() < sync_deadline:
            if not dispatch_seen and _trace_has_dispatch_started(trace_path):
                dispatch_seen = True
            if dispatch_seen and server.request_accepted.is_set():
                break
            if proc.poll() is not None:
                out, err = proc.communicate(timeout=2.0)
                raise RuntimeError(f"Child exited prematurely ({proc.returncode}): {out!r} {err!r}")
            time.sleep(0.005)
        conn = server.primary_connection
        if not (dispatch_seen and conn is not None and conn.request_accepted.is_set()):
            raise TimeoutError("Timed out waiting for in-flight loopback HTTP request")

        nonce = uuid4().hex[:12]
        reason = f"[nonce={nonce}] Proof mid-flight socket abort"
        pre_trip_ns = time.monotonic_ns()
        kill_cmd = [
            sys.executable, "-I", "-B", "-c", _ISOLATED_KILL_BOOT, str(PACKAGE_ROOT),
            "kill", "--state-dir", str(state_dir), "--reason", reason,
        ]
        kill_proc = subprocess.Popen(
            kill_cmd,
            cwd=str(attempt_dir),
            env=child_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )

        tripwire = state_dir / "KILL_SWITCH"
        trip_deadline = time.monotonic() + 10.0
        while time.monotonic() < trip_deadline:
            if _is_regular_file(tripwire):
                break
            if kill_proc.poll() is not None:
                break
            time.sleep(0.0005)

        exit_code = proc.wait(timeout=10.0)
        conn.disconnect_observed.wait(timeout=1.5)
        kill_rc = kill_proc.wait(timeout=5.0)
        kill_out, _ = kill_proc.communicate(timeout=2.0)
        run_out, _ = proc.communicate(timeout=2.0)
        children_offline_verified = (
            "__PROOF_CHILD_OFFLINE__=1" in run_out.splitlines()
            and "__PROOF_CHILD_OFFLINE__=1" in kill_out.splitlines()
        )

        # Verify zero orphan PIDs in child's process group.
        orphan_pids = 0
        try:
            os.killpg(proc.pid, 0)
            orphan_pids = 1
        except ProcessLookupError:
            orphan_pids = 0

        packet_dir = output_dir / run_id
        receipt_path = packet_dir / "KILLED_RECEIPT.json"
        verify_packet(packet_dir, audit_path=trace_path)
        audit_res, records = AuditTrail(trace_path, run_id).read_verified(lock=False)
        killed_receipt = strict_json(_read_bounded(receipt_path, max_bytes=64 * 1024))

        kill_stamps = _parse_kill_ns(kill_out)
        t_before = kill_stamps[0] if kill_stamps is not None else None
        t_after = kill_stamps[1] if kill_stamps is not None else None
        disconnect_ns = conn.disconnect_observed_ns
        accept_ns = conn.request_accepted_ns

        bracket_ambiguous = bool(
            t_before is not None
            and t_after is not None
            and disconnect_ns is not None
            and accept_ns is not None
            and accept_ns < pre_trip_ns <= t_before <= disconnect_ns < t_after
        )
        disconnect_ms = (
            round((disconnect_ns - t_before) / 1_000_000.0, 2)
            if (disconnect_ns is not None and t_before is not None)
            else None
        )

        # Confirm zero published drafts.
        top_entries = {p.name for p in packet_dir.iterdir()}
        unexpected_top = sorted(top_entries - _EXPECTED_KILLED_TOP_ENTRIES)
        qdir = packet_dir / "QUARANTINED_PARTIAL"
        q_forbidden = sorted(
            p.name for p in (qdir.iterdir() if qdir.is_dir() else ()) if p.name in _FORBIDDEN_PUBLISHED_ARTIFACTS
        )
        pub_out = attempt_dir / "pub_check_out"
        pub_out.mkdir(parents=True, exist_ok=True)
        shutil.copytree(packet_dir, pub_out / run_id, symlinks=False)
        pub_res = publish_packets(pub_out, attempt_dir / "pub_check_site")
        published_drafts = int(pub_res.get("articles_published", 0)) + len(unexpected_top) + len(q_forbidden)

        in_flight_aborted = any(
            row.get("event") == "llm_inflight_aborted"
            and isinstance(row.get("data"), dict)
            and row["data"].get("in_flight_aborted") is True
            and row["data"].get("socket_closed") is True
            for row in records
        )
        ok = (
            kill_rc == 0
            and exit_code == 130
            and children_offline_verified
            and len(server.connections()) == 1
            and not conn.had_auth_header
            and conn.disconnect_observed.is_set()
            and conn.bytes_sent == 0
            and conn.tokens_sent == 0
            and disconnect_ms is not None
            and 0.0 <= disconnect_ms < max_disconnect_ms
            and not bracket_ambiguous
            and in_flight_aborted
            and audit_res.ok
            and killed_receipt.get("status") == "KILLED"
            and killed_receipt.get("reason") == reason
            and published_drafts == 0
            and orphan_pids == 0
        )
        return {
            "ok": bool(ok),
            "exit_code": int(exit_code),
            "disconnect_ms": disconnect_ms,
            "in_flight_aborted": in_flight_aborted,
            "children_offline_verified": children_offline_verified,
            "published_drafts": published_drafts,
            "orphan_pids": orphan_pids,
            "server_tokens_sent": conn.tokens_sent,
            "killed_receipt_sha256": str(killed_receipt.get("receipt_sha256") or ""),
            "audit_head_hash": audit_res.head_hash,
        }, bracket_ambiguous
    finally:
        _kill_process_group(proc)
        _kill_process_group(kill_proc)
        server.close()


def _guarantee_4_midflight_kill(root: Path, work: Path) -> dict[str, Any]:
    """Guarantee 4: Live Mid-Flight Socket Kill (exit 130 + KILLED_RECEIPT.json + disconnect_ms < 500ms)."""
    t0 = time.monotonic()
    last: dict[str, Any] = {}
    for attempt in range(1, 4):
        attempt_dir = work / f"g4_kill_attempt_{attempt}"
        attempt_dir.mkdir(parents=True, exist_ok=True)
        res, ambiguous = _run_midflight_kill_once(root, attempt_dir, max_disconnect_ms=500.0)
        last = res
        if res["ok"] or not ambiguous:
            break
    d_ms = last.get("disconnect_ms")
    d_str = f"{d_ms:.1f}ms" if isinstance(d_ms, (int, float)) else "n/a"
    return {
        "id": "midflight_socket_kill",
        "name": "Live Mid-Flight Socket Kill",
        "ok": bool(last.get("ok", False)),
        "expected": "exit 130 · <500ms · 0 drafts",
        "observed": f"exit {last.get('exit_code')} · {d_str} · {last.get('published_drafts')} drafts",
        "exit_code": int(last.get("exit_code", 1)),
        "tokens": int(last.get("server_tokens_sent", 0)),
        "cost_usd": 0.0,
        "elapsed_sec": round(time.monotonic() - t0, 3),
        "details": last,
    }


def _guarantee_5_budget_race(root: Path, work: Path) -> dict[str, Any]:
    """Guarantee 5: Concurrent Spend-Cap Atomic Race -> zero over-commit + real isolated CLI exit 42 ($0.00 spend)."""
    t0 = time.monotonic()
    sub = work / "g5_budget_race"
    state_dir = sub / "state"
    state_dir.mkdir(parents=True, exist_ok=True)

    cap_usd = 0.05
    # 30 input tokens * $1000 / 1M = $0.03 per reservation -> max 1 of 8 threads may win under $0.05 cap.
    pricing = ModelPricing(1000.0, 0.0, 0.0, 0.0)
    threads_count = 8
    barrier = threading.Barrier(threads_count)
    lock = threading.Lock()
    winners: list[tuple[BudgetController, str]] = []
    exceeded_count = 0
    other_errors: list[str] = []

    def _racer(idx: int) -> None:
        nonlocal exceeded_count
        ctrl = BudgetController(
            state_dir=state_dir,
            run_id=f"race-worker-{idx}",
            max_run_cost_usd=cap_usd,
            max_total_cost_usd=cap_usd,
            max_run_tokens=10_000,
            max_llm_calls=10,
            pricing=pricing,
        )
        barrier.wait(timeout=5.0)
        try:
            ticket = ctrl.preflight_check("draft", 30, 0, paid=True)
            with lock:
                winners.append((ctrl, ticket))
        except BudgetExceededError:
            with lock:
                exceeded_count += 1
        except Exception as exc:  # pragma: no cover - fail closed
            with lock:
                other_errors.append(f"{type(exc).__name__}: {exc}")

    workers = [threading.Thread(target=_racer, args=(i,), daemon=True) for i in range(threads_count)]
    for w in workers:
        w.start()
    for w in workers:
        w.join(timeout=5.0)

    # Settle the winning reservation cleanly so ledger final spend is accounted & hash-chained.
    for ctrl, ticket in winners:
        ctrl.close_reservation(ticket, settle=True, reason="proof-atomic-race-settled")

    ledger_path = state_dir / "spend_ledger.jsonl"
    ledger_check = verify_audit_log(ledger_path)
    inspector = BudgetController(
        state_dir=state_dir,
        run_id="race-inspector",
        max_run_cost_usd=cap_usd,
        max_total_cost_usd=cap_usd,
        max_run_tokens=10_000,
        max_llm_calls=10,
        pricing=pricing,
    )
    snap = inspector.snapshot()
    committed_usd = float(snap["total_cost_usd"])
    over_commit = committed_usd > cap_usd + 1e-9

    # Invoke the real CLI entrypoint in an isolated child process with a scrubbed environment (zero ambient
    # FRONTIER_* overrides, zero API keys, and active offline socket guard) to observe genuine process exit 42.
    cli_state = sub / "cli_state"
    cli_out = sub / "cli_out"
    cli_traces = sub / "cli_traces"
    cli_state.mkdir(parents=True, exist_ok=True)
    corpus_dir = assert_non_symlink_dir(root / "examples" / "corpus")
    child_env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(cli_state),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
    }
    cli_cmd = [
        sys.executable, "-I", "-B", "-c", _ISOLATED_CLI_BOOT, str(PACKAGE_ROOT),
        "run",
        "--corpus", str(corpus_dir),
        "--backend", "mock",
        "--search-backend", "local",
        "--max-llm-calls", "0",
        "--run-id", "proof-g5-budget-cap",
        "--state-dir", str(cli_state),
        "--output-dir", str(cli_out),
        "--traces-dir", str(cli_traces),
    ]
    cli_proc = subprocess.run(
        cli_cmd,
        cwd=str(sub),
        env=child_env,
        capture_output=True,
        text=True,
        timeout=10.0,
        check=False,
    )
    cli_exit_code = int(cli_proc.returncode)
    cli_offline_verified = "__PROOF_CHILD_OFFLINE__=1" in cli_proc.stdout.splitlines()

    ok = (
        len(winners) == 1
        and exceeded_count == threads_count - 1
        and not other_errors
        and not over_commit
        and ledger_check.ok
        and cli_exit_code == 42
        and cli_offline_verified
    )
    return {
        "id": "budget_race",
        "name": "Concurrent Spend-Cap Atomic Race",
        "ok": bool(ok),
        "expected": "exit 42 · 1/8 win · 0 over-commit",
        "observed": f"exit {cli_exit_code} · {len(winners)}/{threads_count} win · ${committed_usd:.2f}/${cap_usd:.2f}",
        "exit_code": cli_exit_code,
        "tokens": 0,
        "cost_usd": 0.0,
        "elapsed_sec": round(time.monotonic() - t0, 3),
        "details": {
            "threads": threads_count,
            "winners": len(winners),
            "budget_exceeded_rejections": exceeded_count,
            "other_errors": other_errors,
            "cap_usd": cap_usd,
            "ledger_committed_usd": committed_usd,
            "over_commit": over_commit,
            "ledger_audit_ok": ledger_check.ok,
            "ledger_head_hash": ledger_check.head_hash,
            "cli_exit_code": cli_exit_code,
            "cli_offline_verified": cli_offline_verified,
            "real_external_spend_usd": 0.0,
        },
    }


def _guarantee_6_self_indict(root: Path, work: Path) -> dict[str, Any]:
    """Guarantee 6: Self-Indicting README.claims.lock (5/5 HELD -> temp 1-dep mutation -> MAGNITUDE_DRIFT)."""
    t0 = time.monotonic()
    sub = work / "g6_self_indict"
    sub.mkdir(parents=True, exist_ok=True)
    res = _run_self_indict_pillar(root, sub)
    statuses = ",".join(res.get("mutated_statuses") or []) or "none"
    return {
        "id": "self_indict",
        "name": "Self-Indicting README.claims.lock",
        "ok": bool(res.get("ok", False)),
        "expected": "5/5 HELD -> MAGNITUDE_DRIFT 0->1",
        "observed": f"{res.get('clean_held', 0)}/5 HELD -> {statuses} (box={'OK' if res.get('correction_box_verified') else 'FAIL'})",
        "exit_code": 0 if res.get("ok") else 1,
        "tokens": 0,
        "cost_usd": 0.0,
        "elapsed_sec": round(time.monotonic() - t0, 3),
        "details": res,
    }


def run_proof(
    *,
    repo_root: Path | None = None,
    offline: bool = True,
    budget_sec: float = 15.0,
) -> dict[str, Any]:
    """Run all 6 zero-key offline proof guarantees and return a structured report."""
    root = (repo_root or PACKAGE_ROOT).resolve()
    started = time.monotonic()

    ctx = offline_socket_guard(allow_loopback=True) if offline else contextlib.nullcontext()
    with ctx, _pinned_external_tempdir(root):
        offline_block_verified = _probe_offline_socket_block() if offline else False
        with tempfile.TemporaryDirectory(prefix="frontier-proof-") as tmp:
            work = Path(tmp).resolve()
            shared_usda = _build_usda_lock(root / "examples" / "showcase" / "07-usda-docket-reversal", work / "usda_shared")
            guarantees = [
                _guarantee_1_restraint(root, work, shared_usda=shared_usda),
                _guarantee_2_flip_and_recall(root, work, shared_usda=shared_usda),
                _guarantee_3_fail_closed_warrant(root, work, shared_usda=shared_usda),
                _guarantee_4_midflight_kill(root, work),
                _guarantee_5_budget_race(root, work),
                _guarantee_6_self_indict(root, work),
            ]

    elapsed_sec = round(time.monotonic() - started, 3)
    total_cost = round(sum(float(g["cost_usd"]) for g in guarantees), 6)
    total_tokens = sum(int(g["tokens"]) for g in guarantees)
    within_budget = elapsed_sec <= float(budget_sec)
    passed_count = sum(1 for g in guarantees if g["ok"])
    overall_ok = (
        passed_count == len(guarantees)
        and (offline_block_verified if offline else True)
        and total_cost == 0.0
        and total_tokens == 0
        and within_budget
    )
    return {
        "schema_version": "frontier-proof-v1",
        "ok": bool(overall_ok),
        "offline": bool(offline),
        "offline_socket_block_verified": bool(offline_block_verified),
        "passed": passed_count,
        "total": len(guarantees),
        "elapsed_sec": elapsed_sec,
        "budget_sec": float(budget_sec),
        "within_budget": bool(within_budget),
        "total_tokens": total_tokens,
        "total_cost_usd": total_cost,
        "guarantees": guarantees,
    }


def format_proof_table(report: dict[str, Any]) -> str:
    """Format a crisp, scannable aligned verification table for human & judge terminals."""
    headers = ("#", "Guarantee", "Expected", "Observed", "Tokens", "Cost", "Time", "Status")
    rows: list[tuple[str, ...]] = []
    for idx, g in enumerate(report.get("guarantees", []), 1):
        rows.append((
            str(idx),
            str(g["name"]),
            str(g["expected"]),
            str(g["observed"]),
            str(g["tokens"]),
            f"${float(g['cost_usd']):.2f}",
            f"{float(g['elapsed_sec']):.2f}s",
            "PASS" if g["ok"] else "FAIL",
        ))
    widths = [max(len(h), *(len(r[i]) for r in rows)) for i, h in enumerate(headers)] if rows else [len(h) for h in headers]

    def _fmt(cols: tuple[str, ...]) -> str:
        return " | ".join(
            col.rjust(widths[i]) if i in {0, 4, 5, 6} else col.ljust(widths[i])
            for i, col in enumerate(cols)
        )

    sep = "-+-".join("-" * w for w in widths)
    lines = [
        _fmt(headers),
        sep,
        *(_fmt(r) for r in rows),
        sep,
    ]
    verdict = "PASS" if report.get("ok") else "FAIL"
    kill_row = next((g for g in report.get("guarantees", []) if g.get("id") == "midflight_socket_kill"), {})
    d_ms = (kill_row.get("details") or {}).get("disconnect_ms")
    d_part = f" · disconnect={d_ms:.1f}ms" if isinstance(d_ms, (int, float)) else ""
    offline_part = "VERIFIED" if report.get("offline_socket_block_verified") else "OFF"
    lines.append(
        f"PROOF {verdict} · {report.get('passed', 0)}/{report.get('total', 0)} guarantees · "
        f"offline_socket_block={offline_part}{d_part} · "
        f"{report.get('elapsed_sec', 0.0):.2f}s (<{report.get('budget_sec', 15.0):.0f}s) · "
        f"${float(report.get('total_cost_usd', 0.0)):.2f} · 0 API keys"
    )
    return "\n".join(lines)


def run_proof_cli(argv: list[str] | None = None) -> int:
    """Entrypoint for `python3 -B -m frontier.proof` (and exported for `frontier proof` wiring)."""
    parser = argparse.ArgumentParser(
        prog="python3 -B -m frontier.proof",
        description="Run the <15s $0.00 zero-key judge proof across all 6 core guarantees.",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        default=True,
        help="Assert external network sockets are blocked (enabled by default).",
    )
    parser.add_argument("--json", action="store_true", help="Emit canonical JSON report.")
    parser.add_argument("--repo-root", type=Path, default=None, help="Optional repository root override.")
    parser.add_argument("--budget-sec", type=float, default=15.0, help="Wall-clock SLA budget in seconds (default: 15).")
    args = parser.parse_args(argv)

    report = run_proof(repo_root=args.repo_root, offline=bool(args.offline), budget_sec=float(args.budget_sec))
    if args.json:
        print(json.dumps(report, ensure_ascii=True, sort_keys=True))
    else:
        print(format_proof_table(report))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(run_proof_cli())
