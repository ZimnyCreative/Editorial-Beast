#!/usr/bin/env python3
"""Offline $0.00 cryptographic & replay verifier for Milestone 15-1
(Pulitzer Revision Loop + Self-Learned Flagship #6 Edition 2 in 06b-bls-dissent-self-learned).

Runs under `python3 -I scripts/verify_m15a.py --offline --json` from ANY working
directory with zero API keys, zero network calls, and zero writes into the repository checkout.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
import tempfile
import time
from pathlib import Path

sys.dont_write_bytecode = True

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from frontier.config import FrontierConfig  # noqa: E402
from frontier.learning import PULITZER_DEFECT_CLASSES, load_active_lessons, verify_lessons_chain  # noqa: E402
from frontier.memory import EditorialMemory  # noqa: E402
from frontier.pipeline import FrontierPipeline, verify_packet  # noqa: E402
from frontier.redline import run_redline, verify_claims_lock  # noqa: E402
from frontier.safety.audit import has_secret_text, verify_audit_log  # noqa: E402
from frontier.voice import scaffold_leak_spans  # noqa: E402

SHOWCASE_DIR = REPO_ROOT / "examples" / "showcase"
F6_DIR = SHOWCASE_DIR / "06-bls-dissent-correction"
F6B_DIR = SHOWCASE_DIR / "06b-bls-dissent-self-learned"
F6B_REPLAY = REPO_ROOT / "examples" / "replays" / "flagship_06b_self_learned_replay.jsonl"
F6B_RUN_ID = "flagship-06b-bls-dissent-self-learned"

EXPECTED_EDITION_1_DRAFT_SHA256 = (
    "5eb8696a3e9c761ddada6608f6a9b32ac4ce720fd366b30659a4fb385c903326"
)
EXPECTED_EDITION_1_LESSONS_HEAD = (
    "d3bf89bbfd38a51e1d97751b67428d739684613ffca9758b612532a4130c4c7a"
)
PULITZER_REDLINE_KINDS = frozenset(
    {
        "PHANTOM_ACTOR_ATTRIBUTION",
        "SPLICED_SOURCE_ATTRIBUTION",
        "OMITTED_INTERMEDIATE_EDITION",
        "SCOPE_OR_WINDOW_MISMATCH",
        "OVERLOADED_OPENING_CADENCE",
    }
)


def _sha256_file(path: Path) -> str:
    if path.is_symlink() or not path.is_file():
        raise AssertionError(f"Expected non-symlink regular file: {path}")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _assert_no_tmp_or_secrets(text: str, label: str) -> None:
    if "/tmp/" in text:
        raise AssertionError(f"Leaked /tmp/ path found in {label}")
    if has_secret_text(text):
        raise AssertionError(f"Potential secret token found in {label}")


def _copy_lessons_tmp(lessons_src: Path, tmp_dir: Path) -> Path:
    dst = tmp_dir / lessons_src.name
    shutil.copyfile(lessons_src, dst)
    head_src = lessons_src.with_name(lessons_src.name + ".head")
    if head_src.is_file():
        shutil.copyfile(head_src, tmp_dir / head_src.name)
    return dst


def verify_edition_1_untouched() -> dict:
    ed1_sha = _sha256_file(F6_DIR / "draft.md")
    if ed1_sha != EXPECTED_EDITION_1_DRAFT_SHA256:
        raise AssertionError(f"Sealed Edition 1 draft.md drifted: {ed1_sha} != {EXPECTED_EDITION_1_DRAFT_SHA256}")
    with tempfile.TemporaryDirectory(prefix="verify-m15a-l1-") as ltmp:
        l1_copy = _copy_lessons_tmp(F6_DIR / "editorial_lessons.jsonl", Path(ltmp))
        ok_l1, errs_l1, entries_l1 = verify_lessons_chain(l1_copy)
    head_l1 = entries_l1[-1]["entry_hash"] if entries_l1 else ""
    if not ok_l1 or head_l1 != EXPECTED_EDITION_1_LESSONS_HEAD:
        raise AssertionError(
            f"Sealed Edition 1 editorial_lessons.jsonl drifted: ok={ok_l1}, head={head_l1}, errs={errs_l1}"
        )
    if (F6_DIR / "edition_2").exists():
        raise AssertionError("T3 isolation guard violated: 06-bls-dissent-correction/edition_2 must not exist")
    return {"edition_1_draft_sha256": ed1_sha, "edition_1_lessons_head": head_l1}


def verify_lessons_and_pulitzer_defects() -> dict:
    lessons_src = F6B_DIR / "editorial_lessons.jsonl"
    with tempfile.TemporaryDirectory(prefix="verify-m15a-l2-") as ltmp:
        lessons_path = _copy_lessons_tmp(lessons_src, Path(ltmp))
        ok, errs, entries = verify_lessons_chain(lessons_path)
        if not ok or not entries:
            raise AssertionError(f"06b editorial_lessons.jsonl chain invalid: {errs}")
        head = entries[-1]["entry_hash"]
        head_meta = json.loads((F6B_DIR / "editorial_lessons.jsonl.head").read_text(encoding="utf-8"))
        if head_meta.get("head_hash") != head:
            raise AssertionError(f"06b .head mismatch: {head_meta.get('head_hash')} != {head}")
        active = load_active_lessons(lessons_path)
        missing = sorted(PULITZER_DEFECT_CLASSES - set(active.keys()))
        if missing:
            raise AssertionError(f"06b lessons missing promoted Pulitzer classes: {missing}")
        if "numeric_drift" in active:
            raise AssertionError("T1 guard violated: false numeric_drift lesson found in 06b ledger")

        rep1 = run_redline(F6_DIR / "draft.md", receipts_dir=F6_DIR / "corpus")
        ed1_pulitzer_kinds = sorted(PULITZER_REDLINE_KINDS & set(rep1["finding_counts"].keys()))
        if len(ed1_pulitzer_kinds) != 5:
            raise AssertionError(f"Edition 1 expected 5/5 Pulitzer defect kinds, got {ed1_pulitzer_kinds}")
        ed1_nd = int(rep1["finding_counts"].get("NUMERIC_DRIFT", 0))
        if ed1_nd != 1:
            raise AssertionError(
                f"T1 guard violated: Edition 1 expected exactly 1 genuine sign-flip NUMERIC_DRIFT (down from 37), got {ed1_nd}"
            )
        ed1_audit_raw = (F6B_DIR / "edition_1_redline_audit.json").read_text(encoding="utf-8")
        _assert_no_tmp_or_secrets(ed1_audit_raw, "06b/edition_1_redline_audit.json")
        ed1_audit_doc = json.loads(ed1_audit_raw)
        if ed1_audit_doc.get("finding_counts") != rep1.get("finding_counts"):
            raise AssertionError(
                f"06b/edition_1_redline_audit.json drifted from fresh Edition 1 run_redline: "
                f"{ed1_audit_doc.get('finding_counts')} != {rep1.get('finding_counts')}"
            )

        rep2 = run_redline(
            F6B_DIR / "draft.md",
            receipts_dir=F6_DIR / "corpus",
            lessons_path=lessons_path,
        )
    ed2_pulitzer_kinds = sorted(PULITZER_REDLINE_KINDS & set(rep2["finding_counts"].keys()))
    if ed2_pulitzer_kinds:
        raise AssertionError(f"Edition 2 repeated Pulitzer defect kinds: {ed2_pulitzer_kinds}")
    if rep2["learned_hard_blocks"]:
        raise AssertionError(f"Edition 2 tripped learned_hard_blocks: {rep2['learned_hard_blocks']}")
    ed2_nd = int(rep2["finding_counts"].get("NUMERIC_DRIFT", 0))
    if ed2_nd != 0:
        raise AssertionError(f"T1 guard violated: Edition 2 had {ed2_nd} NUMERIC_DRIFT findings")
    if int(rep2["finding_counts"].get("SELF_CITATION_NUMERIC_EVIDENCE", 0)) != 0:
        raise AssertionError("Edition 2 tripped SELF_CITATION_NUMERIC_EVIDENCE")

    # Verify committed redline_report.json and draft.claims.lock match fresh audit with zero /tmp/ leaks.
    rr_raw = (F6B_DIR / "redline_report.json").read_text(encoding="utf-8")
    _assert_no_tmp_or_secrets(rr_raw, "06b/redline_report.json")
    rr_doc = json.loads(rr_raw)
    if rr_doc.get("draft_sha256") != rep2.get("draft_sha256") or rr_doc.get("finding_counts") != rep2.get("finding_counts"):
        raise AssertionError("06b/redline_report.json drifted from fresh run_redline output")
    lock_raw = (F6B_DIR / "draft.claims.lock").read_text(encoding="utf-8")
    _assert_no_tmp_or_secrets(lock_raw, "06b/draft.claims.lock")
    lock_doc = json.loads(lock_raw)
    ok_lock, lock_errs = verify_claims_lock(lock_doc)
    if not ok_lock:
        raise AssertionError(f"06b draft.claims.lock invalid: {lock_errs}")
    if lock_doc.get("draft_sha256") != _sha256_file(F6B_DIR / "draft.md"):
        raise AssertionError("06b draft.claims.lock draft_sha256 mismatch")

    return {
        "lessons_count": len(active),
        "lessons_head": head,
        "edition_1_classes_caught": len(ed1_pulitzer_kinds),
        "edition_1_pulitzer_findings": sum(int(rep1["finding_counts"].get(k, 0)) for k in PULITZER_REDLINE_KINDS),
        "edition_1_numeric_drift": ed1_nd,
        "edition_2_classes_remaining": len(ed2_pulitzer_kinds),
        "edition_2_learned_hard_blocks": len(rep2["learned_hard_blocks"]),
        "edition_2_numeric_drift": ed2_nd,
        "edition_2_locked_claims": len(lock_doc.get("claims", [])),
    }


def verify_sealed_packet_and_receipts() -> dict:
    pkt_dir = F6B_DIR / "packet" / F6B_RUN_ID
    verify_packet(pkt_dir)
    ed2_sha = _sha256_file(F6B_DIR / "draft.md")
    if _sha256_file(pkt_dir / "draft.md") != ed2_sha:
        raise AssertionError("06b draft.md does not match sealed packet/draft.md")

    draft_text = (F6B_DIR / "draft.md").read_text(encoding="utf-8")
    _assert_no_tmp_or_secrets(draft_text, "06b/draft.md")
    spans = [s for s in scaffold_leak_spans(draft_text, {}) if s.severity == "HARD"]
    if spans:
        raise AssertionError(f"06b draft.md has HARD scaffold leaks: {[s.label for s in spans]}")

    trace_path = F6B_DIR / "traces" / f"{F6B_RUN_ID}.jsonl"
    with tempfile.TemporaryDirectory(prefix="verify-m15a-trace-") as ttmp:
        tmp_trace = Path(ttmp) / trace_path.name
        shutil.copyfile(trace_path, tmp_trace)
        head_sidecar = trace_path.with_name(trace_path.name + ".head")
        if head_sidecar.is_file():
            shutil.copyfile(head_sidecar, Path(ttmp) / head_sidecar.name)
        audit = verify_audit_log(tmp_trace)
        if not audit.ok:
            raise AssertionError(f"06b trace audit invalid: {audit.errors}")
    events = [json.loads(line) for line in trace_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    event_names = {ev.get("event") for ev in events}
    for req_ev in ("learned_guardrails_loaded", "pulitzer_revision_pass", "stage_completed"):
        if req_ev not in event_names:
            raise AssertionError(f"06b trace missing required event: {req_ev}")

    rubric_sha = _sha256_file(F6B_DIR / "BLIND_COLD_READ_RUBRIC.md")
    review_raw = (F6B_DIR / "COLD_READ_REVIEW.md").read_text(encoding="utf-8")
    _assert_no_tmp_or_secrets(review_raw, "06b/COLD_READ_REVIEW.md")
    if ed2_sha not in review_raw or rubric_sha not in review_raw:
        raise AssertionError("06b/COLD_READ_REVIEW.md must pin exact Edition 2 draft_sha256 and rubric_sha256")

    prog_raw = (F6B_DIR / "PROGRESSION_RECEIPT.json").read_text(encoding="utf-8")
    _assert_no_tmp_or_secrets(prog_raw, "06b/PROGRESSION_RECEIPT.json")
    prog = json.loads(prog_raw)
    if prog.get("edition_2_draft_sha256") != ed2_sha:
        raise AssertionError("PROGRESSION_RECEIPT.json edition_2_draft_sha256 mismatch")
    if prog.get("rubric_sha256") != rubric_sha:
        raise AssertionError("PROGRESSION_RECEIPT.json rubric_sha256 mismatch")
    if prog.get("edition_1_draft_sha256") != EXPECTED_EDITION_1_DRAFT_SHA256:
        raise AssertionError("PROGRESSION_RECEIPT.json edition_1_draft_sha256 mismatch")
    if prog.get("edition_2_replay_sha256") != _sha256_file(F6B_REPLAY):
        raise AssertionError("PROGRESSION_RECEIPT.json edition_2_replay_sha256 mismatch")
    lessons_head_meta = json.loads((F6B_DIR / "editorial_lessons.jsonl.head").read_text(encoding="utf-8"))
    if prog.get("lessons_head_sha256") != lessons_head_meta.get("head_hash"):
        raise AssertionError("PROGRESSION_RECEIPT.json lessons_head_sha256 mismatch")
    for take in prog.get("disclosed_takes", []):
        if take.get("status") == "sealed_in_06b":
            reads = take.get("blind_cold_reads", {})
            for lab_key in ("claude_opus_5_5_high", "gpt_6_2_sol_high"):
                tx = str((reads.get(lab_key) or {}).get("transcript_sha256") or "")
                if not tx or tx not in review_raw:
                    raise AssertionError(f"COLD_READ_REVIEW.md missing sealed transcript_sha256 for {lab_key}")

    return {
        "edition_2_draft_sha256": ed2_sha,
        "rubric_sha256": rubric_sha,
        "packet_verified": True,
        "trace_verified": True,
        "takes_disclosed": len(prog.get("disclosed_takes", [])),
    }


def verify_offline_replay() -> dict:
    if not F6B_REPLAY.is_file():
        raise AssertionError(f"Missing offline replay file: {F6B_REPLAY}")
    ed2_sha = _sha256_file(F6B_DIR / "draft.md")
    brief = (F6_DIR / "NEUTRAL_BRIEF.txt").read_text(encoding="utf-8").strip()

    with tempfile.TemporaryDirectory(prefix="verify-m15a-") as tmp:
        t = Path(tmp)
        mem_dir = t / "memory"
        out_dir = t / "out"
        traces_dir = t / "traces"
        state_dir = t / "state"
        shutil.copytree(F6_DIR / "memory_seed", mem_dir)
        out_dir.mkdir()
        traces_dir.mkdir()
        state_dir.mkdir()
        lessons_copy = t / "editorial_lessons.jsonl"
        shutil.copy2(F6B_DIR / "editorial_lessons.jsonl", lessons_copy)
        shutil.copy2(F6B_DIR / "editorial_lessons.jsonl.head", t / "editorial_lessons.jsonl.head")

        cfg = FrontierConfig(
            workspace_root=t,
            backend="replay",
            model="gemini-4-carbon",
            voice="polemicist",
            mode="evolving",
            memory_dir=mem_dir,
            max_run_tokens=250_000,
            max_llm_calls=12,
            max_run_cost_usd=2.50,
            state_dir=state_dir,
            output_dir=out_dir,
            traces_dir=traces_dir,
        )
        res = FrontierPipeline(cfg).run(
            F6_DIR / "corpus",
            run_id=F6B_RUN_ID,
            replay_file=F6B_REPLAY,
            as_of_utc="2026-11-06T18:00:00Z",
            brief=brief,
            lessons_path=lessons_copy,
        )
        if res.status != "COMPLETED" or res.cost_usd != 0.0:
            raise AssertionError(f"Offline replay failed with status={res.status}, cost={res.cost_usd}")
        replay_draft_sha = _sha256_file(Path(res.output_dir) / "draft.md")
        if replay_draft_sha != ed2_sha:
            raise AssertionError(f"Offline replay draft SHA-256 mismatch: {replay_draft_sha} != {ed2_sha}")
        verify_packet(Path(res.output_dir))
        mem_status = EditorialMemory(mem_dir).status()
        reversals = int(mem_status["shifts"]["reversed"])
        if reversals != 1:
            raise AssertionError(f"Expected exactly 1 memory reversal on replay, got {mem_status}")
        return {
            "exact_draft_sha256_match": True,
            "replay_draft_sha256": replay_draft_sha,
            "memory_reversals": reversals,
            "cost_usd": 0.0,
        }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Offline $0.00 verifier for Milestone 15-1.")
    parser.add_argument("--offline", action="store_true", help="Run strictly offline at $0.00.")
    parser.add_argument("--json", action="store_true", help="Emit JSON summary to stdout.")
    args = parser.parse_args(argv)

    t0 = time.monotonic()
    summary = {
        "ok": True,
        "milestone": "M15-1",
        "offline": bool(args.offline),
        "cost_usd": 0.0,
        "edition_1_isolation": verify_edition_1_untouched(),
        "pulitzer_defects": verify_lessons_and_pulitzer_defects(),
        "sealed_artifacts": verify_sealed_packet_and_receipts(),
        "replay_verification": verify_offline_replay(),
        "elapsed_seconds": round(time.monotonic() - t0, 3),
    }
    if args.json:
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        print(
            f"M15-1 VERIFY PASS · 5/5->0/5 Pulitzer defects · 0 false NUMERIC_DRIFT · "
            f"exact $0.00 replay SHA {summary['replay_verification']['replay_draft_sha256'][:12]} · "
            f"{summary['elapsed_seconds']}s"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
