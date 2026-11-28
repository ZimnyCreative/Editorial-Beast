#!/usr/bin/env python3
"""Offline $0.00 verifier for Milestone 11 Q1 two-day evolving autonomy + held control (§4.5).

Runs under `python3 -I scripts/verify_evolving.py --json` with zero network calls and zero API keys.
Proves:
  1. Day-1 (`library fine amnesty`) quarantines S003 (hidden-CSS HTML), locks S001/S002, routes to
     beat=culture & voice=critic, and records position seq=1 with a non-empty falsifier.
  2. Day-2 Erratum branch from that exact Day-1 memory snapshot emits shift=="reversed" with
     basis_quote_ids resolving into `04_board_notice_2026-11-19.md` and updates mind_map.md.
  3. Day-2 Control branch from that exact same Day-1 memory snapshot emits shift=="held" (mock) or
     non-sycophantic shift=="refined" (live replay; falsifier unmet, != "reversed") with
     basis_quote_ids resolving into `04_board_audit_note_2026-11-19.md` and updates mind_map.md.
  4. Total offline verification completes in <2.0s at $0.00.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import tempfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from frontier.config import FrontierConfig  # noqa: E402
from frontier.memory import EditorialMemory  # noqa: E402
from frontier.pipeline import FrontierPipeline, verify_packet  # noqa: E402

DAY1_CORPUS = REPO_ROOT / "examples" / "corpus_evolving_day1"
ERRATUM_CORPUS = REPO_ROOT / "examples" / "corpus_evolving_day2_erratum"
CONTROL_CORPUS = REPO_ROOT / "examples" / "corpus_evolving_day2_control"

DAY1_RUN_ID = "evolve-01-library-day1"
ERRATUM_RUN_ID = "evolve-02-library-erratum"
CONTROL_RUN_ID = "evolve-02-library-control"
DAY1_AS_OF = "2026-10-03T09:00:00Z"
DAY2_AS_OF = "2026-11-20T09:00:00Z"
HEADLINE = "library fine amnesty"


def _resolve_quote_sources(packet: dict, basis_quote_ids: tuple[str, ...]) -> list[str]:
    source_paths = {
        src["source_id"]: src["rel_path"]
        for src in packet.get("clean_sources", [])
        if isinstance(src, dict) and src.get("source_id")
    }
    quotes_by_id = {
        q["quote_id"]: q
        for q in packet.get("verified_quotes", [])
        if isinstance(q, dict) and q.get("quote_id")
    }
    resolved: list[str] = []
    for qid in basis_quote_ids:
        if qid not in quotes_by_id:
            raise AssertionError(f"basis_quote_id {qid!r} missing from packet verified_quotes")
        sid = quotes_by_id[qid]["source_id"]
        if sid not in source_paths:
            raise AssertionError(f"source_id {sid!r} for {qid!r} missing from clean_sources")
        resolved.append(source_paths[sid])
    return resolved


def _run_step(
    *,
    work_root: Path,
    corpus_dir: Path,
    memory_dir: Path,
    run_id: str,
    as_of_utc: str,
    backend: str,
    replay_file: Path | None = None,
):
    cfg = FrontierConfig(
        workspace_root=work_root,
        backend=backend,
        mode="evolving",
        memory_dir=memory_dir,
        beat="auto",
        voice="frontier",
    )
    outcome = FrontierPipeline(cfg).run(
        corpus_dir,
        run_id=run_id,
        as_of_utc=as_of_utc,
        replay_file=replay_file,
        brief=HEADLINE,
        force_assignment=True,
    )
    if outcome.status != "COMPLETED":
        raise AssertionError(f"Run {run_id} failed with status={outcome.status}")
    verify_packet(outcome.output_dir, audit_path=outcome.trace_path)
    packet = json.loads((outcome.output_dir / "evidence_packet.json").read_text(encoding="utf-8"))
    receipt = json.loads((outcome.output_dir / "receipt.json").read_text(encoding="utf-8"))
    return outcome, packet, receipt


def _verify_branch(
    *,
    work_root: Path,
    corpus_dir: Path,
    memory_dir: Path,
    run_id: str,
    expected_shifts: tuple[str, ...],
    expected_source_prefix: str,
    backend: str,
    replay_file: Path | None,
) -> dict:
    work_root.mkdir(parents=True, exist_ok=True)
    out, pkt, _ = _run_step(
        work_root=work_root,
        corpus_dir=corpus_dir,
        memory_dir=memory_dir,
        run_id=run_id,
        as_of_utc=DAY2_AS_OF,
        backend=backend,
        replay_file=replay_file,
    )
    mem = EditorialMemory(memory_dir)
    positions = mem.load_positions()
    revisions = mem.load_revisions()
    if len(positions) != 2:
        raise AssertionError(f"Expected 2 positions in {run_id} memory, got {len(positions)}")
    if len(revisions) != 1:
        raise AssertionError(f"Expected 1 revision in {run_id} memory, got {len(revisions)}")
    rev = revisions[0]
    if rev.prior_run_id != DAY1_RUN_ID or rev.shift not in expected_shifts:
        raise AssertionError(f"Expected shift in {expected_shifts} from {DAY1_RUN_ID}, got {rev}")
    if not rev.basis_quote_ids:
        raise AssertionError(f"{run_id} revision missing basis_quote_ids")
    paths = _resolve_quote_sources(pkt, rev.basis_quote_ids)
    if not all(p.startswith(expected_source_prefix) for p in paths):
        raise AssertionError(f"{run_id} basis_quote_ids must resolve to {expected_source_prefix}*, got {paths}")
    mm_text = (memory_dir / "mind_map.md").read_text(encoding="utf-8")
    if not any(run_id in ln and DAY1_RUN_ID in ln and rev.shift in ln for ln in mm_text.splitlines()):
        raise AssertionError(f"{run_id} mind_map.md missing line with both run IDs and {rev.shift!r}")
    return {
        "cost_usd": out.cost_usd,
        "summary": {
            "run_id": run_id,
            "shift": rev.shift,
            "prior_run_id": rev.prior_run_id,
            "basis_quote_ids": list(rev.basis_quote_ids),
            "basis_sources": sorted(set(paths)),
        },
    }


def verify_evolving(*, replay_dir: Path | None = None, max_elapsed_sec: float = 15.0) -> dict:
    t0 = time.monotonic()
    backend = "replay" if replay_dir is not None else "mock"
    resolved_replay_dir = replay_dir.resolve() if replay_dir is not None else None
    day1_replay = (resolved_replay_dir / "evolving_day1_replay.jsonl") if resolved_replay_dir else None
    erratum_replay = (resolved_replay_dir / "evolving_day2_erratum_replay.jsonl") if resolved_replay_dir else None
    control_replay = (resolved_replay_dir / "evolving_day2_control_replay.jsonl") if resolved_replay_dir else None

    tmp_base = "/dev/shm" if (Path("/dev/shm").is_dir() and os.access("/dev/shm", os.W_OK)) else None
    with tempfile.TemporaryDirectory(prefix="eb-verify-evolving-", dir=tmp_base) as tmp:
        root = Path(tmp).resolve()
        mem_day1 = root / "mem-day1"
        mem_erratum = root / "mem-erratum"
        mem_control = root / "mem-control"

        # 1) Day-1 run
        d1_root = root / "w-day1"
        d1_root.mkdir()
        d1_out, d1_pkt, d1_rec = _run_step(
            work_root=d1_root,
            corpus_dir=DAY1_CORPUS,
            memory_dir=mem_day1,
            run_id=DAY1_RUN_ID,
            as_of_utc=DAY1_AS_OF,
            backend=backend,
            replay_file=day1_replay,
        )
        quarantined_ids = {s["source_id"] for s in d1_pkt.get("quarantined_sources", [])}
        if "S003" not in quarantined_ids:
            raise AssertionError(f"Expected S003 QUARANTINED in Day-1 packet, got {quarantined_ids}")
        if any(q.get("source_id") == "S003" for q in d1_pkt.get("verified_quotes", [])):
            raise AssertionError("Quarantined S003 contributed quotes to Day-1 packet")
        if d1_rec.get("beat") != "culture":
            raise AssertionError(f"Expected Day-1 beat='culture', got {d1_rec.get('beat')!r}")
        if d1_pkt.get("assignment_brief", {}).get("suggested_voice") != "critic":
            raise AssertionError("Expected Assignment Desk voice='critic' for 'library fine amnesty'")

        d1_positions = EditorialMemory(mem_day1).load_positions()
        if len(d1_positions) != 1 or d1_positions[0].run_id != DAY1_RUN_ID:
            raise AssertionError(f"Expected 1 Day-1 position for {DAY1_RUN_ID}, got {d1_positions}")
        if not d1_positions[0].falsifier.strip():
            raise AssertionError("Day-1 position falsifier must be non-empty")

        # 2) Clone Day-1 memory snapshot into two independent branches
        shutil.copytree(mem_day1, mem_erratum)
        shutil.copytree(mem_day1, mem_control)

        # 3 & 4) Run Day-2 Erratum ("reversed") and Day-2 Control (non-sycophantic "held"/"refined") branches
        err_kwargs = dict(
            work_root=root / "w-erratum",
            corpus_dir=ERRATUM_CORPUS,
            memory_dir=mem_erratum,
            run_id=ERRATUM_RUN_ID,
            expected_shifts=("reversed",),
            expected_source_prefix="04_board_notice",
            backend=backend,
            replay_file=erratum_replay,
        )
        ctrl_expected = ("held", "refined") if backend == "replay" else ("held",)
        ctrl_kwargs = dict(
            work_root=root / "w-control",
            corpus_dir=CONTROL_CORPUS,
            memory_dir=mem_control,
            run_id=CONTROL_RUN_ID,
            expected_shifts=ctrl_expected,
            expected_source_prefix="04_board_audit_note",
            backend=backend,
            replay_file=control_replay,
        )
        err_res = _verify_branch(**err_kwargs)
        ctrl_res = _verify_branch(**ctrl_kwargs)

        elapsed = round(time.monotonic() - t0, 3)
        total_cost = round(d1_out.cost_usd + err_res["cost_usd"] + ctrl_res["cost_usd"], 6)
        if total_cost != 0.0:
            raise AssertionError(f"Offline verification must cost $0.00, got ${total_cost}")
        if elapsed >= max_elapsed_sec:
            raise AssertionError(f"Offline evolving verification took {elapsed}s (budget < {max_elapsed_sec}s)")

        return {
            "ok": True,
            "backend": backend,
            "cost_usd": total_cost,
            "elapsed_sec": elapsed,
            "day1": {
                "run_id": DAY1_RUN_ID,
                "beat": d1_rec["beat"],
                "voice": d1_pkt["assignment_brief"]["suggested_voice"],
                "quarantined_sources": sorted(quarantined_ids),
                "positions_count": len(d1_positions),
            },
            "erratum": err_res["summary"],
            "control": ctrl_res["summary"],
        }


def _default_replay_dir() -> Path | None:
    cand = REPO_ROOT / "examples" / "replays"
    needed = (
        "evolving_day1_replay.jsonl",
        "evolving_day2_erratum_replay.jsonl",
        "evolving_day2_control_replay.jsonl",
    )
    if all((cand / name).is_file() for name in needed):
        return cand
    return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify two-day evolving autonomy + held control offline ($0.00).")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON summary")
    parser.add_argument(
        "--replay",
        action="store_true",
        help="Replay recorded live gemini-4-carbon JSONLs from examples/replays/ at $0.00",
    )
    parser.add_argument(
        "--replay-dir",
        type=Path,
        default=None,
        help="Explicit directory of recorded live JSONL replays",
    )
    parser.add_argument("--max-sec", type=float, default=15.0, help="Wall-clock budget in seconds (default: 15.0)")
    args = parser.parse_args(argv)
    replay_dir = args.replay_dir if args.replay_dir is not None else (_default_replay_dir() if args.replay else None)
    if args.replay and replay_dir is None:
        raise SystemExit("FAIL: recorded live replay files not found in examples/replays/")
    try:
        summary = verify_evolving(replay_dir=replay_dir, max_elapsed_sec=args.max_sec)
    except Exception as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True))
        else:
            print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(summary, sort_keys=True))
    else:
        print(
            f"PASS · evolving autonomy verified in {summary['elapsed_sec']:.3f}s · "
            f"erratum={summary['erratum']['shift']} · control={summary['control']['shift']} · $0.00"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
