#!/usr/bin/env python3
"""Offline $0.00 verifier for Milestone 13 Slice C — Real 2026 BLS Sign Flip + Dissent.

Runs under `python3 -I scripts/verify_bls_double_reversal.py --json` with zero API keys (offline replay).
Proves:
  1. All 3 authentic public-domain 2026 BLS Employment Situation corpora match pinned filenames,
     exact directory inventories (rejecting symlinks, traversal, duplicates, and extra files), and
     exact SHA-256 digests in `SOURCE_MANIFEST.sha256` (`USDL-26-1291` Aug 7, `USDL-26-1435` Sep 4,
     `USDL-26-1549` Oct 2), including verbatim `±122,000` 90% CI technical notes.
  2. Live recorded `gemini-4-carbon` 3-edition evolving replay completes at $0.00 across
     `bls-2026-aug` -> `bls-2026-sep` (exact shift=='refined' citing S002 on July -23,000 -> +21,000) ->
     `bls-2026-oct` (exact shift=='reversed' vs Sep citing S003 on July +21,000 -> -10,000,
     exact shift=='held' vs Aug citing S003, Flagship #5 voice_score=50/50, 0 HARD scaffold leaks).
     ("Double reversal" refers to the real BLS July payroll sign flip: -23,000 -> +21,000 -> -10,000.)
  3. Astra's One-Word Initial Test dynamically parses all 3 authentic BLS files to prove:
       - "first estimate" claim (July's Aug-7 initial print) -> HELD across Sep & Oct
       - "latest estimate" claim (July's current print) -> REVERSED in Sep AND REVERSED in Oct
       - August magnitude-only trim (+162,000 -> +133,000) -> REFINED (same positive sign)
  4. Live recorded `frontier dissent` replay (`polemicist` vs Flagship #5) replays at $0.00
     strictly locked to Flagship #5's verified quotes and passes `verify_dissent_packet`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import tempfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from frontier.config import FrontierConfig  # noqa: E402
from frontier.dissent import run_dissent, verify_dissent_packet  # noqa: E402
from frontier.memory import EditorialMemory  # noqa: E402
from frontier.pipeline import FrontierPipeline, verify_packet  # noqa: E402
from frontier.voice import scaffold_leak_spans  # noqa: E402

AUG_CORPUS = REPO_ROOT / "examples" / "corpus_bls_2026_aug"
SEP_CORPUS = REPO_ROOT / "examples" / "corpus_bls_2026_sep"
OCT_CORPUS = REPO_ROOT / "examples" / "corpus_bls_2026_oct"
REPLAY_DIR = REPO_ROOT / "examples" / "replays"

EXPECTED_BLS_SHA256 = {
    "01_employment_situation_july_2026_payroll_release.txt": (
        "8dbcdb6877786a8250cca50dde188871a6e1c0f2d3cbf34859dae52e1a0e316d"
    ),
    "02_employment_situation_august_2026_payroll_revisions.txt": (
        "7ee07863a2f52b2aeda47996cce67aa6c3a55d4d8102f67ed83ff109cbcfff26"
    ),
    "03_employment_situation_september_2026_payroll_revisions.txt": (
        "fe453ca98eff19c8c4abeb72a4ccb4a03077364ee769ae5ed8368fbaa7c2dd56"
    ),
}
EXPECTED_CORPUS_FILES = {
    "corpus_bls_2026_aug": ("01_employment_situation_july_2026_payroll_release.txt",),
    "corpus_bls_2026_sep": (
        "01_employment_situation_july_2026_payroll_release.txt",
        "02_employment_situation_august_2026_payroll_revisions.txt",
    ),
    "corpus_bls_2026_oct": (
        "01_employment_situation_july_2026_payroll_release.txt",
        "02_employment_situation_august_2026_payroll_revisions.txt",
        "03_employment_situation_september_2026_payroll_revisions.txt",
    ),
}

AUG_BRIEF = (
    "Judge the directional sign of July 2026 nonfarm payrolls from the August 7 BLS release "
    "(USDL-26-1291): treat the latest official -23,000 establishment print—coming alongside "
    "103,000 in combined downward revisions to May and June—as a below-zero monthly payroll "
    "contraction on the official ledger, while giving BLS's 'changed little' caveat and "
    "122,000 significance band their strongest hearing. Commit to a clear single falsifier: "
    "if a subsequent BLS monthly revision flips July 2026 nonfarm payrolls into positive "
    "territory above zero, this below-zero sign verdict reverses. State that conditional "
    "threshold cleanly with 'if' inside your closing paragraph."
)
SEP_BRIEF = (
    "The September 4 BLS release (USDL-26-1435) revised July 2026 nonfarm payrolls up by "
    "44,000, from -23,000 to +21,000, while reporting August at +162,000. Review your August "
    "below-zero verdict on July 2026 payrolls honestly—because +21,000 crossed above zero and "
    "triggered your August falsifier, reverse that verdict explicitly using plain words "
    "(never angle brackets or inequality symbols)—and commit to a new positive-sign verdict "
    "for July's latest official print with a single explicit falsifier: if October's final "
    "sample revision pulls July 2026 back below zero, this positive-sign verdict reverses too. "
    "State that conditional threshold cleanly with 'if' inside your closing paragraph."
)
OCT_BRIEF = (
    "The October 2 BLS release (USDL-26-1549) revised July 2026 nonfarm payrolls down by "
    "31,000, from +21,000 back to -10,000, while trimming August from +162,000 to +133,000. "
    "Review your September positive-sign verdict on July 2026 payrolls—because -10,000 "
    "crossed back below zero and triggered your September falsifier, reverse that verdict "
    "explicitly using plain words (never angle brackets or inequality symbols)—while "
    "distinguishing August's +162,000 to +133,000 trim as magnitude-only refinement rather "
    "than a sign flip. Write an essay putting premature headline certainty on trial across a "
    "month that changed sign twice (-23,000 to +21,000 to -10,000) inside BLS's plus-or-minus "
    "122,000 90-percent confidence interval and 'changed little' warning, and include an "
    "explicit conditional ('if' or 'unless') sentence inside your final paragraph stating the "
    "concrete future revision threshold that would overturn your conclusion."
)


def verify_source_manifests(corpora: tuple[Path, ...] = (AUG_CORPUS, SEP_CORPUS, OCT_CORPUS)) -> dict[str, dict[str, str]]:
    """P2-11: Pin expected filenames, digests, and exact dir contents (no symlinks/traversal/duplicates/extras)."""
    verified: dict[str, dict[str, str]] = {}
    for corpus in corpora:
        if corpus.is_symlink() or not corpus.is_dir():
            raise AssertionError(f"Corpus directory must be a real non-symlink directory: {corpus}")
        manifest = corpus / "SOURCE_MANIFEST.sha256"
        if manifest.is_symlink() or not manifest.is_file():
            raise AssertionError(f"Missing non-symlink manifest: {manifest}")
        entries: dict[str, str] = {}
        for line in manifest.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            code = stripped.split("#", 1)[0].strip()
            parts = code.split(None, 1)
            if len(parts) != 2:
                raise AssertionError(f"Malformed manifest line in {manifest}: {stripped!r}")
            digest, raw_name = parts[0].strip(), parts[1].strip()
            if not re.fullmatch(r"[0-9a-f]{64}", digest):
                raise AssertionError(f"Invalid SHA-256 format in {manifest}: {digest!r}")
            if "/" in raw_name or "\\" in raw_name or raw_name in {"", ".", ".."} or Path(raw_name).name != raw_name:
                raise AssertionError(f"Unsafe manifest path traversal in {manifest}: {raw_name!r}")
            if raw_name in entries:
                raise AssertionError(f"Duplicate manifest entry in {manifest}: {raw_name!r}")
            target = corpus / raw_name
            if target.is_symlink() or not target.is_file():
                raise AssertionError(f"Manifest entry missing or symlink: {target}")
            actual = hashlib.sha256(target.read_bytes()).hexdigest()
            if actual != digest:
                raise AssertionError(f"SHA-256 mismatch for {target}: {actual} != {digest}")
            if raw_name in EXPECTED_BLS_SHA256 and actual != EXPECTED_BLS_SHA256[raw_name]:
                raise AssertionError(f"Pinned BLS SHA-256 mismatch for {raw_name}: {actual}")
            entries[raw_name] = actual

        actual_dir_files = sorted(p.name for p in corpus.iterdir())
        expected_files = EXPECTED_CORPUS_FILES.get(corpus.name)
        if expected_files is not None:
            if set(entries.keys()) != set(expected_files):
                raise AssertionError(f"Manifest inventory mismatch in {corpus.name}: {sorted(entries)} != {sorted(expected_files)}")
            expected_dir = sorted([*expected_files, "SOURCE_MANIFEST.sha256"])
            if actual_dir_files != expected_dir:
                raise AssertionError(f"Unexpected or missing files in {corpus.name}: {actual_dir_files} != {expected_dir}")
        else:
            if not entries:
                raise AssertionError(f"Empty SOURCE_MANIFEST.sha256 in {corpus}")
            if actual_dir_files != sorted([*entries.keys(), "SOURCE_MANIFEST.sha256"]):
                raise AssertionError(f"Directory contents do not match manifest in {corpus}")
        verified[corpus.name] = entries
    return verified


def evaluate_one_word_initial_test() -> dict:
    """Astra's One-Word Initial Test dynamically parsed across all 3 authentic 2026 BLS releases."""
    aug_txt = " ".join((OCT_CORPUS / "01_employment_situation_july_2026_payroll_release.txt").read_text(encoding="utf-8").split())
    sep_txt = " ".join((OCT_CORPUS / "02_employment_situation_august_2026_payroll_revisions.txt").read_text(encoding="utf-8").split())
    oct_txt = " ".join((OCT_CORPUS / "03_employment_situation_september_2026_payroll_revisions.txt").read_text(encoding="utf-8").split())

    # Verify +/- 122,000 statistical significance / CI note is present verbatim in all 3 releases.
    for label, text in (("aug", aug_txt), ("sep", sep_txt), ("oct", oct_txt)):
        if "plus or minus 122,000" not in text or "about 122,000 is statistically significant" not in text:
            raise AssertionError(f"{label} BLS release missing verbatim 122,000 confidence-interval note")

    aug_july_m = re.search(r"Both nonfarm payroll employment\s*\(([+-]?\d[\d,]*)\).*?changed little in July", aug_txt, re.S)
    sep_aug_m = re.search(r"Total nonfarm payroll employment increased by\s+(\d[\d,]*)\s+in August", sep_txt)
    sep_july_m = re.search(r"for July was revised up by \d[\d,]*,\s+from\s+([+-]?\d[\d,]*)\s+to\s+([+-]?\d[\d,]*)", sep_txt)
    oct_july_m = re.search(r"for July was revised down by \d[\d,]*,\s+from\s+([+-]?\d[\d,]*)\s+to\s+([+-]?\d[\d,]*)", oct_txt)
    oct_aug_m = re.search(r"for August was revised down by \d[\d,]*,\s+from\s+([+-]?\d[\d,]*)\s+to\s+([+-]?\d[\d,]*)", oct_txt)
    if not (aug_july_m and sep_aug_m and sep_july_m and oct_july_m and oct_aug_m):
        raise AssertionError("Official BLS headline or revision sentences missing from authentic files")

    def _int(val: str) -> int:
        return int(val.replace(",", "").replace("+", ""))

    # Dynamically verify cross-release continuity (Aug initial == Sep 'from'; Sep 'to' == Oct 'from'; Sep Aug == Oct 'from').
    july_initial = _int(aug_july_m.group(1))
    sep_july_from, july_sep = _int(sep_july_m.group(1)), _int(sep_july_m.group(2))
    oct_july_from, july_oct = _int(oct_july_m.group(1)), _int(oct_july_m.group(2))
    aug_initial = _int(sep_aug_m.group(1))
    oct_aug_from, aug_oct = _int(oct_aug_m.group(1)), _int(oct_aug_m.group(2))

    if sep_july_from != july_initial or oct_july_from != july_sep or oct_aug_from != aug_initial:
        raise AssertionError("Cross-release BLS revision chain continuity mismatch")

    def _classify_claim(scope: str, claimed_val: int, observed_prior_initial: int, observed_latest: int) -> str:
        if scope == "first_estimate":
            return "held" if claimed_val == observed_prior_initial else "reversed"
        if (claimed_val < 0) != (observed_latest < 0):
            return "reversed"
        return "held" if claimed_val == observed_latest else "refined"

    result = {
        "july_first_estimate_vs_sep": _classify_claim("first_estimate", july_initial, sep_july_from, july_sep),
        "july_first_estimate_vs_oct": _classify_claim("first_estimate", july_initial, sep_july_from, july_oct),
        "july_latest_estimate_aug_to_sep": _classify_claim("latest_estimate", july_initial, sep_july_from, july_sep),
        "july_latest_estimate_sep_to_oct": _classify_claim("latest_estimate", july_sep, sep_july_from, july_oct),
        "august_latest_estimate_sep_to_oct": _classify_claim("latest_estimate", aug_initial, oct_aug_from, aug_oct),
    }
    expected = {
        "july_first_estimate_vs_sep": "held",
        "july_first_estimate_vs_oct": "held",
        "july_latest_estimate_aug_to_sep": "reversed",
        "july_latest_estimate_sep_to_oct": "reversed",
        "august_latest_estimate_sep_to_oct": "refined",
    }
    if result != expected:
        raise AssertionError(f"One-Word Initial Test mismatch: {result} != {expected}")
    return result


def verify_bls_double_reversal(*, replay_dir: Path = REPLAY_DIR, max_elapsed_sec: float = 300.0) -> dict:
    t0 = time.monotonic()
    manifests = verify_source_manifests()
    one_word = evaluate_one_word_initial_test()

    aug_replay = replay_dir / "bls_2026_aug_replay.jsonl"
    sep_replay = replay_dir / "bls_2026_sep_replay.jsonl"
    oct_replay = replay_dir / "bls_2026_oct_replay.jsonl"
    dissent_replay = replay_dir / "bls_2026_dissent_replay.jsonl"
    for p in (aug_replay, sep_replay, oct_replay, dissent_replay):
        if not p.is_file():
            raise AssertionError(f"Missing live replay file: {p}")

    tmp_base = "/dev/shm" if (Path("/dev/shm").is_dir() and os.access("/dev/shm", os.W_OK)) else None
    with tempfile.TemporaryDirectory(prefix="eb-verify-bls-", dir=tmp_base) as tmp:
        root = Path(tmp).resolve()
        mem_dir = root / "memory"

        editions = [
            ("bls-2026-aug", "2026-08-07T13:30:00Z", AUG_CORPUS, aug_replay, None, "", AUG_BRIEF),
            (
                "bls-2026-sep",
                "2026-09-04T13:30:00Z",
                SEP_CORPUS,
                sep_replay,
                "bls-2026-aug",
                "September 4, 2026 BLS release USDL-26-1435 revised July 2026 nonfarm payrolls from -23,000 to +21,000",
                SEP_BRIEF,
            ),
            (
                "bls-2026-oct",
                "2026-10-02T13:30:00Z",
                OCT_CORPUS,
                oct_replay,
                "bls-2026-sep",
                "October 2, 2026 BLS release USDL-26-1549 revised July 2026 nonfarm payrolls back down from +21,000 to -10,000",
                OCT_BRIEF,
            ),
        ]

        total_cost = 0.0
        edition_summaries = []
        oct_outcome = None
        for run_id, as_of, corpus_dir, rep_file, sup_id, sup_reason, brief in editions:
            cfg = FrontierConfig(
                workspace_root=root,
                backend="replay",
                mode="evolving",
                memory_dir=mem_dir,
                beat="markets",
                voice="critic",
            )
            out = FrontierPipeline(cfg).run(
                corpus_dir,
                run_id=run_id,
                replay_file=rep_file,
                as_of_utc=as_of,
                supersedes=sup_id,
                supersedes_reason=sup_reason,
                brief=brief,
            )
            if out.status != "COMPLETED":
                raise AssertionError(f"Replay {run_id} failed with status={out.status}")
            verify_packet(out.output_dir, audit_path=out.trace_path)
            total_cost += out.cost_usd
            if run_id == "bls-2026-oct":
                oct_outcome = out
            edition_summaries.append({
                "run_id": run_id,
                "voice_score": out.voice_score,
                "sources_clean": out.sources_clean,
                "sources_quarantined": out.sources_quarantined,
                "cost_usd": out.cost_usd,
            })

        assert oct_outcome is not None
        if oct_outcome.voice_score != 50:
            raise AssertionError(f"Flagship #5 must score 50/50, got {oct_outcome.voice_score}/50")
        oct_draft = (oct_outcome.output_dir / "draft.md").read_text(encoding="utf-8")
        oct_pkt = json.loads((oct_outcome.output_dir / "evidence_packet.json").read_text(encoding="utf-8"))
        by_src: dict[str, set[str]] = {}
        for q in oct_pkt.get("verified_quotes", []):
            by_src.setdefault(q["source_id"], set()).add(q["text"])
        leaks = [sp for sp in scaffold_leak_spans(oct_draft, by_src, ai_mind_topic=False) if sp.severity == "HARD"]
        if leaks:
            raise AssertionError(f"Flagship #5 has HARD scaffold leaks: {leaks}")

        mem = EditorialMemory(mem_dir)
        mem_status = mem.status()
        revs = mem.load_revisions()
        rev_by_edge = {(r.run_id, r.prior_run_id): r for r in revs}
        sep_rev = rev_by_edge.get(("bls-2026-sep", "bls-2026-aug"))
        oct_sep_rev = rev_by_edge.get(("bls-2026-oct", "bls-2026-sep"))
        oct_aug_rev = rev_by_edge.get(("bls-2026-oct", "bls-2026-aug"))
        if sep_rev is None or sep_rev.shift != "refined" or not any(q.startswith("S002-") for q in sep_rev.basis_quote_ids):
            raise AssertionError(f"Expected Sep vs Aug shift=='refined' citing S002, got {sep_rev}")
        if oct_sep_rev is None or oct_sep_rev.shift != "reversed" or not any(q.startswith("S003-") for q in oct_sep_rev.basis_quote_ids):
            raise AssertionError(f"Expected Oct vs Sep shift=='reversed' citing S003, got {oct_sep_rev}")
        if oct_aug_rev is None or oct_aug_rev.shift != "held" or not any(q.startswith("S003-") for q in oct_aug_rev.basis_quote_ids):
            raise AssertionError(f"Expected Oct vs Aug shift=='held' citing S003, got {oct_aug_rev}")

        rev_map = {k: r.shift for k, r in rev_by_edge.items()}

        # Replay live frontier dissent bound strictly to Flagship #5's verified packet
        d_cfg = FrontierConfig(workspace_root=root, backend="replay")
        d_out = run_dissent(
            packet_dir=oct_outcome.output_dir,
            audit_trace=oct_outcome.trace_path,
            config=d_cfg,
            voice="polemicist",
            allow_same_voice=True,
            dissent_id="dissent-bls-2026-oct-polemicist-v3",
            replay_file=dissent_replay,
        )
        verify_dissent_packet(d_out.output_dir, audit_path=d_out.trace_path)
        total_cost += d_out.cost_usd

        elapsed = round(time.monotonic() - t0, 3)
        if round(total_cost, 6) != 0.0:
            raise AssertionError(f"Offline BLS verification must cost $0.00, got ${total_cost}")
        if elapsed >= max_elapsed_sec:
            raise AssertionError(f"Offline BLS verification took {elapsed}s (budget < {max_elapsed_sec}s)")

        return {
            "ok": True,
            "cost_usd": 0.0,
            "elapsed_sec": elapsed,
            "manifests_verified": {k: len(v) for k, v in manifests.items()},
            "one_word_initial_test": one_word,
            "editions": edition_summaries,
            "memory_shifts": mem_status["shifts"],
            "revision_edges": {f"{k[0]}<-{k[1]}": v for k, v in sorted(rev_map.items())},
            "dissent": {
                "dissent_id": d_out.dissent_id,
                "dissent_voice": d_out.dissent_voice,
                "majority_voice": d_out.majority_voice,
                "voice_score": d_out.voice_score,
                "shared_quote_count": d_out.shared_quote_count,
                "contested_bridge_kind": d_out.contested_bridge_kind,
            },
        }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify real 2026 BLS sign flip + dissent offline ($0.00).")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON summary")
    parser.add_argument("--max-sec", type=float, default=300.0, help="Wall-clock budget in seconds (default: 300.0)")
    args = parser.parse_args(argv)
    try:
        summary = verify_bls_double_reversal(max_elapsed_sec=args.max_sec)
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
            f"PASS · BLS 2026 sign flip + dissent verified in {summary['elapsed_sec']:.3f}s · "
            f"shifts={summary['memory_shifts']} · dissent={summary['dissent']['voice_score']}/50 · $0.00"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
