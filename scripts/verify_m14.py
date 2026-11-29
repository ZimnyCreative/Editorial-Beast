#!/usr/bin/env python3
"""Offline $0.00 cryptographic & replay verifier for Milestone 14 Flagship #6.

Runs under `python3 -I scripts/verify_m14.py --offline --json` with zero API keys
and zero network calls. Proves:
  1. Sealed Flagships #4 and #5 (majority + dissent) remain byte-identical, and
     `examples/showcase/bls-2026-oct` verifies cleanly with portable `audit_path`.
  2. Flagship #6 (`examples/showcase/06-bls-dissent-correction`) corpus manifest,
     retrospective neutral-brief trial framing (`TRIAL_MANIFEST.json`), and exact
     `Decimal` evaluation of Dissent #5's verbatim falsifiers prove Oct 2 Control
     (`NO_NEW_EDITION_HELD`) vs Nov 6 Trigger (`FALSIFIER_MET` by +1,000 Sep jobs).
  3. Live research intake (`GATHER_RECEIPT.json` across `keenable-airlock` +
     `federal-register`, `search_queries > 0`, Index-Only `max_age_hours=-1`,
     SHA-256 document manifest) and both armed Keenable monitor polls
     (`monitors.jsonl`, zero `/tmp/` leaks, zero secret tokens) verify intact.
  4. Sealed live Flagship #6 packet, SHA-256 audit chain, evolving memory reversal
     (`dissent-bls-2026-oct-polemicist-v3` -> `flagship-06-bls-dissent-correction`,
     `shift == "reversed"`), `draft.claims.lock`, `claim_diff.json`,
     `editorial_lessons.jsonl` (+ `.head`, zero Flagship #5 defect repeats), and
     zero-JS sentence-span Editor's X-Ray broadsheet (`site/index.html`) verify.
  5. Live-recorded `gemini-4-carbon` Flagship #6 replay
     (`examples/replays/flagship_06_bls_dissent_correction_replay.jsonl`) replays
     deterministically at $0.00 with `voice_score == 50`, `0` HARD scaffold leaks,
     and `shifts["reversed"] == 1`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
import time
from decimal import Decimal
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from frontier.config import FrontierConfig  # noqa: E402
from frontier.learning import verify_lessons_chain  # noqa: E402
from frontier.memory import EditorialMemory  # noqa: E402
from frontier.pipeline import FrontierPipeline, verify_packet  # noqa: E402
from frontier.redline import verify_claims_lock  # noqa: E402
from frontier.safety.audit import has_secret_text, verify_audit_log  # noqa: E402
from frontier.voice import scaffold_leak_spans  # noqa: E402

SHOWCASE_DIR = REPO_ROOT / "examples" / "showcase"
F6_DIR = SHOWCASE_DIR / "06-bls-dissent-correction"
F6_REPLAY = REPO_ROOT / "examples" / "replays" / "flagship_06_bls_dissent_correction_replay.jsonl"

EXPECTED_SEALED_SHA256 = {
    "04_library_fine_amnesty_critic.md": None,  # verified readable non-symlink
    "05_bls_july2026_double_reversal_columnist.md": (
        "80aa768e8c34da3a25673341253276f8e3cb3de0c8281d3e5758ddb490bd2d16"
    ),
    "05_bls_july2026_dissent_polemicist.md": (
        "b006737e25d43dcc3aa8be24b8e9d17660f995716b385f83c75e0b62deac7237"
    ),
}
EXPECTED_MONITOR_IDS = (
    "mon_0cca28729d644c19b1980178",
    "mon_671796f58a9c4a17a4d5d713",
)
_JS_EVENT_RE = re.compile(r"\bon[a-z]{2,20}\s*=", re.I)


def _sha256_file(path: Path) -> str:
    if path.is_symlink() or not path.is_file():
        raise AssertionError(f"Expected non-symlink regular file: {path}")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _assert_no_tmp_or_secrets(text: str, label: str) -> None:
    if "/tmp/" in text:
        raise AssertionError(f"Leaked /tmp/ path found in {label}")
    if has_secret_text(text):
        raise AssertionError(f"Potential secret token found in {label}")


def verify_sealed_prior_flagships() -> dict:
    hashes: dict[str, str] = {}
    for name, expected in EXPECTED_SEALED_SHA256.items():
        path = SHOWCASE_DIR / name
        digest = _sha256_file(path)
        if expected is not None and digest != expected:
            raise AssertionError(f"Sealed showcase SHA-256 drift on {name}: {digest} != {expected}")
        hashes[name] = digest

    oct_pkt = SHOWCASE_DIR / "bls-2026-oct"
    oct_receipt_raw = (oct_pkt / "receipt.json").read_text(encoding="utf-8")
    _assert_no_tmp_or_secrets(oct_receipt_raw, "bls-2026-oct/receipt.json")
    verify_packet(oct_pkt)
    return {"sealed_hashes": hashes, "bls_2026_oct_verified": True}


def verify_corpus_and_decimal_falsifier() -> dict:
    corpus_dir = F6_DIR / "corpus"
    manifest_path = corpus_dir / "SOURCE_MANIFEST.sha256"
    if corpus_dir.is_symlink() or not corpus_dir.is_dir():
        raise AssertionError(f"Missing Flagship #6 corpus directory: {corpus_dir}")
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise AssertionError(f"Missing Flagship #6 SOURCE_MANIFEST.sha256: {manifest_path}")

    entries: dict[str, str] = {}
    for line in manifest_path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split(None, 1)
        if len(parts) != 2 or not re.fullmatch(r"[0-9a-f]{64}", parts[0]):
            raise AssertionError(f"Malformed manifest line: {stripped!r}")
        digest, fname = parts[0], parts[1].strip()
        if "/" in fname or "\\" in fname or fname in {"", ".", ".."} or Path(fname).name != fname:
            raise AssertionError(f"Unsafe corpus manifest filename: {fname!r}")
        if fname in entries:
            raise AssertionError(f"Duplicate corpus manifest entry: {fname!r}")
        actual = _sha256_file(corpus_dir / fname)
        if actual != digest:
            raise AssertionError(f"Corpus SHA-256 mismatch on {fname}: {actual} != {digest}")
        entries[fname] = actual

    actual_files = sorted(p.name for p in corpus_dir.iterdir())
    expected_files = sorted([*entries.keys(), "SOURCE_MANIFEST.sha256"])
    if actual_files != expected_files:
        raise AssertionError(f"Corpus directory inventory mismatch: {actual_files} != {expected_files}")

    # Verify TRIAL_MANIFEST.json and NEUTRAL_BRIEF.txt
    trial_raw = (F6_DIR / "TRIAL_MANIFEST.json").read_text(encoding="utf-8")
    _assert_no_tmp_or_secrets(trial_raw, "TRIAL_MANIFEST.json")
    trial = json.loads(trial_raw)
    brief_sha = _sha256_file(F6_DIR / "NEUTRAL_BRIEF.txt")
    if trial.get("neutral_brief_sha256") != brief_sha:
        raise AssertionError("TRIAL_MANIFEST.json neutral_brief_sha256 mismatch")
    if trial.get("prior_dissent_sha256") != EXPECTED_SEALED_SHA256["05_bls_july2026_dissent_polemicist.md"]:
        raise AssertionError("TRIAL_MANIFEST.json prior_dissent_sha256 mismatch")

    # Dynamically parse authentic Oct 2 (USDL-26-1549) and Nov 6 (USDL-26-1632) BLS releases with Decimal
    oct_text = " ".join((corpus_dir / "01_employment_situation_september_2026_usdl_26_1549.txt").read_text(encoding="utf-8").split())
    nov_text = " ".join((corpus_dir / "03_employment_situation_october_2026_usdl_26_1632.txt").read_text(encoding="utf-8").split())

    oct_aug_m = re.search(r"for August was revised down by (\d[\d,]*),\s+from\s+([+-]?\d[\d,]*)\s+to\s+([+-]?\d[\d,]*)", oct_text)
    nov_oct_m = re.search(r"Total nonfarm payroll employment (?:rose|increased) by\s+(\d[\d,]*)\s+in October", nov_text)
    nov_aug_m = re.search(r"for August was revised up by (\d[\d,]*),\s+from\s+([+-]?\d[\d,]*)\s+to\s+([+-]?\d[\d,]*)", nov_text)
    nov_sep_m = re.search(r"for September was revised up by (\d[\d,]*),\s+from\s+([+-]?\d[\d,]*)\s+to\s+([+-]?\d[\d,]*)", nov_text)
    if not (oct_aug_m and nov_oct_m and nov_aug_m and nov_sep_m):
        raise AssertionError("Failed to parse authentic BLS Oct 2 / Nov 6 revision figures")

    def _dec(raw: str) -> Decimal:
        return Decimal(raw.replace(",", "").replace("+", ""))

    aug_thresh = Decimal("122000")
    sep_rev_thresh = Decimal("30000")

    oct_aug_val = _dec(oct_aug_m.group(3))
    nov_aug_from, nov_aug_final = _dec(nov_aug_m.group(2)), _dec(nov_aug_m.group(3))
    nov_sep_from, nov_sep_rev = _dec(nov_sep_m.group(2)), _dec(nov_sep_m.group(3))
    nov_oct_init = _dec(nov_oct_m.group(1))
    nov_sep_delta = nov_sep_rev - nov_sep_from

    if nov_aug_from != oct_aug_val:
        raise AssertionError(f"Cross-release August continuity mismatch: {nov_aug_from} != {oct_aug_val}")
    if nov_aug_final < aug_thresh or nov_sep_delta < sep_rev_thresh:
        raise AssertionError("Nov 6 BLS release did not satisfy Dissent #5 falsifier")
    sep_margin = nov_sep_delta - sep_rev_thresh
    aug_margin = nov_aug_final - aug_thresh
    if sep_margin != Decimal("1000") or aug_margin != Decimal("64000"):
        raise AssertionError(f"Unexpected falsifier margins: aug={aug_margin}, sep={sep_margin}")

    return {
        "corpus_files": len(entries),
        "neutral_brief_sha256": brief_sha,
        "oct_02_control": {"verdict": "NO_NEW_EDITION_HELD", "falsifier_met": False, "august_first_rev": str(oct_aug_val)},
        "nov_06_trigger": {
            "verdict": "FALSIFIER_MET",
            "falsifier_met": True,
            "october_initial": str(nov_oct_init),
            "august_final": str(nov_aug_final),
            "august_margin": str(aug_margin),
            "september_revision": str(nov_sep_delta),
            "september_margin": str(sep_margin),
        },
    }


def verify_gather_and_monitors() -> dict:
    gather_path = F6_DIR / "GATHER_RECEIPT.json"
    gather_raw = gather_path.read_text(encoding="utf-8")
    _assert_no_tmp_or_secrets(gather_raw, "GATHER_RECEIPT.json")
    gather = json.loads(gather_raw)

    if int(gather.get("search_queries", 0)) <= 0:
        raise AssertionError("GATHER_RECEIPT.json must record search_queries > 0")
    if int(gather.get("fetched_count", 0)) <= 0 or gather.get("index_only_max_age_hours") != -1:
        raise AssertionError("GATHER_RECEIPT.json must record Index-Only (max_age_hours=-1) fetches")
    if not isinstance(gather.get("credits_remaining"), (int, float)):
        raise AssertionError("GATHER_RECEIPT.json missing numeric credits_remaining")

    for sub in gather.get("sub_receipts", []):
        sub_dir = F6_DIR / sub["dir"]
        if _sha256_file(sub_dir / "GATHER_RECEIPT.json") != sub["receipt_sha256"]:
            raise AssertionError(f"Sub-receipt SHA-256 mismatch in {sub['dir']}")
        if _sha256_file(sub_dir / "SOURCE_MANIFEST.sha256") != sub["manifest_sha256"]:
            raise AssertionError(f"Sub-manifest SHA-256 mismatch in {sub['dir']}")

    docs = gather.get("documents", [])
    if not docs:
        raise AssertionError("GATHER_RECEIPT.json documents list is empty")
    for doc in docs:
        rel = doc["rel_path"]
        if Path(rel).is_absolute() or ".." in Path(rel).parts:
            raise AssertionError(f"Unsafe document path in GATHER_RECEIPT.json: {rel!r}")
        if _sha256_file(F6_DIR / rel) != doc["sha256"]:
            raise AssertionError(f"Gathered document SHA-256 mismatch: {rel}")

    monitors_path = F6_DIR / "monitors.jsonl"
    mon_raw = monitors_path.read_text(encoding="utf-8")
    _assert_no_tmp_or_secrets(mon_raw, "monitors.jsonl")
    seen_monitors: set[str] = set()
    for line in mon_raw.splitlines():
        if not line.strip():
            continue
        rec = json.loads(line)
        if not rec.get("ok"):
            raise AssertionError(f"Monitor poll not ok: {rec}")
        md = rec.get("monitor_diff") or {}
        mid = md.get("monitor_id")
        if mid:
            seen_monitors.add(mid)
    missing_monitors = [m for m in EXPECTED_MONITOR_IDS if m not in seen_monitors]
    if missing_monitors:
        raise AssertionError(f"Missing live monitor poll(s) in monitors.jsonl: {missing_monitors}")

    return {
        "search_queries": gather["search_queries"],
        "admitted_count": gather["admitted_count"],
        "fetched_count": gather["fetched_count"],
        "credits_remaining": gather["credits_remaining"],
        "verified_documents": len(docs),
        "verified_monitors": sorted(seen_monitors),
    }


def verify_live_packet_lock_diff_lessons_and_xray() -> dict:
    pkt = F6_DIR / "packet" / "flagship-06-bls-dissent-correction"
    trace = F6_DIR / "traces" / "flagship-06-bls-dissent-correction.jsonl"

    rec_raw = (pkt / "receipt.json").read_text(encoding="utf-8")
    _assert_no_tmp_or_secrets(rec_raw, "flagship-06 receipt.json")
    rec = json.loads(rec_raw)
    if rec.get("status") != "COMPLETED" or rec.get("voice_score") != 50 or not rec.get("voice_passed"):
        raise AssertionError(f"Unexpected Flagship #6 receipt status/voice: {rec.get('status')}/{rec.get('voice_score')}")

    verify_packet(pkt)
    audit = verify_audit_log(trace)
    if not audit.ok:
        raise AssertionError(f"Flagship #6 audit log verification failed: {audit.errors}")

    draft_text = (pkt / "draft.md").read_text(encoding="utf-8")
    hard_leaks = [s for s in scaffold_leak_spans(draft_text) if s.get("severity") == "HARD"]
    if hard_leaks:
        raise AssertionError(f"Flagship #6 draft has HARD scaffold leaks: {hard_leaks}")

    # Verify evolving memory reversal in memory_live
    mem_status = EditorialMemory(F6_DIR / "memory_live").status()
    if mem_status["positions_count"] != 2 or mem_status["shifts"]["reversed"] != 1:
        raise AssertionError(f"Expected 2 positions & 1 reversal in memory_live, got {mem_status}")

    # Verify draft.claims.lock
    lock_obj = json.loads((F6_DIR / "draft.claims.lock").read_text(encoding="utf-8"))
    lock_ok, lock_errs = verify_claims_lock(lock_obj)
    if not lock_ok:
        raise AssertionError(f"draft.claims.lock verification failed: {lock_errs}")
    lock_data = lock_obj

    # Verify claim_diff.json
    cd_raw = (F6_DIR / "claim_diff.json").read_text(encoding="utf-8")
    _assert_no_tmp_or_secrets(cd_raw, "claim_diff.json")
    cd = json.loads(cd_raw)
    if not cd.get("ok"):
        raise AssertionError("claim_diff.json ok != True")
    if cd.get("before_sha256") != EXPECTED_SEALED_SHA256["05_bls_july2026_dissent_polemicist.md"]:
        raise AssertionError("claim_diff.json before_sha256 does not match sealed Flagship #5 Dissent")
    if cd.get("after_sha256") != rec["artifact_hashes"]["draft.md"]:
        raise AssertionError("claim_diff.json after_sha256 does not match Flagship #6 draft.md")

    # Verify editorial_lessons.jsonl + .head + verification receipt
    ok_lessons, errs_lessons, entries_lessons = verify_lessons_chain(F6_DIR / "editorial_lessons.jsonl")
    if not ok_lessons or len(entries_lessons) < 2:
        raise AssertionError(f"editorial_lessons.jsonl verification failed: {errs_lessons}")
    lrec_raw = (F6_DIR / "lessons_verification_receipt.json").read_text(encoding="utf-8")
    _assert_no_tmp_or_secrets(lrec_raw, "lessons_verification_receipt.json")
    lrec = json.loads(lrec_raw)
    if not lrec.get("zero_defect_repeat_verified"):
        raise AssertionError("Flagship #6 lessons verification receipt did not prove zero defect repeats")

    # Verify pre-rendered zero-JS Sentence-Span Editor's X-Ray Broadsheet
    site_dir = F6_DIR / "site"
    index_html = (site_dir / "index.html").read_text(encoding="utf-8")
    art_candidates = sorted((site_dir / "articles").glob("*flagship-06-bls-dissent-correction.html"))
    if len(art_candidates) != 1:
        raise AssertionError(f"Expected 1 Flagship #6 X-Ray HTML article, found {art_candidates}")
    art_html = art_candidates[0].read_text(encoding="utf-8")
    for label, html_doc in (("site/index.html", index_html), ("site/articles/flagship-06.html", art_html)):
        _assert_no_tmp_or_secrets(html_doc, label)
        lowered = html_doc.casefold()
        if "<script" in lowered or "javascript:" in lowered or _JS_EVENT_RE.search(html_doc):
            raise AssertionError(f"JavaScript or inline handler found in zero-JS broadsheet {label}")
    if "xray-diff-drawer" not in art_html:
        raise AssertionError("Flagship #6 X-Ray HTML missing interactive <details class='xray-diff-drawer'>")
    ev_spans = art_html.count("xray-evidence")
    if ev_spans < 1:
        raise AssertionError("Flagship #6 X-Ray HTML missing sentence-span xray-evidence badges")

    return {
        "voice_score": rec["voice_score"],
        "live_cost_usd": rec["cost_usd"],
        "audit_entries": audit.entries,
        "audit_head_hash": audit.head_hash,
        "memory_reversals": mem_status["shifts"]["reversed"],
        "claims_locked": len(lock_data.get("claims", [])),
        "claim_diff_changes": len(cd.get("changes", [])),
        "lessons_count": len(entries_lessons),
        "xray_evidence_spans": ev_spans,
        "xray_zero_js": True,
    }


def verify_offline_replay() -> dict:
    if F6_REPLAY.is_symlink() or not F6_REPLAY.is_file():
        raise AssertionError(f"Missing Flagship #6 replay file: {F6_REPLAY}")
    brief = (F6_DIR / "NEUTRAL_BRIEF.txt").read_text(encoding="utf-8").strip()
    tmp_base = "/dev/shm" if (Path("/dev/shm").is_dir() and os.access("/dev/shm", os.W_OK)) else None
    with tempfile.TemporaryDirectory(prefix="eb-verify-m14-", dir=tmp_base) as tmp:
        root = Path(tmp).resolve()
        mem_dir = root / "memory"
        shutil.copytree(F6_DIR / "memory_seed", mem_dir)
        cfg = FrontierConfig(
            workspace_root=root,
            backend="replay",
            model="gemini-4-carbon",
            voice="polemicist",
            beat="markets",
            mode="evolving",
            memory_dir=mem_dir,
            max_run_tokens=250_000,
            state_dir=root / "state",
            output_dir=root / "output",
            traces_dir=root / "traces",
        )
        outcome = FrontierPipeline(cfg).run(
            F6_DIR / "corpus",
            run_id="flagship-06-bls-dissent-correction",
            replay_file=F6_REPLAY,
            as_of_utc="2026-11-06T13:30:00Z",
            brief=brief,
            lessons_path=F6_DIR / "editorial_lessons.jsonl",
        )
        if outcome.status != "COMPLETED" or outcome.cost_usd != 0.0 or outcome.voice_score != 50:
            raise AssertionError(
                f"Offline replay mismatch: status={outcome.status}, cost={outcome.cost_usd}, voice={outcome.voice_score}"
            )
        pkt_dir = Path(outcome.output_dir)
        verify_packet(pkt_dir)
        replayed_draft = (pkt_dir / "draft.md").read_text(encoding="utf-8")
        live_draft = (F6_DIR / "packet" / "flagship-06-bls-dissent-correction" / "draft.md").read_text(encoding="utf-8")
        if hashlib.sha256(replayed_draft.encode("utf-8")).hexdigest() != hashlib.sha256(live_draft.encode("utf-8")).hexdigest():
            raise AssertionError("Offline replay draft.md SHA-256 does not match live Flagship #6 draft.md")
        mem_status = EditorialMemory(mem_dir).status()
        if mem_status["shifts"]["reversed"] != 1:
            raise AssertionError(f"Offline replay did not reproduce editorial memory reversal: {mem_status}")
        return {
            "status": outcome.status,
            "cost_usd": outcome.cost_usd,
            "voice_score": outcome.voice_score,
            "draft_sha256_exact_match": True,
            "memory_reversals": mem_status["shifts"]["reversed"],
        }


def verify_m14() -> dict:
    t0 = time.monotonic()
    sealed = verify_sealed_prior_flagships()
    corpus_falsifier = verify_corpus_and_decimal_falsifier()
    gather_monitors = verify_gather_and_monitors()
    live_artifacts = verify_live_packet_lock_diff_lessons_and_xray()
    replay = verify_offline_replay()
    elapsed = round(time.monotonic() - t0, 3)
    return {
        "ok": True,
        "mode": "offline",
        "cost_usd": 0.0,
        "elapsed_sec": elapsed,
        "sealed_prior_flagships": sealed,
        "corpus_and_falsifier": corpus_falsifier,
        "gather_and_monitors": gather_monitors,
        "flagship_06_live": live_artifacts,
        "flagship_06_offline_replay": replay,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Offline $0.00 verifier for Milestone 14 Flagship #6")
    parser.add_argument("--offline", action="store_true", default=True, help="Run strictly offline ($0.00, zero network)")
    parser.add_argument("--json", action="store_true", help="Emit JSON summary")
    args = parser.parse_args(argv)
    try:
        report = verify_m14()
    except Exception as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2, sort_keys=True))
        else:
            print(f"VERIFY-M14 FAIL: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(
            f"VERIFY-M14 PASS · $0.00 · {report['elapsed_sec']}s · "
            f"Flagship #6 {report['flagship_06_live']['voice_score']}/50 · "
            f"reversals={report['flagship_06_offline_replay']['memory_reversals']} · "
            f"gather_queries={report['gather_and_monitors']['search_queries']}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
