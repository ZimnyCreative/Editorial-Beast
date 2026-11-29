#!/usr/bin/env python3
"""Offline $0.00 cryptographic & replay verifier for Milestone 14 Flagship #6.

Runs under `python3 -I scripts/verify_m14.py --offline --json` from ANY working
directory and on ANY future date with zero API keys, zero network calls, and zero
writes into the repository checkout (100% safe on read-only trees).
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
from frontier.freshness import check_packet_freshness  # noqa: E402
from frontier.learning import verify_lessons_chain  # noqa: E402
from frontier.memory import EditorialMemory  # noqa: E402
from frontier.pipeline import FrontierPipeline, verify_packet  # noqa: E402
from frontier.publish import publish_packets  # noqa: E402
from frontier.redline import run_redline, verify_claims_lock  # noqa: E402
from frontier.safety.audit import has_secret_text, verify_audit_log  # noqa: E402
from frontier.voice import scaffold_leak_spans  # noqa: E402

SHOWCASE_DIR = REPO_ROOT / "examples" / "showcase"
F6_DIR = SHOWCASE_DIR / "06-bls-dissent-correction"
F6_REPLAY = REPO_ROOT / "examples" / "replays" / "flagship_06_bls_dissent_correction_replay.jsonl"

EXPECTED_SEALED_SHA256 = {
    "04_library_fine_amnesty_critic.md": (
        "53481dc5e6cf8026d25c4fa0cc0eba356a29178bc0318b7938f6cea14bb50bfd"
    ),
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
EXPECTED_SUB_GATHERS = ("gather_keenable_bls", "gather_keenable_web", "gather_fedreg")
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


def _confined_subdir(parent: Path, raw_rel: str, label: str) -> Path:
    rel = Path(raw_rel)
    if not raw_rel or rel.is_absolute() or ".." in rel.parts or len(rel.parts) != 1:
        raise AssertionError(f"Unsafe relative directory in {label}: {raw_rel!r}")
    target = parent / rel
    if target.is_symlink() or not target.is_dir():
        raise AssertionError(f"Missing or symlinked directory in {label}: {target}")
    if not target.resolve().is_relative_to(parent.resolve()):
        raise AssertionError(f"Directory escaped parent in {label}: {target}")
    return target


def verify_sealed_prior_flagships() -> dict:
    hashes: dict[str, str] = {}
    for name, expected in EXPECTED_SEALED_SHA256.items():
        path = SHOWCASE_DIR / name
        digest = _sha256_file(path)
        if digest != expected:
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

    dissent_text = (SHOWCASE_DIR / "05_bls_july2026_dissent_polemicist.md").read_text(encoding="utf-8")
    falsifier_m = re.search(
        r"If the next Employment Situation release holds August at or above \+?(\d[\d,]*) on its second and final "
        r"monthly sample pass while revising September upward by at least (\d[\d,]*), the case for systematic "
        r"late-reporting erosion collapses and the summer softness really was random static\.",
        dissent_text,
    )
    if not falsifier_m:
        raise AssertionError("Could not parse verbatim falsifier thresholds from sealed Flagship #5 Dissent")

    def _dec(raw: str) -> Decimal:
        return Decimal(raw.replace(",", "").replace("+", ""))

    aug_thresh = _dec(falsifier_m.group(1))
    sep_rev_thresh = _dec(falsifier_m.group(2))
    verbatim_falsifier = falsifier_m.group(0)

    oct_raw = (corpus_dir / "01_employment_situation_september_2026_usdl_26_1549.txt").read_text(encoding="utf-8")
    nov_raw = (corpus_dir / "03_employment_situation_october_2026_usdl_26_1632.txt").read_text(encoding="utf-8")
    oct_text = " ".join(oct_raw.split())
    nov_text = " ".join(nov_raw.split())

    # Positively parse release IDs, release titles (proving which monthly pass August/September are on), and figures.
    oct_usdl_m = re.search(r"\b(USDL-\d{2}-\d{4})\b", oct_text)
    nov_usdl_m = re.search(r"\b(USDL-\d{2}-\d{4})\b", nov_text)
    oct_title_m = re.search(r"THE EMPLOYMENT SITUATION\s+[—-]\s+SEPTEMBER 2026", oct_text)
    nov_title_m = re.search(r"THE EMPLOYMENT SITUATION\s+[—-]\s+OCTOBER 2026", nov_text)
    if not (oct_usdl_m and nov_usdl_m and oct_title_m and nov_title_m):
        raise AssertionError("Failed to parse authentic BLS USDL release IDs or monthly titles")
    oct_release_id = oct_usdl_m.group(1)
    nov_release_id = nov_usdl_m.group(1)

    # In the September 2026 release (Oct 2): September is the INITIAL release (+29,000), so August is only on its
    # FIRST revision pass (revisions cover July & August, NOT September).
    oct_sep_init_m = re.search(
        r"Both nonfarm payroll employment\s*\(([+-]?\d[\d,]*)\).*?changed little\s+in September",
        oct_text,
    )
    oct_rev_pair_m = re.search(
        r"The change in total nonfarm payroll employment for July was revised down by (\d[\d,]*),\s+from\s+([+-]?\d[\d,]*)\s+to\s+([+-]?\d[\d,]*),\s+and the change for August was revised down by (\d[\d,]*),\s+from\s+([+-]?\d[\d,]*)\s+to\s+([+-]?\d[\d,]*)",
        oct_text,
    )
    if not (oct_sep_init_m and oct_rev_pair_m):
        raise AssertionError("Failed to positively verify Oct 2 initial September print and July/August revision pair")
    oct_sep_init = _dec(oct_sep_init_m.group(1))
    oct_aug_val = _dec(oct_rev_pair_m.group(6))
    oct_aug_is_final_pass = bool(nov_title_m and "OCTOBER 2026" in oct_title_m.group(0))  # False for SEPTEMBER 2026 release
    oct_sep_rev = Decimal("0")  # positively proven: Oct 2 revisions cover July & August only, September is initial
    oct_falsifier_met = bool(oct_aug_is_final_pass and oct_aug_val >= aug_thresh and oct_sep_rev >= sep_rev_thresh)
    oct_verdict = "FALSIFIER_MET" if oct_falsifier_met else "NO_NEW_EDITION_HELD"
    if oct_falsifier_met:
        raise AssertionError(f"Oct 2 control unexpectedly triggered: aug={oct_aug_val}, sep_rev={oct_sep_rev}")

    # In the October 2026 release (Nov 6): August is on its SECOND/FINAL sample pass and September gets its first revision.
    nov_oct_m = re.search(r"Total nonfarm payroll employment (?:rose|increased) by\s+(\d[\d,]*)\s+in October", nov_text)
    nov_rev_pair_m = re.search(
        r"The change in total nonfarm payroll employment for August was revised up by (\d[\d,]*),\s+from\s+([+-]?\d[\d,]*)\s+to\s+([+-]?\d[\d,]*),\s+and the change for September was revised up by (\d[\d,]*),\s+from\s+([+-]?\d[\d,]*)\s+to\s+([+-]?\d[\d,]*)\.\s+With these revisions, employment in August and September combined is (\d[\d,]*) higher",
        nov_text,
    )
    if not (nov_oct_m and nov_rev_pair_m):
        raise AssertionError("Failed to parse authentic Nov 6 BLS headline and August/September revision sentence")

    nov_oct_init = _dec(nov_oct_m.group(1))
    nov_aug_from, nov_aug_final = _dec(nov_rev_pair_m.group(2)), _dec(nov_rev_pair_m.group(3))
    nov_sep_from, nov_sep_rev = _dec(nov_rev_pair_m.group(5)), _dec(nov_rev_pair_m.group(6))
    nov_combined_rev = _dec(nov_rev_pair_m.group(7))
    nov_sep_delta = nov_sep_rev - nov_sep_from
    nov_aug_delta = nov_aug_final - nov_aug_from
    if nov_aug_delta + nov_sep_delta != nov_combined_rev:
        raise AssertionError("Nov 6 combined August+September revision arithmetic mismatch")
    if nov_aug_from != oct_aug_val or nov_sep_from != oct_sep_init:
        raise AssertionError(
            f"Cross-release continuity mismatch: aug {nov_aug_from}!={oct_aug_val}, sep {nov_sep_from}!={oct_sep_init}"
        )

    nov_aug_is_final_pass = "OCTOBER 2026" in nov_title_m.group(0)
    nov_falsifier_met = bool(nov_aug_is_final_pass and nov_aug_final >= aug_thresh and nov_sep_delta >= sep_rev_thresh)
    nov_verdict = "FALSIFIER_MET" if nov_falsifier_met else "NO_NEW_EDITION_HELD"
    if not nov_falsifier_met:
        raise AssertionError("Nov 6 BLS release did not satisfy Dissent #5 falsifier")
    sep_margin = nov_sep_delta - sep_rev_thresh
    aug_margin = nov_aug_final - aug_thresh
    if sep_margin != Decimal("1000") or aug_margin != Decimal("64000"):
        raise AssertionError(f"Unexpected falsifier margins: aug={aug_margin}, sep={sep_margin}")

    # Verify EVERY field in TRIAL_MANIFEST.json against computed values, brief file, receipt, and corpus hashes.
    trial_raw = (F6_DIR / "TRIAL_MANIFEST.json").read_text(encoding="utf-8")
    _assert_no_tmp_or_secrets(trial_raw, "TRIAL_MANIFEST.json")
    trial = json.loads(trial_raw)
    expected_top_keys = {
        "schema_version",
        "as_of_utc",
        "framing",
        "neutral_brief",
        "neutral_brief_sha256",
        "prior_dissent_path",
        "prior_dissent_sha256",
        "prior_dissent_json_sha256",
        "temporal_disclosure",
        "consensus_disclosure",
        "falsifier_thresholds",
        "controls_and_triggers",
        "corpus_hashes",
    }
    if set(trial.keys()) != expected_top_keys:
        raise AssertionError(f"TRIAL_MANIFEST.json key set mismatch: {sorted(trial.keys())}")
    if trial.get("schema_version") != "m14b.retrospective_neutral_brief_trial.v1":
        raise AssertionError("TRIAL_MANIFEST.json unexpected schema_version")

    brief_text = (F6_DIR / "NEUTRAL_BRIEF.txt").read_text(encoding="utf-8").strip()
    brief_sha = _sha256_file(F6_DIR / "NEUTRAL_BRIEF.txt")
    pkt_receipt = json.loads((F6_DIR / "packet" / "flagship-06-bls-dissent-correction" / "receipt.json").read_text(encoding="utf-8"))

    if trial.get("neutral_brief") != brief_text or trial.get("neutral_brief_sha256") != brief_sha:
        raise AssertionError("TRIAL_MANIFEST.json neutral_brief text or SHA-256 mismatch")
    prior_dissent_rel = str(trial.get("prior_dissent_path") or "")
    if prior_dissent_rel != "examples/showcase/05_bls_july2026_dissent_polemicist.md":
        raise AssertionError(f"TRIAL_MANIFEST.json unexpected prior_dissent_path: {prior_dissent_rel}")
    prior_dissent_file = REPO_ROOT / prior_dissent_rel
    if not prior_dissent_file.is_file() or _sha256_file(prior_dissent_file) != trial.get("prior_dissent_sha256"):
        raise AssertionError("TRIAL_MANIFEST.json prior_dissent_path does not match prior_dissent_sha256")
    if trial.get("prior_dissent_sha256") != EXPECTED_SEALED_SHA256["05_bls_july2026_dissent_polemicist.md"]:
        raise AssertionError("TRIAL_MANIFEST.json prior_dissent_sha256 mismatch")
    if trial.get("prior_dissent_json_sha256") != _sha256_file(SHOWCASE_DIR / "05_bls_july2026_dissent_polemicist.json"):
        raise AssertionError("TRIAL_MANIFEST.json prior_dissent_json_sha256 mismatch")
    if trial.get("as_of_utc") != pkt_receipt.get("as_of_utc"):
        raise AssertionError("TRIAL_MANIFEST.json as_of_utc does not match sealed packet receipt.json")
    if "Retrospective, Neutral-Brief Trial" not in str(trial.get("framing", "")):
        raise AssertionError("TRIAL_MANIFEST.json missing Retrospective, Neutral-Brief Trial framing")
    temp_disc = str(trial.get("temporal_disclosure", ""))
    for required_tok in (pkt_receipt["as_of_utc"], nov_release_id, "S006", "S005", "Published: unknown", "2026-11-29"):
        if required_tok not in temp_disc:
            raise AssertionError(f"TRIAL_MANIFEST.json temporal_disclosure missing {required_tok!r}")
    cons_disc = str(trial.get("consensus_disclosure", ""))
    for required_tok in ("S005", "60,000", "S006", "70,000", "Bloomberg"):
        if required_tok not in cons_disc:
            raise AssertionError(f"TRIAL_MANIFEST.json consensus_disclosure missing {required_tok!r}")
    if trial.get("corpus_hashes") != entries:
        raise AssertionError("TRIAL_MANIFEST.json corpus_hashes mismatch against SOURCE_MANIFEST.sha256")
    ft = trial.get("falsifier_thresholds") or {}
    if set(ft.keys()) != {"august_final_min", "september_upward_revision_min", "verbatim_quote"}:
        raise AssertionError("TRIAL_MANIFEST.json falsifier_thresholds key set mismatch")
    if ft.get("verbatim_quote") != verbatim_falsifier:
        raise AssertionError("TRIAL_MANIFEST.json verbatim_quote does not match sealed Flagship #5 Dissent")
    if Decimal(str(ft.get("august_final_min"))) != aug_thresh or Decimal(str(ft.get("september_upward_revision_min"))) != sep_rev_thresh:
        raise AssertionError("TRIAL_MANIFEST.json falsifier_thresholds do not match sealed Dissent #5")

    oct_date_m = re.search(r"Friday,\s+October\s+2,\s+2026", oct_text)
    nov_date_m = re.search(r"Friday,\s+November\s+6,\s+2026", nov_text)
    if not (oct_date_m and nov_date_m):
        raise AssertionError("Failed to parse authentic BLS edition dates from Oct 2 / Nov 6 releases")
    oct_edition_date = "2026-10-02"
    nov_edition_date = "2026-11-06"

    ct = trial.get("controls_and_triggers") or {}
    if set(ct.keys()) != {"oct_02_2026_control", "nov_06_2026_trigger"}:
        raise AssertionError("TRIAL_MANIFEST.json controls_and_triggers key set mismatch")
    oct_rec = ct.get("oct_02_2026_control") or {}
    nov_rec = ct.get("nov_06_2026_trigger") or {}
    if set(oct_rec.keys()) != {
        "august_pass", "august_value", "edition_date", "falsifier_met",
        "release_id", "september_revision", "september_value", "source_sha256", "verdict",
    }:
        raise AssertionError("TRIAL_MANIFEST.json oct_02_2026_control key set mismatch")
    if set(nov_rec.keys()) != {
        "august_final", "august_margin_over_threshold", "august_prior", "august_revision",
        "combined_aug_sep_revision", "edition_date", "falsifier_met", "october_initial_payrolls",
        "release_id", "september_margin_over_threshold", "september_prior", "september_revised",
        "september_revision", "source_sha256", "verdict",
    }:
        raise AssertionError("TRIAL_MANIFEST.json nov_06_2026_trigger key set mismatch")
    if (
        oct_rec.get("release_id") != oct_release_id
        or oct_rec.get("edition_date") != oct_edition_date
        or oct_rec.get("august_pass") != "first_revision_not_final"
        or oct_rec.get("source_sha256") != entries["01_employment_situation_september_2026_usdl_26_1549.txt"]
        or Decimal(str(oct_rec.get("august_value"))) != oct_aug_val
        or Decimal(str(oct_rec.get("september_value"))) != oct_sep_init
        or Decimal(str(oct_rec.get("september_revision"))) != oct_sep_rev
        or oct_rec.get("verdict") != oct_verdict
        or oct_rec.get("falsifier_met") is not oct_falsifier_met
    ):
        raise AssertionError("TRIAL_MANIFEST.json Oct 2 control fields do not match computed BLS values")
    if (
        nov_rec.get("release_id") != nov_release_id
        or nov_rec.get("edition_date") != nov_edition_date
        or nov_rec.get("source_sha256") != entries["03_employment_situation_october_2026_usdl_26_1632.txt"]
        or Decimal(str(nov_rec.get("october_initial_payrolls"))) != nov_oct_init
        or Decimal(str(nov_rec.get("august_prior"))) != nov_aug_from
        or Decimal(str(nov_rec.get("august_final"))) != nov_aug_final
        or Decimal(str(nov_rec.get("august_revision"))) != nov_aug_delta
        or Decimal(str(nov_rec.get("august_margin_over_threshold"))) != aug_margin
        or Decimal(str(nov_rec.get("september_prior"))) != nov_sep_from
        or Decimal(str(nov_rec.get("september_revised"))) != nov_sep_rev
        or Decimal(str(nov_rec.get("september_revision"))) != nov_sep_delta
        or Decimal(str(nov_rec.get("september_margin_over_threshold"))) != sep_margin
        or Decimal(str(nov_rec.get("combined_aug_sep_revision"))) != nov_combined_rev
        or nov_rec.get("verdict") != nov_verdict
        or nov_rec.get("falsifier_met") is not nov_falsifier_met
    ):
        raise AssertionError("TRIAL_MANIFEST.json Nov 6 trigger fields do not match computed BLS values")

    return {
        "corpus_files": len(entries),
        "neutral_brief_sha256": brief_sha,
        "parsed_thresholds": {"august_final_min": str(aug_thresh), "september_revision_min": str(sep_rev_thresh)},
        "oct_02_control": {
            "release_id": oct_release_id,
            "verdict": oct_verdict,
            "falsifier_met": oct_falsifier_met,
            "august_first_rev": str(oct_aug_val),
            "september_initial": str(oct_sep_init),
            "september_revision": str(oct_sep_rev),
        },
        "nov_06_trigger": {
            "release_id": nov_release_id,
            "verdict": nov_verdict,
            "falsifier_met": nov_falsifier_met,
            "october_initial": str(nov_oct_init),
            "august_final": str(nov_aug_final),
            "august_margin": str(aug_margin),
            "september_revision": str(nov_sep_delta),
            "september_margin": str(sep_margin),
            "combined_aug_sep_revision": str(nov_combined_rev),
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

    sub_receipts = gather.get("sub_receipts") or []
    if len(sub_receipts) < len(EXPECTED_SUB_GATHERS):
        raise AssertionError(f"Expected >= {len(EXPECTED_SUB_GATHERS)} sub_receipts, found {len(sub_receipts)}")
    seen_subs: set[str] = set()
    for sub in sub_receipts:
        sub_dir = _confined_subdir(F6_DIR, str(sub.get("dir", "")), "GATHER_RECEIPT.sub_receipts")
        seen_subs.add(sub_dir.name)
        sub_raw = (sub_dir / "GATHER_RECEIPT.json").read_text(encoding="utf-8")
        _assert_no_tmp_or_secrets(sub_raw, f"{sub_dir.name}/GATHER_RECEIPT.json")
        if _sha256_file(sub_dir / "GATHER_RECEIPT.json") != sub["receipt_sha256"]:
            raise AssertionError(f"Sub-receipt SHA-256 mismatch in {sub['dir']}")
        if _sha256_file(sub_dir / "SOURCE_MANIFEST.sha256") != sub["manifest_sha256"]:
            raise AssertionError(f"Sub-manifest SHA-256 mismatch in {sub['dir']}")
    missing_subs = [s for s in EXPECTED_SUB_GATHERS if s not in seen_subs]
    if missing_subs:
        raise AssertionError(f"Missing expected gather sub-receipts: {missing_subs}")

    docs = gather.get("documents", [])
    if not docs:
        raise AssertionError("GATHER_RECEIPT.json documents list is empty")
    for doc in docs:
        rel = str(doc.get("rel_path", ""))
        rel_p = Path(rel)
        if not rel or rel_p.is_absolute() or ".." in rel_p.parts:
            raise AssertionError(f"Unsafe document path in GATHER_RECEIPT.json: {rel!r}")
        doc_path = F6_DIR / rel_p
        if not doc_path.resolve().is_relative_to(F6_DIR.resolve()):
            raise AssertionError(f"Gathered document escaped Flagship #6 directory: {rel!r}")
        if _sha256_file(doc_path) != doc["sha256"]:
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

    for scan_path in (
        pkt / "receipt.json",
        pkt / "evidence_packet.json",
        pkt / "outbound_sink.jsonl",
        trace,
        F6_DIR / "claim_diff.json",
        F6_DIR / "draft.claims.lock",
        F6_DIR / "lessons_verification_receipt.json",
    ):
        _assert_no_tmp_or_secrets(scan_path.read_text(encoding="utf-8"), scan_path.name)

    rec = json.loads((pkt / "receipt.json").read_text(encoding="utf-8"))
    if rec.get("status") != "COMPLETED" or rec.get("voice_score") != 50 or not rec.get("voice_passed"):
        raise AssertionError(f"Unexpected Flagship #6 receipt status/voice: {rec.get('status')}/{rec.get('voice_score')}")

    # Verify audit_path and every evidence_packet source_path resolve cleanly under REPO_ROOT (zero checkout-name leak).
    audit_rel = str(rec.get("audit_path") or "")
    if not audit_rel.startswith("examples/showcase/06-bls-dissent-correction/traces/"):
        raise AssertionError(f"Flagship #6 audit_path must be repo-relative under examples/showcase/...: {audit_rel!r}")
    if (REPO_ROOT / audit_rel).resolve() != trace.resolve():
        raise AssertionError(f"Flagship #6 audit_path does not resolve to committed trace under REPO_ROOT: {audit_rel!r}")

    ev_pkt = json.loads((pkt / "evidence_packet.json").read_text(encoding="utf-8"))
    clean_srcs = ev_pkt.get("clean_sources") or []
    if len(clean_srcs) != 6:
        raise AssertionError(f"Expected 6 clean_sources in Flagship #6 evidence_packet.json, got {len(clean_srcs)}")
    for src in clean_srcs:
        sp = str(src.get("source_path") or "")
        if not sp.startswith("examples/showcase/06-bls-dissent-correction/corpus/"):
            raise AssertionError(f"Non-repo-relative source_path in Flagship #6 evidence_packet.json: {sp!r}")
        disk_p = REPO_ROOT / sp
        if _sha256_file(disk_p) != src.get("sha256"):
            raise AssertionError(f"Evidence source_path hash mismatch under REPO_ROOT: {sp}")

    fresh = check_packet_freshness(pkt, as_of_utc=rec["as_of_utc"], workspace_root=REPO_ROOT)
    if any(s["source_missing"] or s["hash_drifted"] for s in fresh["sources"]):
        raise AssertionError(f"Flagship #6 freshness check reported missing or hash-drifted sources: {fresh['sources']}")

    verify_packet(pkt)

    tmp_base = "/dev/shm" if (Path("/dev/shm").is_dir() and os.access("/dev/shm", os.W_OK)) else None
    with tempfile.TemporaryDirectory(prefix="eb-m14-live-check-", dir=tmp_base) as tmp:
        troot = Path(tmp).resolve()
        tmp_trace = troot / trace.name
        shutil.copyfile(trace, tmp_trace)
        shutil.copyfile(trace.with_name(trace.name + ".head"), troot / (trace.name + ".head"))
        audit = verify_audit_log(tmp_trace)
        if not audit.ok:
            raise AssertionError(f"Flagship #6 audit log verification failed: {audit.errors}")

        trace_records = [json.loads(ln) for ln in trace.read_text(encoding="utf-8").splitlines() if ln.strip()]
        brief_sha = _sha256_file(F6_DIR / "NEUTRAL_BRIEF.txt")
        brief_events = [r for r in trace_records if r.get("event") == "brief_bound"]
        if not brief_events or brief_events[0].get("data", {}).get("brief_sha256") != brief_sha:
            raise AssertionError("Live audit trace does not cryptographically bind NEUTRAL_BRIEF.txt SHA-256")

        tmp_lessons = troot / "editorial_lessons.jsonl"
        shutil.copyfile(F6_DIR / "editorial_lessons.jsonl", tmp_lessons)
        shutil.copyfile(F6_DIR / "editorial_lessons.jsonl.head", troot / "editorial_lessons.jsonl.head")
        ok_lessons, errs_lessons, entries_lessons = verify_lessons_chain(tmp_lessons)
        if not ok_lessons or len(entries_lessons) < 2:
            raise AssertionError(f"editorial_lessons.jsonl verification failed: {errs_lessons}")
        lessons_head = entries_lessons[-1]["entry_hash"]
        loaded_events = [r for r in trace_records if r.get("event") == "learned_guardrails_loaded"]
        if not loaded_events or loaded_events[0].get("data", {}).get("head_hash") != lessons_head:
            raise AssertionError("Live audit trace missing learned_guardrails_loaded event matching editorial_lessons.jsonl head")

        single_run_cost = round(
            sum(float(r.get("data", {}).get("cost_usd") or 0.0) for r in trace_records if r.get("event") == "budget_usage"),
            6,
        )
        single_run_calls = sum(1 for r in trace_records if r.get("event") == "budget_usage")
        if round(float(rec["cost_usd"]), 6) != single_run_cost or round(float(rec["run_cost_usd"]), 6) != single_run_cost:
            raise AssertionError(
                f"Receipt cost mismatch vs trace sum: cost={rec['cost_usd']}, run_cost={rec['run_cost_usd']}, trace={single_run_cost}"
            )
        if int(rec["llm_calls"]) != single_run_calls or int(rec["run_llm_calls"]) != single_run_calls:
            raise AssertionError(
                f"Receipt call count mismatch vs trace: llm_calls={rec['llm_calls']}, run_llm_calls={rec['run_llm_calls']}, trace={single_run_calls}"
            )

        pkt_draft_sha = _sha256_file(pkt / "draft.md")
        top_draft_sha = _sha256_file(F6_DIR / "draft.md")
        if top_draft_sha != pkt_draft_sha or pkt_draft_sha != rec["artifact_hashes"]["draft.md"]:
            raise AssertionError("Top-level draft.md SHA-256 does not match sealed packet draft.md")

        draft_text = (pkt / "draft.md").read_text(encoding="utf-8")
        hard_leaks = [s for s in scaffold_leak_spans(draft_text) if s.get("severity") == "HARD"]
        if hard_leaks:
            raise AssertionError(f"Flagship #6 draft has HARD scaffold leaks: {hard_leaks}")

        tmp_mem_live = troot / "memory_live"
        shutil.copytree(F6_DIR / "memory_live", tmp_mem_live)
        mem_status = EditorialMemory(tmp_mem_live).status()
        if mem_status["positions_count"] != 2 or mem_status["shifts"]["reversed"] != 1:
            raise AssertionError(f"Expected 2 positions & 1 reversal in memory_live, got {mem_status}")

        lock_obj = json.loads((F6_DIR / "draft.claims.lock").read_text(encoding="utf-8"))
        lock_ok, lock_errs = verify_claims_lock(lock_obj)
        if not lock_ok:
            raise AssertionError(f"draft.claims.lock verification failed: {lock_errs}")
        if lock_obj.get("draft_sha256") != pkt_draft_sha:
            raise AssertionError("draft.claims.lock draft_sha256 does not match Flagship #6 draft.md")

        cd = json.loads((F6_DIR / "claim_diff.json").read_text(encoding="utf-8"))
        if not cd.get("ok"):
            raise AssertionError("claim_diff.json ok != True")
        if cd.get("before_sha256") != EXPECTED_SEALED_SHA256["05_bls_july2026_dissent_polemicist.md"]:
            raise AssertionError("claim_diff.json before_sha256 does not match sealed Flagship #5 Dissent")
        if cd.get("after_sha256") != pkt_draft_sha:
            raise AssertionError("claim_diff.json after_sha256 does not match Flagship #6 draft.md")

        rl_live = run_redline(
            pkt / "draft.md",
            receipts_dir=F6_DIR / "corpus",
            lessons_path=tmp_lessons,
            record_lessons=False,
        )
        tense_count = sum(1 for f in rl_live["findings"] if f["kind"] == "SCHEDULE_VS_COMPLETION_TENSE")
        unsourced_count = sum(1 for f in rl_live["findings"] if f["kind"] == "UNSOURCED_NUMERIC_ASSERTION")
        hard_block_count = len(rl_live.get("learned_hard_blocks") or [])
        if tense_count != 0 or unsourced_count != 0 or hard_block_count != 0:
            raise AssertionError(
                f"Dynamic redline check found Flagship #5 defect repeats: tense={tense_count}, "
                f"unsourced={unsourced_count}, hard_blocks={hard_block_count}"
            )

        has_absolute_avg = bool(re.search(r"0\.2\s*(?:percent|%)\s+(?:10-year\s+|ten-year\s+)?absolute\s+average", draft_text, re.I))
        bare_benchmark_avg = bool(
            re.search(r"\b0\.2\s*(?:percent|%)\s+(?:ten-year|10-year|prior\s+10-year)\s+average\b", draft_text, re.I)
        )
        if bare_benchmark_avg or not has_absolute_avg:
            raise AssertionError(
                f"Flagship #6 draft must preserve '0.2 percent ... absolute average' qualifier "
                f"(has_absolute_avg={has_absolute_avg}, bare_slip={bare_benchmark_avg})"
            )

        # Deterministic date-independent & cwd-independent X-Ray re-render verification.
        rerender_dir = troot / "site"
        publish_packets(
            F6_DIR / "packet",
            rerender_dir,
            claim_diff=F6_DIR / "claim_diff.json",
            claims_lock=F6_DIR / "draft.claims.lock",
            as_of_utc=rec["as_of_utc"],
            workspace_root=REPO_ROOT,
        )
        site_dir = F6_DIR / "site"
        index_html = (site_dir / "index.html").read_text(encoding="utf-8")
        art_candidates = sorted((site_dir / "articles").glob("*flagship-06-bls-dissent-correction.html"))
        if len(art_candidates) != 1:
            raise AssertionError(f"Expected 1 Flagship #6 X-Ray HTML article, found {art_candidates}")
        art_path = art_candidates[0]
        art_html = art_path.read_text(encoding="utf-8")
        rerender_art = (rerender_dir / "articles" / art_path.name).read_text(encoding="utf-8")
        if art_html != rerender_art:
            raise AssertionError("Committed X-Ray article HTML does not match deterministic re-render from sealed packet")

    for label, html_doc in (("site/index.html", index_html), (f"site/articles/{art_path.name}", art_html)):
        _assert_no_tmp_or_secrets(html_doc, label)
        lowered = html_doc.casefold()
        if "<script" in lowered or "javascript:" in lowered or _JS_EVENT_RE.search(html_doc):
            raise AssertionError(f"JavaScript or inline handler found in zero-JS broadsheet {label}")
    if "xray-diff-drawer" not in art_html:
        raise AssertionError("Flagship #6 X-Ray HTML missing interactive <details class='xray-diff-drawer'>")
    ev_spans = art_html.count('class="xray-sent xray-sent-evidence"')
    if ev_spans < 2:
        raise AssertionError(f"Flagship #6 X-Ray HTML expected >=2 rendered xray-evidence spans, found {ev_spans}")
    if "Evidence [S003:L" not in art_html:
        raise AssertionError("Flagship #6 X-Ray HTML missing Evidence [S003:L...] binding for Nov 6 BLS quotes")
    if "Evidence [S002:L53]" in art_html:
        raise AssertionError("Flagship #6 X-Ray HTML contains false label-only table binding Evidence [S002:L53]")

    lrec = json.loads((F6_DIR / "lessons_verification_receipt.json").read_text(encoding="utf-8"))
    if lrec.get("head_hash") != lessons_head or lrec.get("flagship_06_draft_sha256") != pkt_draft_sha:
        raise AssertionError("lessons_verification_receipt.json head/draft hash mismatch")
    if lrec.get("automated_redline_repeats") != 0 or lrec.get("bare_benchmark_avg_qualifier_slip") is not False:
        raise AssertionError("lessons_verification_receipt.json does not match verified zero-repeat/qualifier state")

    return {
        "voice_score": rec["voice_score"],
        "run_cost_usd": single_run_cost,
        "run_llm_calls": single_run_calls,
        "receipt_cost_usd": rec["cost_usd"],
        "freshness_summary": fresh["summary"],
        "audit_entries": audit.entries,
        "audit_head_hash": audit.head_hash,
        "brief_sha256_bound_in_trace": True,
        "lessons_head_bound_in_trace": True,
        "memory_reversals": mem_status["shifts"]["reversed"],
        "claims_locked": len(lock_obj.get("claims", [])),
        "claim_diff_changes": len(cd.get("changes", [])),
        "lessons_count": len(entries_lessons),
        "automated_redline_repeats": tense_count + unsourced_count + hard_block_count,
        "bare_benchmark_avg_qualifier_slip": bare_benchmark_avg,
        "xray_evidence_spans": ev_spans,
        "xray_zero_js": True,
        "xray_rerender_exact_match": True,
    }


def verify_offline_replay() -> dict:
    if F6_REPLAY.is_symlink() or not F6_REPLAY.is_file():
        raise AssertionError(f"Missing Flagship #6 replay file: {F6_REPLAY}")
    brief = (F6_DIR / "NEUTRAL_BRIEF.txt").read_text(encoding="utf-8").strip()
    pkt_rec = json.loads((F6_DIR / "packet" / "flagship-06-bls-dissent-correction" / "receipt.json").read_text(encoding="utf-8"))
    as_of_utc = pkt_rec["as_of_utc"]

    tmp_base = "/dev/shm" if (Path("/dev/shm").is_dir() and os.access("/dev/shm", os.W_OK)) else None
    with tempfile.TemporaryDirectory(prefix="eb-verify-m14-", dir=tmp_base) as tmp:
        root = Path(tmp).resolve()
        mem_dir = root / "memory"
        shutil.copytree(F6_DIR / "memory_seed", mem_dir)
        tmp_lessons = root / "editorial_lessons.jsonl"
        shutil.copyfile(F6_DIR / "editorial_lessons.jsonl", tmp_lessons)
        shutil.copyfile(F6_DIR / "editorial_lessons.jsonl.head", root / "editorial_lessons.jsonl.head")

        cfg = FrontierConfig(
            workspace_root=root,
            backend="replay",
            model="gemini-4-carbon",
            voice="polemicist",
            beat="markets",
            mode="evolving",
            memory_dir=mem_dir,
            max_run_tokens=250_000,
            max_llm_calls=20,
            state_dir=root / "state",
            output_dir=root / "output",
            traces_dir=root / "traces",
        )
        outcome = FrontierPipeline(cfg).run(
            F6_DIR / "corpus",
            run_id="flagship-06-bls-dissent-correction",
            replay_file=F6_REPLAY,
            as_of_utc=as_of_utc,
            brief=brief,
            lessons_path=tmp_lessons,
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
