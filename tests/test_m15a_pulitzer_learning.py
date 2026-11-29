"""Milestone 15-1 tests: Pulitzer defect detectors (non-BLS fixtures), T1 numeric alignment,
self-learning lesson promotion, autonomous multi-pass Pulitzer Revision Loop, and $0 offline verifier.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from frontier.config import FrontierConfig
from frontier.learning import (
    PULITZER_DEFECT_CLASSES,
    load_active_lessons,
    record_lessons_from_redline,
    verify_lessons_chain,
)
from frontier.pipeline import FrontierPipeline
from frontier.redline import run_redline

REPO_ROOT = Path(__file__).resolve().parents[1]


class TestM15ADetectorsAndT1NonBLS(unittest.TestCase):
    """Prove all 5 Pulitzer detectors + T1 fixes on completely non-BLS synthetic fixtures."""

    def test_phantom_actor_attribution_catches_synthetic_camp_and_allows_named_source(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            rec = t / "receipts"
            rec.mkdir()
            (rec / "01_harbor_ledger.txt").write_text(
                "Port Authority Dredging Ledger — Quarter 3 2026\n"
                "Total channel volume dredged in Quarter 3 reached 420,000 cubic yards, up 18,000 from Quarter 2.\n"
                "Preliminary annual bathymetric reconciliation showed a -4.1 percent variance on south piers.\n",
                encoding="utf-8",
            )
            bad = t / "bad.md"
            bad.write_text(
                "# Harbor Volume\n\n"
                "Harbor minimalists invoke the -4.1 percent variance to dismiss structural silting [S001].\n"
                "Maritime credit desks repriced terminal leases immediately after the 420,000 figure landed [S001].\n",
                encoding="utf-8",
            )
            rep_bad = run_redline(bad, receipts_dir=rec)
            kinds_bad = {f["kind"] for f in rep_bad["findings"]}
            self.assertIn("PHANTOM_ACTOR_ATTRIBUTION", kinds_bad)

            clean = t / "clean.md"
            clean.write_text(
                "# Harbor Volume\n\n"
                "The Port Authority Dredging Ledger reported 420,000 cubic yards dredged in Quarter 3, "
                "up 18,000 from Quarter 2 [S001].\n"
                "Its preliminary annual bathymetric reconciliation showed a -4.1 percent variance on south piers [S001].\n",
                encoding="utf-8",
            )
            rep_clean = run_redline(clean, receipts_dir=rec)
            self.assertNotIn("PHANTOM_ACTOR_ATTRIBUTION", {f["kind"] for f in rep_clean["findings"]})

    def test_spliced_source_attribution_catches_merged_commentators_and_allows_separate_clauses(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            rec = t / "receipts"
            rec.mkdir()
            (rec / "01_transit_brief_a.txt").write_text(
                "Metro Rail Analysts noted ridership rose to 910,000 daily trips and declared clear network recovery.\n",
                encoding="utf-8",
            )
            (rec / "02_transit_brief_b.txt").write_text(
                "Civic Transit Watch calculated a 142,000 combined commuter rebound across summer lines.\n",
                encoding="utf-8",
            )
            bad = t / "bad.md"
            bad.write_text(
                "# Rail Ridership\n\n"
                'Analysts tallying the 142,000 commuter rebound [S002] rendered an unqualified verdict of '
                '"clear network recovery" [S001].\n',
                encoding="utf-8",
            )
            rep_bad = run_redline(bad, receipts_dir=rec)
            self.assertIn("SPLICED_SOURCE_ATTRIBUTION", {f["kind"] for f in rep_bad["findings"]})

            clean = t / "clean.md"
            clean.write_text(
                "# Rail Ridership\n\n"
                'Metro Rail Analysts pointed to 910,000 daily trips and saw "clear network recovery" [S001]. '
                "Separately, Civic Transit Watch tallied a 142,000 combined commuter rebound [S002].\n",
                encoding="utf-8",
            )
            rep_clean = run_redline(clean, receipts_dir=rec)
            self.assertNotIn("SPLICED_SOURCE_ATTRIBUTION", {f["kind"] for f in rep_clean["findings"]})

    def test_omitted_intermediate_edition_catches_skipped_month_in_consecutive_and_cumulative(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            bad_consec = t / "bad_consec.md"
            bad_consec.write_text(
                "# Reservoir Audits\n\n"
                "Across three consecutive releases on March 5, May 7, and June 4, reservoir storage shifted by "
                "-12,000 acre-feet, -8,000 acre-feet, and +19,000 acre-feet.\n",
                encoding="utf-8",
            )
            rep1 = run_redline(bad_consec)
            self.assertIn("OMITTED_INTERMEDIATE_EDITION", {f["kind"] for f in rep1["findings"]})

            bad_cumul = t / "bad_cumul.md"
            bad_cumul.write_text(
                "# Reservoir Audits\n\n"
                "Releases issued March 5, May 7, and June 4 summed to a net -1,000 acre-feet change.\n",
                encoding="utf-8",
            )
            rep2 = run_redline(bad_cumul)
            self.assertIn("OMITTED_INTERMEDIATE_EDITION", {f["kind"] for f in rep2["findings"]})

            clean = t / "clean.md"
            clean.write_text(
                "# Reservoir Audits\n\n"
                "Across three consecutive monthly releases on April 2, May 7, and June 4, reservoir storage "
                "adjusted by -8,000, +4,000, and +19,000 acre-feet.\n",
                encoding="utf-8",
            )
            rep_clean = run_redline(clean)
            self.assertNotIn("OMITTED_INTERMEDIATE_EDITION", {f["kind"] for f in rep_clean["findings"]})

    def test_scope_or_window_mismatch_catches_all_subpatterns_on_non_bls_fixtures(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            rec = t / "receipts"
            rec.mkdir()
            (rec / "01_clinic_audit.txt").write_text(
                "Regional Clinic Registry — Preliminary Annual Reconciliation (January 2026)\n"
                "Total outpatient visits showed a preliminary downward revision of -14,000 (-0.2 percent).\n"
                "Consensus forecasts expected 80,000 total outpatient clinic visits.\n"
                "Active clinic panel covers 28 percent of regional outpatient volume.\n",
                encoding="utf-8",
            )
            bad = t / "bad.md"
            bad.write_text(
                "# Clinic Reconciliation\n\n"
                "Initial volume reached 112,000, including 98,000 private-sector visits against analyst "
                "expectations of 80,000 [S001].\n"
                "Meanwhile, 14,000 outpatient visits sit missing from the January 2026 baseline [S001].\n"
                "In the December 2026 release, both September and October will complete their second revisions [S001].\n"
                "Early clinic estimates rely on an incomplete 28 percent active sample [S001].\n",
                encoding="utf-8",
            )
            rep_bad = run_redline(bad, receipts_dir=rec)
            scope_hits = [f for f in rep_bad["findings"] if f["kind"] == "SCOPE_OR_WINDOW_MISMATCH"]
            self.assertGreaterEqual(len(scope_hits), 4)

            clean = t / "clean.md"
            clean.write_text(
                "# Clinic Reconciliation\n\n"
                "Total outpatient visits reached 112,000 against consensus expectations of 80,000 [S001].\n"
                "Preliminary annual reconciliation indicated a -14,000 downward revision to the January 2026 "
                "baseline estimate [S001].\n"
                "The clinic panel covers 28 percent of regional outpatient volume [S001].\n",
                encoding="utf-8",
            )
            rep_clean = run_redline(clean, receipts_dir=rec)
            self.assertNotIn("SCOPE_OR_WINDOW_MISMATCH", {f["kind"] for f in rep_clean["findings"]})

    def test_overloaded_opening_cadence_catches_crammed_lead_and_allows_crisp_rhythm(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            bad = t / "bad.md"
            bad.write_text(
                "# Municipal Water Balance\n\n"
                "The district posted 142,000 acre-feet in inflows while revising June up 18,000 from 61,000 to "
                "79,000 and July up 11,000 from 44,000 to 55,000 across 12 basins, leaving municipal bond "
                "analysts celebrating an unprecedented summer surge even though winter snowpack reconciliations "
                "still show an unresolved 9,400-unit metering discrepancy across upland reservoirs.\n",
                encoding="utf-8",
            )
            rep_bad = run_redline(bad)
            self.assertIn("OVERLOADED_OPENING_CADENCE", {f["kind"] for f in rep_bad["findings"]})

            clean = t / "clean.md"
            clean.write_text(
                "# Municipal Water Balance\n\n"
                "Last month I argued that summer inflow reports were eroding on revision. "
                "Friday's hydrological release broke that claim, and I retract it.\n\n"
                "Reservoir gauges revised June inflows upward by 18,000 acre-feet and July by 11,000. "
                "Late telemetry cut both ways.\n",
                encoding="utf-8",
            )
            rep_clean = run_redline(clean)
            self.assertNotIn("OVERLOADED_OPENING_CADENCE", {f["kind"] for f in rep_clean["findings"]})

    def test_t1_dates_multi_citation_self_citation_and_portable_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            rec = t / "receipts"
            rec.mkdir()
            (rec / "01_primary_water.txt").write_text(
                "Water Commission Release (DOC-26-410) — Issued Friday, November 6, 2026\n"
                "Contact desk: (202) 555-0194.\n"
                "Total reservoir inflow rose by 145,000 acre-feet in October.\n"
                "Average canal pressure held steady at 4.2 percent above baseline.\n",
                encoding="utf-8",
            )
            (rec / "02_external_hydro.txt").write_text(
                "HydroWatch Note — November 6, 2026\n"
                "October's 145,000 inflow beat hydrologists' consensus forecast of 65,000 acre-feet.\n",
                encoding="utf-8",
            )
            (rec / "03_standing_dissent_prior_column.md").write_text(
                "PRIVATE DRAFT — NOT PUBLISHED\n\n# Prior Dissent\n\n"
                "My earlier test required October inflows above 110,000 acre-feet on final review.\n",
                encoding="utf-8",
            )
            clean_multi = t / "clean_multi.md"
            clean_multi.write_text(
                "# Water Release\n\n"
                "On November 6, 2026, total reservoir inflow rose by 145,000 acre-feet [S001], "
                "beating the consensus forecast of 65,000 acre-feet by 80,000 [S001, S002].\n"
                "Average canal pressure held steady at 4.2 percent above baseline [S001].\n",
                encoding="utf-8",
            )
            lock_p = t / "clean.claims.lock"
            html_p = t / "clean.html"
            rep_clean = run_redline(clean_multi, receipts_dir=rec, lock_path=lock_p, html_path=html_p)
            kinds_clean = {f["kind"] for f in rep_clean["findings"]}
            self.assertNotIn("NUMERIC_DRIFT", kinds_clean)
            self.assertNotIn("SELF_CITATION_NUMERIC_EVIDENCE", kinds_clean)
            self.assertFalse(rep_clean["lock_path"].startswith("/tmp/"))
            self.assertFalse(rep_clean["html_path"].startswith("/tmp/"))

            # Self-citation ONLY on a numeric sentence must fire SELF_CITATION_NUMERIC_EVIDENCE.
            self_only = t / "self_only.md"
            self_only.write_text(
                "# Water Release\n\n"
                "October inflows needed to clear 110,000 acre-feet across the basin [S003].\n",
                encoding="utf-8",
            )
            rep_self = run_redline(self_only, receipts_dir=rec)
            self.assertIn("SELF_CITATION_NUMERIC_EVIDENCE", {f["kind"] for f in rep_self["findings"]})

            # Genuine numeric drift on a cited primary source MUST STILL BE CAUGHT.
            drifted = t / "drifted.md"
            drifted.write_text(
                "# Water Release\n\n"
                "Total reservoir inflow rose by 295,000 acre-feet in October [S001].\n",
                encoding="utf-8",
            )
            rep_drift = run_redline(drifted, receipts_dir=rec)
            self.assertIn("NUMERIC_DRIFT", {f["kind"] for f in rep_drift["findings"]})

            # P1-1 regression: invented-but-internally-consistent triple MUST NOT bypass NUMERIC_DRIFT.
            invented_triple = t / "invented_triple.md"
            invented_triple.write_text(
                "# Water Release\n\n"
                "Total reservoir inflow was revised up by 70,000, from +500,000 to +570,000 acre-feet in October [S001].\n",
                encoding="utf-8",
            )
            rep_triple = run_redline(invented_triple, receipts_dir=rec)
            self.assertIn("NUMERIC_DRIFT", {f["kind"] for f in rep_triple["findings"]})

            # P1-2 regression: explicit '+' sign with distant 'down' word MUST catch reversed sign vs negative source.
            (rec / "04_deficit_bulletin.txt").write_text(
                "Basin Storage Bulletin — October 2026\n"
                "Net aquifer storage change for July was -10,000 acre-feet while evaporation edged down.\n",
                encoding="utf-8",
            )
            sign_flip = t / "sign_flip.md"
            sign_flip.write_text(
                "# Basin Storage\n\n"
                "Net aquifer storage change for July came in at +10,000 acre-feet while evaporation edged down [S004].\n",
                encoding="utf-8",
            )
            rep_sign = run_redline(sign_flip, receipts_dir=rec)
            self.assertIn("NUMERIC_DRIFT", {f["kind"] for f in rep_sign["findings"]})

            # P2-1 regression: 'If anything...' non-falsifier sentence still catches NUMERIC_DRIFT,
            # and all-self-authored corpus still catches SELF_CITATION_NUMERIC_EVIDENCE.
            if_anything = t / "if_anything.md"
            if_anything.write_text(
                "# Water Release\n\n"
                "If anything, total reservoir inflow in October was revised up to 900,000 acre-feet [S001].\n",
                encoding="utf-8",
            )
            rep_if = run_redline(if_anything, receipts_dir=rec)
            self.assertIn("NUMERIC_DRIFT", {f["kind"] for f in rep_if["findings"]})

            only_self_rec = t / "only_self_rec"
            only_self_rec.mkdir()
            (only_self_rec / "01_standing_dissent_prior_column.md").write_text(
                "PRIVATE DRAFT — NOT PUBLISHED\n\nMy earlier test required 110,000 acre-feet.\n",
                encoding="utf-8",
            )
            only_self_draft = t / "only_self_draft.md"
            only_self_draft.write_text(
                "# Water Release\n\nOctober inflows required 110,000 acre-feet [S001].\n",
                encoding="utf-8",
            )
            rep_only_self = run_redline(only_self_draft, receipts_dir=only_self_rec)
            self.assertIn("SELF_CITATION_NUMERIC_EVIDENCE", {f["kind"] for f in rep_only_self["findings"]})


class TestM15ALessonPromotionAndRevisionLoop(unittest.TestCase):
    """Prove lesson promotion + autonomous multi-pass Pulitzer Revision Loop with mock backend."""

    def test_record_lessons_promotes_pulitzer_classes_without_numeric_drift_pollution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            lessons = t / "editorial_lessons.jsonl"
            f6 = REPO_ROOT / "examples" / "showcase" / "06-bls-dissent-correction"
            rep = run_redline(
                f6 / "draft.md",
                receipts_dir=f6 / "corpus",
            )
            # T1 eliminates all 36 false NUMERIC_DRIFT hits on Edition 1 (leaving at most 1 genuine sign-flip).
            self.assertLessEqual(rep["finding_counts"].get("NUMERIC_DRIFT", 0), 1)
            record_lessons_from_redline(
                lessons,
                rep,
                source_run_id="synthetic-ed1-audit",
                include_classes=PULITZER_DEFECT_CLASSES,
            )
            ok, errs, entries = verify_lessons_chain(lessons)
            self.assertTrue(ok, errs)
            self.assertTrue(entries and entries[-1].get("entry_hash"))
            active = load_active_lessons(lessons)
            self.assertTrue(PULITZER_DEFECT_CLASSES.issubset(set(active.keys())))
            self.assertNotIn("numeric_drift", active)

    def test_autonomous_pulitzer_revision_loop_runs_and_records_pass_event(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            corpus = t / "corpus"
            corpus.mkdir()
            (corpus / "01_grid_audit.txt").write_text(
                "Regional Grid Operator — Monthly Reserve Bulletin (October 2026)\n"
                "Published Friday, November 6, 2026.\n"
                "Peak spinning reserves rose by 480 megawatts in October, clearing the 250-megawatt reliability margin.\n"
                "System operators verified full telemetry across all 14 substations.\n",
                encoding="utf-8",
            )
            lessons = t / "editorial_lessons.jsonl"
            # Seed one Pulitzer defect lesson so pulitzer_learning_active=True
            fake_report = {
                "draft_sha256": "a" * 64,
                "findings": [
                    {
                        "kind": "OVERLOADED_OPENING_CADENCE",
                        "message": "Overloaded opening sentence (82 words, 6 numeric figures).",
                    }
                ],
            }
            record_lessons_from_redline(lessons, fake_report, source_run_id="prior-grid-run")

            out_dir = t / "out"
            traces_dir = t / "traces"
            state_dir = t / "state"
            out_dir.mkdir()
            traces_dir.mkdir()
            state_dir.mkdir()
            cfg = FrontierConfig(
                workspace_root=t,
                output_dir=out_dir,
                traces_dir=traces_dir,
                state_dir=state_dir,
                backend="mock",
                voice="polemicist",
            )
            res = FrontierPipeline(cfg).run(
                corpus,
                run_id="m15a-mock-pulitzer-loop",
                lessons_path=lessons,
            )
            self.assertEqual(res.status, "COMPLETED")
            trace_lines = [
                json.loads(line)
                for line in (traces_dir / "m15a-mock-pulitzer-loop.jsonl").read_text(encoding="utf-8").splitlines()
            ]
            events = [ev["event"] for ev in trace_lines]
            self.assertIn("learned_guardrails_loaded", events)
            self.assertIn("pulitzer_revision_pass", events)

            # Fail-closed regression: _ModelResponseBlocked during revision must fail the run (never deliver prior draft).
            from unittest.mock import patch
            from frontier.pipeline import _ModelResponseBlocked

            orig_ask = FrontierPipeline._ask
            def _block_on_revision(self_pipe, *args, **kwargs):
                if getattr(self_pipe, "_stage", "") == "revision":
                    raise _ModelResponseBlocked("simulated_canary_leak")
                return orig_ask(self_pipe, *args, **kwargs)

            with patch.object(FrontierPipeline, "_ask", _block_on_revision):
                res_blocked = FrontierPipeline(cfg).run(
                    corpus,
                    run_id="m15a-mock-revision-blocked",
                    lessons_path=lessons,
                )
            self.assertEqual(res_blocked.status, "FAILED")
            self.assertIsNone(res_blocked.receipt_path)


class TestM15AOfflineVerifier(unittest.TestCase):
    """Run scripts/verify_m15a.py --offline --json from cwd=/tmp at $0.00."""

    def test_verify_m15a_offline_from_tmp(self) -> None:
        script = REPO_ROOT / "scripts" / "verify_m15a.py"
        self.assertTrue(script.is_file(), f"Missing {script}")
        proc = subprocess.run(
            [sys.executable, "-I", str(script), "--offline", "--json"],
            cwd="/tmp",
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout}\nstderr={proc.stderr}")
        payload = json.loads(proc.stdout)
        self.assertTrue(payload.get("ok"), payload)
        self.assertEqual(payload.get("cost_usd"), 0.0)
        self.assertEqual(payload["pulitzer_defects"]["edition_1_classes_caught"], 5)
        self.assertEqual(payload["pulitzer_defects"]["edition_2_classes_remaining"], 0)
        self.assertLessEqual(payload["pulitzer_defects"]["edition_1_numeric_drift"], 1)
        self.assertEqual(payload["pulitzer_defects"]["edition_2_numeric_drift"], 0)
        self.assertTrue(payload["replay_verification"]["exact_draft_sha256_match"])
        self.assertEqual(payload["replay_verification"]["memory_reversals"], 1)


if __name__ == "__main__":
    unittest.main()
