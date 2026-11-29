"""Milestone 14-B Flagship #6, Portable Audit Resolution, Closed-Loop Lessons Wiring & TRACE_MANIFEST Tests."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from frontier.config import FrontierConfig
from frontier.freshness import check_packet_freshness, is_published_after_as_of
from frontier.learning import record_lesson, retire_lesson
from frontier.pipeline import FrontierPipeline, _resolve_audit_trace, verify_packet
from frontier.publish import _find_exact_quote_span, publish_packets
from frontier.redline import run_redline

REPO_ROOT = Path(__file__).resolve().parents[1]


class Milestone14BFlagship6Tests(unittest.TestCase):
    def test_verify_m14_offline_passes_from_foreign_cwd_without_repo_writes(self):
        lock_files = (
            REPO_ROOT / "examples" / "showcase" / "06-bls-dissent-correction" / "editorial_lessons.jsonl.lock",
            REPO_ROOT / "examples" / "showcase" / "06-bls-dissent-correction" / "memory_live" / ".memory.lock",
            REPO_ROOT / "examples" / "showcase" / "06-bls-dissent-correction" / "traces" / "flagship-06-bls-dissent-correction.jsonl.lock",
        )
        for lf in lock_files:
            if lf.exists():
                lf.unlink()
        # Run from /tmp (different working directory!) to prove zero cwd dependence.
        proc = subprocess.run(
            [sys.executable, "-I", str(REPO_ROOT / "scripts" / "verify_m14.py"), "--offline", "--json"],
            cwd="/tmp",
            check=True,
            capture_output=True,
            text=True,
            timeout=120,
        )
        for lf in lock_files:
            self.assertFalse(lf.exists(), f"verify_m14.py must not write {lf.name} into the repo")
        payload = json.loads(proc.stdout)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["cost_usd"], 0.0)
        self.assertEqual(payload["corpus_and_falsifier"]["oct_02_control"]["verdict"], "NO_NEW_EDITION_HELD")
        self.assertEqual(payload["corpus_and_falsifier"]["nov_06_trigger"]["verdict"], "FALSIFIER_MET")
        self.assertEqual(payload["corpus_and_falsifier"]["nov_06_trigger"]["september_margin"], "1000")
        self.assertGreater(payload["gather_and_monitors"]["search_queries"], 0)
        self.assertEqual(payload["flagship_06_live"]["voice_score"], 50)
        self.assertEqual(payload["flagship_06_live"]["run_cost_usd"], payload["flagship_06_live"]["receipt_cost_usd"])
        self.assertTrue(payload["flagship_06_live"]["brief_sha256_bound_in_trace"])
        self.assertTrue(payload["flagship_06_live"]["lessons_head_bound_in_trace"])
        self.assertFalse(payload["flagship_06_live"]["bare_benchmark_avg_qualifier_slip"])
        self.assertTrue(payload["flagship_06_live"]["xray_zero_js"])
        self.assertTrue(payload["flagship_06_live"]["xray_rerender_exact_match"])
        self.assertEqual(payload["flagship_06_offline_replay"]["memory_reversals"], 1)
        self.assertTrue(payload["flagship_06_offline_replay"]["draft_sha256_exact_match"])

    def test_publish_packets_is_deterministic_across_future_dates_when_as_of_pinned(self):
        f6_dir = REPO_ROOT / "examples" / "showcase" / "06-bls-dissent-correction"
        committed_art = (f6_dir / "site" / "articles" / "01-flagship-06-bls-dissent-correction.html").read_text(encoding="utf-8")
        self.assertIn("2 Current", committed_art)
        self.assertIn("1 Stale", committed_art)
        self.assertIn("3 Undated", committed_art)
        with tempfile.TemporaryDirectory(prefix="eb-pub-future-") as tmp:
            t = Path(tmp)
            # Mock system clock to Dec 15 (>30d after Nov 6): default publish_packets must pin to receipt's
            # as_of_utc (2026-11-06T18:00:00Z), ignoring wall clock and reproducing committed HTML byte-for-byte.
            with mock.patch("frontier.freshness.utc_now", return_value="2026-12-15T00:00:00Z"):
                publish_packets(
                    f6_dir / "packet",
                    t / "site_default",
                    claim_diff=f6_dir / "claim_diff.json",
                    claims_lock=f6_dir / "draft.claims.lock",
                    workspace_root=REPO_ROOT,
                )
            rerender_default = (t / "site_default" / "articles" / "01-flagship-06-bls-dissent-correction.html").read_text(encoding="utf-8")
            self.assertEqual(committed_art, rerender_default)

            # Explicit future clock >30d after Nov 6 (2026-12-15) must flip both Current sources to Stale (0 Current, 3 Stale, 3 Undated).
            publish_packets(
                f6_dir / "packet",
                t / "site_dec15",
                claim_diff=f6_dir / "claim_diff.json",
                claims_lock=f6_dir / "draft.claims.lock",
                as_of_utc="2026-12-15T00:00:00Z",
                workspace_root=REPO_ROOT,
            )
            rerender_future = (t / "site_dec15" / "articles" / "01-flagship-06-bls-dissent-correction.html").read_text(encoding="utf-8")
            self.assertIn("0 Current", rerender_future)
            self.assertIn("3 Stale", rerender_future)
            self.assertIn("3 Undated", rerender_future)
            self.assertNotIn("2 Current", rerender_future)

    def test_xray_prefers_inline_cited_source_for_duplicate_boilerplate_quotes(self):
        quotes = [
            {"source_id": "S001", "line_start": 677, "text": "An over-the-month employment change of about 122,000 is statistically significant."},
            {"source_id": "S003", "line_start": 703, "text": "An over-the-month employment change of about 122,000 is statistically significant."},
        ]
        sent = 'The November note states: "An over-the-month employment change of about 122,000 is statistically significant." [S003]'
        hit = _find_exact_quote_span(sent, quotes)
        self.assertIsNotNone(hit)
        assert hit is not None
        self.assertEqual(hit[2], "S003:L703")

    def test_external_corpus_freshness_preserves_privacy_and_supports_source_root(self):
        with tempfile.TemporaryDirectory(prefix="eb-ext-ws-") as ws_tmp, tempfile.TemporaryDirectory(prefix="eb-ext-src-") as src_tmp:
            ws = Path(ws_tmp).resolve()
            ext_corpus = Path(src_tmp).resolve()
            doc = ext_corpus / "01_report.md"
            doc.write_text(
                "Published: 2026-11-05\n\n# External Audit\n\nPayrolls rose by 100,000 jobs in October.\n",
                encoding="utf-8",
            )
            cfg = FrontierConfig(
                workspace_root=ws,
                backend="mock",
                state_dir=ws / "state",
                output_dir=ws / "output",
                traces_dir=ws / "traces",
            )
            out = FrontierPipeline(cfg).run(ext_corpus, run_id="ext-fresh", as_of_utc="2026-11-06T18:00:00Z")
            self.assertEqual(out.status, "COMPLETED")
            ev = json.loads((Path(out.output_dir) / "evidence_packet.json").read_text(encoding="utf-8"))
            self.assertTrue(ev["clean_sources"][0]["source_path"].startswith("<external>/"))
            self.assertNotIn(str(ext_corpus), json.dumps(ev))

            # Without source_root: privacy-redacted external path is hash_unverifiable, NOT falsely Missing.
            rep_no_root = check_packet_freshness(Path(out.output_dir), as_of_utc="2026-11-06T18:00:00Z", workspace_root=ws)
            self.assertEqual(rep_no_root["sources"][0]["freshness_status"], "Current")
            self.assertEqual(rep_no_root["summary"]["unverifiable"], 1)
            self.assertTrue(rep_no_root["sources"][0]["hash_unverifiable"])
            self.assertFalse(rep_no_root["sources"][0]["source_missing"])

            # With source_root: hash is verified and drift turns Current -> Stale.
            rep_with_root = check_packet_freshness(
                Path(out.output_dir), as_of_utc="2026-11-06T18:00:00Z", workspace_root=ws, source_root=ext_corpus
            )
            self.assertEqual(rep_with_root["sources"][0]["freshness_status"], "Current")
            self.assertEqual(rep_with_root["summary"]["unverifiable"], 0)
            self.assertFalse(rep_with_root["sources"][0]["hash_unverifiable"])
            self.assertFalse(rep_with_root["sources"][0]["hash_drifted"])

            doc.write_text("Published: 2026-11-05\n\n# External Audit\n\nModified text.\n", encoding="utf-8")
            rep_drifted = check_packet_freshness(
                Path(out.output_dir), as_of_utc="2026-11-06T18:00:00Z", workspace_root=ws, source_root=ext_corpus
            )
            self.assertEqual(rep_drifted["sources"][0]["freshness_status"], "Stale")
            self.assertTrue(rep_drifted["sources"][0]["hash_drifted"])

            # With source_root supplied: deleted file or symlink replacement must turn Current -> Missing (NOT unverifiable).
            doc.unlink()
            rep_deleted = check_packet_freshness(
                Path(out.output_dir), as_of_utc="2026-11-06T18:00:00Z", workspace_root=ws, source_root=ext_corpus
            )
            self.assertEqual(rep_deleted["sources"][0]["freshness_status"], "Missing")
            self.assertTrue(rep_deleted["sources"][0]["source_missing"])
            self.assertFalse(rep_deleted["sources"][0]["hash_unverifiable"])

            outside = ws / "outside.md"
            outside.write_text("Published: 2026-11-05\n\nSymlink target.\n", encoding="utf-8")
            doc.symlink_to(outside)
            rep_symlink = check_packet_freshness(
                Path(out.output_dir), as_of_utc="2026-11-06T18:00:00Z", workspace_root=ws, source_root=ext_corpus
            )
            self.assertEqual(rep_symlink["sources"][0]["freshness_status"], "Missing")
            self.assertTrue(rep_symlink["sources"][0]["source_missing"])
            self.assertFalse(rep_symlink["sources"][0]["hash_unverifiable"])

    def test_trace_manifest_portable_and_all_digests_match_disk(self):
        manifest_path = REPO_ROOT / "examples" / "showcase" / "TRACE_MANIFEST.json"
        raw = manifest_path.read_text(encoding="utf-8")
        self.assertNotIn("/tmp/", raw)
        data = json.loads(raw)
        entries = data["entries"]
        self.assertEqual([e["flagship"] for e in entries], [6, 5, 4, 3, 2, 1])
        for entry in entries:
            for key, val in entry.items():
                if key.endswith("_path") or key == "packet_dir":
                    rel = Path(val)
                    self.assertFalse(rel.is_absolute(), f"{key} must be relative: {val}")
                    self.assertNotIn("..", rel.parts)
                    target = REPO_ROOT / rel
                    self.assertTrue(target.exists(), f"Missing path in TRACE_MANIFEST: {val}")
                if key.endswith("_sha256"):
                    path_key = key[:-7] + "_path"
                    target = REPO_ROOT / entry[path_key]
                    actual = hashlib.sha256(target.read_bytes()).hexdigest()
                    self.assertEqual(actual, val, f"SHA-256 mismatch for {entry[path_key]}")

    def test_bls_2026_oct_receipt_portable_and_verifies(self):
        pkt = REPO_ROOT / "examples" / "showcase" / "bls-2026-oct"
        raw = (pkt / "receipt.json").read_text(encoding="utf-8")
        self.assertNotIn("/tmp/", raw)
        verify_packet(pkt)

    def test_resolve_audit_trace_blocks_relative_parent_traversal_and_symlink_escape(self):
        with tempfile.TemporaryDirectory(prefix="eb-audit-rel-") as tmp:
            root = Path(tmp).resolve()
            outside_trace = root / "run-demo.jsonl"
            outside_trace.write_text("{}\n", encoding="utf-8")
            pkt_parent = root / "nested" / "pkt"
            pkt = pkt_parent / "run-demo"
            pkt.mkdir(parents=True)

            with self.assertRaises(ValueError):
                _resolve_audit_trace(pkt, "../../run-demo.jsonl")

            sym_dir = pkt_parent / "sym"
            sym_dir.symlink_to(root)
            with self.assertRaises(ValueError):
                _resolve_audit_trace(pkt, "sym/run-demo.jsonl")

            sym_file = pkt / "run-demo.jsonl"
            sym_file.symlink_to(outside_trace)
            with self.assertRaises(ValueError):
                _resolve_audit_trace(pkt, "run-demo.jsonl")

    def test_pipeline_lessons_path_fail_closed_preflight_and_retired_waiver(self):
        with tempfile.TemporaryDirectory(prefix="eb-lessons-pipe-") as tmp:
            root = Path(tmp).resolve()
            lessons = root / "editorial_lessons.jsonl"
            entry = record_lesson(
                lessons,
                defect_class="schedule_vs_completion_tense",
                signature="test-seed",
                source_run_id="seed-run",
            )
            cfg = FrontierConfig(
                workspace_root=root,
                backend="mock",
                state_dir=root / "state",
                output_dir=root / "output",
                traces_dir=root / "traces",
            )
            out = FrontierPipeline(cfg).run(
                REPO_ROOT / "examples" / "corpus",
                run_id="mock-lessons-ok",
                lessons_path=lessons,
            )
            self.assertEqual(out.status, "COMPLETED")
            trace_text = Path(out.trace_path).read_text(encoding="utf-8")
            self.assertIn("learned_guardrails_loaded", trace_text)
            self.assertIn(entry["entry_hash"], trace_text)

            # Fully retired ledger (operator waiver) must succeed cleanly with active_count=0 (never fail at Stage 4).
            retire_lesson(lessons, defect_class="schedule_vs_completion_tense", reason="operator waiver test")
            out_retired = FrontierPipeline(cfg).run(
                REPO_ROOT / "examples" / "corpus",
                run_id="mock-lessons-retired",
                lessons_path=lessons,
            )
            self.assertEqual(out_retired.status, "COMPLETED")
            retired_trace = Path(out_retired.trace_path).read_text(encoding="utf-8")
            self.assertIn('"active_count":0', retired_trace)

            with self.assertRaisesRegex(ValueError, "existing non-symlink file"):
                FrontierPipeline(cfg).run(
                    REPO_ROOT / "examples" / "corpus",
                    run_id="mock-lessons-missing",
                    lessons_path=root / "does_not_exist.jsonl",
                )

            sym_lessons = root / "sym_lessons.jsonl"
            sym_lessons.symlink_to(lessons)
            with self.assertRaisesRegex(ValueError, "must not be a symlink"):
                FrontierPipeline(cfg).run(
                    REPO_ROOT / "examples" / "corpus",
                    run_id="mock-lessons-symlink",
                    lessons_path=sym_lessons,
                )

            no_head = root / "no_head.jsonl"
            no_head.write_text(lessons.read_text(encoding="utf-8"), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, r"\.head checkpoint"):
                FrontierPipeline(cfg).run(
                    REPO_ROOT / "examples" / "corpus",
                    run_id="mock-lessons-no-head",
                    lessons_path=no_head,
                )

            lessons.write_text(lessons.read_text(encoding="utf-8").replace("test-seed", "tampered"), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "preflight failed"):
                FrontierPipeline(cfg).run(
                    REPO_ROOT / "examples" / "corpus",
                    run_id="mock-lessons-tampered",
                    lessons_path=lessons,
                )

    def test_temporal_cutoff_end_to_end_excludes_first_source_without_renumbering_in_lessons_check(self):
        self.assertTrue(is_published_after_as_of("2026-11-06T16:53:50Z", "2026-11-06T13:30:00Z"))
        self.assertFalse(is_published_after_as_of("2026-11-06T16:53:50Z", "2026-11-06T18:00:00Z"))
        with tempfile.TemporaryDirectory(prefix="eb-asof-e2e-") as tmp:
            root = Path(tmp).resolve()
            corpus = root / "corpus"
            corpus.mkdir()
            # Put the FUTURE source FIRST (S001) so any naive staging directory copy would renumber S002 -> S001!
            (corpus / "01_future.md").write_text(
                "# Future Report\n\nPublished: 2026-11-06T16:53:50Z\n\nThe audit confirmed payroll fell by 50,000 jobs in October.\n",
                encoding="utf-8",
            )
            (corpus / "02_past.md").write_text(
                "# Past Report\n\nPublished: 2026-11-05T10:00:00Z\n\n"
                "On August 28, 2026, the bureau will publish the preliminary benchmark revision report.\n",
                encoding="utf-8",
            )
            lessons = root / "editorial_lessons.jsonl"
            record_lesson(
                lessons,
                defect_class="schedule_vs_completion_tense",
                signature="test-seed",
                source_run_id="seed-run",
            )
            # Directly verify run_redline preserves S002 ID when S001 is temporally excluded.
            probe_draft = root / "probe_draft.md"
            probe_draft.write_text(
                "On August 28, 2026, the bureau published the preliminary benchmark revision report [S002].\n",
                encoding="utf-8",
            )
            rl = run_redline(
                probe_draft,
                receipts_dir=corpus,
                exclude_source_ids={"S001"},
                lessons_path=lessons,
                record_lessons=False,
            )
            sched = [f for f in rl["findings"] if f["kind"] == "SCHEDULE_VS_COMPLETION_TENSE"]
            self.assertTrue(sched, f"Expected SCHEDULE_VS_COMPLETION_TENSE finding against S002, got {rl['findings']}")
            self.assertEqual(sched[0]["details"]["source_id"], "S002")
            self.assertIn("S002", sched[0]["message"])
            self.assertNotIn("S001", sched[0]["message"])

            # End-to-end pipeline run with lessons_path + first source temporally excluded.
            cfg = FrontierConfig(
                workspace_root=root,
                backend="mock",
                state_dir=root / "state",
                output_dir=root / "output",
                traces_dir=root / "traces",
            )
            out = FrontierPipeline(cfg).run(
                corpus,
                run_id="asof-e2e-check",
                as_of_utc="2026-11-06T13:30:00Z",
                lessons_path=lessons,
            )
            self.assertEqual(out.status, "COMPLETED")
            ev = json.loads((Path(out.output_dir) / "evidence_packet.json").read_text(encoding="utf-8"))
            clean_rels = [s["rel_path"] for s in ev["clean_sources"]]
            clean_ids = [s["source_id"] for s in ev["clean_sources"]]
            excl_rels = [s["rel_path"] for s in ev.get("temporal_excluded_sources", [])]
            self.assertEqual(clean_rels, ["02_past.md"])
            self.assertEqual(clean_ids, ["S002"])
            self.assertEqual(excl_rels, ["01_future.md"])
            self.assertNotIn("01_future.md", (Path(out.output_dir) / "editorial_memo.md").read_text(encoding="utf-8"))

    def test_corpus_dot_leader_table_rows_keep_label_and_values_together(self):
        from frontier.corpus import _quotes, _quotes_from_discourse, VisibleLine
        from frontier.safety.discourse import inspect_with_envelopes

        raw = (
            "Financial activities.................................................... 85 0.9\n"
            "Professional and business services..................................... -76 -0.3\n"
            "Government.............................................................. 99 0.4\n"
        )
        lines = [VisibleLine(line, i, i) for i, line in enumerate(raw.splitlines(), 1)]
        disc = inspect_with_envelopes(raw, "S002", "plain visible")
        for label, quotes in (
            ("direct", _quotes("S002", "0" * 64, raw, raw, ".txt", lines)),
            ("discourse", _quotes_from_discourse("S002", "0" * 64, raw, disc, ".txt")[0]),
        ):
            self.assertEqual(len(quotes), 3, f"{label}: expected 3 intact row quotes, got {quotes}")
            self.assertIn("Financial activities", quotes[0].text)
            self.assertIn("85", quotes[0].text)
            self.assertIn("0.9", quotes[0].text)
            self.assertNotIn("Professional", quotes[0].text)
            self.assertIn("Professional and business services", quotes[1].text)
            self.assertIn("-76", quotes[1].text)
            self.assertIn("-0.3", quotes[1].text)
            self.assertNotIn("85", quotes[1].text)
            self.assertIn("Government", quotes[2].text)
            self.assertIn("99", quotes[2].text)
            self.assertIn("0.4", quotes[2].text)

    def test_claim_diff_ignores_dates_citations_and_provenance_but_catches_real_numeric_changes(self):
        from frontier.claim_diff import run_claim_diff
        from frontier.publish import _extract_non_year_numbers

        # X-Ray number extractor must ignore calendar month-days ("November 6", "August 28") while preserving real counts/rates.
        self.assertEqual(_extract_non_year_numbers("On November 6 and August 28, the notice arrived."), [])
        self.assertEqual(_extract_non_year_numbers("In August 12,000 jobs were added."), ["12,000 jobs"])
        self.assertEqual(_extract_non_year_numbers("In May 4% of firms cut staff."), ["4%"])
        self.assertEqual(_extract_non_year_numbers("In May 5 percentage points separated the tiers."), ["5 percentage points"])
        self.assertEqual(_extract_non_year_numbers("In August 30k positions shifted."), ["30k"])

        with tempfile.TemporaryDirectory(prefix="eb-cdiff-clean-") as tmp:
            t = Path(tmp).resolve()
            v1 = t / "v1.md"
            v2 = t / "v2.md"
            v1.write_text(
                "On October 2, 2026, the threshold stayed at 122,000 jobs [S001].\n\n"
                "## Sources & Provenance\n\n- [S001] `01_report_26_1549.txt` · SHA-256 `abcdef0123456789abcdef0123456789`\n",
                encoding="utf-8",
            )
            v2.write_text(
                "On November 6, 2026, the threshold stayed at 122,000 jobs [S003].\n\n"
                "## Sources & Provenance\n\n- [S002] `02_bench_26_1425.txt` · SHA-256 `1234567890abcdef1234567890abcdef`\n",
                encoding="utf-8",
            )
            diff = run_claim_diff(v1, v2)
            mag_shifts = [c for c in diff["changes"] if c.get("category") == "MAGNITUDE_SHIFT"]
            self.assertEqual(len(mag_shifts), 0, f"Spurious magnitude shifts: {mag_shifts}")

            # Real numeric shifts adjacent to month names, lowercase "may", %, percentage points, suffixes, and backticked ratios/rates MUST still be caught!
            r1 = t / "real_v1.md"
            r2 = t / "real_v2.md"
            r1.write_text(
                "In August 12,000 jobs were added to the district ledger.\n\n"
                "Projected losses may 30 percent exceed the reserve cap.\n\n"
                "The binding floor remained `122,000` jobs under the charter.\n\n"
                "In May 4% of surveyed firms cut seasonal staff.\n\n"
                "In May 5 percentage points separated the regional tiers.\n\n"
                "In August 30k temporary placements entered the roster.\n\n"
                "The compliance window stayed at `30/90` across both cohorts.\n\n"
                "Average inflows held at `122,000/month` during the quarter.\n",
                encoding="utf-8",
            )
            r2.write_text(
                "In August 99,000 jobs were added to the district ledger.\n\n"
                "Projected losses may 50 percent exceed the reserve cap.\n\n"
                "The binding floor remained `30,000` jobs under the charter.\n\n"
                "In May 6% of surveyed firms cut seasonal staff.\n\n"
                "In May 8 percentage points separated the regional tiers.\n\n"
                "In August 50k temporary placements entered the roster.\n\n"
                "The compliance window stayed at `45/90` across both cohorts.\n\n"
                "Average inflows held at `80,000/month` during the quarter.\n",
                encoding="utf-8",
            )
            rdiff = run_claim_diff(r1, r2)
            rmag = [c for c in rdiff["changes"] if c.get("category") == "MAGNITUDE_SHIFT"]
            self.assertEqual(len(rmag), 8, f"Expected all 8 real numeric shifts to be caught, got: {rmag}")


if __name__ == "__main__":
    unittest.main()
