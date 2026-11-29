"""Milestone 14-B Flagship #6, Portable Audit Resolution, Closed-Loop Lessons Wiring & TRACE_MANIFEST Tests."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from frontier.config import FrontierConfig
from frontier.freshness import is_published_after_as_of
from frontier.learning import record_lesson, retire_lesson
from frontier.pipeline import FrontierPipeline, _resolve_audit_trace, verify_packet
from frontier.publish import publish_packets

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
        with tempfile.TemporaryDirectory(prefix="eb-pub-future-") as tmp:
            t = Path(tmp)
            # Default as_of_utc uses receipt's 2026-11-06T18:00:00Z, NOT wall-clock date -> matches byte-for-byte.
            publish_packets(
                f6_dir / "packet",
                t / "site_default",
                claim_diff=f6_dir / "claim_diff.json",
                claims_lock=f6_dir / "draft.claims.lock",
                workspace_root=REPO_ROOT,
            )
            rerender_default = (t / "site_default" / "articles" / "01-flagship-06-bls-dissent-correction.html").read_text(encoding="utf-8")
            self.assertEqual(committed_art, rerender_default)

            # Explicit future clock >30d after Nov 6 (2026-12-15) properly reflects aging without breaking pinned default.
            publish_packets(
                f6_dir / "packet",
                t / "site_dec15",
                claim_diff=f6_dir / "claim_diff.json",
                claims_lock=f6_dir / "draft.claims.lock",
                as_of_utc="2026-12-15T00:00:00Z",
                workspace_root=REPO_ROOT,
            )
            rerender_future = (t / "site_dec15" / "articles" / "01-flagship-06-bls-dissent-correction.html").read_text(encoding="utf-8")
            self.assertIn("Stale", rerender_future)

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

    def test_temporal_cutoff_end_to_end_excludes_future_source_from_packet_and_conflicts(self):
        self.assertTrue(is_published_after_as_of("2026-11-06T16:53:50Z", "2026-11-06T13:30:00Z"))
        self.assertFalse(is_published_after_as_of("2026-11-06T16:53:50Z", "2026-11-06T18:00:00Z"))
        with tempfile.TemporaryDirectory(prefix="eb-asof-e2e-") as tmp:
            root = Path(tmp).resolve()
            corpus = root / "corpus"
            corpus.mkdir()
            (corpus / "01_past.md").write_text(
                "# Past Report\n\nPublished: 2026-11-05T10:00:00Z\n\nThe audit confirmed payroll rose by 100,000 jobs in October.\n",
                encoding="utf-8",
            )
            (corpus / "02_future.md").write_text(
                "# Future Report\n\nPublished: 2026-11-06T16:53:50Z\n\nThe audit confirmed payroll fell by 50,000 jobs in October.\n",
                encoding="utf-8",
            )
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
            )
            self.assertEqual(out.status, "COMPLETED")
            ev = json.loads((Path(out.output_dir) / "evidence_packet.json").read_text(encoding="utf-8"))
            clean_rels = [s["rel_path"] for s in ev["clean_sources"]]
            excl_rels = [s["rel_path"] for s in ev.get("temporal_excluded_sources", [])]
            self.assertEqual(clean_rels, ["01_past.md"])
            self.assertEqual(excl_rels, ["02_future.md"])
            self.assertNotIn("02_future.md", (Path(out.output_dir) / "editorial_memo.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
