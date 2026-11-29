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
from frontier.learning import record_lesson
from frontier.pipeline import FrontierPipeline, _resolve_audit_trace, verify_packet

REPO_ROOT = Path(__file__).resolve().parents[1]


class Milestone14BFlagship6Tests(unittest.TestCase):
    def test_verify_m14_offline_script_passes_at_zero_cost(self):
        proc = subprocess.run(
            [sys.executable, "-I", str(REPO_ROOT / "scripts" / "verify_m14.py"), "--offline", "--json"],
            cwd=str(REPO_ROOT),
            check=True,
            capture_output=True,
            text=True,
            timeout=120,
        )
        payload = json.loads(proc.stdout)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["cost_usd"], 0.0)
        self.assertEqual(payload["corpus_and_falsifier"]["oct_02_control"]["verdict"], "NO_NEW_EDITION_HELD")
        self.assertEqual(payload["corpus_and_falsifier"]["nov_06_trigger"]["verdict"], "FALSIFIER_MET")
        self.assertEqual(payload["corpus_and_falsifier"]["nov_06_trigger"]["september_margin"], "1000")
        self.assertGreater(payload["gather_and_monitors"]["search_queries"], 0)
        self.assertEqual(payload["flagship_06_live"]["voice_score"], 50)
        self.assertTrue(payload["flagship_06_live"]["xray_zero_js"])
        self.assertEqual(payload["flagship_06_offline_replay"]["memory_reversals"], 1)
        self.assertTrue(payload["flagship_06_offline_replay"]["draft_sha256_exact_match"])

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

    def test_resolve_audit_trace_blocks_relative_parent_traversal(self):
        with tempfile.TemporaryDirectory(prefix="eb-audit-rel-") as tmp:
            root = Path(tmp).resolve()
            pkt = root / "pkt" / "run-demo"
            pkt.mkdir(parents=True)
            with self.assertRaises(ValueError):
                _resolve_audit_trace(pkt, "../../run-demo.jsonl")

    def test_pipeline_lessons_path_loads_guardrails_and_rejects_tampered_ledger(self):
        with tempfile.TemporaryDirectory(prefix="eb-lessons-pipe-") as tmp:
            root = Path(tmp).resolve()
            lessons = root / "editorial_lessons.jsonl"
            record_lesson(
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

            # Tamper with lessons file -> pipeline must fail closed (never silently ignore)
            lessons.write_text(lessons.read_text(encoding="utf-8").replace("test-seed", "tampered"), encoding="utf-8")
            cfg2 = FrontierConfig(
                workspace_root=root,
                backend="mock",
                state_dir=root / "state2",
                output_dir=root / "output2",
                traces_dir=root / "traces2",
            )
            out2 = FrontierPipeline(cfg2).run(
                REPO_ROOT / "examples" / "corpus",
                run_id="mock-lessons-tampered",
                lessons_path=lessons,
            )
            self.assertNotEqual(out2.status, "COMPLETED")


if __name__ == "__main__":
    unittest.main()
