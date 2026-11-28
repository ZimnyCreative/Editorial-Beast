"""Milestone 12 Judge Packaging, README Top-20 Contract, CI Sync, and Video Pipeline Tests."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


class Milestone12JudgePackagingTests(unittest.TestCase):
    def test_readme_top_20_lines_match_q4_contract_and_verbatim_flagship4(self):
        readme_lines = (REPO_ROOT / "README.md").read_text(encoding="utf-8").splitlines()
        top20 = "\n".join(readme_lines[:20])
        self.assertIn("Revise. Spike. Halt.", top20)
        self.assertIn("Pulitzer-caliber commentary and criticism", top20)
        self.assertIn("$0.00", top20)
        self.assertIn("python3 -m frontier gauntlet --json", top20)
        self.assertIn("scripts/verify_evolving.py --replay", top20)
        self.assertIn("0/100", top20)

        # Every quoted line in the top-20 Flagship #4 excerpt must appear verbatim in Flagship #4.
        galley = (REPO_ROOT / "examples" / "showcase" / "04_library_fine_amnesty_critic.md").read_text(encoding="utf-8")
        quote_lines = [ln[2:].strip() for ln in readme_lines[:20] if ln.startswith("> ")]
        self.assertEqual(len(quote_lines), 4, "Expected a 4-line pure-galley excerpt from Flagship #4")
        for q in quote_lines:
            self.assertIn(q, galley, f"README top-20 quote not verbatim in Flagship #4: {q!r}")

    def test_advanced_doc_linked_and_ci_runs_full_offline_gate(self):
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("docs/ADVANCED.md", readme)
        self.assertTrue((REPO_ROOT / "docs" / "ADVANCED.md").is_file())

        ci = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        for required in (
            "ruff check .",
            "python3 -m unittest discover -s tests",
            "python3 -m frontier eval --json",
            "python3 -m frontier gauntlet --json",
            "scripts/verify_evolving.py --replay",
            "bash scripts/run_demo.sh",
        ):
            self.assertIn(required, ci, f"CI missing gate: {required}")

    def test_demo_video_pipeline_dry_run_builds_deterministic_storyboard_under_2m48(self):
        with tempfile.TemporaryDirectory(prefix="eb-m12-video-test-") as tmp:
            out_dir = Path(tmp) / "pack"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    str(REPO_ROOT / "scripts" / "render_demo_video.py"),
                    "--out-dir",
                    str(out_dir),
                    "--dry-run",
                    "--json",
                ],
                cwd=str(REPO_ROOT),
                check=True,
                capture_output=True,
                text=True,
                timeout=20,
            )
            payload = json.loads(proc.stdout)
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["scene_count"], 10)
            self.assertLessEqual(payload["total_duration_sec"], 168.0)
            self.assertTrue((out_dir / "storyboard.json").is_file())
            self.assertTrue((out_dir / "storyboard.html").is_file())
            self.assertTrue((out_dir / "ffmpeg_plan.sh").is_file())

            sb = json.loads((out_dir / "storyboard.json").read_text(encoding="utf-8"))
            self.assertEqual(len(sb["scenes"]), 10)
            self.assertLessEqual(sb["total_duration_sec"], 168.0)
            self.assertIn("reversed", json.dumps(sb))
            self.assertIn("refined", json.dumps(sb))
            self.assertIn("7/7 PASS", json.dumps(sb))

    def test_demo_video_pipeline_measured_offline_reports_7_of_7_gauntlet(self):
        with tempfile.TemporaryDirectory(prefix="eb-m12-video-live-test-") as tmp:
            out_dir = Path(tmp) / "pack"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    str(REPO_ROOT / "scripts" / "render_demo_video.py"),
                    "--out-dir",
                    str(out_dir),
                    "--json",
                ],
                cwd=str(REPO_ROOT),
                check=True,
                capture_output=True,
                text=True,
                timeout=60,
            )
            payload = json.loads(proc.stdout)
            self.assertTrue(payload["ok"])
            sb = json.loads((out_dir / "storyboard.json").read_text(encoding="utf-8"))
            self.assertEqual(sb["metrics"]["gauntlet_passed"], 7)
            self.assertEqual(sb["metrics"]["gauntlet_total"], 7)
            self.assertEqual(sb["metrics"]["kill_exit_code"], 130)
            self.assertEqual(sb["metrics"]["evolving_erratum_shift"], "reversed")
            self.assertEqual(sb["metrics"]["evolving_control_shift"], "refined")
            self.assertIn("7/7 PASS", json.dumps(sb))


if __name__ == "__main__":
    unittest.main()
