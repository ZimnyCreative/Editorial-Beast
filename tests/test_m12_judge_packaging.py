"""Milestone 12 Judge Packaging, README Top-20 Contract, CI Sync, and Video Pipeline Tests."""

from __future__ import annotations

import json
import os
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
        self.assertIn("$0.05–$0.11", top20)
        self.assertIn("python3 -m frontier gauntlet --json", top20)
        self.assertIn("scripts/verify_evolving.py --replay", top20)
        self.assertIn("0/100", top20)

        # Every quoted line in the top-20 Flagship #4 excerpt must appear verbatim in Flagship #4.
        galley = (REPO_ROOT / "examples" / "showcase" / "04_library_fine_amnesty_critic.md").read_text(encoding="utf-8")
        quote_lines = [ln[2:].strip() for ln in readme_lines[:20] if ln.startswith("> ")]
        self.assertEqual(len(quote_lines), 4, "Expected a 4-line pure-galley excerpt from Flagship #4")
        for q in quote_lines:
            self.assertIn(q, galley, f"README top-20 quote not verbatim in Flagship #4: {q!r}")

    def test_advanced_doc_linked_and_ci_runs_full_offline_gate_with_readonly_permissions(self):
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("docs/ADVANCED.md", readme)
        self.assertTrue((REPO_ROOT / "docs" / "ADVANCED.md").is_file())

        ci = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        for required in (
            "permissions:\n  contents: read",
            "ruff check .",
            "python3 -m unittest discover -s tests",
            "python3 -m frontier eval --json",
            "python3 -m frontier gauntlet --json",
            "scripts/verify_evolving.py --replay",
            "bash scripts/run_demo.sh",
        ):
            self.assertIn(required, ci, f"CI missing gate: {required}")

    def test_demo_video_dry_run_marks_unmeasured_and_blocks_render_mp4(self):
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
            self.assertFalse(payload["measured"])
            self.assertEqual(payload["scene_count"], 10)
            self.assertLessEqual(payload["total_duration_sec"], 168.0)

            sb_text = (out_dir / "storyboard.json").read_text(encoding="utf-8")
            self.assertIn("NOT MEASURED", sb_text)
            self.assertNotIn("7/7 PASS", sb_text)

            # Combining --dry-run and --render-mp4 must be refused (exit 2).
            refused = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    str(REPO_ROOT / "scripts" / "render_demo_video.py"),
                    "--out-dir",
                    str(out_dir),
                    "--dry-run",
                    "--render-mp4",
                    "--json",
                ],
                cwd=str(REPO_ROOT),
                check=False,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(refused.returncode, 2)
            self.assertFalse(json.loads(refused.stdout)["ok"])

    def test_demo_video_rejects_symlink_and_group_writable_out_dir(self):
        with tempfile.TemporaryDirectory(prefix="eb-m12-video-sec-") as tmp:
            real_dir = Path(tmp) / "real"
            real_dir.mkdir(mode=0o700)
            link_dir = Path(tmp) / "link"
            link_dir.symlink_to(real_dir)
            res_link = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    str(REPO_ROOT / "scripts" / "render_demo_video.py"),
                    "--out-dir",
                    str(link_dir),
                    "--dry-run",
                    "--json",
                ],
                cwd=str(REPO_ROOT),
                check=False,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertNotEqual(res_link.returncode, 0)

            open_dir = Path(tmp) / "open"
            open_dir.mkdir()
            os.chmod(open_dir, 0o775)
            res_open = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    str(REPO_ROOT / "scripts" / "render_demo_video.py"),
                    "--out-dir",
                    str(open_dir),
                    "--dry-run",
                    "--json",
                ],
                cwd=str(REPO_ROOT),
                check=False,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertNotEqual(res_open.returncode, 0)

    def test_demo_video_measured_offline_extracts_real_replay_data_and_safe_ffmpeg_plan(self):
        with tempfile.TemporaryDirectory(prefix="eb-m12-video-live-test-") as tmp:
            # Include an apostrophe in the output dir path to test P2-5 path safety!
            out_dir = Path(tmp) / "judge's_pack"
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
            self.assertTrue(payload["measured"])
            sb = json.loads((out_dir / "storyboard.json").read_text(encoding="utf-8"))
            self.assertEqual(sb["metrics"]["gauntlet_passed"], 7)
            self.assertEqual(sb["metrics"]["gauntlet_total"], 7)
            self.assertEqual(sb["metrics"]["kill_exit_code"], 130)
            self.assertTrue(sb["metrics"]["kill_packet_verified"])
            self.assertEqual(sb["metrics"]["evolving"]["erratum_shift"], "reversed")
            self.assertEqual(sb["metrics"]["evolving"]["control_shift"], "refined")

            # Verify authentic Day-1 replay falsifier text (not hardcoded placeholder) and line-width wrap.
            scene4 = sb["scenes"][3]
            scene4_body = "\n".join(scene4["body_lines"])
            self.assertIn("Elena Morales", scene4_body)
            for s in sb["scenes"]:
                for ln in s["body_lines"]:
                    self.assertLessEqual(len(ln), 82, f"Scene {s['index']} line exceeds 82 chars: {ln!r}")

            # Verify P1-4 expansion=none & P2-5 relative textfile/concat paths.
            plan_text = (out_dir / "ffmpeg_plan.sh").read_text(encoding="utf-8")
            self.assertGreaterEqual(plan_text.count("expansion=none"), 40)
            self.assertIn("textfile=scenes/scene_01_body.txt:expansion=none", plan_text)
            concat_text = (out_dir / "concat.txt").read_text(encoding="utf-8")
            self.assertIn("file 'clips/scene_01.mp4'", concat_text)


if __name__ == "__main__":
    unittest.main()
