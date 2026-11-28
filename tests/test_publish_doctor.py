"""Superpowers TDD tests for frontier publish (static broadsheet) and frontier doctor."""

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from frontier.cli import main
from frontier.config import FrontierConfig
from frontier.pipeline import FrontierPipeline

CORPUS = Path(__file__).resolve().parents[1] / "examples" / "corpus"


class PublishAndDoctorTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()

    def test_publish_generates_offline_broadsheet_with_figma_tokens_and_provenance_drawers(self):
        cfg = FrontierConfig(
            workspace_root=self.root,
            backend="mock",
            state_dir=self.root / "state",
            output_dir=self.root / "output",
            traces_dir=self.root / "traces",
        )
        outcome = FrontierPipeline(cfg).run(CORPUS, run_id="pub-run-1")
        self.assertEqual(outcome.status, "COMPLETED")

        site_dir = self.root / "site"
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            code = main([
                "publish",
                "--output-dir", str(cfg.output_dir),
                "--site-dir", str(site_dir),
                "--json",
            ])
        self.assertEqual(code, 0)
        summary = json.loads(stdout.getvalue())
        self.assertEqual(summary["articles_published"], 1)

        index_html = (site_dir / "index.html").read_text(encoding="utf-8")
        article_path = Path(summary["articles"][0]["html_path"])
        self.assertTrue(article_path.is_file())
        self.assertTrue(article_path.resolve().is_relative_to(site_dir.resolve()))
        article_html = article_path.read_text(encoding="utf-8")

        # Verify exact Pro Figma Broadsheet Light tokens + zero external CDN/JS/tracking.
        for token in ("--paper-canvas:#F7F4EC", "--editorial-red:#B81D24", "--verified-green:#166534"):
            self.assertIn(token, index_html)
            self.assertIn(token, article_html)
        for forbidden in ("https://fonts.googleapis.com", "https://cdn.", "<script src="):
            self.assertNotIn(forbidden, index_html)
            self.assertNotIn(forbidden, article_html)
        # Expandable verified-quote provenance drawers.
        self.assertIn("<details", article_html)
        self.assertIn("S001", article_html)

    def test_doctor_checks_runtime_and_never_reads_or_echoes_secret_bytes(self):
        key_file = self.root / "gemini_key.txt"
        sentinel = "AIzaSyDO_NOT_EVER_ECHO_THIS_SENTINEL_999"
        key_file.write_text(sentinel, encoding="utf-8")
        os.chmod(key_file, 0o600)

        stdout = io.StringIO()
        env = {
            "GEMINI_API_KEY_FILE": str(key_file),
            "KEENABLE_API_KEY": "keen_DO_NOT_ECHO_SENTINEL_888",
        }
        with patch.dict(os.environ, env, clear=False), redirect_stdout(stdout):
            code = main(["doctor", "--json"])
        self.assertEqual(code, 0)
        raw_out = stdout.getvalue()
        self.assertNotIn(sentinel, raw_out)
        self.assertNotIn("keen_DO_NOT_ECHO_SENTINEL_888", raw_out)
        report = json.loads(raw_out)
        self.assertTrue(report["python"]["ok"])
        self.assertTrue(report["replay_fixture"]["ok"])
        self.assertTrue(report["credentials"]["gemini_api_key_present"])
        self.assertTrue(report["credentials"]["keenable_api_key_present"])


if __name__ == "__main__":
    unittest.main()
