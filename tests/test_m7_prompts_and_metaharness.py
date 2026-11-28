"""Superpowers TDD tests for M7 prompt rules, 30-second glance card, BM25 upgrade, and meta-harness."""

import importlib.util
import tempfile
import unittest
from pathlib import Path

from frontier.config import FrontierConfig
from frontier.pipeline import FrontierPipeline, _memo
from frontier.search import LocalSearchBackend, SearchQuery, _bm25_tokens
from frontier.voice import VoiceAuditResult

REPO_ROOT = Path(__file__).resolve().parents[1]
CORPUS = REPO_ROOT / "examples" / "corpus"


class M7PromptsBM25AndMetaHarnessTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()

    def test_prompts_encode_relative_date_anchoring_and_latest_update_wins_chronology(self):
        voice_text = (REPO_ROOT / "prompts" / "frontier_voice.md").read_text(encoding="utf-8").casefold()
        playbook_text = (REPO_ROOT / "prompts" / "reasoning_playbook.md").read_text(encoding="utf-8").casefold()
        for text in (voice_text, playbook_text):
            self.assertIn("published_at", text)
            self.assertIn("relative", text)
            self.assertIn("latest", text)
            self.assertIn("settled", text)

    def test_editorial_memo_renders_30_second_glance_card_and_none_found_fallback(self):
        cfg = FrontierConfig(workspace_root=self.root)
        outcome = FrontierPipeline(cfg).run(CORPUS, run_id="m7-glance")
        self.assertEqual(outcome.status, "COMPLETED")
        memo_text = (outcome.output_dir / "editorial_memo.md").read_text(encoding="utf-8")
        self.assertIn("## 30-Second Glance Card", memo_text)
        self.assertIn("Context & Goal", memo_text)
        self.assertIn("Stakes & Move", memo_text)
        self.assertIn("Top Watch-Out", memo_text)
        # Glance card must sit at the top before Inquiry rationale.
        self.assertLess(memo_text.index("## 30-Second Glance Card"), memo_text.index("## Inquiry rationale"))

        # Empty watch-out / thesis fields render explicit "None found" rather than filler.
        blank_voice = VoiceAuditResult(
            score=40, max_score=50, passed=True,
            dimensions={"specificity": 8}, verified_quotes_found=1,
            unverified_quotes=[], violations=[], warnings=[],
        )
        sparse_memo = _memo(
            {"question": "", "tension": "", "angle": ""},
            {
                "thesis": {"text": "", "basis": "inference", "quote_ids": []},
                "opposing_positions": [],
                "premise_check": [],
                "falsifier": "",
            },
            blank_voice,
            [],
        )
        self.assertIn("Context & Goal:** None found", sparse_memo)
        self.assertIn("Stakes & Move:** None found", sparse_memo)
        self.assertIn("Top Watch-Out:** None found", sparse_memo)

    def test_bm25_keeps_short_alphanumeric_tokens_and_centers_snippets_around_query(self):
        tokens = _bm25_tokens("AI chip rules in Q3 2026 across EU and G7 markets on 5G")
        for expected in ("ai", "q3", "2026", "eu", "g7", "5g"):
            self.assertIn(expected, tokens)
        for stop in ("in", "on"):
            self.assertNotIn(stop, tokens)

        corpus = self.root / "bm25_corpus"
        corpus.mkdir()
        padding = "Background maritime administration notes regarding general coastal maintenance. " * 20
        (corpus / "ai_q3_2026.md").write_text(
            f"# Long Annual Filing\n\n{padding}\n\n"
            "Critical finding: AI accelerator tariff rebates in Q3 2026 reached 14 percent across EU ports.\n\n"
            f"{padding}\n",
            encoding="utf-8",
        )
        (corpus / "unrelated.md").write_text(
            "# Forestry Notes\n\nTimber harvests remained steady across northern valleys.\n",
            encoding="utf-8",
        )
        hits = LocalSearchBackend(corpus).search(SearchQuery("AI Q3 2026", max_results=3, snippet_max_length=240))
        self.assertEqual(len(hits), 1)
        self.assertIn("ai_q3_2026.md", hits[0].url)
        # Snippet must be query-centered so the deep match (past char 1400) appears inside the 240-char window!
        self.assertIn("Q3 2026", hits[0].snippet)
        self.assertLessEqual(len(hits[0].snippet), 240)

    def test_offline_meta_harness_proves_bm25_mrr_gain_zero_benign_fp_and_voice_f1(self):
        loop_path = REPO_ROOT / "evals" / "meta_harness" / "inner_loop.py"
        self.assertTrue(loop_path.is_file(), "evals/meta_harness/inner_loop.py missing")
        spec = importlib.util.spec_from_file_location("meta_harness_inner_loop", loop_path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        report = mod.run_meta_harness()
        self.assertEqual(report["cost_usd"], 0.0)
        self.assertGreater(report["bm25"]["upgraded_mrr_at_3"], report["bm25"]["baseline_mrr_at_3"])
        self.assertGreater(report["bm25"]["upgraded_snippet_hit_rate"], report["bm25"]["baseline_snippet_hit_rate"])
        self.assertEqual(report["guardrails"]["benign_false_positives"], 0)
        self.assertEqual(report["guardrails"]["f1"], 1.0)
        self.assertEqual(report["voice"]["f1"], 1.0)


if __name__ == "__main__":
    unittest.main()
