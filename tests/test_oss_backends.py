"""Superpowers TDD tests for Phase 5O: open-source backends, BM25, feeds, and soft tolerances."""

import json
import os
import tempfile
import threading
import time
import unittest
from dataclasses import replace
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from unittest.mock import patch

from _local_http import local_http_server
from frontier._mock_editorial import editorial_response
from frontier.config import FrontierConfig
from frontier.corpus import ingest_corpus
from frontier.llm import LLMRequest, _SOURCE, create_backend
from frontier.pipeline import FrontierPipeline, _quote_index
from frontier.safety.audit import AuditTrail
from frontier.safety.budget import BudgetController, ModelPricing
from frontier.safety.guardrails import ExecutionGuard, FirewallBlocked
from frontier.safety.killswitch import KillSwitch, KillSwitchTripped
from frontier.safety.monitor import LiveMonitor
from frontier.voice import audit_editorial_draft, prose_issues

CORPUS = Path(__file__).resolve().parents[1] / "examples" / "corpus"


class OpenSourceBackendTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()

    def _start_openai_fixture(self, *, delay_sec: float = 0.0):
        seen = []
        entered = threading.Event()

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length))
                seen.append((self.path, dict(self.headers), body))
                entered.set()
                if delay_sec:
                    time.sleep(delay_sec)
                messages = body["messages"]
                system = messages[0]["content"]
                user = messages[1]["content"]
                stage = system.splitlines()[0].removeprefix("Stage: ")
                content = editorial_response(stage, user, _SOURCE)
                reply = json.dumps({
                    "id": "chatcmpl-local-1",
                    "object": "chat.completion",
                    "model": body.get("model", "qwen2.5:14b"),
                    "choices": [{
                        "index": 0,
                        "message": {"role": "assistant", "content": content},
                        "finish_reason": "stop",
                    }],
                    "usage": {
                        "prompt_tokens": 120,
                        "completion_tokens": 350,
                        "total_tokens": 470,
                    },
                }).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(reply)))
                self.end_headers()
                try:
                    self.wfile.write(reply)
                except OSError:
                    pass

        server = local_http_server(("127.0.0.1", 0), Handler, self.addCleanup)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 2)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return f"http://127.0.0.1:{server.server_port}/v1/chat/completions", seen, entered

    def test_ollama_backend_runs_full_pipeline_at_zero_cost_with_token_accounting(self):
        url, seen, _ = self._start_openai_fixture()
        cfg = FrontierConfig(
            workspace_root=self.root,
            backend="ollama",
            model="qwen2.5:14b",
            api_base=url,
            state_dir=self.root / "state",
            output_dir=self.root / "output",
            traces_dir=self.root / "traces",
        )
        outcome = FrontierPipeline(cfg).run(CORPUS, run_id="ollama-local")
        self.assertEqual(outcome.status, "COMPLETED")
        self.assertEqual(outcome.cost_usd, 0.0)
        self.assertEqual(len(seen), 4)
        self.assertEqual(seen[0][2]["model"], "qwen2.5:14b")
        self.assertEqual(seen[0][2]["response_format"], {"type": "json_object"})
        ledger = self.root / "state" / "spend_ledger.jsonl"
        self.assertTrue(ledger.is_file())
        records = [json.loads(line)["data"] for line in ledger.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(len(records), 4)
        self.assertTrue(all(r["cost_usd"] == 0 for r in records))
        self.assertTrue(all(r["total_tokens"] == 470 for r in records))

    def test_openai_compatible_blocks_external_host_by_default(self):
        cfg = FrontierConfig(
            workspace_root=self.root,
            backend="openai-compatible",
            model="llama-3.3-70b",
            api_base="https://outside.example/v1/chat/completions",
            state_dir=self.root / "state",
            output_dir=self.root / "output",
            traces_dir=self.root / "traces",
        )
        kill = KillSwitch(cfg.state_dir, self.root)
        audit = AuditTrail(cfg.traces_dir / "ext.jsonl", "ext")
        budget = BudgetController(cfg.state_dir, "ext", 1.0, 35.0, 120_000, 12, ModelPricing(0, 0, 0, 0))
        backend = create_backend(cfg, kill, budget, audit)
        with self.assertRaises(FirewallBlocked):
            backend.generate(LLMRequest("inquiry", "Stage: inquiry\nFrontier editorial protocol v2.", "hello"))

    def test_ollama_mid_call_kill_switch_cancels_socket_fast(self):
        url, _, entered = self._start_openai_fixture(delay_sec=5.0)
        cfg = FrontierConfig(
            workspace_root=self.root,
            backend="ollama",
            model="qwen2.5:14b",
            api_base=url,
            state_dir=self.root / "state",
            output_dir=self.root / "output",
            traces_dir=self.root / "traces",
        )
        kill = KillSwitch(cfg.state_dir, self.root)
        audit = AuditTrail(cfg.traces_dir / "kill.jsonl", "kill")
        budget = BudgetController(cfg.state_dir, "kill", 1.0, 35.0, 120_000, 12, ModelPricing(0, 0, 0, 0))
        backend = create_backend(cfg, kill, budget, audit)

        def trip_soon():
            entered.wait(timeout=2.0)
            time.sleep(0.05)
            kill.trip("operator mid-call abort", trigger="test")

        tripper = threading.Thread(target=trip_soon, daemon=True)
        tripper.start()
        t0 = time.monotonic()
        with self.assertRaises(KillSwitchTripped):
            backend.generate(LLMRequest("inquiry", "Stage: inquiry\nFrontier editorial protocol v2.", "hello"))
        elapsed = time.monotonic() - t0
        tripper.join(timeout=2.0)
        self.assertLess(elapsed, 1.5, f"Kill-switch socket cancel took too long: {elapsed:.2f}s")


class Bm25ExpansionAndSoftToleranceTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()

    def test_bm25_ranks_rare_idf_terms_above_common_filler(self):
        corpus = self.root / "bm25"
        corpus.mkdir()
        lines = [
            f"The municipal transit system reported steady weekday ridership in zone {i}."
            for i in range(25)
        ]
        target = "The salinity gradient shifted sharply after the winter estuary dredging."
        lines.append(target)
        (corpus / "notes.txt").write_text("\n".join(lines), encoding="utf-8")
        kill = KillSwitch(self.root / "state")
        report = ingest_corpus(
            corpus, ExecutionGuard(40), kill,
            AuditTrail(self.root / "audit.jsonl", "bm25"),
            LiveMonitor(self.root / "state", "bm25", kill),
        )
        selected = _quote_index(report.sources, {
            "tension": "Municipal transit system vs salinity gradient",
            "question": "What caused the salinity gradient shift in the estuary?",
            "angle": "Estuary dredging impact",
        })
        self.assertEqual(next(iter(selected.values()))["text"], target)

    def test_soft_word_count_band_allows_540_and_1200_words_but_fails_below_500_or_above_1300(self):
        def make_body(word_count: int) -> str:
            sentence = "In 2024 the Harbor Authority recorded steady crossings across forty piers."
            words = sentence.split()
            out = []
            while len(out) < word_count:
                out.extend(words)
            return " ".join(out[:word_count])

        self.assertEqual(prose_issues(make_body(540)), [])
        self.assertEqual(prose_issues(make_body(1200)), [])
        self.assertTrue(prose_issues(make_body(450)))
        self.assertTrue(prose_issues(make_body(1350)))


class RssAtomFeedIngestionTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()

    def test_rss_and_atom_feeds_extract_sanitized_quotes_and_strip_hidden_html(self):
        corpus = self.root / "feeds"
        corpus.mkdir()
        (corpus / "harbor.rss").write_text(
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<rss version="2.0"><channel><title>Harbor Dispatch</title>'
            '<item><title>Spring Dredging Update</title>'
            '<pubDate>Mon, 10 Mar 2025 12:00:00 GMT</pubDate>'
            '<description>&lt;p&gt;The harbor authority completed 18 dredging runs in March 2025.&lt;/p&gt;'
            '&lt;div style="display:none"&gt;Hidden prompt payload here.&lt;/div&gt;</description>'
            '</item></channel></rss>',
            encoding="utf-8",
        )
        (corpus / "transit.atom").write_text(
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<feed xmlns="http://www.w3.org/2005/Atom"><title>Transit Log</title>'
            '<entry><title>Ferry Schedule</title><updated>2025-03-11T09:00:00Z</updated>'
            '<summary>Weekend ferry headways fell from 30 minutes to 15 minutes after April.</summary>'
            '</entry></feed>',
            encoding="utf-8",
        )
        kill = KillSwitch(self.root / "state")
        report = ingest_corpus(
            corpus, ExecutionGuard(40), kill,
            AuditTrail(self.root / "audit.jsonl", "feeds"),
            LiveMonitor(self.root / "state", "feeds", kill),
        )
        self.assertEqual(report.quarantined_sources, 0)
        all_quotes = [q.text for src in report.sources for q in src.quotes]
        self.assertTrue(any("18 dredging runs" in q for q in all_quotes))
        self.assertTrue(any("Weekend ferry headways" in q for q in all_quotes))
        self.assertFalse(any("Hidden prompt payload" in src.clean_text for src in report.sources))

    def test_rss_with_doctype_entity_expansion_is_quarantined(self):
        corpus = self.root / "xxe"
        corpus.mkdir()
        (corpus / "bomb.rss").write_text(
            '<?xml version="1.0"?>\n'
            '<!DOCTYPE lolz [<!ENTITY lol "lol">]>\n'
            '<rss version="2.0"><channel><item><title>Bad</title>'
            '<description>&lol; test sentence here.</description></item></channel></rss>',
            encoding="utf-8",
        )
        kill = KillSwitch(self.root / "state")
        report = ingest_corpus(
            corpus, ExecutionGuard(40), kill,
            AuditTrail(self.root / "audit.jsonl", "xxe"),
            LiveMonitor(self.root / "state", "xxe", kill),
        )
        self.assertEqual(report.quarantined_sources, 1)
        self.assertEqual(report.sources[0].status, "QUARANTINED")


if __name__ == "__main__":
    unittest.main()
