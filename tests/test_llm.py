import json
import os
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from unittest.mock import patch

from _local_http import local_http_server

from frontier.config import FrontierConfig
from frontier.llm import LLMRequest, ReplayError, create_backend
from frontier.safety.audit import AuditTrail
from frontier.safety.budget import BudgetController, BudgetExceededError, ModelPricing
from frontier.safety.guardrails import wrap_untrusted_source
from frontier.safety.killswitch import KillSwitch, KillSwitchTripped


class BackendTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.kill = KillSwitch(self.root / "state")
        self.audit = AuditTrail(self.root / "audit.jsonl", "run")
        self.pricing = ModelPricing(2, 10, 10, 0.1)
        self.trace = self.root / "traces" / "llm_recordings" / "run.jsonl"
        self.request = LLMRequest("evidence", "Use the supplied evidence.", "Local brief.",
                                  512, 0.3, "application/json")
        self.response = {
            "modelVersion": "gemini-4-carbon",
            "candidates": [{"content": {"parts": [{"text": "hidden", "thought": True},
                                                  {"text": "local "}, {"text": "response"}]},
                            "finishReason": "STOP"}],
            "usageMetadata": {"promptTokenCount": 120, "candidatesTokenCount": 8,
                              "thoughtsTokenCount": 16, "cachedContentTokenCount": 20,
                              "totalTokenCount": 144},
        }

    def backend(self, kind, **kwargs):
        budget = BudgetController(self.root / "state", kwargs.pop("run_id", "run"),
                                  kwargs.pop("cost", 1), 5, 120000, 12, self.pricing)
        config = FrontierConfig(workspace_root=self.root, backend=kind,
                                thinking_level="high", pricing=self.pricing,
                                gemini_api_key="offline-placeholder" if kind == "gemini-api" else "",
                                enable_search_grounding=kwargs.pop("grounding", False))
        backend = create_backend(config, self.kill, budget, self.audit, **kwargs)
        return backend, budget

    def server(self, stall=False):
        observed, started, release = [], threading.Event(), threading.Event()
        reply = json.dumps(self.response).encode()

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                observed.append((self.path, dict(self.headers.items()), json.loads(body)))
                started.set()
                if stall:
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(reply)))
                    self.end_headers()
                    release.wait(5)
                else:
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                try:
                    self.wfile.write(reply)
                except OSError:
                    pass

        httpd = local_http_server(("127.0.0.1", 0), Handler, self.addCleanup)
        thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.02})
        thread.start()

        def close():
            release.set()
            httpd.shutdown()
            httpd.server_close()
            thread.join()

        self.addCleanup(close)
        return f"http://127.0.0.1:{httpd.server_port}", observed, started

    def test_mock_is_deterministic_grounded_and_free(self):
        backend, budget = self.backend("mock")
        source = wrap_untrusted_source("field-notes", "Saturday service fell by three trips.",
                                       "abc", nonce="test")
        request = LLMRequest("draft", "Edit the brief.", "Topic: Transit\n" + source)
        first, second = backend.generate(request), backend.generate(request)
        self.assertEqual(first.text, second.text)
        self.assertIn("field-notes", first.text)
        self.assertIn("Saturday service fell by three trips.", first.text)
        self.assertEqual(budget.snapshot()["llm_calls"], 2)
        self.assertEqual(budget.snapshot()["run_cost_usd"], 0)
        self.assertFalse((self.root / "state" / "spend_ledger.jsonl").exists())

    def test_local_api_payload_accounting_recording_and_replay(self):
        url, seen, _ = self.server()
        backend, budget = self.backend("gemini-api", base_url=url, recording_path=self.trace)
        response = backend.generate(self.request)
        self.assertEqual(response.text, "local response")
        self.assertEqual(response.finish_reason, "STOP")
        path, headers, payload = seen[0]
        self.assertEqual(path, "/v1beta/models/gemini-4-carbon:generateContent")
        self.assertEqual({k.lower(): v for k, v in headers.items()}["x-goog-api-key"],
                         "offline-placeholder")
        self.assertEqual(payload, {
            "systemInstruction": {"parts": [{"text": "Use the supplied evidence."}]},
            "contents": [{"role": "user", "parts": [{"text": "Local brief."}]}],
            "generationConfig": {"maxOutputTokens": 512, "temperature": 0.3,
                                 "responseMimeType": "application/json",
                                 "thinkingConfig": {"thinkingLevel": "HIGH"}},
        })
        self.assertEqual(response.usage.thinking_tokens, 16)
        self.assertEqual(response.usage.cached_tokens, 20)
        self.assertEqual(response.usage.total_tokens, 144)
        self.assertAlmostEqual(budget.snapshot()["run_cost_usd"], 0.000442)
        self.assertNotIn("offline-placeholder", self.trace.read_text())
        replay, replay_budget = self.backend("replay", replay_path=self.trace, run_id="replay")
        with self.assertRaises(ReplayError):
            replay.generate(LLMRequest("draft", "", ""))
        result = replay.generate(self.request)
        self.assertEqual(result.text, response.text)
        self.assertEqual(result.finish_reason, response.finish_reason)
        self.assertEqual(result.model, response.model)
        self.assertTrue(result.recorded_or_mock)
        self.assertEqual(result.usage.cost_usd, 0)
        self.assertEqual(replay_budget.snapshot()["run_cost_usd"], 0)
        with self.assertRaises(ReplayError):
            replay.generate(self.request)

    def test_preflight_blocks_before_http(self):
        url, seen, _ = self.server()
        backend, _ = self.backend("gemini-api", base_url=url, cost=0)
        with self.assertRaises(BudgetExceededError):
            backend.generate(self.request)
        self.assertEqual(seen, [])

    def test_grounding_requires_opt_in_and_clean_input(self):
        url, seen, _ = self.server()
        backend, _ = self.backend("gemini-api", base_url=url, grounding=True)
        backend.generate(self.request)
        backend.generate(LLMRequest("draft", "", "Source mentions canary-marker-42."))
        backend.generate(LLMRequest("draft", "", "Text", metadata={"untrusted": True}))
        self.assertEqual(seen[0][2]["tools"], [{"google_search": {}}])
        self.assertNotIn("tools", seen[1][2])
        self.assertNotIn("tools", seen[2][2])

    def test_kill_interrupts_response_in_under_250ms(self):
        url, _, started = self.server(stall=True)
        backend, _ = self.backend("gemini-api", base_url=url)

        def trip():
            if started.wait(2):
                self.tripped_at = time.monotonic()
                self.kill.trip("operator interrupted the request", "test")

        thread = threading.Thread(target=trip)
        thread.start()
        try:
            with self.assertRaises(KillSwitchTripped):
                backend.generate(self.request)
            self.assertLess(time.monotonic() - self.tripped_at, 0.25)
        finally:
            thread.join()

    def test_missing_credentials_and_offline_config(self):
        missing = str(self.root / "missing")
        with patch("frontier.config.os.environ", {"GEMINI_API_KEY_FILE": missing}):
            self.assertEqual(FrontierConfig.load(workspace_root=self.root).gemini_api_key, "")
            with self.assertRaisesRegex(ValueError, "GEMINI_API_KEY"):
                FrontierConfig.load(backend="gemini-api", workspace_root=self.root)
        with patch("frontier.config.os.environ", {"GEMINI_API_KEY_FILE": str(self.root / "fifo")}):
            os.mkfifo(self.root / "fifo", 0o600)
            self.assertEqual(FrontierConfig.load(workspace_root=self.root).backend, "mock")
            with self.assertRaisesRegex(ValueError, "GEMINI_API_KEY_FILE"):
                FrontierConfig.load(backend="gemini-api", workspace_root=self.root)

    def test_no_subscription_cli_in_core(self):
        root = Path(__file__).resolve().parents[1] / "frontier"
        for path in root.rglob("*.py"):
            self.assertNotRegex(path.read_text(), r"\bagy\b")
