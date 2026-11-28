import json
import os
import select
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from dataclasses import replace
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from unittest.mock import patch

from _local_http import local_http_server

from frontier.cli import main
from frontier.config import FrontierConfig
from frontier.llm import GeminiApiError, LLMRequest, ReplayError, create_backend
from frontier.safety.audit import AuditTrail
from frontier.safety.budget import BudgetController, BudgetExceededError, ModelPricing
from frontier.safety.guardrails import FirewallBlocked, wrap_untrusted_source
from frontier.safety.killswitch import KillSwitch, KillSwitchTripped


class BackendTests(unittest.TestCase):
    def setUp(self):
        tmp_base = "/dev/shm" if (Path("/dev/shm").is_dir() and os.access("/dev/shm", os.W_OK)) else None
        work = tempfile.TemporaryDirectory(dir=tmp_base)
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

    def server(self, stall=False, statuses=(), error_payload=None):
        observed, started, release = [], threading.Event(), threading.Event()
        reply = json.dumps(self.response).encode()

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                observed.append((self.path, dict(self.headers.items()), json.loads(body)))
                started.set()
                status = statuses[len(observed) - 1] if len(observed) <= len(statuses) else 200
                if status != 200:
                    self.send_response(status)
                    error_body = json.dumps(error_payload).encode() if error_payload else b""
                    self.send_header("Content-Length", str(len(error_body)))
                    self.end_headers()
                    if error_body:
                        self.wfile.write(error_body)
                    return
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
        backend, budget = self.backend("gemini-api", base_url=url)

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

        snapshot = budget.snapshot()
        self.assertFalse(snapshot["paid_request_pending"])
        self.assertGreater(snapshot["run_cost_usd"], 0)
        self.assertEqual(snapshot["llm_calls"], 1)
        ledger = self.ledger()
        self.assertEqual([row["event"] for row in ledger], ["reserve", "settle"])
        self.assertEqual(ledger[0]["data"]["cost_usd"], ledger[1]["data"]["cost_usd"])
        self.assertEqual(main(["resume", "--clear", "--state-dir", str(self.root / "state")]), 0)
        self.kill = KillSwitch(self.root / "state")
        next_url, _, _ = self.server()
        next_run, next_budget = self.backend("gemini-api", base_url=next_url, run_id="next")
        self.assertEqual(next_run.generate(self.request).finish_reason, "STOP")
        self.assertGreater(next_budget.snapshot()["total_cost_usd"], snapshot["run_cost_usd"])

    def ledger(self):
        result, rows = AuditTrail(self.root / "state" / "spend_ledger.jsonl",
                                  "spend-ledger").read_verified()
        self.assertTrue(result.ok)
        return rows

    def test_predispatch_connection_error_releases_reservation(self):
        backend, budget = self.backend("gemini-api", base_url="http://127.0.0.1:1")
        with patch("frontier.llm._Cancellation.connect", side_effect=ConnectionRefusedError):
            with self.assertRaises(GeminiApiError):
                backend.generate(self.request)
        self.assertEqual([row["event"] for row in self.ledger()], ["reserve", "release"])
        self.assertFalse(budget.snapshot()["paid_request_pending"])
        self.assertEqual(budget.snapshot()["total_cost_usd"], 0)

    def test_null_counts_and_absent_usage_close_reservations(self):
        self.response["usageMetadata"] = {"promptTokenCount": None, "candidatesTokenCount": None,
                                          "thoughtsTokenCount": None,
                                          "cachedContentTokenCount": None, "totalTokenCount": None}
        url, _, _ = self.server()
        backend, budget = self.backend("gemini-api", base_url=url)
        self.assertEqual(backend.generate(self.request).usage.total_tokens, 0)
        self.assertEqual(budget.snapshot()["run_cost_usd"], 0)
        self.response["usageMetadata"] = None
        url, _, _ = self.server()
        backend, _ = self.backend("gemini-api", base_url=url)
        self.assertGreater(backend.generate(self.request).usage.cost_usd, 0)
        self.assertEqual([row["event"] for row in self.ledger()],
                         ["reserve", "paid_usage", "reserve", "settle"])
        self.assertFalse(budget.snapshot()["paid_request_pending"])

    def test_transient_http_failure_retries_without_charging_error_body(self):
        url, seen, _ = self.server(statuses=(503, 429))
        backend, budget = self.backend("gemini-api", base_url=url)
        self.assertEqual(backend.generate(self.request).finish_reason, "STOP")
        self.assertEqual(len(seen), 3)
        self.assertEqual([row["event"] for row in self.ledger()],
                         ["reserve", "release", "reserve", "release", "reserve", "paid_usage"])
        self.assertAlmostEqual(budget.snapshot()["run_cost_usd"], .000442)

    def test_transient_response_with_usage_is_charged_before_retry(self):
        url, seen, _ = self.server(statuses=(503,), error_payload={
            "usageMetadata": {"promptTokenCount": 100, "thoughtsTokenCount": 50},
        })
        backend, budget = self.backend("gemini-api", base_url=url)
        self.assertEqual(backend.generate(self.request).finish_reason, "STOP")
        self.assertEqual(len(seen), 2)
        self.assertEqual([row["event"] for row in self.ledger()],
                         ["reserve", "paid_usage", "reserve", "paid_usage"])
        self.assertAlmostEqual(budget.snapshot()["run_cost_usd"], .001142)

    def test_kill_during_backoff_stops_before_retry(self):
        url, seen, _ = self.server(statuses=(503,))
        backend, budget = self.backend("gemini-api", base_url=url)
        entered = threading.Event()
        backoff = backend._backoff

        def mark_backoff(*args):
            entered.set()
            backoff(*args)

        def trip():
            if entered.wait(2):
                self.kill.trip("operator interrupted the backoff", "test")

        worker = threading.Thread(target=trip)
        worker.start()
        try:
            with patch.object(backend, "_backoff", side_effect=mark_backoff):
                with self.assertRaises(KillSwitchTripped):
                    backend.generate(self.request)
        finally:
            worker.join(timeout=3)
        self.assertEqual(len(seen), 1)
        self.assertFalse(budget.snapshot()["paid_request_pending"])

    def test_response_timeout_settles_dispatched_request(self):
        url, seen, _ = self.server(stall=True)
        backend, budget = self.backend("gemini-api", base_url=url)
        backend.config = replace(backend.config, step_timeout_sec=0.8)
        with self.assertRaises(GeminiApiError):
            backend.generate(self.request)
        self.assertEqual(len(seen), 1)
        self.assertFalse(budget.snapshot()["paid_request_pending"])
        self.assertEqual([row["event"] for row in self.ledger()], ["reserve", "settle"])

    def test_allowlist_restricts_official_endpoint_before_reservation(self):
        with patch.dict(os.environ, {"FRONTIER_ALLOWED_DOMAINS": "allowed.example"}, clear=True):
            config = FrontierConfig.load(workspace_root=self.root)
        config = replace(config, backend="gemini-api", gemini_api_key="offline-placeholder")
        _, budget = self.backend("mock")
        with patch("frontier.llm._urllib_transport") as transport:
            backend = create_backend(config, self.kill, budget, self.audit)
            with self.assertRaises(FirewallBlocked):
                backend.generate(self.request)
        transport.assert_not_called()
        self.assertFalse(budget.snapshot()["paid_request_pending"])

    def test_thinking_level_environment_and_cli_override(self):
        with patch.dict(os.environ, {"GEMINI_THINKING_LEVEL": "low"}, clear=True):
            config = FrontierConfig.load(workspace_root=self.root)
            override = FrontierConfig.load(workspace_root=self.root, thinking_level="medium")
        _, budget = self.backend("mock")
        for value, expected in ((config, "LOW"), (override, "MEDIUM")):
            value = replace(value, backend="gemini-api", gemini_api_key="offline-placeholder")
            backend = create_backend(value, self.kill, budget, self.audit)
            self.assertEqual(backend._payload(self.request)["generationConfig"]["thinkingConfig"],
                             {"thinkingLevel": expected})

    def test_orphaned_request_can_be_settled_by_operator(self):
        url, _, _ = self.server()
        backend, budget = self.backend("gemini-api", base_url=url)
        child_code = """
import sys
import threading
from pathlib import Path
from frontier.safety.budget import BudgetController, ModelPricing

budget = BudgetController(Path(sys.argv[1]), "run", 1, 5, 1000, 12, ModelPricing(2, 10, 10, 0.1))
with budget.paid_request_lock():
    budget.preflight_check("inquiry", 100, 100, True)
    print("reserved", flush=True)
    threading.Event().wait()
"""
        command = ["budget", "settle", "--state-dir", str(self.root / "state"),
                   "--reason", "Recovered after process exit"]
        with subprocess.Popen([sys.executable, "-c", child_code, str(self.root / "state")],
                              stdout=subprocess.PIPE, text=True) as child:
            try:
                self.assertTrue(select.select([child.stdout], [], [], 5)[0])
                self.assertEqual(child.stdout.readline().strip(), "reserved")
                self.assertEqual(main(command), 1)
                self.assertTrue(budget.snapshot()["paid_request_pending"])
            finally:
                child.kill()
                child.wait(timeout=5)
        self.assertEqual(main(command), 0)
        self.assertFalse(budget.snapshot()["paid_request_pending"])
        self.assertAlmostEqual(budget.snapshot()["run_cost_usd"], .0012)
        self.assertEqual(backend.generate(self.request).finish_reason, "STOP")
        self.assertEqual(self.ledger()[1]["data"]["reason"], "Recovered after process exit")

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
