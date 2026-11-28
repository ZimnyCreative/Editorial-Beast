"""Superpowers TDD tests for Phase 5B: eval runner, GeminiDecisionClient, and CLI flags."""

import io
import json
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler
from pathlib import Path

from _local_http import local_http_server
from frontier.cli import main
from frontier.contracts import PersonalVerdict, ReaderGoal, ReaderProfile
from frontier.intent_after import GeminiDecisionClient, evaluate_intent_after
from frontier.intent_before import plan_intent_before
from frontier.safety.guardrails import FirewallBlocked


class EvalAndDecisionTests(unittest.TestCase):
    def test_frontier_eval_cli_passes_offline_zero_cost_suite(self):
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            code = main(["eval", "--json"])
        self.assertEqual(code, 0)
        report = json.loads(stdout.getvalue())
        self.assertTrue(report["ok"])
        self.assertEqual(report["total_cost_usd"], 0.0)
        self.assertEqual(report["passed"], report["total"])
        self.assertGreaterEqual(report["total"], 5)

    def test_gemini_decision_client_loopback_and_firewall(self):
        captured = {}

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                captured["path"] = self.path
                captured["key"] = self.headers.get("x-goog-api-key")
                captured["body"] = json.loads(self.rfile.read(length))
                raw = json.dumps({
                    "selectedOptionId": "4",
                    "rationale": "Draft answers reader goal G1 with opposing perspective.",
                }).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        server = local_http_server(("127.0.0.1", 0), Handler, self.addCleanup)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 2)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)

        profile = ReaderProfile(
            reader_id="ops-1",
            role="SRE Lead",
            goals=(ReaderGoal("G1", "Verify reliability caps"),),
            prior_knowledge="Senior engineer",
            time_budget_minutes=5,
            preferred_voice="polemicist",
        )
        plan = plan_intent_before("Local vs API inference reliability caps", profile)
        verdict = PersonalVerdict("worth your attention", 0.85, ("G1",), "Directly addresses G1 caps.")

        client = GeminiDecisionClient(
            api_key="test-decision-placeholder",
            endpoint_url=f"http://127.0.0.1:{server.server_port}/v1beta/decisions",
        )
        review = evaluate_intent_after(
            plan, profile,
            title="Caps Matter", deck="Audit deck", body="Substantive body discussing G1 reliability caps.",
            verdict=verdict, author_model="gemini-4-carbon",
            reviewer_model="gemini-decision-1", reviewer_role="decision-auditor",
            scorer=client.score,
        )
        self.assertEqual(review.score, 4)
        self.assertEqual(review.action, "publish")
        self.assertEqual(captured["path"], "/v1beta/decisions")
        self.assertEqual(captured["key"], "test-decision-placeholder")
        self.assertEqual(captured["body"]["model"], "gemini-decision-1")

        # External non-Google decision endpoint must be blocked by firewall.
        evil = GeminiDecisionClient(api_key="test-key", endpoint_url="https://evil.example/v1beta/decisions")
        with self.assertRaises(FirewallBlocked):
            evil.score(plan=plan, profile=profile, title="T", deck="D", body="B", verdict=verdict)

    def test_run_cli_accepts_profile_and_voice_flags(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                code = main([
                    "run",
                    "--corpus", "examples/corpus",
                    "--backend", "mock",
                    "--profile", "config/profile.example.json",
                    "--voice", "polemicist",
                    "--run-id", "voice-cli-check",
                    "--state-dir", str(root / "state"),
                    "--output-dir", str(root / "output"),
                    "--traces-dir", str(root / "traces"),
                    "--json",
                ])
            self.assertEqual(code, 0)
            payload = json.loads(stdout.getvalue())
            self.assertEqual(payload["status"], "COMPLETED")


if __name__ == "__main__":
    unittest.main()
