"""Hardening tests: malformed provider payloads must not crash backends (no real network)."""

import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from unittest.mock import patch

from _local_http import local_http_server
from frontier.config import FrontierConfig
from frontier.llm import LLMRequest, create_backend
from frontier.safety.audit import AuditTrail
from frontier.safety.budget import BudgetController, ModelPricing
from frontier.safety.killswitch import KillSwitch
from frontier.search import (
    KeenablePublicSearchBackend,
    KeenableSearchBackend,
    SearchQuery,
    TavilySearchBackend,
    _result_items,
)


class ResultItemsTests(unittest.TestCase):
    def test_non_list_results_yield_empty(self):
        for bad in (None, {}, {"a": 1}, "text", 5):
            self.assertEqual(_result_items(bad), [])
        self.assertEqual(_result_items([1]), [1])

    def test_backends_tolerate_non_list_results(self):
        query = SearchQuery("anything")
        for bad in (None, {"x": 1}, "oops"):
            with patch.object(KeenablePublicSearchBackend, "_post", return_value={"results": bad}):
                self.assertEqual(KeenablePublicSearchBackend().search(query), [])
            keyed = KeenableSearchBackend(api_key="k" * 16)
            with patch.object(KeenableSearchBackend, "_request_json", return_value=({"results": bad}, 0.0)):
                self.assertEqual(keyed.search(query), [])
            tav = TavilySearchBackend(api_key="tvly-secret-key")
            with patch.object(TavilySearchBackend, "_post_json", return_value=({"results": bad}, 0.0)):
                self.assertEqual(tav.search(query), [])

    def test_select_mcp_tolerates_malformed_chunks(self):
        keyed = KeenableSearchBackend(api_key="k" * 16)
        chunks = [
            {"type": "text", "text": 5},
            {"type": "text", "text": "[1, 2]"},
            {"type": "text", "text": "\"str\""},
            {"type": "text", "text": '{"results": null}'},
            {"type": "text", "text": '{"results": "x"}'},
            {"type": "text", "text": "not json"},
            {"type": "text", "text": "[" * 100000},
        ]
        payload = {"result": {"content": chunks}}
        with patch.object(KeenableSearchBackend, "call_mcp_tool", return_value=(payload, 0.0)):
            self.assertEqual(keyed.select_mcp("q"), [])


class OpenAICompatibleMalformedTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.pricing = ModelPricing(2, 10, 10, 0.1)

    def _generate(self, reply_obj):
        raw = json.dumps(reply_obj).encode()

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                self.rfile.read(int(self.headers.get("Content-Length", "0")))
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, *args):
                pass

        server = local_http_server(("127.0.0.1", 0), Handler, self.addCleanup)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 2)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        kill = KillSwitch(self.root / "state")
        audit = AuditTrail(self.root / "audit.jsonl", "run")
        budget = BudgetController(self.root / "state", "run", 1, 5, 120000, 12, self.pricing)
        config = FrontierConfig(workspace_root=self.root, backend="openai-compatible", pricing=self.pricing)
        backend = create_backend(config, kill, budget, audit,
                                 base_url=f"http://127.0.0.1:{server.server_port}/v1/chat/completions")
        return backend.generate(LLMRequest("evidence", "sys", "user", 128, 0.1, "text/plain"))

    def test_non_object_shapes_raise_value_error_not_attribute_error(self):
        for bad in ([], ["x"], {"choices": ["str"]}, {"choices": [{"message": "str"}]}):
            with self.assertRaises(ValueError):
                self._generate(bad)

    def test_garbage_usage_falls_back_to_estimates(self):
        reply = {"choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}],
                 "usage": {"prompt_tokens": "lots", "completion_tokens": -9, "total_tokens": [1]}}
        response = self._generate(reply)
        self.assertEqual(response.text, "ok")
        self.assertGreater(response.usage.prompt_tokens, 0)
        self.assertGreater(response.usage.output_tokens, 0)
        self.assertGreaterEqual(response.usage.total_tokens,
                                response.usage.prompt_tokens + response.usage.output_tokens)


if __name__ == "__main__":
    unittest.main()
