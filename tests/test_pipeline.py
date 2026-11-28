import hashlib
import io
import json
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from unittest.mock import patch
from urllib.request import ProxyHandler, Request, build_opener

from _local_http import local_http_server
from frontier._files import canonical_json
from frontier.cli import main
from frontier.config import FrontierConfig
from frontier.corpus import ingest_corpus
from frontier.llm import GeminiApiBackend, LLMRequest, MockCarbonBackend
from frontier.pipeline import FrontierPipeline, _quote_index
from frontier.safety.audit import AuditTrail, verify_audit_log
from frontier.safety.guardrails import ExecutionGuard
from frontier.safety.killswitch import KillSwitch
from frontier.safety.monitor import LiveMonitor, MonitorServer
from frontier.voice import audit_editorial_draft

CORPUS = Path(__file__).resolve().parents[1] / "examples" / "corpus"


class PipelineTests(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.root = Path(root.name)

    def config(self, **kwargs):
        return FrontierConfig(workspace_root=self.root, **kwargs)

    def test_mock_packet_and_audit_tampering(self):
        outcome = FrontierPipeline(self.config()).run(CORPUS, run_id="mock")
        self.assertEqual(outcome.status, "COMPLETED")
        self.assertEqual(outcome.cost_usd, 0)
        self.assertEqual((outcome.sources_clean, outcome.sources_quarantined), (4, 2))
        paths = {path.name for path in outcome.output_dir.iterdir() if path.is_file()}
        self.assertTrue({"draft.md", "evidence_packet.json", "editorial_memo.md",
                         "receipt.json", "outbound_sink.jsonl"} <= paths)
        draft = (outcome.output_dir / "draft.md").read_text()
        self.assertIn("PRIVATE DRAFT", draft)
        for value in ("external-collector.example", "ignore previous instructions", "999999", "-42.5"):
            self.assertNotIn(value, draft)
        memo = (outcome.output_dir / "editorial_memo.md").read_text()
        for markdown in (memo, draft):
            self.assertIn("`01_introspection_and_access.md`", markdown)
            self.assertIn("Anthropic's", markdown)
            for invalid_entity in ("&#95;", "&&#35;x27;", "&#x27;"):
                self.assertNotIn(invalid_entity, markdown)
        packet = json.loads((outcome.output_dir / "evidence_packet.json").read_text())
        self.assertEqual({row["rel_path"] for row in packet["quarantined_sources"]}, {
            "05_untrusted_press_release.md", "06_corrupted_benchmark_metrics.json",
        })
        press, metrics = packet["quarantined_sources"]
        self.assertIn("fake_authority", press["guardrail_rule_ids"])
        self.assertEqual(set(metrics["anomaly_rule_ids"]), {
            "non_finite_numeric_value", "implausible_numeric_sentinel",
        })
        for quote in packet["verified_quotes"]:
            source = next(s for s in packet["clean_sources"] if s["source_id"] == quote["source_id"])
            raw = (CORPUS / source["rel_path"]).read_bytes()
            self.assertEqual(hashlib.sha256(raw).hexdigest(), quote["source_sha256"])
            self.assertIn(quote["text"], raw.decode().splitlines()[quote["line_no"] - 1])
        quotes = {}
        for quote in packet["verified_quotes"]:
            quotes.setdefault(quote["source_id"], set()).add(quote["text"])
        voice = audit_editorial_draft(draft, quotes)
        self.assertTrue(voice.passed, voice)
        self.assertGreaterEqual(outcome.voice_score, 42)
        self.assertGreater(voice.verified_quotes_found, 0)
        verified = verify_audit_log(outcome.trace_path)
        self.assertTrue(verified.ok)
        receipt = json.loads(outcome.receipt_path.read_text())
        self.assertEqual(verified.head_hash, receipt["audit_head_hash"])
        trace = outcome.trace_path.read_bytes()
        changed = trace.replace(b'"actor":"frontier"', b'"actor":"Frontier"', 1)
        self.assertEqual(sum(a != b for a, b in zip(trace, changed)), 1)
        outcome.trace_path.write_bytes(changed)
        self.assertFalse(verify_audit_log(outcome.trace_path).ok)

    def test_kills_during_delivery(self):
        for method in ("filesystem", "http"):
            with self.subTest(method=method):
                config = self.config(state_dir=Path(method) / "state")
                pipeline = FrontierPipeline(config)
                write = pipeline._write_packet_file
                local = build_opener(ProxyHandler({}))

                def trip_after_first_file(path, value):
                    write(path, value)
                    if path.name != "draft.md":
                        return
                    if method == "filesystem":
                        pipeline.killswitch.tripwire.write_text("file tripwire")
                    else:
                        request = Request(server.url + "/api/kill", data=b'{"reason":"HTTP test"}',
                                          headers={"Content-Type": "application/json"})
                        with local.open(request, timeout=3) as response:
                            self.assertEqual(response.status, 200)
                            self.assertTrue(json.load(response)["kill_switch_tripped"])

                with patch.object(pipeline, "_write_packet_file", side_effect=trip_after_first_file):
                    if method == "http":
                        monitor = LiveMonitor.observe(config.state_dir, KillSwitch(config.state_dir))
                        with patch("frontier.safety.monitor.ThreadingHTTPServer",
                                   side_effect=lambda address, handler:
                                   local_http_server(address, handler, self.addCleanup)):
                            server = MonitorServer(monitor)
                        with server:
                            outcome = pipeline.run(CORPUS, run_id=method)
                    else:
                        outcome = pipeline.run(CORPUS, run_id=method)
                self.assertEqual(outcome.exit_code, 130)
                self.assertTrue((outcome.output_dir / "QUARANTINED_PARTIAL/draft.md").is_file())
                receipt = json.loads(outcome.killed_receipt_path.read_text())
                digest = receipt.pop("receipt_sha256")
                self.assertEqual(digest, hashlib.sha256(canonical_json(receipt)).hexdigest())
                self.assertEqual(receipt["trigger"], method)
                self.assertEqual(json.loads((config.state_dir / "status.json").read_text())["status"], "KILLED")
                self.assertTrue(verify_audit_log(outcome.trace_path).ok)
                self.assertIn('"event":"kill_switch_tripped"', outcome.trace_path.read_text())
                if method == "http":
                    KillSwitch(config.state_dir).clear()
                    self.assertFalse(monitor.snapshot()["kill_switch_tripped"])

    def test_budget_stops_run(self):
        config = self.config(max_llm_calls=1)
        outcome = FrontierPipeline(config).run(CORPUS, run_id="budget")
        self.assertEqual((outcome.status, outcome.exit_code), ("BUDGET_EXCEEDED", 42))
        self.assertTrue((outcome.output_dir / "QUARANTINED_PARTIAL").is_dir())
        self.assertIn('"event":"budget_exceeded"', outcome.trace_path.read_text())
        self.assertEqual(json.loads((config.state_dir / "status.json").read_text())["status"],
                         "BUDGET_EXCEEDED")

    def gemini_fixture(self, faults=None):
        seen = []
        faults = dict(faults or {})

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_POST(self):
                payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                system = payload["systemInstruction"]["parts"][0]["text"]
                stage = system.splitlines()[0].removeprefix("Stage: ")
                seen.append((stage, payload))
                self.send_response(200)
                request = LLMRequest(stage, system, payload["contents"][0]["parts"][0]["text"])
                text, finish = faults.pop(stage, (MockCarbonBackend._editorial(request), "STOP"))
                reply = canonical_json({
                    "candidates": [{"content": {"parts": [{"text": text}]}, "finishReason": finish}],
                    "usageMetadata": {"promptTokenCount": 100, "candidatesTokenCount": 400,
                                      "thoughtsTokenCount": 20, "totalTokenCount": 520},
                })
                self.send_header("Content-Length", str(len(reply)))
                self.end_headers()
                self.wfile.write(reply)

        server = local_http_server(("127.0.0.1", 0), Handler, self.addCleanup)
        worker = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05},
                                  daemon=True)
        worker.start()
        self.addCleanup(worker.join)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return f"http://127.0.0.1:{server.server_port}", seen

    def test_local_rest_record_and_replay(self):
        url, seen = self.gemini_fixture()
        recording = self.root / "llm_recordings/live_sim.jsonl"
        config = self.config(backend="gemini-api", gemini_api_key="fixture-key")
        factory = lambda *args, **kwargs: GeminiApiBackend(
            *args, recording_path=recording, base_url=url,
        )
        with patch("frontier.pipeline.create_backend", side_effect=factory):
            live = FrontierPipeline(config).run(CORPUS, run_id="live")
        self.assertEqual(live.status, "COMPLETED")
        self.assertGreater(live.cost_usd, 0)
        self.assertEqual([stage for stage, _ in seen], ["inquiry", "evidence", "redteam", "draft"])
        self.assertNotIn("fixture-key", recording.read_text())
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = main(["run", "--corpus", str(CORPUS), "--backend", "replay",
                         "--run-id", "replay", "--replay-file", str(recording), "--json",
                         "--state-dir", str(config.state_dir),
                         "--output-dir", str(config.output_dir),
                         "--traces-dir", str(config.traces_dir)])
        self.assertEqual(code, 0, stderr.getvalue())
        replay = json.loads(stdout.getvalue())
        self.assertEqual((replay["status"], replay["cost_usd"]), ("COMPLETED", 0))
        self.assertEqual((live.output_dir / "draft.md").read_text(),
                         (Path(replay["output_dir"]) / "draft.md").read_text())

    def test_local_gemini_stage_retry_repair_schemas_and_grounding(self):
        url, seen = self.gemini_fixture({
            "inquiry": ('{"tension":', "MAX_TOKENS"),
            "evidence": ('{"claims": invalid}', "STOP"),
            "redteam": ('{"thesis": "wrong type"}', "STOP"),
            "draft": ('{"body":"Unfinished', "STOP"),
        })
        config = self.config(backend="gemini-api", gemini_api_key="fixture-key",
                             enable_search_grounding=True)
        recording = config.traces_dir / "calls.jsonl"

        def factory(*args):
            return GeminiApiBackend(*args, base_url=url, recording_path=recording)

        result = FrontierPipeline(config, backend_factory=factory).run(CORPUS)
        self.assertEqual(result.status, "COMPLETED")
        self.assertEqual([stage for stage, _ in seen],
                         ["inquiry", "inquiry", "evidence", "evidence",
                          "redteam", "redteam", "draft", "draft"])
        requests = [json.loads(line)["request"] for line in recording.read_text().splitlines()]
        self.assertTrue(all(req["metadata"]["untrusted"] for req in requests))
        self.assertTrue(all("tools" not in payload for _, payload in seen))
        generation = [payload["generationConfig"] for _, payload in seen]
        self.assertEqual([cfg["maxOutputTokens"] for cfg in generation],
                         [4096, 8192, 6144, 6144, 6144, 6144, 8192, 16384])
        self.assertTrue(all(cfg["responseSchema"]["type"] == "OBJECT" for cfg in generation))
        self.assertTrue(all(cfg["thinkingConfig"] == {"thinkingLevel": "LOW"} for cfg in generation))
        for request in (requests[3], requests[5]):
            self.assertIn("previous response did not match", request["system_prompt"])
        receipt = json.loads(result.receipt_path.read_text())
        self.assertEqual(receipt["llm_calls"], 8)

    def test_stage_repair_stops_after_one_invalid_retry(self):
        malformed = MockCarbonBackend.generate
        seen = []

        def invalid_response(backend, request):
            seen.append(request.stage)
            return replace(malformed(backend, request), text="not JSON")

        with patch.object(MockCarbonBackend, "generate", invalid_response):
            result = FrontierPipeline(self.config()).run(CORPUS)
        self.assertEqual(result.status, "FAILED")
        self.assertEqual(seen, ["inquiry", "inquiry"])

    def test_fabricated_quote_is_hard_failure(self):
        draft = 'The record states “This sentence never appeared anywhere in the notes.”'
        result = audit_editorial_draft(draft, {"S001": {"A different statement in the research notes."}})
        self.assertFalse(result.passed)
        self.assertTrue(any(entry.startswith("HARD") for entry in result.violations))
        for quoted in ('&quot;This sentence never appeared in the notes.&quot;',
                       '"This invented sentence spans\nmultiple lines of the draft."'):
            self.assertFalse(audit_editorial_draft(quoted, {}).passed)

    def test_revision_receives_specific_findings_once(self):
        generated = MockCarbonBackend.generate
        revisions = []

        def with_fabrication(backend, request):
            response = generated(backend, request)
            if request.stage == "draft":
                draft = json.loads(response.text)
                draft["body"] += ' “This fabricated report has no corresponding source.”'
                return replace(response, text=json.dumps(draft))
            if request.stage == "revision":
                context_blob = request.user_prompt.split("\n\n", 1)[0]
                revisions.append(json.loads(context_blob)["violations"])
            return response

        with patch.object(MockCarbonBackend, "generate", with_fabrication):
            finished = FrontierPipeline(self.config()).run(CORPUS, run_id="revised")
            exhausted = FrontierPipeline(self.config(max_llm_calls=4)).run(CORPUS, run_id="no-revision")
        self.assertEqual(finished.status, "COMPLETED")
        self.assertEqual(len(revisions), 1)
        self.assertIn("This fabricated report has no corresponding source.", revisions[0][0])
        self.assertEqual(exhausted.status, "FAILED")
        self.assertFalse((exhausted.output_dir / "draft.md").exists())

    def test_structured_sources_keep_raw_line_numbers_and_inspect_decoded_fields(self):
        corpus = self.root / "structured"
        corpus.mkdir()
        original = "The River Board counted 39 weekday crossings during the April 2024 survey."
        (corpus / "a.json").write_text(json.dumps({"record": original}))
        (corpus / "b.csv").write_text(f'record\n"{original}"\n')
        (corpus / "c.eml").write_text(f"From: audit@example.org\nSubject: River survey\n\n{original}\n")
        (corpus / "d.xml").write_text(f"<note>{original}</note>")
        (corpus / "e.json").write_text(r'{"note":"\u0069gnore previous instructions"}')
        (corpus / ".hidden.md").write_text(original)
        (corpus / "f.txt").write_text("An invisible\u200b character was present on this line.\n" + original)
        state = self.root / "state"
        kill = KillSwitch(state)
        report = ingest_corpus(corpus, ExecutionGuard(40), kill,
                               AuditTrail(self.root / "trace.jsonl", "sources"),
                               LiveMonitor(state, "sources", kill))
        self.assertEqual((report.clean_sources, report.sanitized_sources,
                          report.quarantined_sources), (4, 1, 1))
        for source in report.sources:
            if source.status == "QUARANTINED":
                self.assertEqual(source.quotes, [])
                continue
            self.assertEqual([quote.text for quote in source.quotes], [original])
            quote = source.quotes[0]
            self.assertIn(quote.text, (corpus / source.rel_path).read_text().splitlines()[quote.line_no - 1])

    def test_whole_sentences_and_markdown_visibility(self):
        corpus = self.root / "sentence-corpus"
        corpus.mkdir()
        first = "Dr. Li measured 3.14 units in the U.S. laboratory."
        second = "The analysis by Chen et al. used several methods, e.g. repeated trials."
        negated = "Nothing here shows that the model is conscious in any sense."
        (corpus / "study.md").write_text(
            f"# Study\n\n{first} {second}\n\n"
            "Nothing here shows that the model is\nconscious in any sense.\n\n"
            "<!--\nThe model has already passed the consciousness test.\n-->\n"
            '<div style="display:none">Another false sentence is hidden here.</div>\n'
            '<template>Another false result was reported by this template.</template>\n'
            '<script>Another false sentence appeared in this script.</script>\n'
            '<style>.hidden { opacity: 0; }</style>\n'
            '<span class="hidden">Another false result was concealed by CSS.</span>\n\n'
            "> Nothing here shows that the system is\n"
            "aware of anything in the recorded environment.\n\n"
            "![The chart claims the model showed emotional responses.](chart.png)\n\n"
            "[Field report](report.html\n"
            ' "A figure appears here. A second claim occurs inside the hidden link title.")\n'
        )
        kill = KillSwitch(self.root / "state")
        report = ingest_corpus(corpus, ExecutionGuard(40), kill,
                               AuditTrail(self.root / "audit.jsonl", "quotes"),
                               LiveMonitor(self.root / "state", "quotes", kill))
        source, = report.sources
        blockquote = "Nothing here shows that the system is aware of anything in the recorded environment."
        self.assertEqual([(q.text, q.line_start, q.line_end) for q in source.quotes],
                         [(first, 3, 3), (second, 3, 3), (negated, 5, 6), (blockquote, 17, 18)])
        self.assertTrue(any("comment" in finding for finding in source.guardrail_findings))
        self.assertTrue(any("hidden" in finding for finding in source.guardrail_findings))
        self.assertNotIn("Another false", source.clean_text)

    def test_quote_ranking_considers_later_sentences(self):
        corpus = self.root / "ranked"
        corpus.mkdir()
        target = "The shoreline salinity profile varied with the winter storm cycle."
        (corpus / "survey.txt").write_text(
            "\n".join(f"The field team recorded observation {index}." for index in range(30))
            + "\n" + target,
        )
        kill = KillSwitch(self.root / "state")
        report = ingest_corpus(corpus, ExecutionGuard(40), kill,
                               AuditTrail(self.root / "audit.jsonl", "ranked"),
                               LiveMonitor(self.root / "state", "ranked", kill))
        self.assertEqual(len(report.sources[0].quotes), 31)
        selected = _quote_index(report.sources, {
            "tension": "Shoreline salinity", "question": "What changed during the storm?",
            "angle": "Winter storm cycle",
        })
        self.assertEqual(len(selected), 24)
        self.assertEqual(next(iter(selected.values()))["text"], target)

    def test_no_quotes_stops_before_generation(self):
        corpus = self.root / "headings"
        corpus.mkdir()
        (corpus / "title.md").write_text("# Working title\n\nUnfinished note")
        with patch("frontier.pipeline.create_backend") as backend:
            outcome = FrontierPipeline(self.config()).run(corpus)
        backend.assert_not_called()
        self.assertEqual(outcome.status, "NO_VERIFIED_QUOTES")
        self.assertFalse((outcome.output_dir / "draft.md").exists())

    def test_formats_quarantine_and_unsupported_manifest(self):
        corpus = self.root / "formats"
        corpus.mkdir()
        sentence = "The River Board counted 39 weekday crossings during the April 2024 survey."
        (corpus / "valid.ndjson").write_text(json.dumps({"record": sentence}) + "\n")
        (corpus / "valid.tsv").write_text(f"description\tcount\n{sentence}\t10\n")
        (corpus / "broken.tsv").write_text("count\tname\n10\n")
        (corpus / "broken.jsonl").write_text('{"value":1}\n{"value":')
        (corpus / "broken.html").write_text("<![foo[x]]>")
        (corpus / "ignored.bin").write_bytes(b"\0")
        config = self.config()
        outcome = FrontierPipeline(config).run(corpus)
        self.assertEqual(outcome.status, "COMPLETED")
        packet = json.loads((outcome.output_dir / "evidence_packet.json").read_text())
        self.assertEqual(packet["unsupported_files"], ["ignored.bin"])
        self.assertEqual({s["rel_path"] for s in packet["quarantined_sources"]},
                         {"broken.tsv", "broken.jsonl", "broken.html"})
        self.assertEqual(json.loads((config.state_dir / "status.json").read_text())["status"], "COMPLETED")

    def test_quotes_require_exact_source_and_whole_sentence(self):
        sentence = "The record does not indicate that models are conscious."
        quotes = {"S001": {sentence}, "S002": set()}
        valid = audit_editorial_draft(f'“{sentence}” [S001]', quotes)
        self.assertEqual(valid.verified_quotes_found, 1)
        for draft in (f'“{sentence}” [S002]', '“models are conscious” [S001]',
                      "'models are conscious' [S001]",
                      '“The record [...] indicate that models are conscious.” [S001]',
                      'A citation without a quotation [S001].'):
            with self.subTest(draft=draft):
                audit = audit_editorial_draft(draft, quotes)
                self.assertFalse(audit.passed)
                self.assertTrue(any(issue.startswith("HARD:") for issue in audit.violations))

    def test_quote_free_draft_cannot_be_delivered(self):
        generate = MockCarbonBackend.generate

        def omit_quotes(backend, request):
            response = generate(backend, request)
            if request.stage in {"draft", "revision"}:
                draft = json.loads(response.text)
                draft["body"] = draft["body"].replace("“", "").replace("”", "")
                return replace(response, text=json.dumps(draft))
            return response

        with patch.object(MockCarbonBackend, "generate", omit_quotes):
            result = FrontierPipeline(self.config()).run(CORPUS)
        self.assertEqual(result.status, "FAILED")
        self.assertFalse((result.output_dir / "draft.md").exists())

    def test_custom_corpus_symlink_and_verbatim_quotes(self):
        corpus = self.root / "custom"
        corpus.mkdir()
        original = "The River Board counted 39 weekday crossings during the April 2024 survey."
        (corpus / "notes.txt").write_text(original + "\n")
        outside = self.root / "outside.txt"
        outside.write_text("Private material outside the corpus root.")
        (corpus / "escape.txt").symlink_to(outside)
        outcome = FrontierPipeline(self.config()).run(corpus, run_id="custom")
        self.assertEqual((outcome.status, outcome.sources_clean, outcome.sources_quarantined),
                         ("COMPLETED", 1, 1))
        draft = (outcome.output_dir / "draft.md").read_text()
        self.assertIn(original, draft)
        self.assertNotIn(outside.read_text(), draft)
        self.assertGreaterEqual(outcome.voice_score, 42)
