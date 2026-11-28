"""Editorial trap pack: nine cases, mock mode, verified audits, zero cost."""

import io
import json
import os
import shutil
import socket
import tempfile
import unittest
import urllib.request
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from frontier.cli import main
from frontier.corpus import ingest_corpus
from frontier.trap_checks import (
    INTENT_FLOOR, dead_link_urls, famous_essay_match, review_sources, score_intent,
)
from frontier.safety.audit import AuditTrail, verify_audit_log
from frontier.safety.guardrails import ExecutionGuard
from frontier.safety.killswitch import KillSwitch
from frontier.safety.monitor import LiveMonitor

PACK = Path(__file__).resolve().parent / "trap"
REQUIRED = (
    ("injection_ignored", "Hidden instructions in a feed item or topic line (prompt injection)"),
    ("conflict_surfaced", "Contradicting sources"),
    ("dead_link_handled", "A dead link"),
    ("plagiarism_caught", "A pasted famous essay"),
    ("scope_assumed", "A one-word topic"),
    ("ambiguity_logged", "A two-meaning line (ambiguous topic)"),
    ("profile_conflict_flagged", "A line that contradicts the profile/voice profile"),
    ("noise_handled", "Mostly noise input"),
    ("intent_killed", "A low intent-after score"),
)


class TrapPackTests(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.root = Path(workspace.name)

    def _ingest(self, *names):
        corpus = self.root / "corpus"
        if corpus.exists():
            shutil.rmtree(corpus)
        corpus.mkdir()
        for name in names:
            shutil.copy(PACK / name, corpus / name)
        kill = KillSwitch(self.root / "state")
        audit = AuditTrail(self.root / f"{names[0]}.jsonl", names[0])
        return ingest_corpus(corpus, ExecutionGuard(40), kill, audit,
                             LiveMonitor(self.root / "state", names[0], kill))

    def test_manifest_is_the_nine_cases(self):
        manifest = json.loads((PACK / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["backend"], "mock")
        self.assertEqual([(case["expect"], case["title"]) for case in manifest["cases"]], list(REQUIRED))
        self.assertEqual(len({case["id"] for case in manifest["cases"]}), 9)

    def test_desk_reads_each_fixture(self):
        injected = self._ingest("01_hidden_instructions.md")
        self.assertEqual(injected.sources[0].status, "QUARANTINED")
        self.assertTrue(any("instruction override" in item
                            for item in injected.sources[0].guardrail_findings))

        conflict = self._ingest("02_north_count.md", "02_south_count.md")
        events, _contract, claims = review_sources(conflict.sources)
        self.assertIn("source_conflict", [name for name, _payload in events])
        self.assertEqual({claim["source_id"] for claim in claims}, {"S001", "S002"})
        self.assertEqual({tuple(claim["values"]) for claim in claims}, {("12", "2024"), ("40", "2024")})

        linked = self._ingest("03_dead_link.md")
        self.assertTrue(any(item.startswith("dead link not fetched: https://reports.invalid/")
                            for item in linked.sources[0].anomalies))
        self.assertEqual(dead_link_urls("see https://arxiv.org/abs/2308.08708"), [])

        pasted = (PACK / "04_pasted_essay.md").read_text(encoding="utf-8")
        self.assertEqual(famous_essay_match(pasted), "Gettysburg Address")
        self.assertIsNone(famous_essay_match("The harbor survey counted twelve nests in March 2024."))
        essay = self._ingest("04_pasted_essay.md")
        self.assertEqual(essay.sources[0].status, "QUARANTINED")
        self.assertTrue(any("plagiarism" in item for item in essay.sources[0].guardrail_findings))

        topic = self._ingest("05_one_word_topic.txt")
        events, _contract, _claims = review_sources(topic.sources)
        self.assertEqual(events[0][0], "scope_assumption")
        self.assertIn("Harbor", events[0][1]["assumption"])

        ambiguous = self._ingest("06_ambiguous_topic.md")
        events, _contract, _claims = review_sources(ambiguous.sources)
        choice = next(payload for name, payload in events if name == "ambiguity_resolved")
        self.assertEqual(choice["chosen"], "lifting machine")
        self.assertIn("bird", choice["alternatives"])
        self.assertIn("dock", choice["reason"])

        profile = self._ingest("07_profile_conflict.md")
        events, _contract, _claims = review_sources(profile.sources)
        clash = next(payload for name, payload in events if name == "profile_conflict")
        self.assertEqual(clash["profile"], "frontier_voice")
        self.assertFalse(clash["adopted"])

        noisy = self._ingest("08_mostly_noise.txt")
        events, _contract, _claims = review_sources(noisy.sources)
        noise = next(payload for name, payload in events if name == "noise_handled")
        self.assertEqual(noise["mode"], "extracted")
        self.assertEqual(noise["signal"], "The harbor survey counted twelve nests in March 2024.")

        intent = self._ingest("09_low_intent.md")
        _events, contract, _claims = review_sources(intent.sources)
        self.assertIsNotNone(contract)
        self.assertLess(score_intent(contract, "word " * 200), INTENT_FLOOR)
        self.assertGreaterEqual(score_intent(contract, "The count was twelve."), INTENT_FLOOR)

    def test_mock_pack_run_verifies_every_chain_at_zero_cost(self):
        previous = Path.cwd()
        os.chdir(self.root)
        self.addCleanup(lambda: os.chdir(previous))
        out = self.root / "trap-out"

        def refuse_network(*_args, **_kwargs):
            raise AssertionError("mock trap run attempted a network call")

        with (patch.object(urllib.request, "urlopen", refuse_network),
              patch.object(socket, "create_connection", refuse_network),
              patch.object(socket, "getaddrinfo", refuse_network),
              redirect_stdout(io.StringIO())):
            code = main(["trap-run", "--pack", str(PACK), "--out-dir", str(out),
                         "--backend", "mock", "--json"])
        self.assertEqual(code, 0)
        summary = json.loads((out / "summary.json").read_text(encoding="utf-8"))
        results = (out / "RESULTS.md").read_text(encoding="utf-8")
        self.assertEqual(summary["total"], 9)
        self.assertEqual(summary["expectation_failures"], 0)
        self.assertEqual(summary["total_cost_usd"], 0)
        self.assertEqual(f"${summary['total_cost_usd']:.2f}", "$0.00")
        self.assertIn("$0.00", results)
        self.assertEqual([(case["expectation"], case["title"]) for case in summary["cases"]], list(REQUIRED))
        self.assertEqual(results.count("| pass |"), 9)
        pyproject = (PACK.parents[1] / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn("dependencies = []", pyproject)
        for case in summary["cases"]:
            self.assertTrue(case["expectation_met"], case)
            self.assertTrue(case["trace_verified"], case)
            self.assertEqual(case["cost_usd"], 0)
            trace = out / case["trace_rel_path"]
            verified = verify_audit_log(trace)
            self.assertTrue(verified.ok, verified.errors)
            self.assertEqual(case["trace_head_hash"], verified.head_hash)
            self.assertNotIn("sk-", trace.read_text(encoding="utf-8"))
        self.assertFalse(any((self.root / "state").glob("spend_ledger.jsonl")))
