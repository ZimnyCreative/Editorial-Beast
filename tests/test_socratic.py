"""Superpowers TDD tests for Module 4: Socratic Interrogation, Playbook, HTML Cards, & CLI Seminar."""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from frontier.cli import main
from frontier.config import FrontierConfig
from frontier.pipeline import FrontierPipeline, verify_packet
from frontier.publish import publish_packets
from frontier.safety.audit import verify_audit_log
from frontier.socratic import SocraticChallenge, interrogate_thesis, load_reasoning_playbook

CORPUS = Path(__file__).resolve().parents[1] / "examples" / "corpus"


class SocraticInterrogationTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()

    def _run_sample_packet(self):
        cfg = FrontierConfig(
            workspace_root=self.root,
            backend="mock",
            state_dir=self.root / "state",
            output_dir=self.root / "output",
            traces_dir=self.root / "traces",
        )
        outcome = FrontierPipeline(cfg).run(CORPUS, run_id="soc-run-1")
        self.assertEqual(outcome.status, "COMPLETED")
        verify_packet(outcome.output_dir)
        return cfg, outcome

    def test_playbook_loads_all_four_lenses_and_interrogate_thesis_enforces_locked_quote_ids(self):
        playbook = load_reasoning_playbook()
        for phrase in ("Decision-Tree Drilling", "Adversarial", "Falsification Gate", "Grounded Pushback"):
            self.assertIn(phrase, playbook)

        cfg, outcome = self._run_sample_packet()
        ev = json.loads((outcome.output_dir / "evidence_packet.json").read_text(encoding="utf-8"))
        challenges = interrogate_thesis(ev)
        self.assertGreaterEqual(len(challenges), 3)
        self.assertLessEqual(len(challenges), 5)
        valid_qids = {q["quote_id"] for q in ev["verified_quotes"]}
        for ch in challenges:
            self.assertIsInstance(ch, SocraticChallenge)
            self.assertTrue(ch.cited_quote_ids)
            self.assertTrue(set(ch.cited_quote_ids).issubset(valid_qids))

        # Fabricated/unknown quote ID must be rejected fail-closed!
        def bad_responder(_ev, _analysis):
            return [SocraticChallenge(
                lens="Falsification Gate",
                question="What flips the thesis?",
                strongest_objection="Invented objection",
                falsifier="Observed test",
                cited_quote_ids=("FAKE-Q999",),
            )]

        with self.assertRaises(ValueError):
            interrogate_thesis(ev, responder=bad_responder)

        # Published broadsheet renders collapsible <details> "Cross-Examine This Thesis" cards (zero JS).
        pub = publish_packets(cfg.output_dir, self.root / "site")
        article_html = Path(pub["articles"][0]["html_path"]).read_text(encoding="utf-8")
        self.assertIn("Cross-Examine This Thesis", article_html)
        self.assertIn("Falsification Gate", article_html)

    def test_socratic_cli_seminar_verifies_packet_runs_grounded_qa_and_rejects_tampering(self):
        cfg, outcome = self._run_sample_packet()
        audit_out = self.root / "traces" / "soc-seminar.jsonl"
        fake_stdin = io.StringIO("What is the strongest objection to this thesis?\nquit\n")
        stdout = io.StringIO()
        with patch("sys.stdin", fake_stdin), redirect_stdout(stdout):
            code = main([
                "socratic",
                "--packet", str(outcome.output_dir),
                "--state-dir", str(cfg.state_dir),
                "--audit-out", str(audit_out),
                "--json",
            ])
        self.assertEqual(code, 0)
        session = json.loads(stdout.getvalue())
        self.assertEqual(len(session["turns"]), 1)
        self.assertTrue(session["turns"][0]["cited_quote_ids"])
        self.assertTrue(verify_audit_log(audit_out).ok)

        # Tampering the packet MUST cause `frontier socratic` to fail closed before Q&A!
        draft_path = outcome.output_dir / "draft.md"
        draft_path.write_text(draft_path.read_text(encoding="utf-8") + "\nTAMPERED\n", encoding="utf-8")
        stdout2 = io.StringIO()
        with patch("sys.stdin", io.StringIO("quit\n")), redirect_stdout(stdout2):
            bad_code = main(["socratic", "--packet", str(outcome.output_dir), "--state-dir", str(cfg.state_dir)])
        self.assertNotEqual(bad_code, 0)


if __name__ == "__main__":
    unittest.main()
