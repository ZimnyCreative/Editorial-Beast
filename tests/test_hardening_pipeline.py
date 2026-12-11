"""Hardening tests for frontier.pipeline and frontier.desk edge cases."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from frontier import desk, pipeline
from frontier._files import canonical_json
from frontier.desk import FrontierDeskRunner, _split_sealed_draft
from frontier.pipeline import _bm25_scores, verify_packet


class DeskTopicCapTests(unittest.TestCase):
    def _runner(self):
        runner = FrontierDeskRunner.__new__(FrontierDeskRunner)
        runner.config = mock.Mock()
        return runner

    def test_invalid_topic_cap_rejected_before_any_work(self):
        runner = self._runner()
        for bad in (0, 0.0, -1.0, float("nan"), float("inf"), True, "5"):
            with self.subTest(cap=bad), self.assertRaises(ValueError):
                runner.run(Path("t"), Path("p"), Path("c"), desk_run_id="desk-ok", topic_cap_usd=bad)

    def test_invalid_run_id_rejected(self):
        with self.assertRaises(ValueError):
            self._runner().run(Path("t"), Path("p"), Path("c"), desk_run_id="../x")

    def test_split_sealed_draft_requires_title_deck_body(self):
        with self.assertRaises(ValueError):
            _split_sealed_draft(b"no heading\n\ntext")
        with self.assertRaises(ValueError):
            _split_sealed_draft(b"# Title\n\nonly deck")
        with self.assertRaises(ValueError):
            _split_sealed_draft(b"# Title\n\n\xff\xfe")
        parts = _split_sealed_draft(b"# Title\n\nDeck line\n\nBody text\nmore")
        self.assertEqual(parts, {"title": "Title", "deck": "Deck line", "body": "Body text\nmore"})


class Bm25Tests(unittest.TestCase):
    def test_empty_inputs(self):
        self.assertEqual(_bm25_scores([], ["abc"]), [])
        self.assertEqual(_bm25_scores([["abc"], []], []), [0.0, 0.0])
        self.assertEqual(_bm25_scores([[], []], ["abc"]), [0.0, 0.0])


class VerifyPacketResearchGatherTests(unittest.TestCase):
    def test_non_dict_research_gather_is_a_value_error_not_attribute_error(self):
        import hashlib
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "run1"
            out.mkdir()
            ev = canonical_json({"research_gather": "not-a-dict"})
            (out / "evidence_packet.json").write_bytes(ev)
            digest = hashlib.sha256(ev).hexdigest()
            receipt = {
                "run_id": "run1", "status": "NO_VERIFIED_QUOTES", "audit_path": "run1.jsonl",
                "audit_head_hash": "h", "artifact_hashes": {"evidence_packet.json": digest},
                "research_gather": {"receipt_sha256": "a" * 64, "manifest_sha256": "b" * 64},
            }
            (out / "receipt.json").write_bytes(canonical_json(receipt))
            fake_trail = mock.Mock()
            fake_trail.read_verified.return_value = (
                mock.Mock(ok=True, head_hash="h"),
                [{"run_id": "run1", "event": "packet_prepared",
                  "data": {"status": "NO_VERIFIED_QUOTES",
                           "artifact_hashes": {"evidence_packet.json": digest}}}],
            )
            with mock.patch.object(pipeline, "AuditTrail", return_value=fake_trail), \
                    mock.patch.object(pipeline, "_resolve_audit_trace", return_value=Path(tmp) / "run1.jsonl"):
                with self.assertRaises(ValueError):
                    verify_packet(out)


if __name__ == "__main__":
    unittest.main()
