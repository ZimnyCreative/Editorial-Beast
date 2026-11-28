"""Superpowers TDD tests for Module 2: Citation Freshness & Append-Only Update Lineage."""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from frontier.cli import main
from frontier.config import FrontierConfig
from frontier.freshness import check_packet_freshness, extract_published_at
from frontier.pipeline import FrontierPipeline, verify_packet
from frontier.publish import publish_packets


class FreshnessAndLineageTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()

    def _make_dated_corpus(self) -> Path:
        corpus = self.root / "dated_corpus"
        corpus.mkdir()
        (corpus / "01_current.md").write_text(
            "Published: 2026-11-20\n\n"
            "# Harbor Metering Audit\n\n"
            "The Harbor Authority logged 42 electric ferry crossings during November 2026.\n",
            encoding="utf-8",
        )
        (corpus / "02_old.md").write_text(
            "Date: 2025-01-10\n\n"
            "# Legacy Diesel Baseline\n\n"
            "Older diesel ferries averaged 19 crossings per week in January 2025.\n",
            encoding="utf-8",
        )
        (corpus / "03_undated.txt").write_text(
            "Dockside technicians observed lower maintenance turnaround across all three slips.\n",
            encoding="utf-8",
        )
        return corpus

    def test_extract_published_at_never_fakes_capture_time(self):
        self.assertEqual(extract_published_at("Published: 2026-11-20\nBody text."), "2026-11-20")
        self.assertEqual(extract_published_at("Date: Tue, 10 Mar 2026 09:00:00 GMT\nBody."), "2026-03-10")
        self.assertIsNone(extract_published_at("Plain prose with no publication header at all."))

    def test_pipeline_records_freshness_metadata_and_check_freshness_classifies_current_stale_missing_and_drift(self):
        corpus = self._make_dated_corpus()
        cfg = FrontierConfig(
            workspace_root=self.root,
            backend="mock",
            state_dir=self.root / "state",
            output_dir=self.root / "output",
            traces_dir=self.root / "traces",
        )
        outcome = FrontierPipeline(cfg).run(corpus, run_id="fresh-1", as_of_utc="2026-11-28T00:00:00Z")
        self.assertEqual(outcome.status, "COMPLETED")
        verify_packet(outcome.output_dir)

        receipt = json.loads(outcome.receipt_path.read_text(encoding="utf-8"))
        self.assertEqual(receipt["as_of_utc"], "2026-11-28T00:00:00Z")
        ev = json.loads((outcome.output_dir / "evidence_packet.json").read_text(encoding="utf-8"))
        self.assertEqual(ev["as_of_utc"], "2026-11-28T00:00:00Z")
        by_path = {src["rel_path"]: src for src in ev["clean_sources"]}
        self.assertEqual(by_path["01_current.md"]["published_at"], "2026-11-20")
        self.assertEqual(by_path["02_old.md"]["published_at"], "2025-01-10")
        self.assertIsNone(by_path["03_undated.txt"]["published_at"])
        self.assertEqual(by_path["01_current.md"]["citation_sha256"], by_path["01_current.md"]["sha256"])
        self.assertTrue(by_path["01_current.md"]["captured_at_utc"])

        # Freshness audit: 01_current -> Current, 02_old -> Stale, 03_undated -> Missing.
        report = check_packet_freshness(outcome.output_dir, stale_days=30, as_of_utc="2026-11-28T00:00:00Z")
        statuses = {item["rel_path"]: item["freshness_status"] for item in report["sources"]}
        self.assertEqual(statuses["01_current.md"], "Current")
        self.assertEqual(statuses["02_old.md"], "Stale")
        self.assertEqual(statuses["03_undated.txt"], "Missing")

        # Disk hash drift turns a Current source into Stale!
        (corpus / "01_current.md").write_text(
            "Published: 2026-11-20\n\n# Harbor Metering Audit\n\nEdited after citation.\n",
            encoding="utf-8",
        )
        drifted = check_packet_freshness(outcome.output_dir, stale_days=30, as_of_utc="2026-11-28T00:00:00Z")
        drift_map = {item["rel_path"]: item for item in drifted["sources"]}
        self.assertEqual(drift_map["01_current.md"]["freshness_status"], "Stale")
        self.assertTrue(drift_map["01_current.md"]["hash_drifted"])

        # CLI verify-packet --check-freshness --stale-days 30 --json works cleanly.
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            code = main([
                "verify-packet", str(outcome.output_dir),
                "--check-freshness", "--stale-days", "30", "--json",
            ])
        self.assertEqual(code, 0)
        cli_data = json.loads(stdout.getvalue())
        self.assertTrue(cli_data["verified"])
        self.assertEqual(cli_data["freshness"]["summary"]["stale"], 2)

        # Broadsheet publish renders As of <UTC> dateline and freshness badge.
        pub = publish_packets(cfg.output_dir, self.root / "site")
        article_html = Path(pub["articles"][0]["html_path"]).read_text(encoding="utf-8")
        self.assertIn("As of 2026-11-28T00:00:00Z", article_html)
        self.assertIn("Freshness:", article_html)

    def test_supersedes_records_append_only_lineage_without_mutating_prior_packet(self):
        corpus = self._make_dated_corpus()
        cfg = FrontierConfig(
            workspace_root=self.root,
            backend="mock",
            state_dir=self.root / "state",
            output_dir=self.root / "output",
            traces_dir=self.root / "traces",
        )
        first = FrontierPipeline(cfg).run(corpus, run_id="edition-v1", as_of_utc="2026-11-27T00:00:00Z")
        first_receipt_bytes = first.receipt_path.read_bytes()
        first_head = json.loads(first_receipt_bytes)["audit_head_hash"]

        second = FrontierPipeline(cfg).run(
            corpus, run_id="edition-v2", as_of_utc="2026-11-28T00:00:00Z",
            supersedes="edition-v1", supersedes_reason="Refreshed November crossing numbers",
        )
        self.assertEqual(second.status, "COMPLETED")
        verify_packet(first.output_dir)
        verify_packet(second.output_dir)
        # Prior packet must remain byte-for-byte untouched!
        self.assertEqual(first.receipt_path.read_bytes(), first_receipt_bytes)

        second_receipt = json.loads(second.receipt_path.read_text(encoding="utf-8"))
        self.assertEqual(second_receipt["lineage"]["supersedes"], "edition-v1")
        self.assertEqual(second_receipt["lineage"]["prior_audit_head"], first_head)
        self.assertIn("Refreshed November", second_receipt["lineage"]["reason"])
        self.assertIn("lineage_supersedes", second.trace_path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
