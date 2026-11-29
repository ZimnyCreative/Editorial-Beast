"""Milestone 16-2 tests: pinned Federal Register acquisition and the offline docket falsifier ($0.00).

All fixtures are synthetic text modeled on Federal Register structure. They are not copies of the
published documents, and no test opens a network connection.
"""

from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from dataclasses import replace
from email.message import Message
from pathlib import Path
from unittest import mock
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener
from urllib.response import addinfourl

from frontier._files import canonical_json
from frontier.llm import _Cancellation
from frontier.research import docket as docket_module
from frontier.research.docket import (
    VERDICT_HOLD,
    VERDICT_INSUFFICIENT,
    VERDICT_MET,
    DocketCommitment,
    evaluate_docket_falsifier,
    evaluation_to_dict,
    fetch_pinned_federal_register_document,
    gather_pinned_docket,
    html_to_clean_fr_text,
    parse_federal_register_filing,
    render_pinned_fr_markdown,
    validate_doc_number,
)
from frontier.safety.killswitch import KillSwitch, KillSwitchTripped
from frontier.search import _NoRedirects

DOCKET = "USDA-2025-0008"
EPA_DOCKET = "EPA-HQ-OPPT-2023-0328"
BODY_URL = "https://www.federalregister.gov/documents/full_text/html/2025/07/21/2025-13664.html"
DATE_CLAUSE = (
    "On page 29632, in the third column, in the DATES caption, “July 30,\n"
    "2025” is corrected to read “August 4,\n"
    "2025”."
)


def _filing_text(
    number: str,
    published: str,
    body: str,
    *,
    docket: str = DOCKET,
    url: str = "",
    action: str = "Interim final rule; correction.",
    dates: str = "",
) -> str:
    url = url or f"https://www.federalregister.gov/documents/{published.replace('-', '/')}/{number}/x"
    return "\n".join([
        "# Synthetic Federal Register Filing",
        "",
        f"Published: {published}T00:00:00Z",
        f"Source-URL: {url}",
        "Source-Backend: federal-register-pinned",
        f"Document-Number: {number}",
        f"Docket-ID: {docket}",
        f"Docket-IDs: {docket}",
        "FR-Citation: 90 FR 00000",
        f"FR-Action: {action}",
        f"FR-Dates: {dates}",
        "",
        body,
        "",
    ])


def _correction_body(*clauses: str, target: str = "2025-12326") -> str:
    intro = (
        f"In FR Doc. {target} appearing on page 29632 in the issue of Thursday, July 3, 2025, "
        "make the following correction:"
    )
    return "\n\n".join(["DEPARTMENT OF AGRICULTURE", "SUPPLEMENTARY INFORMATION:", intro, *clauses])


BASELINE_TEXT = _filing_text(
    "2025-12326",
    "2025-07-03",
    "\n\n".join([
        "DEPARTMENT OF AGRICULTURE",
        "[Docket No. USDA-2025-0008]",
        "ACTION: Interim final rule; request for comments.",
        "DATES: This interim final rule is effective July 3, 2025. Comments concerning this rule must be "
        "received by July 30, 2025.",
        "SUPPLEMENTARY INFORMATION:",
        "The Department finds good cause to waive the delayed effective date.",
        "[FR Doc. 2025-12326 Filed 7-2-25; 8:45 am]",
    ]),
    action="Interim final rule; request for comments.",
    dates="This interim final rule is effective July 3, 2025. Comments concerning this rule must be "
    "received by July 30, 2025.",
)
HEADING_CONTROL_TEXT = _filing_text(
    "2025-13505",
    "2025-07-18",
    _correction_body(
        "1. On page 29651, in the heading, “2407” is corrected to read “3407”.",
        "2. On page 29673, correct § 1b.4 by redesignating paragraphs (d) through (f) as paragraphs "
        "(c) through (e).",
        "[FR Doc. 2025-13505 Filed 7-17-25; 8:45 am]",
    ),
)
EPA_CONTROL_TEXT = _filing_text(
    "2025-13677",
    "2025-07-21",
    _correction_body(DATE_CLAUSE, "[FR Doc. 2025-13677 Filed 7-18-25; 8:45 am]"),
    docket=EPA_DOCKET,
)
DECISIVE_TEXT = _filing_text(
    "2025-13664",
    "2025-07-21",
    _correction_body(DATE_CLAUSE, "[FR Doc. 2025-13664 Filed 7-18-25; 8:45 am]"),
    dates="Effective July 21, 2025.",
)
BLOG_TEXT = _filing_text(
    "2025-13664",
    "2025-07-21",
    _correction_body(DATE_CLAUSE),
    url="https://example.com/blog/usda-extends-comments",
)

COMMITMENT = DocketCommitment(
    docket_id=DOCKET,
    agency="Department of Agriculture",
    baseline_doc_number="2025-12326",
    baseline_publication_date="2025-07-03",
    baseline_citation="90 FR 29632",
    watched_comment_deadline="2025-07-30",
    watched_effective_date="2025-07-03",
    falsifier_statement="A later same-docket filing changes the comment deadline or effective date.",
)

BODY_HTML = """<!DOCTYPE html><html><head><style>.a{color:red}</style>
<script type="text/javascript">var x = "<p>SCRIPT PAYLOAD</p>";</script></head><body>
<div class="tooltip">
<h6>Document Headings</h6>
<p>Document headings vary by document type but may contain the following:</p>
<ul><li>the agency or agencies that issued and signed a document</li></ul>
<p>See the <a href="/handbook" data-note="a > b">Document Drafting Handbook</a> for more details.</p>
</div>
<!-- COMMENT PAYLOAD -->
<h3>DEPARTMENT OF AGRICULTURE</h3>
<p>[Docket No. USDA-2025-0008]</p>
<p>RIN 0503-AA86</p>
<h1>Correction</h1>
<p>In FR Doc. 2025-12326 appearing on page 29632, make the following correction:</p>
<p>On page 29632, in the DATES caption, &ldquo;July 30,
2025&rdquo; is corrected to read &ldquo;August 4, 2025&rdquo;.</p>
<p>Amend &sect; <span class="cfr">1b.4</span> accordingly.</p>
<p class="filed">[FR Doc. 2025-13664 Filed 7-18-25; 8:45 am]</p>
</body></html>
""".encode("utf-8")


def _api_bytes(number: str = "2025-13664", **overrides: object) -> bytes:
    payload = {
        "document_number": number,
        "docket_ids": ["Docket No. USDA-2025-0008"],
        "publication_date": "2025-07-21",
        "type": "Rule",
        "action": "Interim final rule; correction.",
        "title": "National Environmental Policy Act;\nCorrection",
        "citation": "90 FR 34191",
        "dates": "Effective July 21, 2025.",
        "effective_on": "2025-07-21",
        "comments_close_on": None,
        "regulation_id_numbers": ["0503-AA86"],
        "html_url": f"https://www.federalregister.gov/documents/2025/07/21/{number}/correction",
        "body_html_url": BODY_URL,
    }
    payload.update(overrides)
    return json.dumps(payload).encode("utf-8")


class _FakeResponse:
    def __init__(self, url: str, status: int, data: bytes) -> None:
        self.url = url
        self.status = status
        self._stream = io.BytesIO(data)

    def geturl(self) -> str:
        return self.url

    def read(self, limit: int) -> bytes:
        return self._stream.read(limit)

    def close(self) -> None:
        pass


class _FakeOpener:
    def __init__(self, *replies: tuple[int, bytes], on_open=None) -> None:
        self.replies = list(replies)
        self.requests: list = []
        self.on_open = on_open

    def open(self, request, timeout: float) -> _FakeResponse:
        self.requests.append(request)
        status, data = self.replies.pop(0)
        if self.on_open is not None:
            self.on_open()
        return _FakeResponse(request.full_url, status, data)


def _good_opener(number: str = "2025-13664") -> _FakeOpener:
    return _FakeOpener((200, _api_bytes(number)), (200, BODY_HTML))


def _parse_verified(text: str):
    """Parse a fixture with the matching digest, standing in for a source manifest entry."""
    return parse_federal_register_filing(text, source_sha256=hashlib.sha256(text.encode("utf-8")).hexdigest())


def _evaluate(*texts: str, **kwargs):
    return evaluate_docket_falsifier(COMMITMENT, [_parse_verified(t) for t in texts], **kwargs)


@contextlib.contextmanager
def _joined_docket_workers(test: unittest.TestCase):
    """Join the transport's daemon workers before the caller's temp directory can be removed.

    A trip raised from a worker latches in memory before its tripwire file is written, so the caller
    can return while the worker is still writing into the state directory.
    """
    stragglers: list[threading.Thread] = []
    try:
        yield
    finally:
        for worker in threading.enumerate():
            if worker.name == "frontier-fedreg-docket":
                worker.join(timeout=10)
                if worker.is_alive():
                    stragglers.append(worker)
    test.assertEqual(stragglers, [])


class TestM16S2PinnedAcquisition(unittest.TestCase):
    def test_validate_doc_number(self) -> None:
        self.assertEqual(validate_doc_number("2025-12326"), "2025-12326")
        bad = (
            "", "../2025-12326", "2025-12326/..", "https://evil.example/2025-12326", "2025-12326.json",
            "2025-12326?x=1", "2025-12326\n", " 2025-12326", "2025-1232", "25-12326",
            "２０２５-12326", None,
        )
        for value in bad:
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate_doc_number(value)

    def test_invalid_number_never_opens_a_request(self) -> None:
        opener = _good_opener()
        with self.assertRaises(ValueError):
            fetch_pinned_federal_register_document("../etc/passwd", opener=opener)
        self.assertEqual(opener.requests, [])

    def test_rejects_unsafe_body_html_url_before_second_request(self) -> None:
        unsafe = (
            "https://evil.example/body.html",
            "http://www.federalregister.gov/body.html",
            "https://www.federalregister.gov.evil.example/body.html",
            "https://www.federalregister.gov@evil.example/body.html",
            "https://evil.example\\@www.federalregister.gov/body.html",
            "https://www.federalregister.gov:8443/body.html",
            "https://127.0.0.1/body.html",
            "file:///etc/passwd",
            None,
        )
        for url in unsafe:
            with self.subTest(url=url):
                opener = _FakeOpener((200, _api_bytes(body_html_url=url)))
                with self.assertRaises(ValueError):
                    fetch_pinned_federal_register_document("2025-13664", opener=opener)
                self.assertEqual(len(opener.requests), 1)

    def test_rejects_bad_status_and_mismatched_document(self) -> None:
        cases = (
            _FakeOpener((503, _api_bytes())),
            _FakeOpener((200, _api_bytes()), (404, BODY_HTML)),
            _FakeOpener((200, _api_bytes("2025-13505"))),
            _FakeOpener((200, b"not json")),
        )
        for opener in cases:
            with self.assertRaises(ValueError):
                fetch_pinned_federal_register_document("2025-13664", opener=opener)

    def test_tripped_killswitch_blocks_every_request(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            switch = KillSwitch(Path(tmp) / "state")
            switch.trip("test stop")
            opener = _good_opener()
            with self.assertRaises(KillSwitchTripped):
                fetch_pinned_federal_register_document("2025-13664", opener=opener, killswitch=switch)
            self.assertEqual(opener.requests, [])

    def test_killswitch_tripped_between_requests_blocks_body_fetch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            switch = KillSwitch(Path(tmp) / "state")
            opener = _FakeOpener(
                (200, _api_bytes()), (200, BODY_HTML), on_open=lambda: switch.trip("mid-run stop"),
            )
            with _joined_docket_workers(self), self.assertRaises(KillSwitchTripped):
                fetch_pinned_federal_register_document("2025-13664", opener=opener, killswitch=switch)
            self.assertEqual(len(opener.requests), 1)

    def test_hashes_cleaning_and_headers(self) -> None:
        opener = _good_opener()
        doc = fetch_pinned_federal_register_document("2025-13664", opener=opener)
        self.assertEqual(doc.raw_api_sha256, hashlib.sha256(_api_bytes()).hexdigest())
        self.assertEqual(doc.raw_body_html_sha256, hashlib.sha256(BODY_HTML).hexdigest())
        self.assertEqual(doc.docket_ids, (DOCKET,))
        self.assertEqual(doc.rin, "0503-AA86")
        self.assertEqual(doc.comments_close_on, "")
        self.assertFalse(doc.truncated)
        self.assertEqual(
            [r.get_header("User-agent") for r in opener.requests],
            ["Editorial-Beast/1.0 (+federal-register-pinned)"] * 2,
        )
        for removed in ("SCRIPT PAYLOAD", "COMMENT PAYLOAD", "Document Headings", "Drafting Handbook", "color:red"):
            self.assertNotIn(removed, doc.clean_text)
        for kept in (
            "DEPARTMENT OF AGRICULTURE",
            "[Docket No. USDA-2025-0008]",
            "RIN 0503-AA86",
            "Correction",
            "“July 30,\n2025” is corrected to read “August 4, 2025”.",
            "Amend § 1b.4 accordingly.",
            "[FR Doc. 2025-13664 Filed 7-18-25; 8:45 am]",
        ):
            self.assertIn(kept, doc.clean_text)
        markdown = render_pinned_fr_markdown(doc)
        self.assertTrue(markdown.startswith("# National Environmental Policy Act; Correction\n\n"))
        for header in (
            "Published: 2025-07-21T00:00:00Z",
            "Source-Backend: federal-register-pinned",
            "Document-Number: 2025-13664",
            f"Docket-ID: {DOCKET}",
            "Taint: external_web_untrusted",
            f"Raw-Body-HTML-SHA256: {doc.raw_body_html_sha256}",
        ):
            self.assertIn(f"\n{header}\n", markdown)

    def test_tooltip_removal_requires_both_markers(self) -> None:
        text = html_to_clean_fr_text("<p>Document Headings</p><p>Substantive clause stays.</p>")
        self.assertIn("Document Headings", text)
        self.assertIn("Substantive clause stays.", text)

    def test_repeated_unterminated_script_and_style_scrub_in_linear_time(self) -> None:
        visible = "<p>Visible clause.</p>"
        repeats = 100_000
        cases = {
            "unterminated_script_tags": visible + "<script " * repeats + "SCRIPT_BODY_PAYLOAD",
            "unterminated_style_tags": visible + "<style " * repeats + "STYLE_BODY_PAYLOAD",
            "unterminated_mixed_tags": visible + "<script <style " * repeats + "MIXED_BODY_PAYLOAD",
            "unclosed_script_element": visible + "<script>ELEMENT_BODY_PAYLOAD " + "<script>" * repeats,
            "unclosed_style_element": visible + "<style>ELEMENT_BODY_PAYLOAD " + "<style>" * repeats,
        }
        # A child process with a timeout turns a quadratic regression into a failure instead of a hang.
        child = (
            "import json, sys\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "from frontier.research.docket import html_to_clean_fr_text\n"
            "cases = json.load(sys.stdin)\n"
            "print(json.dumps({name: html_to_clean_fr_text(markup) for name, markup in cases.items()}))\n"
        )
        proc = subprocess.run(
            [sys.executable, "-I", "-B", "-c", child, str(Path(__file__).resolve().parents[1])],
            input=json.dumps(cases),
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        cleaned = json.loads(proc.stdout)
        for name in cases:
            with self.subTest(name=name):
                self.assertEqual(cleaned[name], "Visible clause.")

    def test_truncation_keeps_full_digest_and_blocks_a_hold(self) -> None:
        doc = fetch_pinned_federal_register_document("2025-13664", opener=_good_opener(), max_text_chars=80)
        self.assertTrue(doc.truncated)
        self.assertIn("[... full Federal Register text truncated at 80 chars;", doc.clean_text)
        self.assertEqual(doc.raw_body_html_sha256, hashlib.sha256(BODY_HTML).hexdigest())
        filing = _parse_verified(render_pinned_fr_markdown(doc))
        self.assertTrue(filing.text_truncated)
        result = evaluate_docket_falsifier(COMMITMENT, [filing])
        self.assertEqual(result.verdict, VERDICT_INSUFFICIENT)
        self.assertEqual(result.reason, "truncated_candidate_text_requires_full_document")

    def test_gather_writes_portable_receipt_and_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "docket"
            summary = gather_pinned_docket([("2025-13664", "decisive.md")], out, opener=_good_opener())
            receipt_bytes = (out / "GATHER_RECEIPT.json").read_bytes()
            manifest = (out / "SOURCE_MANIFEST.sha256").read_text(encoding="utf-8")
            for blob in (receipt_bytes.decode("utf-8"), manifest, json.dumps(summary)):
                self.assertNotIn("/tmp/", blob)
                self.assertNotIn(tmp, blob)
            self.assertEqual(json.loads(receipt_bytes)["documents"][0]["rel_path"], "decisive.md")
            self.assertEqual(summary["receipt_sha256"], hashlib.sha256(receipt_bytes).hexdigest())
            digests = {}
            for line in manifest.splitlines():
                digest, name = line.split("  ")
                digests[name] = digest
                self.assertEqual(digest, hashlib.sha256((out / name).read_bytes()).hexdigest())
            self.assertEqual(list(digests), ["GATHER_RECEIPT.json", "decisive.md"])

            filing = parse_federal_register_filing(
                (out / "decisive.md").read_text(encoding="utf-8"), source_sha256=digests["decisive.md"],
            )
            self.assertTrue(filing.provenance_verified)
            self.assertTrue(filing.is_primary_gov)
            self.assertEqual(evaluate_docket_falsifier(COMMITMENT, [filing]).verdict, VERDICT_MET)

            with self.assertRaises(ValueError):
                gather_pinned_docket([("2025-13664", "again.md")], out, opener=_good_opener())

    def test_gather_refuses_unsafe_paths_before_any_request(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "real").mkdir()
            (root / "link").symlink_to(root / "real", target_is_directory=True)
            cases = (
                (root / "a" / ".." / "b", "ok.md"),
                (root / "link", "ok.md"),
                (root / "out", "../escape.md"),
                (root / "out", "sub/escape.md"),
                (root / "out", "GATHER_RECEIPT.json"),
                (root / "out", ".hidden.md"),
            )
            for out, name in cases:
                with self.subTest(out=out.name, name=name):
                    opener = _good_opener()
                    with self.assertRaises((ValueError, OSError)):
                        gather_pinned_docket([("2025-13664", name)], out, opener=opener)
                    self.assertEqual(opener.requests, [])

    def test_gather_refuses_a_symlinked_parent_component(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "real").mkdir()
            (root / "link").symlink_to(root / "real", target_is_directory=True)
            opener = _good_opener()
            with self.assertRaises((ValueError, OSError)):
                gather_pinned_docket([("2025-13664", "ok.md")], root / "link" / "out", opener=opener)
            self.assertEqual(opener.requests, [])
            self.assertEqual(list((root / "real").iterdir()), [])

    def test_gather_refuses_a_symlink_planted_during_the_fetch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "real").mkdir()
            out = root / "docket"

            def plant_symlink() -> None:
                if not out.is_symlink():
                    out.symlink_to(root / "real", target_is_directory=True)

            opener = _FakeOpener((200, _api_bytes()), (200, BODY_HTML), on_open=plant_symlink)
            with self.assertRaises((ValueError, OSError)):
                gather_pinned_docket([("2025-13664", "ok.md")], out, opener=opener)
            self.assertEqual(list((root / "real").iterdir()), [])

    def test_gather_leaves_nothing_behind_when_a_later_fetch_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "docket"
            opener = _FakeOpener((200, _api_bytes()), (200, BODY_HTML), (500, b""))
            with self.assertRaises(ValueError):
                gather_pinned_docket(
                    [("2025-13664", "a.md"), ("2025-13505", "b.md")], out, opener=opener,
                )
            self.assertFalse(out.exists())


class TestM16S2ParserAndFalsifier(unittest.TestCase):
    def test_baseline_parse(self) -> None:
        filing = parse_federal_register_filing(BASELINE_TEXT)
        self.assertTrue(filing.is_primary_gov)
        self.assertEqual(filing.effective_date, "2025-07-03")
        self.assertEqual(filing.comment_deadline, "2025-07-30")
        self.assertEqual(filing.target_doc_numbers, ())
        self.assertEqual(filing.date_amendments, ())
        self.assertEqual(filing.technical_amendments, ())

    def test_same_docket_technical_correction_holds(self) -> None:
        filing = parse_federal_register_filing(HEADING_CONTROL_TEXT)
        self.assertEqual(
            {a.kind for a in filing.technical_amendments}, {"heading_number_correction", "cfr_redesignation"},
        )
        result = _evaluate(BASELINE_TEXT, HEADING_CONTROL_TEXT)
        self.assertEqual(result.verdict, VERDICT_HOLD)
        self.assertFalse(result.falsifier_met)
        self.assertEqual(result.reason, "same_docket_technical_correction_no_deadline_change")
        self.assertEqual((result.llm_tokens_spent, result.redundant_drafts_generated), (0, 0))
        self.assertEqual(result.rejected_filings[0]["reason"], "technical_correction_no_watched_date_change")

    def test_wrong_docket_date_correction_holds(self) -> None:
        self.assertTrue(parse_federal_register_filing(EPA_CONTROL_TEXT).date_amendments)
        result = _evaluate(BASELINE_TEXT, EPA_CONTROL_TEXT)
        self.assertEqual(result.verdict, VERDICT_HOLD)
        self.assertEqual(result.reason, "wrong_docket_control_no_match")
        self.assertEqual(result.rejected_filings[0]["reason"], "docket_mismatch")
        self.assertEqual(result.rejected_filings[0]["docket_ids"], [EPA_DOCKET])

    def test_withheld_or_non_primary_evidence_is_insufficient(self) -> None:
        cases = (
            ((BASELINE_TEXT,), "no_primary_subsequent_filing_available"),
            ((BASELINE_TEXT, BLOG_TEXT), "no_primary_subsequent_filing_available"),
            ((BLOG_TEXT,), "missing_primary_gov_evidence"),
            ((), "missing_primary_gov_evidence"),
        )
        for texts, reason in cases:
            with self.subTest(reason=reason, count=len(texts)):
                result = _evaluate(*texts, require_candidate_filing=True)
                self.assertEqual(result.verdict, VERDICT_INSUFFICIENT)
                self.assertEqual(result.reason, reason)
                self.assertFalse(result.falsifier_met)
                self.assertFalse(result.effective_date_preserved)
                self.assertEqual((result.llm_tokens_spent, result.redundant_drafts_generated), (0, 0))

    def test_as_of_date_hides_the_future_filing(self) -> None:
        for texts in ((BASELINE_TEXT, DECISIVE_TEXT), (BASELINE_TEXT, HEADING_CONTROL_TEXT, DECISIVE_TEXT)):
            result = _evaluate(*texts, as_of_date="2025-07-18")
            self.assertEqual(result.verdict, VERDICT_HOLD)
            self.assertIsNone(result.decisive_doc_number)
            self.assertIn(
                {"document_number": "2025-13664", "reason": "future_after_as_of"}, result.rejected_filings,
            )

    def test_post_action_trigger(self) -> None:
        result = _evaluate(DECISIVE_TEXT, EPA_CONTROL_TEXT, BASELINE_TEXT, HEADING_CONTROL_TEXT)
        self.assertEqual(result.verdict, VERDICT_MET)
        self.assertTrue(result.falsifier_met)
        self.assertEqual(result.reason, "watched_comment_deadline_amended")
        self.assertEqual(result.decisive_doc_number, "2025-13664")
        self.assertEqual(result.decisive_publication_date, "2025-07-21")
        self.assertEqual(result.decisive_source_sha256, hashlib.sha256(DECISIVE_TEXT.encode("utf-8")).hexdigest())
        self.assertEqual(result.decisive_quote, DATE_CLAUSE)
        self.assertEqual(result.prior_comment_deadline, "2025-07-30")
        self.assertEqual(result.new_comment_deadline, "2025-08-04")
        self.assertEqual(result.comment_deadline_delta_days, 5)
        self.assertEqual(result.new_effective_date, "2025-07-03")
        self.assertTrue(result.effective_date_preserved)
        encoded = canonical_json(evaluation_to_dict(result))
        self.assertEqual(json.loads(encoded)["verdict"], VERDICT_MET)

    def test_amendment_of_another_document_does_not_trigger(self) -> None:
        other = _filing_text("2025-13664", "2025-07-21", _correction_body(DATE_CLAUSE, target="2025-11111"))
        self.assertEqual(_evaluate(BASELINE_TEXT, other).verdict, VERDICT_HOLD)

    def test_narrative_extension_and_effective_delay(self) -> None:
        extension = _filing_text(
            "2025-14000", "2025-07-28",
            "The comment period for the interim final rule in FR Doc. 2025-12326 (90 FR 29632), which was "
            "scheduled to close on July 30, 2025, is extended to August 29, 2025.",
        )
        result = _evaluate(BASELINE_TEXT, extension)
        self.assertEqual((result.verdict, result.comment_deadline_delta_days), (VERDICT_MET, 30))
        self.assertTrue(result.effective_date_preserved)

        delay = _filing_text(
            "2025-14001", "2025-07-02",
            "The effective date of the rule in FR Doc. 2025-12326, originally scheduled for July 3, 2025, "
            "is delayed until September 1, 2025.",
        )
        result = evaluate_docket_falsifier(
            replace(COMMITMENT, baseline_publication_date="2025-07-01"), [_parse_verified(delay)],
        )
        self.assertEqual(result.reason, "watched_effective_date_amended")
        self.assertEqual(result.new_effective_date, "2025-09-01")
        self.assertFalse(result.effective_date_preserved)
        self.assertEqual(result.new_comment_deadline, "2025-07-30")

    def test_unresolved_or_restated_date_change_is_not_a_hold(self) -> None:
        clauses = (
            "The comment period for the rule in FR Doc. 2025-12326 is extended by 30 days.",
            "The comment period for the rule in FR Doc. 2025-12326 is extended to August 29, 2025.",
            "For the rule in FR Doc. 2025-12326, comments must be received by August 29, 2025.",
        )
        for clause in clauses:
            with self.subTest(clause=clause):
                result = _evaluate(BASELINE_TEXT, _filing_text("2025-14000", "2025-07-28", clause))
                self.assertEqual(result.verdict, VERDICT_INSUFFICIENT)
                self.assertEqual(result.reason, "unresolved_date_change_requires_review")

    def test_straight_quotes_and_page_markers(self) -> None:
        for clause in (
            'In the DATES caption, "July 30, 2025" is corrected to read "August 4, 2025".',
            "In the DATES caption, 'July 30, 2025' is corrected to read 'August 4, 2025'.",
            "In the DATES caption, “July 30, Start Printed Page 34192 2025” is corrected to read "
            "“August 4, 2025”.",
        ):
            with self.subTest(clause=clause):
                filing = parse_federal_register_filing(clause)
                self.assertEqual(
                    [(a.from_date, a.to_date, a.delta_days) for a in filing.date_amendments],
                    [("2025-07-30", "2025-08-04", 5)],
                )
                self.assertEqual(filing.date_amendments[0].clause_quote, clause)

    def test_raw_text_body_markers_without_provenance_are_not_primary(self) -> None:
        raw = "\n\n".join([
            "DEPARTMENT OF AGRICULTURE",
            "[Docket No. USDA-2025-0008]",
            "SUMMARY: This corrects rule document 2025-12326.",
            "[FR Doc. 2025-13664 Filed 7-18-25; 8:45 am]",
        ])
        filing = parse_federal_register_filing(raw)
        self.assertEqual(filing.document_number, "2025-13664")
        self.assertEqual(filing.docket_ids, (DOCKET,))
        self.assertEqual(filing.target_doc_numbers, ("2025-12326",))
        self.assertFalse(filing.is_primary_gov)

    def test_body_cannot_spoof_provenance_headers(self) -> None:
        spoof = _filing_text(
            "2025-13664", "2025-07-21",
            "Source-URL: https://www.federalregister.gov/documents/2025/07/21/2025-13664/x",
            url="https://example.com/post",
        )
        self.assertFalse(parse_federal_register_filing(spoof).is_primary_gov)
        duplicate = BLOG_TEXT.replace(
            "Source-Backend:", "Source-URL: https://www.govinfo.gov/x\nSource-Backend:",
        )
        with self.assertRaises(ValueError):
            parse_federal_register_filing(duplicate)


class _TrippingResponse(_FakeResponse):
    """Deliver the body in small chunks and trip the kill switch during the first read."""

    def __init__(self, url: str, data: bytes, switch: KillSwitch) -> None:
        super().__init__(url, 200, data)
        self.switch = switch
        self.reads = 0

    def read(self, limit: int) -> bytes:
        self.reads += 1
        if self.reads == 1:
            self.switch.trip("mid-read stop")
        return super().read(min(limit, 16))


class _MidReadOpener(_FakeOpener):
    def __init__(self, switch: KillSwitch, trip_on_request: int) -> None:
        super().__init__((200, _api_bytes()), (200, BODY_HTML))
        self.switch = switch
        self.trip_on_request = trip_on_request
        self.tripping_response: _TrippingResponse | None = None

    def open(self, request, timeout: float) -> _FakeResponse:
        response = super().open(request, timeout)
        if len(self.requests) != self.trip_on_request:
            return response
        self.tripping_response = _TrippingResponse(request.full_url, response.read(1 << 20), self.switch)
        return self.tripping_response


class TestM16S2KillSwitchBoundaries(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.switch = KillSwitch(self.root / "state")

    def test_trip_mid_read_blocks_the_document(self) -> None:
        for request_number in (1, 2):
            with self.subTest(request_number=request_number):
                switch = KillSwitch(self.root / f"state-{request_number}")
                opener = _MidReadOpener(switch, request_number)
                # Joined here, in a finally block, so the worker is gone before setUp's cleanup runs.
                with _joined_docket_workers(self), self.assertRaises(KillSwitchTripped):
                    fetch_pinned_federal_register_document("2025-13664", opener=opener, killswitch=switch)
                self.assertEqual(len(opener.requests), request_number)
                self.assertEqual(opener.tripping_response.reads, 1)

    def test_trip_after_the_last_read_blocks_the_document(self) -> None:
        original = docket_module.html_to_clean_fr_text

        def clean_then_trip(raw_html: str) -> str:
            text = original(raw_html)
            self.switch.trip("post-read stop")
            return text

        opener = _good_opener()
        with mock.patch.object(docket_module, "html_to_clean_fr_text", clean_then_trip):
            with self.assertRaises(KillSwitchTripped):
                fetch_pinned_federal_register_document("2025-13664", opener=opener, killswitch=self.switch)
        self.assertEqual(len(opener.requests), 2)

    def test_stop_and_reset_between_filings_blocks_every_later_request(self) -> None:
        original = docket_module.fetch_pinned_federal_register_document
        second_body = BODY_HTML.replace(b"[FR Doc. 2025-13664 Filed", b"[FR Doc. 2025-13505 Filed")
        # Filing #2 has valid replies, so only the kill switch can keep its requests from opening.
        opener = _FakeOpener(
            (200, _api_bytes()),
            (200, BODY_HTML),
            (200, _api_bytes("2025-13505", body_html_url=BODY_URL.replace("2025-13664", "2025-13505"))),
            (200, second_body),
        )
        completed: list[str] = []

        def fetch_then_stop_and_reset(number, **kwargs):
            doc = original(number, **kwargs)
            completed.append(doc.document_number)
            if len(completed) == 1:
                self.switch.trip("operator stop")
                self.switch.clear()
            return doc

        out = self.root / "docket"
        with mock.patch.object(docket_module, "fetch_pinned_federal_register_document", fetch_then_stop_and_reset):
            with self.assertRaises(KillSwitchTripped):
                gather_pinned_docket(
                    [("2025-13664", "a.md"), ("2025-13505", "b.md")], out, opener=opener, killswitch=self.switch,
                )
        self.assertFalse(self.switch.is_tripped(), "the reset must have taken effect")
        self.assertEqual(completed, ["2025-13664"])
        self.assertEqual(len(opener.requests), 2)
        self.assertFalse(out.exists())

    def test_kill_and_resume_from_a_second_instance_blocks_the_next_filing(self) -> None:
        """Separate CLI processes share only the state directory, never a kill-switch generation."""
        original = docket_module.fetch_pinned_federal_register_document
        second_body = BODY_HTML.replace(b"[FR Doc. 2025-13664 Filed", b"[FR Doc. 2025-13505 Filed")
        opener = _FakeOpener(
            (200, _api_bytes()),
            (200, BODY_HTML),
            (200, _api_bytes("2025-13505", body_html_url=BODY_URL.replace("2025-13664", "2025-13505"))),
            (200, second_body),
        )
        operator = KillSwitch(self.root / "state")
        completed: list[str] = []

        def fetch_then_kill_and_resume_elsewhere(number, **kwargs):
            doc = original(number, **kwargs)
            completed.append(doc.document_number)
            if len(completed) == 1:
                operator.trip("operator stop", "cli")
                operator.clear()
            return doc

        out = self.root / "docket"
        with mock.patch.object(
            docket_module, "fetch_pinned_federal_register_document", fetch_then_kill_and_resume_elsewhere,
        ):
            with self.assertRaisesRegex(KillSwitchTripped, "tripped and cleared by another process") as caught:
                gather_pinned_docket(
                    [("2025-13664", "a.md"), ("2025-13505", "b.md")], out, opener=opener, killswitch=self.switch,
                )
        self.assertEqual(caught.exception.trigger, "filesystem")
        # The running instance never saw the stop itself: only the disk history reveals it.
        self.assertFalse(self.switch.is_tripped())
        self.assertEqual(completed, ["2025-13664"])
        self.assertEqual(len(opener.requests), 2)
        self.assertFalse(out.exists())

    def test_each_disk_trace_of_a_foreign_reset_is_enough_on_its_own(self) -> None:
        for trace in ("tripwire_archive", "operator_audit"):
            with self.subTest(trace=trace):
                state = self.root / f"state-{trace}"
                running = KillSwitch(state)
                checkpoint = docket_module._take_checkpoint(running, "test")
                operator = KillSwitch(state)
                operator.trip("operator stop", "cli")
                operator.clear()
                if trace == "tripwire_archive":
                    (state / "operator_audit.jsonl").unlink()
                else:
                    shutil.rmtree(state / "tripwire_archive")
                with self.assertRaisesRegex(KillSwitchTripped, "another process"):
                    docket_module._assert_checkpoint(running, checkpoint, "test")

    def test_stop_history_before_the_checkpoint_does_not_block_a_gather(self) -> None:
        operator = KillSwitch(self.root / "state")
        operator.trip("earlier stop", "cli")
        operator.clear()
        out = self.root / "docket"
        gather_pinned_docket(
            [("2025-13664", "a.md")], out, opener=_good_opener(), killswitch=KillSwitch(self.root / "state"),
        )
        self.assertTrue((out / "SOURCE_MANIFEST.sha256").is_file())

    def test_foreign_kill_and_resume_before_the_manifest_leaves_the_corpus_unsealed(self) -> None:
        original = docket_module._write_new_file_at
        operator = KillSwitch(self.root / "state")

        def write_then_kill_and_resume(dir_fd, name, data, assert_alive):
            original(dir_fd, name, data, assert_alive)
            if name == "GATHER_RECEIPT.json":
                operator.trip("stop before sealing", "cli")
                operator.clear()

        out = self.root / "docket"
        with mock.patch.object(docket_module, "_write_new_file_at", write_then_kill_and_resume):
            with self.assertRaisesRegex(KillSwitchTripped, "another process"):
                gather_pinned_docket(
                    [("2025-13664", "a.md")], out, opener=_good_opener(), killswitch=self.switch,
                )
        self.assertFalse((out / "SOURCE_MANIFEST.sha256").exists())

    def test_trip_before_manifest_write_leaves_the_corpus_unsealed(self) -> None:
        original = docket_module._write_new_file_at
        for index, trip_after in enumerate(("a.md", "GATHER_RECEIPT.json")):
            with self.subTest(trip_after=trip_after):
                switch = KillSwitch(self.root / f"state-{index}")
                out = self.root / f"docket-{index}"

                def write_then_trip(dir_fd, name, data, assert_alive, _name=trip_after, _switch=switch):
                    original(dir_fd, name, data, assert_alive)
                    if name == _name:
                        _switch.trip("stop before sealing")

                with mock.patch.object(docket_module, "_write_new_file_at", write_then_trip):
                    with self.assertRaises(KillSwitchTripped):
                        gather_pinned_docket(
                            [("2025-13664", "a.md")], out, opener=_good_opener(), killswitch=switch,
                        )
                self.assertTrue((out / trip_after).is_file())
                self.assertFalse((out / "SOURCE_MANIFEST.sha256").exists())


class TestM16S2DefaultTransport(unittest.TestCase):
    PROXY_ENV = {
        "http_proxy": "http://127.0.0.1:9",
        "https_proxy": "http://127.0.0.1:9",
        "HTTPS_PROXY": "http://127.0.0.1:9",
        "no_proxy": "",
        "NO_PROXY": "",
    }

    def test_environment_proxies_are_disabled(self) -> None:
        with mock.patch.dict(os.environ, self.PROXY_ENV):
            # Control: a stock opener does pick the environment proxy up.
            self.assertTrue(any(isinstance(h, ProxyHandler) for h in build_opener().handlers))
            opener = docket_module._build_default_opener(_Cancellation())
        self.assertFalse(any(isinstance(h, ProxyHandler) and h.proxies for h in opener.handlers))
        self.assertTrue(any(isinstance(h, docket_module._HttpsTransport) for h in opener.handlers))

    def test_only_the_refusing_redirect_handler_is_installed(self) -> None:
        opener = docket_module._build_default_opener(_Cancellation())
        redirectors = [h for h in opener.handlers if isinstance(h, HTTPRedirectHandler)]
        self.assertEqual([type(h) for h in redirectors], [_NoRedirects])
        headers = Message()
        headers["Location"] = "https://www.federalregister.gov/elsewhere"
        with self.assertRaisesRegex(RuntimeError, "redirects are disabled"):
            redirectors[0].http_error_302(
                Request("https://www.federalregister.gov/start"), io.BytesIO(b""), 302, "Found", headers,
            )

    def test_default_transport_fetch_fails_closed_on_a_redirect(self) -> None:
        requested: list[str] = []

        def redirecting_https_open(_handler, request):
            requested.append(request.full_url)
            headers = Message()
            headers["Location"] = "https://evil.example/doc.json"
            response = addinfourl(io.BytesIO(b""), headers, request.full_url, code=302)
            response.msg = "Found"
            return response

        # https_open is replaced, so no socket is opened.
        with mock.patch.object(docket_module._HttpsTransport, "https_open", redirecting_https_open):
            with self.assertRaisesRegex(RuntimeError, "redirects are disabled"):
                fetch_pinned_federal_register_document("2025-13664")
        self.assertEqual(requested, ["https://www.federalregister.gov/api/v1/documents/2025-13664.json"])


class TestM16S2DocumentBindingAndProvenance(unittest.TestCase):
    def test_url_path_must_name_the_requested_document(self) -> None:
        base = "https://www.federalregister.gov/documents"
        cases = (
            {"html_url": f"{base}/2025/07/21/correction"},
            {"html_url": f"{base}/2025/07/21/2025-13505/correction"},
            {"html_url": f"{base}/2025/07/21/2025-13664/2025-13505/correction"},
            {"body_html_url": f"{base}/full_text/html/2025/07/21/body.html"},
            {"body_html_url": f"{base}/full_text/html/2025/07/21/2025-13505.html"},
        )
        for overrides in cases:
            with self.subTest(overrides=overrides):
                opener = _FakeOpener((200, _api_bytes(**overrides)), (200, BODY_HTML))
                with self.assertRaisesRegex(ValueError, "does not name the requested document"):
                    fetch_pinned_federal_register_document("2025-13664", opener=opener)
                self.assertEqual(len(opener.requests), 1)

    def test_body_must_identify_the_requested_document(self) -> None:
        footer = b"[FR Doc. 2025-13664 Filed 7-18-25; 8:45 am]"
        bodies = (
            BODY_HTML.replace(footer, b"[FR Doc. 2025-13505 Filed 7-18-25; 8:45 am]"),
            BODY_HTML.replace(footer, b""),
            BODY_HTML.replace(footer, b"This corrects FR Doc. 2025-13664."),
        )
        for index, body in enumerate(bodies):
            with self.subTest(index=index):
                opener = _FakeOpener((200, _api_bytes()), (200, body))
                with self.assertRaisesRegex(ValueError, "does not identify itself"):
                    fetch_pinned_federal_register_document("2025-13664", opener=opener)

    def test_source_sha256_must_match_the_text(self) -> None:
        digest = hashlib.sha256(DECISIVE_TEXT.encode("utf-8")).hexdigest()
        with self.assertRaisesRegex(ValueError, "source_sha256 does not match"):
            parse_federal_register_filing(DECISIVE_TEXT, source_sha256="0" * 64)
        with self.assertRaisesRegex(ValueError, "source_sha256 does not match"):
            parse_federal_register_filing(DECISIVE_TEXT.replace("August 4", "August 9"), source_sha256=digest)

        unverified = parse_federal_register_filing(DECISIVE_TEXT)
        self.assertFalse(unverified.provenance_verified)
        self.assertEqual(unverified.source_sha256, digest)
        verified = parse_federal_register_filing(DECISIVE_TEXT, source_sha256=digest)
        self.assertTrue(verified.provenance_verified)
        self.assertEqual(verified.source_sha256, digest)

    def test_unverified_provenance_cannot_pass_when_required(self) -> None:
        unverified = parse_federal_register_filing(DECISIVE_TEXT)
        verified = parse_federal_register_filing(
            DECISIVE_TEXT, source_sha256=hashlib.sha256(DECISIVE_TEXT.encode("utf-8")).hexdigest(),
        )
        for filing in (unverified, replace(verified, source_sha256="not-a-digest")):
            with self.subTest(source_sha256=filing.source_sha256):
                result = evaluate_docket_falsifier(COMMITMENT, [filing], require_verified_provenance=True)
                self.assertEqual(result.verdict, VERDICT_INSUFFICIENT)
                self.assertEqual(result.reason, "missing_primary_gov_evidence")
                self.assertEqual(
                    result.rejected_filings,
                    ({"document_number": "2025-13664", "reason": "unverified_provenance"},),
                )
        result = evaluate_docket_falsifier(COMMITMENT, [verified], require_verified_provenance=True)
        self.assertEqual(result.verdict, VERDICT_MET)

    def test_unverified_subsequent_same_docket_filing_is_never_a_hold(self) -> None:
        baseline = _parse_verified(BASELINE_TEXT)
        unverified = parse_federal_register_filing(DECISIVE_TEXT)
        for extra in ((), (_parse_verified(HEADING_CONTROL_TEXT),)):
            for require_candidate in (False, True):
                with self.subTest(extra=len(extra), require_candidate=require_candidate):
                    result = evaluate_docket_falsifier(
                        COMMITMENT, [baseline, *extra, unverified], require_candidate_filing=require_candidate,
                    )
                    self.assertEqual(result.verdict, VERDICT_INSUFFICIENT)
                    self.assertEqual(result.reason, "unverified_subsequent_same_docket_filing")
                    self.assertFalse(result.falsifier_met)
                    self.assertFalse(result.effective_date_preserved)
                    self.assertIn(
                        {"document_number": "2025-13664", "reason": "unverified_provenance"},
                        result.rejected_filings,
                    )
        verified = evaluate_docket_falsifier(COMMITMENT, [baseline, _parse_verified(DECISIVE_TEXT)])
        self.assertEqual(verified.verdict, VERDICT_MET)
        self.assertTrue(verified.effective_date_preserved)

    def test_unverified_filing_outside_the_docket_or_window_does_not_block_a_hold(self) -> None:
        baseline = _parse_verified(BASELINE_TEXT)
        for text, as_of in ((EPA_CONTROL_TEXT, None), (DECISIVE_TEXT, "2025-07-18")):
            with self.subTest(as_of=as_of):
                result = evaluate_docket_falsifier(
                    COMMITMENT, [baseline, parse_federal_register_filing(text)], as_of_date=as_of,
                )
                self.assertEqual(result.verdict, VERDICT_HOLD)

    def test_default_arguments_fail_closed_without_a_source_digest(self) -> None:
        # Asking for the verified mark without supplying a digest must not grant it either.
        for parse_kwargs in ({}, {"provenance_verified": True}):
            with self.subTest(parse_kwargs=parse_kwargs):
                filing = parse_federal_register_filing(DECISIVE_TEXT, **parse_kwargs)
                self.assertTrue(filing.is_primary_gov)
                self.assertFalse(filing.provenance_verified)
                result = evaluate_docket_falsifier(COMMITMENT, [filing])
                self.assertEqual(result.verdict, VERDICT_INSUFFICIENT)
                self.assertEqual(result.reason, "missing_primary_gov_evidence")
                self.assertFalse(result.falsifier_met)
                self.assertFalse(result.effective_date_preserved)
                self.assertEqual(
                    result.rejected_filings,
                    ({"document_number": "2025-13664", "reason": "unverified_provenance"},),
                )
        # Control: the same text with its digest is decisive under the same default arguments.
        self.assertEqual(
            evaluate_docket_falsifier(COMMITMENT, [_parse_verified(DECISIVE_TEXT)]).verdict, VERDICT_MET,
        )


class TestM16S2ProposalsAndEffectiveDates(unittest.TestCase):
    def test_in_the_proposed_rule_wording_does_not_meet_the_falsifier(self) -> None:
        clauses = (
            (
                "the comment deadline for the rule in FR Doc. 2025-12326, which was scheduled to close on "
                "July 30, 2025, is extended to August 29, 2025."
            ),
            "the DATES caption “July 30, 2025” is corrected to read “August 4, 2025”.",
        )
        for clause in clauses:
            with self.subTest(clause=clause):
                # Control: without the proposal framing the same words are decisive.
                operative = _filing_text(
                    "2025-14000", "2025-07-28", _correction_body(clause[0].upper() + clause[1:]),
                )
                self.assertEqual(_evaluate(BASELINE_TEXT, operative).verdict, VERDICT_MET)

                framed = _filing_text(
                    "2025-14000", "2025-07-28", _correction_body(f"In the proposed rule, {clause}"),
                )
                self.assertEqual(_parse_verified(framed).date_amendments, ())
                result = _evaluate(BASELINE_TEXT, framed)
                self.assertEqual(result.verdict, VERDICT_INSUFFICIENT)
                self.assertEqual(result.reason, "unresolved_date_change_requires_review")
                self.assertFalse(result.falsifier_met)

    def test_effective_date_moved_by_a_relative_period_is_insufficient(self) -> None:
        for clause in (
            "The effective date of the rule in FR Doc. 2025-12326 is moved back by 30 days.",
            "The effective date of the interim final rule has been moved back by 30 days.",
        ):
            with self.subTest(clause=clause):
                text = _filing_text("2025-14000", "2025-07-28", _correction_body(clause))
                result = _evaluate(BASELINE_TEXT, text)
                self.assertEqual(result.verdict, VERDICT_INSUFFICIENT)
                self.assertEqual(result.reason, "unresolved_effective_date_change_requires_review")
                self.assertFalse(result.effective_date_preserved)

    def test_newly_announced_effective_date_is_not_a_preserving_hold(self) -> None:
        restated = "baseline_effective_date_restated_requires_review"
        cases = (
            ("The new effective date is September 1, 2025.", restated),
            ("The effective date of the interim final rule is now September 1, 2025.", restated),
            ("The effective date for FR Doc. 2025-12326 is hereby set as September 1, 2025.", restated),
            (
                "The new effective date will be announced in a later notice.",
                "unresolved_effective_date_change_requires_review",
            ),
        )
        for clause, reason in cases:
            with self.subTest(clause=clause):
                text = _filing_text("2025-14000", "2025-07-28", _correction_body(clause))
                result = _evaluate(BASELINE_TEXT, text)
                self.assertFalse(result.verdict == VERDICT_HOLD and result.effective_date_preserved)
                self.assertEqual(result.verdict, VERDICT_INSUFFICIENT)
                self.assertEqual(result.reason, reason)
                self.assertFalse(result.effective_date_preserved)

    def test_date_first_baseline_announcement_is_not_a_preserving_hold(self) -> None:
        clauses = (
            "Effective September 1, 2025, the interim final rule in FR Doc. 2025-12326 takes effect.",
            "Effective September 1, 2025, the interim final rule takes effect.",
            "Effective on September 1, 2025, the final rule applies to all agencies.",
            "Effective September 1, 2025, FR Doc. 2025-12326 is implemented.",
            "The Department announces that, effective September 1, 2025, the interim final rule applies.",
            "On September 1, 2025, the interim final rule takes effect.",
            "As of September 1, 2025, the interim final rule in FR Doc. 2025-12326 becomes effective.",
            # A number cited for something else must not move the date away from the baseline.
            "Effective September 1, 2025, the interim final rule, as corrected by FR Doc. 2025-13505, "
            "takes effect.",
        )
        for clause in clauses:
            with self.subTest(clause=clause):
                text = _filing_text("2025-14000", "2025-07-28", _correction_body(clause))
                result = _evaluate(BASELINE_TEXT, text)
                self.assertEqual(result.verdict, VERDICT_INSUFFICIENT)
                self.assertEqual(result.reason, "baseline_effective_date_restated_requires_review")
                self.assertFalse(result.effective_date_preserved)

                with_deadline = _filing_text("2025-14000", "2025-07-28", _correction_body(DATE_CLAUSE, clause))
                result = _evaluate(BASELINE_TEXT, with_deadline)
                self.assertEqual(result.verdict, VERDICT_MET)
                self.assertFalse(result.effective_date_preserved)

    def test_force_and_effectiveness_verbs_are_not_a_preserving_hold(self) -> None:
        clauses = (
            "Beginning September 1, 2025, the interim final rule in FR Doc. 2025-12326 will be in effect.",
            "Beginning September 1, 2025, the interim final rule in FR Doc. 2025-12326 shall enter into force.",
            "Effective: September 1, 2025, the interim final rule in FR Doc. 2025-12326 takes effect.",
            "The interim final rule in FR Doc. 2025-12326 shall enter into force on September 1, 2025.",
        )
        for clause in clauses:
            with self.subTest(clause=clause):
                text = _filing_text("2025-14000", "2025-07-28", _correction_body(clause))
                result = _evaluate(BASELINE_TEXT, text)
                self.assertEqual(result.verdict, VERDICT_INSUFFICIENT)
                self.assertEqual(result.reason, "baseline_effective_date_restated_requires_review")
                self.assertFalse(result.effective_date_preserved)

    def test_date_first_wording_that_leaves_the_baseline_alone_still_holds(self) -> None:
        clauses = (
            "Effective July 18, 2025.",
            "Effective July 3, 2025, the interim final rule in FR Doc. 2025-12326 took effect.",
            "Effective September 1, 2025, the interim final rule in FR Doc. 2025-11111 takes effect.",
            "Effective July 28, 2025, this correction takes effect for the interim final rule.",
            "On June 2, 2025, the Department received petitions about the final rule.",
        )
        for clause in clauses:
            with self.subTest(clause=clause):
                text = _filing_text("2025-14000", "2025-07-28", _correction_body(clause))
                result = _evaluate(BASELINE_TEXT, text)
                self.assertEqual(result.verdict, VERDICT_HOLD)
                self.assertTrue(result.effective_date_preserved)

    def test_proposal_wording_does_not_meet_the_falsifier(self) -> None:
        sentence = (
            "USDA proposes to extend the comment deadline for the rule in FR Doc. 2025-12326, which was "
            "scheduled to close on July 30, 2025, to August 29, 2025."
        )
        for action in ("Proposed rule; extension of comment period.", "Notice."):
            with self.subTest(action=action):
                text = _filing_text("2025-14000", "2025-07-28", sentence, action=action)
                filing = parse_federal_register_filing(text)
                self.assertEqual(filing.date_amendments, ())
                self.assertEqual(
                    [n.kind for n in filing.technical_amendments], ["proposed_date_change_non_operative"],
                )
                result = _evaluate(BASELINE_TEXT, text)
                self.assertEqual(result.verdict, VERDICT_HOLD)
                self.assertFalse(result.falsifier_met)

    def test_proposed_rule_with_operative_wording_needs_review(self) -> None:
        text = _filing_text("2025-14000", "2025-07-28", _correction_body(DATE_CLAUSE), action="Proposed rule.")
        result = _evaluate(BASELINE_TEXT, text)
        self.assertEqual(result.verdict, VERDICT_INSUFFICIENT)
        self.assertFalse(result.falsifier_met)

    def test_unattested_effective_date_is_not_a_preserving_hold(self) -> None:
        cases = (
            (
                "The effective date of the rule in FR Doc. 2025-12326 is delayed from August 1, 2025 to "
                "September 1, 2025.",
                "baseline_effective_date_restated_requires_review",
            ),
            (
                "The rule in FR Doc. 2025-12326 is now effective September 1, 2025.",
                "baseline_effective_date_restated_requires_review",
            ),
            (
                "The effective date of the rule in FR Doc. 2025-12326 is delayed by 60 days.",
                "unresolved_date_change_requires_review",
            ),
        )
        for clause, reason in cases:
            with self.subTest(clause=clause):
                result = _evaluate(BASELINE_TEXT, _filing_text("2025-14000", "2025-07-28", clause))
                self.assertEqual(result.verdict, VERDICT_INSUFFICIENT)
                self.assertEqual(result.reason, reason)
                self.assertFalse(result.effective_date_preserved)

    def test_deadline_trigger_does_not_attest_a_restated_effective_date(self) -> None:
        text = _filing_text(
            "2025-14000", "2025-07-28",
            _correction_body(DATE_CLAUSE, "The rule in FR Doc. 2025-12326 is now effective September 1, 2025."),
        )
        result = _evaluate(BASELINE_TEXT, text)
        self.assertEqual(result.verdict, VERDICT_MET)
        self.assertEqual(result.new_comment_deadline, "2025-08-04")
        self.assertFalse(result.effective_date_preserved)


class TestM16S2BaselineChronology(unittest.TestCase):
    def test_as_of_before_the_baseline_is_insufficient(self) -> None:
        result = _evaluate(BASELINE_TEXT, DECISIVE_TEXT, as_of_date="2025-07-02")
        self.assertEqual(result.verdict, VERDICT_INSUFFICIENT)
        self.assertEqual(result.reason, "as_of_date_precedes_baseline")
        self.assertFalse(result.effective_date_preserved)

    def test_filing_not_after_the_baseline_does_not_count(self) -> None:
        for published in ("2025-07-01", "2025-07-03"):
            with self.subTest(published=published):
                early = _filing_text("2025-11000", published, _correction_body(DATE_CLAUSE))
                required = _evaluate(BASELINE_TEXT, early, require_candidate_filing=True)
                self.assertEqual(required.verdict, VERDICT_INSUFFICIENT)
                self.assertEqual(required.reason, "no_primary_subsequent_filing_available")
                self.assertIn(
                    {"document_number": "2025-11000", "reason": "not_subsequent_to_baseline"},
                    required.rejected_filings,
                )
                optional = _evaluate(BASELINE_TEXT, early)
                self.assertFalse(optional.falsifier_met)
                self.assertEqual(optional.reason, "baseline_only_no_superseding_action")

    def test_subsequent_wrong_docket_control_satisfies_the_candidate_requirement(self) -> None:
        result = _evaluate(BASELINE_TEXT, EPA_CONTROL_TEXT, require_candidate_filing=True)
        self.assertEqual(result.verdict, VERDICT_HOLD)
        self.assertEqual(result.reason, "wrong_docket_control_no_match")


VERIFIER_PATH = Path(__file__).resolve().parents[1] / "scripts" / "verify_m16_s2.py"


def _load_verifier():
    spec = importlib.util.spec_from_file_location("verify_m16_s2", VERIFIER_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestM16S2ShowcaseVerifier(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.verifier = _load_verifier()

    def _showcase_copy(self) -> Path:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        copy = Path(tmp.name) / "07-usda-docket-reversal"
        shutil.copytree(self.verifier.F7_DIR, copy, symlinks=True)
        return copy

    def _assert_rejected(self, showcase: Path, pattern: str) -> None:
        with self.assertRaisesRegex(AssertionError, pattern):
            self.verifier.verify_manifest_and_hygiene(showcase_dir=showcase)

    @staticmethod
    def _flip_one_byte(path: Path) -> None:
        data = bytearray(path.read_bytes())
        data[-1] ^= 0x01
        path.write_bytes(bytes(data))

    def test_offline_cli_passes_isolated_from_foreign_cwd(self) -> None:
        with tempfile.TemporaryDirectory() as cwd:
            proc = subprocess.run(
                [sys.executable, "-I", str(VERIFIER_PATH), "--offline", "--json"],
                cwd=cwd,
                capture_output=True,
                text=True,
                timeout=600,
                check=False,
            )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertIs(payload["ok"], True)
        self.assertEqual(payload["cost_usd"], 0.0)
        self.assertEqual(payload["opposite_decisions"]["control_1"], VERDICT_HOLD)
        self.assertEqual(payload["opposite_decisions"]["post_action_4"], VERDICT_MET)
        self.assertIs(payload["offline_replay"]["exact_draft_sha256_match"], True)
        self.assertEqual(payload["provenance_and_cold_read"]["filings_reconciled"], 4)
        self.assertEqual(payload["provenance_and_cold_read"]["cold_read_verdict"], "HOLD_FOR_REVISION")
        self.assertEqual(payload["provenance_and_cold_read"]["cold_read_overall_score"], 6.2)

    def test_untampered_copy_passes(self) -> None:
        summary = self.verifier.verify_manifest_and_hygiene(showcase_dir=self._showcase_copy())
        self.assertEqual(summary["files_scanned"], summary["manifest_entries"] + 1)

    def test_altered_article_byte_is_rejected(self) -> None:
        showcase = self._showcase_copy()
        self._flip_one_byte(showcase / "article.md")
        self._assert_rejected(showcase, r"SHA-256 mismatch: article\.md")

    def test_unlisted_file_is_rejected(self) -> None:
        for rel in ("stray.txt", "corpus/.hidden", "traces/flagship-07-usda-docket-reversal.jsonl.lock"):
            with self.subTest(rel=rel):
                showcase = self._showcase_copy()
                (showcase / rel).write_text("unlisted\n", encoding="utf-8")
                self._assert_rejected(showcase, "Unlisted file")

    def test_missing_file_is_rejected(self) -> None:
        showcase = self._showcase_copy()
        (showcase / "redline.html").unlink()
        self._assert_rejected(showcase, r"lists a missing file: redline\.html")

    def test_symlink_is_rejected(self) -> None:
        showcase = self._showcase_copy()
        (showcase / "draft.md").unlink()
        (showcase / "draft.md").symlink_to("article.md")
        self._assert_rejected(showcase, "Symlink prohibited")

    def test_unsafe_or_duplicate_manifest_path_is_rejected(self) -> None:
        digest = "0" * 64
        for rel, pattern in (
            ("../escape.md", "Unsafe path"),
            ("/etc/passwd", "Unsafe path"),
            ("article.md", "Duplicate path"),
        ):
            with self.subTest(rel=rel):
                showcase = self._showcase_copy()
                with (showcase / "MANIFEST.sha256").open("a", encoding="utf-8") as handle:
                    handle.write(f"{digest}  {rel}\n")
                self._assert_rejected(showcase, pattern)

    def test_rewritten_manifest_still_fails_the_verify_json_pin(self) -> None:
        showcase = self._showcase_copy()
        article = showcase / "article.md"
        manifest = showcase / "MANIFEST.sha256"
        before = hashlib.sha256(article.read_bytes()).hexdigest()
        self._flip_one_byte(article)
        after = hashlib.sha256(article.read_bytes()).hexdigest()
        text = manifest.read_text(encoding="utf-8")
        manifest.write_text(
            text.replace(f"{before}  article.md\n", f"{after}  article.md\n"), encoding="utf-8",
        )
        self._assert_rejected(showcase, r"VERIFY\.json pin pipeline_and_spend\.article_md_sha256")

    def _symlink_to_identical_copy(self, showcase: Path, rel: str) -> None:
        """Replace a path with a symlink to identical content, so only the symlink can cause refusal."""
        target = showcase / rel
        moved = showcase.parent / f"moved-{target.name}"
        target.rename(moved)
        target.symlink_to(moved, target_is_directory=moved.is_dir())

    def test_reader_refuses_symlinked_leaf_and_parent(self) -> None:
        showcase = self._showcase_copy()
        (showcase / "leaf.md").symlink_to(showcase / "article.md")
        (showcase / "linked-corpus").symlink_to(showcase / "corpus", target_is_directory=True)
        for path in (showcase / "leaf.md", showcase / "linked-corpus" / "SOURCE_MANIFEST.sha256"):
            with self.subTest(path=path.name), self.assertRaisesRegex(AssertionError, "non-symlink regular file"):
                self.verifier._read_bytes(path)

    def test_symlinked_showcase_root_is_rejected(self) -> None:
        showcase = self._showcase_copy()
        link = showcase.parent / "linked-showcase"
        link.symlink_to(showcase, target_is_directory=True)
        self._assert_rejected(link, "Expected non-symlink directory")

    def test_symlink_swapped_in_after_listing_is_rejected(self) -> None:
        showcase = self._showcase_copy()
        original = self.verifier._list_regular_files

        def list_then_swap(root: Path):
            found = original(root)
            self._symlink_to_identical_copy(showcase, "article.md")
            return found

        with mock.patch.object(self.verifier, "_list_regular_files", list_then_swap):
            self._assert_rejected(showcase, r"non-symlink regular file: .*article\.md")

    def test_provenance_and_matrix_checks_refuse_symlinks(self) -> None:
        filing = self.verifier.FILING_PATHS["2025-13664"]
        for rel in ("GATHER_RECEIPT.json", "controls/GATHER_RECEIPT.json", filing, "corpus", "VERIFY.json"):
            for check in (
                self.verifier.verify_provenance_and_cold_read, self.verifier.verify_opposite_decisions_matrix,
            ):
                with self.subTest(rel=rel, check=check.__name__):
                    showcase = self._showcase_copy()
                    self._symlink_to_identical_copy(showcase, rel)
                    with self.assertRaisesRegex(AssertionError, "non-symlink regular file"):
                        check(showcase_dir=showcase)
        showcase = self._showcase_copy()
        self._symlink_to_identical_copy(showcase, "COLD_READ_REVIEW.md")
        with self.assertRaisesRegex(AssertionError, "non-symlink regular file"):
            self.verifier.verify_provenance_and_cold_read(showcase_dir=showcase)

    def test_untampered_copy_reconciles_and_replays_the_matrix(self) -> None:
        showcase = self._showcase_copy()
        summary = self.verifier.verify_provenance_and_cold_read(showcase_dir=showcase)
        self.assertEqual(summary["filings_reconciled"], 4)
        verdicts = self.verifier.verify_opposite_decisions_matrix(showcase_dir=showcase)
        self.assertEqual(verdicts["post_action_4"], VERDICT_MET)

    @staticmethod
    def _reseal(showcase: Path, rel: str) -> None:
        """Re-pin one edited file in MANIFEST.sha256, as a coordinated tamper would."""
        manifest = showcase / "MANIFEST.sha256"
        digest = hashlib.sha256((showcase / rel).read_bytes()).hexdigest()
        lines = manifest.read_text(encoding="utf-8").splitlines()
        updated = [f"{digest}  {rel}" if line.endswith(f"  {rel}") else line for line in lines]
        manifest.write_text("\n".join(updated) + "\n", encoding="utf-8")

    @staticmethod
    def _edit_json(path: Path, mutate) -> None:
        document = json.loads(path.read_text(encoding="utf-8"))
        mutate(document)
        path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")

    def _assert_semantic_rejection(self, showcase: Path, pattern: str) -> None:
        with self.assertRaisesRegex(AssertionError, pattern):
            self.verifier.verify_provenance_and_cold_read(showcase_dir=showcase)

    def test_resealed_cold_read_mismatch_is_rejected(self) -> None:
        for before, after, pattern in (
            ("**Verdict `HOLD_FOR_REVISION`**", "**Verdict `PUBLISH`**", "cold-read verdict mismatch"),
            ("**6.2/10**", "**9.2/10**", "cold-read overall score mismatch"),
        ):
            with self.subTest(after=after):
                showcase = self._showcase_copy()
                review = showcase / "COLD_READ_REVIEW.md"
                text = review.read_text(encoding="utf-8")
                self.assertIn(before, text)
                review.write_text(text.replace(before, after), encoding="utf-8")
                digest = hashlib.sha256(review.read_bytes()).hexdigest()
                self._edit_json(
                    showcase / "VERIFY.json",
                    lambda doc, d=digest: doc["blind_cold_read"].update(cold_read_md_sha256=d),
                )
                self._reseal(showcase, "COLD_READ_REVIEW.md")
                self._reseal(showcase, "VERIFY.json")
                # Every hash pin agrees, so only the semantic comparison can catch this.
                self.verifier.verify_manifest_and_hygiene(showcase_dir=showcase)
                self._assert_semantic_rejection(showcase, pattern)

    def test_resealed_verify_json_cold_read_drift_is_rejected(self) -> None:
        for key, value, pattern in (
            ("verdict", "PUBLISH", "cold-read verdict mismatch"),
            ("overall_score", 8.5, "cold-read overall score mismatch"),
        ):
            with self.subTest(key=key):
                showcase = self._showcase_copy()
                self._edit_json(
                    showcase / "VERIFY.json",
                    lambda doc, k=key, v=value: doc["blind_cold_read"].update({k: v}),
                )
                self._reseal(showcase, "VERIFY.json")
                self.verifier.verify_manifest_and_hygiene(showcase_dir=showcase)
                self._assert_semantic_rejection(showcase, pattern)

    def test_resealed_verify_json_document_drift_is_rejected(self) -> None:
        for key, value in (
            ("citation", "90 FR 99999"),
            ("publication_date", "2025-07-20"),
            ("docket_ids", ["USDA-2025-9999"]),
            ("http_status", 200.0),
            ("raw_api_sha256", "0" * 64),
            ("raw_body_html_sha256", "0" * 64),
            ("html_url", "https://www.federalregister.gov/documents/2025/07/21/2025-13664/other"),
        ):
            with self.subTest(key=key):
                showcase = self._showcase_copy()
                self._edit_json(
                    showcase / "VERIFY.json",
                    lambda doc, k=key, v=value: doc["federal_register_documents"][2].update({k: v}),
                )
                self._reseal(showcase, "VERIFY.json")
                self.verifier.verify_manifest_and_hygiene(showcase_dir=showcase)
                self._assert_semantic_rejection(showcase, "differs from the two GATHER_RECEIPT")

    def test_receipt_and_verify_json_drifting_together_is_rejected(self) -> None:
        cases = (
            ("citation", "90 FR 99999", "header drift.*FR-Citation"),
            ("publication_date", "2025-07-20", "header drift.*Published"),
            ("docket_ids", ["USDA-2025-9999"], "header drift.*Docket-ID"),
            ("html_url", "https://www.federalregister.gov/documents/x/2025-13664", "header drift.*Source-URL"),
            ("raw_api_sha256", "0" * 64, "header drift.*Raw-API-SHA256"),
            ("raw_body_html_sha256", "0" * 64, "header drift.*Raw-Body-HTML-SHA256"),
            ("http_status", 203, "http_status is not 200"),
            ("sha256", "0" * 64, "sha256 differs from the file on disk"),
            ("document_number", "2025-99999", "exactly the 4 pinned filings"),
        )
        # Index 2 of VERIFY.json is index 2 of the corpus receipt; index 3 is the sole control record.
        for receipt_rel, receipt_index, verify_index in (
            ("GATHER_RECEIPT.json", 2, 2), ("controls/GATHER_RECEIPT.json", 0, 3),
        ):
            for key, value, pattern in cases:
                with self.subTest(receipt=receipt_rel, key=key):
                    showcase = self._showcase_copy()
                    self._edit_json(
                        showcase / receipt_rel,
                        lambda doc, i=receipt_index, k=key, v=value: doc["documents"][i].update({k: v}),
                    )
                    self._edit_json(
                        showcase / "VERIFY.json",
                        lambda doc, i=verify_index, k=key, v=value: doc["federal_register_documents"][i].update({k: v}),
                    )
                    self._assert_semantic_rejection(showcase, pattern)

    def test_rewritten_receipt_and_verify_json_body_url_is_rejected(self) -> None:
        base = "https://www.federalregister.gov/documents/full_text/html/2025/07/21"
        for url, pattern in (
            (f"{base}/2025-13505.html", "body_html_url path does not name the requested document"),
            (f"{base}/body.html", "body_html_url path does not name the requested document"),
            ("https://evil.example/2025-13664.html", "body_html_url is not HTTPS on an allowlisted host"),
        ):
            with self.subTest(url=url):
                showcase = self._showcase_copy()
                for rel, key in (
                    ("GATHER_RECEIPT.json", "documents"), ("VERIFY.json", "federal_register_documents"),
                ):
                    self._edit_json(
                        showcase / rel, lambda doc, k=key, u=url: doc[k][2].update(body_html_url=u),
                    )
                    self._reseal(showcase, rel)
                # The records agree and every hash pin holds, so only the URL validator can object.
                self.verifier.verify_manifest_and_hygiene(showcase_dir=showcase)
                self._assert_semantic_rejection(showcase, pattern)

    def test_main_hands_every_check_a_snapshot_of_the_verified_bytes(self) -> None:
        blobs = {"VERIFY.json": b"{}", "corpus/filing.md": b"verified bytes"}
        checks = (
            "verify_provenance_and_cold_read",
            "verify_opposite_decisions_matrix",
            "verify_packet_redline_and_learning",
            "verify_broadsheet_publish",
            "verify_offline_replay",
        )
        seen: dict[str, tuple[Path, dict[str, bytes]]] = {}

        def recorder(name: str):
            def record(*, showcase_dir: Path) -> dict:
                files = {
                    path.relative_to(showcase_dir).as_posix(): path.read_bytes()
                    for path in showcase_dir.rglob("*") if path.is_file()
                }
                seen[name] = (showcase_dir, files)
                return {}

            return record

        with contextlib.ExitStack() as patches:
            patches.enter_context(mock.patch.object(
                self.verifier, "verify_manifest_and_hygiene",
                side_effect=lambda: {"verified_bytes": dict(blobs)},
            ))
            for name in checks:
                patches.enter_context(mock.patch.object(self.verifier, name, recorder(name)))
            with contextlib.redirect_stdout(io.StringIO()) as stdout:
                self.assertEqual(self.verifier.main(["--offline", "--json"]), 0)

        self.assertEqual(sorted(seen), sorted(checks))
        for name, (snapshot, files) in seen.items():
            with self.subTest(check=name):
                self.assertNotEqual(snapshot, self.verifier.F7_DIR)
                self.assertEqual(snapshot.parent.parts[-2:], ("examples", "showcase"))
                self.assertTrue(snapshot.parents[2].name.startswith("verify-m16-s2-snap-"))
                self.assertEqual(files, blobs)
                self.assertFalse(snapshot.exists(), "the private snapshot must be removed afterwards")
        self.assertNotIn("verified_bytes", stdout.getvalue())

    def test_publish_on_the_staged_snapshot_finds_all_three_sources_current(self) -> None:
        verified = self.verifier.verify_manifest_and_hygiene()["verified_bytes"]
        with self.verifier.private_verified_snapshot(verified) as snapshot:
            self.assertEqual(
                (snapshot.parents[2] / "pyproject.toml").read_bytes(), self.verifier.SNAPSHOT_MARKER,
            )
            summary = self.verifier.verify_broadsheet_publish(showcase_dir=snapshot)
        self.assertEqual((summary["sources_current"], summary["sources_missing"]), (3, 0))
        self.assertTrue(summary["republished_freshness_badge"].startswith("Freshness: 3 Current · 0 Stale"))
        self.assertNotIn("Missing", summary["republished_freshness_badge"])

    def test_publish_rejects_a_showcase_that_was_not_staged(self) -> None:
        with self.assertRaisesRegex(AssertionError, "staged by private_verified_snapshot"):
            self.verifier.verify_broadsheet_publish(showcase_dir=self._showcase_copy())

    def test_publish_fails_when_a_cited_source_is_absent_from_the_snapshot(self) -> None:
        verified = self.verifier.verify_manifest_and_hygiene()["verified_bytes"]
        with mock.patch.object(self.verifier, "_stage_cited_sources"):
            with self.verifier.private_verified_snapshot(verified) as snapshot:
                packet_path = snapshot / "packet" / self.verifier.F7_RUN_ID / "evidence_packet.json"
                sources = json.loads(packet_path.read_bytes())["clean_sources"]
                if all(item["source_path"].startswith("examples/") for item in sources):
                    self.skipTest("the packet records repository-relative paths, which need no extra staging")
                with self.assertRaisesRegex(AssertionError, "Expected all 3 cited sources current"):
                    self.verifier.verify_broadsheet_publish(showcase_dir=snapshot)

    def test_snapshot_refuses_an_unsafe_cited_source_path(self) -> None:
        corpus_rel = f"examples/showcase/{self.verifier.F7_DIR.name}/corpus/a.md"
        for recorded in (f"../{corpus_rel}", f"/abs/{corpus_rel}", f"two/levels/{corpus_rel}", "elsewhere/a.md"):
            packet = {"clean_sources": [{"rel_path": "a.md", "source_path": recorded}]}
            blobs = {
                f"packet/{self.verifier.F7_RUN_ID}/evidence_packet.json": json.dumps(packet).encode("utf-8"),
                "corpus/a.md": b"verified bytes",
            }
            with self.subTest(recorded=recorded), self.assertRaises((AssertionError, ValueError)):
                with self.verifier.private_verified_snapshot(blobs):
                    pass

    def test_main_runs_the_semantic_reconciliation(self) -> None:
        failure = AssertionError("semantic reconciliation ran")
        with mock.patch.object(self.verifier, "verify_manifest_and_hygiene", return_value={"verified_bytes": {}}):
            with mock.patch.object(self.verifier, "verify_provenance_and_cold_read", side_effect=failure):
                with self.assertRaisesRegex(AssertionError, "semantic reconciliation ran"):
                    self.verifier.main(["--offline", "--json"])


if __name__ == "__main__":
    unittest.main()
