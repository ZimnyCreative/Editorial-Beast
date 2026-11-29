"""Milestone 14 Slice C Tests: Sentence-Span X-Ray, Schedule-vs-Completion Lint, Erratum & Cross-Run Self-Learning."""

from __future__ import annotations

import ast
import hashlib
import json
import shutil
import sys
import tempfile
import threading
import unittest
from html.parser import HTMLParser
from pathlib import Path

from frontier.claim_diff import run_claim_diff
from frontier.learning import (
    LEARNED_GUARDRAILS_SLOT,
    format_revision_guardrails,
    load_active_lessons,
    record_lesson,
    retire_lesson,
    verify_lessons_chain,
)
from frontier.publish import (
    _classify_sentence_epistemic,
    _classify_sentence_spans,
    _split_xray_sentences,
    publish_packets,
    render_broadsheet_html,
)
from frontier.redline import run_redline

REPO_ROOT = Path(__file__).resolve().parents[1]
FLAGSHIP_5 = REPO_ROOT / "examples" / "showcase" / "05_bls_july2026_double_reversal_columnist.md"
FLAGSHIP_5_FIXED_SHA256 = "80aa768e8c34da3a25673341253276f8e3cb3de0c8281d3e5758ddb490bd2d16"
FLAGSHIP_5_ERRATUM = REPO_ROOT / "examples" / "showcase" / "05_bls_july2026_erratum.md"
BLS_OCT_CORPUS = REPO_ROOT / "examples" / "corpus_bls_2026_oct"
BLS_OCT_PACKET = REPO_ROOT / "examples" / "showcase" / "bls-2026-oct"
REVISION_DESK_PROMPT = REPO_ROOT / "prompts" / "revision_desk.md"


class _ZeroJsAuditor(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.violations: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.casefold()
        if t in {"script", "iframe", "object", "embed", "applet", "base", "link"}:
            self.violations.append(f"forbidden_tag:{t}")
        for name, val in attrs:
            n = name.casefold()
            v = (val or "").strip().casefold()
            if n.startswith("on"):
                self.violations.append(f"event_handler:{n}")
            if "javascript:" in v or "vbscript:" in v:
                self.violations.append(f"script_uri:{n}")
            if n in {"src", "href", "action", "formaction"} and (
                v.startswith("http://") or v.startswith("https://") or v.startswith("//")
            ):
                self.violations.append(f"external_fetch:{n}={v}")


class SentenceSpanXRayTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()

    def test_sentence_span_xray_separates_evidence_from_extrapolation_and_binds_diff_drawer(self) -> None:
        out_dir = self.root / "output"
        site_dir = self.root / "site"
        pkt_dst = out_dir / "bls-2026-oct"
        shutil.copytree(BLS_OCT_PACKET, pkt_dst)
        draft_sha_before = hashlib.sha256((pkt_dst / "draft.md").read_bytes()).hexdigest()

        ev = json.loads((pkt_dst / "evidence_packet.json").read_text(encoding="utf-8"))
        quotes = ev.get("verified_quotes", [])
        if isinstance(quotes, dict):
            quotes = [{"quote_id": k, **v} for k, v in quotes.items()]
        claims = (ev.get("evidence") or {}).get("claims", [])

        # Flagship #5 Para 1: Sentence 1 has exact [S003] quote -> Evidence;
        # Sentence 2 ("paid twice for a mirage") is editorial extrapolation -> NEVER green Evidence!
        f5_lines = FLAGSHIP_5.read_text(encoding="utf-8").splitlines()
        para1 = f5_lines[4]
        p1_sents = _split_xray_sentences(para1)
        self.assertGreaterEqual(len(p1_sents), 3)
        k0, lbl0 = _classify_sentence_epistemic(p1_sents[0], quotes, claims)
        k1, _ = _classify_sentence_epistemic(p1_sents[1], quotes, claims)
        self.assertEqual(k0, "evidence", f"Expected sentence 1 to be evidence: {p1_sents[0]!r}")
        self.assertIn("S003", lbl0)
        self.assertIn("mirage", p1_sents[1])
        self.assertNotEqual(k1, "evidence", "Extrapolation sentence must NEVER be painted green Evidence")
        self.assertIn(k1, {"inference", "standpoint"})

        # Flagship #5 Para 5: Aug 28 claim and uncited 0.2 percent -> Unsourced Assertion
        para5 = f5_lines[12]
        p5_sents = _split_xray_sentences(para5)
        p5_classes = [_classify_sentence_epistemic(s, quotes, claims) for s in p5_sents]
        self.assertTrue(
            any("0.2 percent" in s and cls == "unsourced-assertion" for s, (cls, _) in zip(p5_sents, p5_classes)),
            f"Expected uncited 0.2 percent sentence flagged as unsourced-assertion, got: {list(zip(p5_sents, p5_classes))}",
        )
        self.assertTrue(
            any("August 28, 2026" in s and cls == "unsourced-assertion" for s, (cls, _) in zip(p5_sents, p5_classes)),
            f"Expected uncited Aug 28 sentence flagged as unsourced-assertion, got: {list(zip(p5_sents, p5_classes))}",
        )

        # P1-3: Unrelated claim_diff (after_sha256 != draft.md SHA) MUST NOT be rendered onto BLS article!
        unrel_v1 = self.root / "unrel_v1.md"
        unrel_v2 = self.root / "unrel_v2.md"
        unrel_v1.write_text("# Unrelated\n\nAll agencies must publish all audits within 30 days.\n", encoding="utf-8")
        unrel_v2.write_text("# Unrelated\n\nSelected agencies may publish audits when feasible.\n", encoding="utf-8")
        unrel_diff = run_claim_diff(unrel_v1, unrel_v2)
        res_unrel = publish_packets(out_dir, self.root / "site_unrel", claim_diff=unrel_diff)
        unrel_html = Path(res_unrel["articles"][0]["html_path"]).read_text(encoding="utf-8")
        self.assertNotIn('<details class="xray-diff-drawer', unrel_html)

        # Bound claim_diff whose after_path IS this article's draft.md renders cleanly
        prior_bls = self.root / "bls_prior_edition.md"
        prior_bls.write_text(
            (pkt_dst / "draft.md").read_text(encoding="utf-8").replace("may ", "must ")
            + "\n\nAll agencies must publish benchmark reconciliations immediately.\n",
            encoding="utf-8",
        )
        bound_diff = run_claim_diff(prior_bls, pkt_dst / "draft.md")
        diff_json = self.root / "bound_diff.json"
        diff_json.write_text(json.dumps(bound_diff), encoding="utf-8")

        res = publish_packets(out_dir, site_dir, claim_diff=diff_json)
        self.assertEqual(res["articles_published"], 1)
        self.assertEqual(hashlib.sha256((pkt_dst / "draft.md").read_bytes()).hexdigest(), draft_sha_before)

        article_html = Path(res["articles"][0]["html_path"]).read_text(encoding="utf-8")
        auditor = _ZeroJsAuditor()
        auditor.feed(article_html)
        self.assertEqual(auditor.violations, [])
        self.assertIn("xray-sent-evidence", article_html)
        self.assertIn("xray-sent-unsourced-assertion", article_html)
        self.assertIn("xray-badge-unsourced-assertion", article_html)
        self.assertIn("xray-diff-drawer", article_html)
        self.assertIn("DROPPED_COMMITMENT", article_html)

    def test_p1_1_and_p1_2_sign_flips_units_negations_fragments_and_mixed_quote_spans(self) -> None:
        quotes = [
            {
                "quote_id": "S003-L10",
                "source_id": "S003",
                "line_start": 10,
                "text": "The change in total nonfarm payroll employment for July was revised down to -10,000.",
            },
            {
                "quote_id": "S003-L20",
                "source_id": "S003",
                "line_start": 20,
                "text": "Average hourly earnings edged up by $5 across all reporting firms.",
            },
        ]
        # P1-1: Sign flip (+10,000 vs -10,000) must NOT match as Evidence!
        k_flip, _ = _classify_sentence_epistemic(
            '"The change in total nonfarm payroll employment for July was revised down to +10,000."',
            quotes,
            [],
        )
        self.assertNotEqual(k_flip, "evidence")

        # P1-1: Unit mismatch (5% vs $5) must NOT match as Evidence!
        k_unit, _ = _classify_sentence_epistemic(
            '"Average hourly earnings edged up by 5% across all reporting firms."',
            quotes,
            [],
        )
        self.assertNotEqual(k_unit, "evidence")

        # P1-1: Negated locked sentence must NOT match as Evidence!
        locked = [
            {
                "claim_type": "numeric",
                "source_id": "S003",
                "line_start": 10,
                "sentence": "Nonfarm payroll employment fell -10,000 in July 2026.",
                "sentence_sha256": hashlib.sha256(b"Nonfarm payroll employment fell -10,000 in July 2026.").hexdigest(),
                "signed_value": "-10000",
                "unit": "count",
            }
        ]
        k_neg, _ = _classify_sentence_epistemic(
            "It is false that Nonfarm payroll employment fell -10,000 in July 2026.",
            [],
            [],
            locked_claims=locked,
        )
        self.assertNotEqual(k_neg, "evidence")

        # P1-1: Short fragment must NEVER reverse-match a longer locked sentence!
        k_frag, _ = _classify_sentence_epistemic("Employment fell.", [], [], locked_claims=locked)
        self.assertNotEqual(k_frag, "evidence")

        # P1-A (R2): Punctuation change at quote end (period->comma) + trailing fabricated figure MUST still split!
        mixed_comma = (
            '"The change in total nonfarm payroll employment for July was revised down to -10,000," BLS said, '
            "as the economy lost 5,000,000 jobs."
        )
        spans_c = _classify_sentence_spans(mixed_comma, quotes, [])
        self.assertTrue(any(k == "evidence" for k, _, _ in spans_c), spans_c)
        self.assertTrue(any(k == "unsourced-assertion" and "5,000,000" in txt for k, _, txt in spans_c), spans_c)

        # P1-B (R2/R3): Whole-token, short/glued scale suffix, and verbal-sign boundaries block ALL scale/sign spoofs!
        q_pos = [{"quote_id": "S003-L30", "source_id": "S003", "line_start": 30, "text": "10,000 jobs were added in July across the survey."}]
        q_able = [{"quote_id": "S003-L31", "source_id": "S003", "line_start": 31, "text": "Firms were able to meet the filing requirement."}]
        q_dol = [{"quote_id": "S003-L32", "source_id": "S003", "line_start": 32, "text": "Total revenue rose by $5"}]
        for spoofed, qset in (
            ("The change in total nonfarm payroll employment for July was revised down to -10,0000.", quotes),
            ("The change in total nonfarm payroll employment for July was revised down to -10,000k.", quotes),
            ("The change in total nonfarm payroll employment for July was revised down to -10,000M.", quotes),
            ("The change in total nonfarm payroll employment for July was revised down to -10,000B.", quotes),
            ("The change in total nonfarm payroll employment for July was revised down to -10,000 bn.", quotes),
            ("The change in total nonfarm payroll employment for July was revised down to -10,000 per cent.", quotes),
            ("Total revenue rose by $5B across the quarter.", q_dol),
            ("-10,000 jobs were added in July across the survey.", q_pos),
            ("minus 10,000 jobs were added in July across the survey.", q_pos),
            ("Firms were unable to meet the filing requirement.", q_able),
        ):
            with self.subTest(spoofed=spoofed):
                spans_s = _classify_sentence_spans(spoofed, qset, [])
                self.assertTrue(all(k != "evidence" for k, _, _ in spans_s), (spoofed, spans_s))

        # P2-a & P2-b (R3): Leading date before quote is NOT green; trailing "which isn't true" blocks; "It is true that" is NOT false-negated!
        spans_lead_date = _classify_sentence_spans(
            'On August 28, 2026, "The change in total nonfarm payroll employment for July was revised down to -10,000."',
            quotes,
            [],
        )
        self.assertTrue(any(k == "unsourced-assertion" and "August 28, 2026" in txt for k, _, txt in spans_lead_date), spans_lead_date)
        self.assertTrue(any(k == "evidence" for k, _, _ in spans_lead_date), spans_lead_date)

        for neg_trail in (
            '"The change in total nonfarm payroll employment for July was revised down to -10,000," which is false.',
            '"The change in total nonfarm payroll employment for July was revised down to -10,000," which isn\'t true.',
            '"The change in total nonfarm payroll employment for July was revised down to -10,000," which is not true.',
        ):
            spans_false = _classify_sentence_spans(neg_trail, quotes, [])
            self.assertTrue(all(k != "evidence" for k, _, _ in spans_false), (neg_trail, spans_false))

        spans_true = _classify_sentence_spans(
            'It is true that "The change in total nonfarm payroll employment for July was revised down to -10,000."',
            quotes,
            [],
        )
        self.assertTrue(any(k == "evidence" for k, _, _ in spans_true), spans_true)

        neg_exact_lock = [
            {
                "claim_type": "numeric",
                "source_id": "S003",
                "line_start": 10,
                "sentence": "It isn't true that payrolls fell -10,000 in July 2026.",
                "sentence_sha256": hashlib.sha256(b"It isn't true that payrolls fell -10,000 in July 2026.").hexdigest(),
                "signed_value": "-10000",
                "unit": "count",
            }
        ]
        self.assertNotEqual(
            _classify_sentence_epistemic("It isn't true that payrolls fell -10,000 in July 2026.", [], [], locked_claims=neg_exact_lock)[0],
            "evidence",
        )

        # P1-2: Real quote + fabricated trailing figure splits into Evidence span + Unsourced Assertion span!
        mixed = (
            '"The change in total nonfarm payroll employment for July was revised down to -10,000." [S003] '
            "and the economy lost 5,000,000 jobs."
        )
        spans = _classify_sentence_spans(mixed, quotes, [])
        kinds = [k for k, _, _ in spans]
        self.assertIn("evidence", kinds)
        self.assertIn("unsourced-assertion", kinds)
        self.assertTrue(
            any(k == "unsourced-assertion" and "5,000,000" in txt for k, _, txt in spans),
            spans,
        )

        # P1-2 & P2-6 & P2-7: Splitter handles inch mark (12"), digit starts, multiple trailing citations, times & GPT-4
        para = 'The pipe measured 12" wide. 42 workers stayed on shift. Alpha holds. [S001] [S002] Next 5% dropped.'
        sents = _split_xray_sentences(para)
        self.assertEqual(len(sents), 4, sents)
        self.assertTrue(sents[2].endswith("[S001] [S002]"), sents)
        self.assertFalse(sents[3].startswith("["), sents)
        k_time, _ = _classify_sentence_epistemic("At 8:30 a.m., GPT-4 reviewed the release.", [], [])
        self.assertNotEqual(k_time, "unsourced-assertion")

    def test_p1_3_p1_4_p2_9_verified_lock_privacy_withholding_and_direct_renderer_guard(self) -> None:
        # Build a REAL sealed claims lock via run_redline so verify_claims_lock passes
        receipts = self.root / "receipts"
        receipts.mkdir()
        (receipts / "01_bls.txt").write_text(
            "Nonfarm payroll employment fell -10,000 in July 2026 according to the release.\n",
            encoding="utf-8",
        )
        draft_file = self.root / "draft.md"
        sentence = "Nonfarm payroll employment fell -10,000 in July 2026."
        draft_file.write_text(f"# Headline\n\nDeck line.\n\n{sentence}\n", encoding="utf-8")
        lock_file = self.root / "draft.claims.lock"
        run_redline(draft_file, receipts_dir=receipts, lock_path=lock_file)
        real_lock = json.loads(lock_file.read_text(encoding="utf-8"))
        draft_sha = hashlib.sha256(draft_file.read_bytes()).hexdigest()
        src_sha = hashlib.sha256((receipts / "01_bls.txt").read_bytes()).hexdigest()

        base_packet = {
            "slug": "test-lock",
            "run_id": "run-lock",
            "title": "Headline",
            "deck": "Deck line.",
            "paragraphs": [sentence],
            "quotes": [],
            "evidence_claims": [],
            "clean_source_records": [{"source_id": "S001", "rel_path": "01_bls.txt", "sha256": src_sha, "source_tier": "free"}],
            "quarantined_source_records": [],
            "prior_position_review": [],
            "memory_consulted": [],
            "socratic_challenges": [],
            "backend": "mock",
            "model": "mock-v1",
            "as_of_utc": "2026-11-29T00:00:00Z",
            "voice_score": 45,
            "cost_usd": 0.0,
            "clean_sources": 1,
            "quarantined_sources": 0,
            "audit_head_hash": "a" * 64,
            "artifact_hashes": {"draft.md": draft_sha},
        }
        # 1) Forged/unsealed lock MUST be rejected (sentence stays unsourced-assertion)
        forged_lock = {"claims": real_lock["claims"]}
        html_forged = render_broadsheet_html(base_packet, claims_lock=forged_lock)
        self.assertIn('class="xray-sent xray-sent-unsourced-assertion"', html_forged)
        self.assertNotIn('class="xray-sent xray-sent-evidence"', html_forged)

        # 2) Valid sealed lock bound to matching draft_sha256 upgrades sentence to Evidence
        html_valid = render_broadsheet_html(base_packet, claims_lock=real_lock)
        self.assertIn('class="xray-sent xray-sent-evidence"', html_valid)

        # 3) P1-4: Private filenames & clauses withheld in diff drawer when packet has private source
        priv_packet = dict(
            base_packet,
            quotes=[
                {
                    "quote_id": "S009-L1",
                    "source_id": "S009",
                    "line_start": 1,
                    "source_tier": "subscription",
                    "private_brief_only": True,
                    "text": "Confidential embargoed revenue projection secret line",
                }
            ],
            clean_source_records=[
                {"source_id": "S009", "rel_path": "subscription/secret_broker_memo.md", "private_brief_only": True}
            ],
        )
        bound_xss_diff = {
            "before_name": "subscription/secret_broker_memo_v1.md",
            "after_name": "<script>alert(1)</script>_v2.md",
            "after_sha256": draft_sha,
            "before_guardrail_status": "CLEAN",
            "after_guardrail_status": "CLEAN",
            "changes": [
                {
                    "category": "SILENT_WALKBACK",
                    "v1_line": 2,
                    "v2_line": 2,
                    "summary": "Confidential embargoed revenue projection secret line <img src=x onerror=alert(1)>",
                    "v1_clause": "<b>must</b>",
                    "v2_clause": "<i>may</i>",
                }
            ],
        }
        rendered_priv = render_broadsheet_html(priv_packet, claim_diff=bound_xss_diff)
        auditor = _ZeroJsAuditor()
        auditor.feed(rendered_priv)
        self.assertEqual(auditor.violations, [])
        self.assertNotIn("secret_broker_memo_v1.md", rendered_priv)
        self.assertNotIn("<script>alert(1)</script>", rendered_priv)
        self.assertNotIn("Confidential embargoed revenue projection", rendered_priv)
        self.assertIn("[withheld-before]", rendered_priv)
        self.assertIn("[withheld-after]", rendered_priv)

        # 4) P2-9: Direct render_broadsheet_html refuses to render private text leaked into body!
        leaking_packet = dict(priv_packet, paragraphs=["Confidential embargoed revenue projection secret line."])
        with self.assertRaises(ValueError):
            render_broadsheet_html(leaking_packet)


class ScheduleVsCompletionAndErratumTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()

    def test_redline_on_sealed_flagship5_catches_schedule_vs_completion_and_uncited_02_pct(self) -> None:
        self.assertEqual(hashlib.sha256(FLAGSHIP_5.read_bytes()).hexdigest(), FLAGSHIP_5_FIXED_SHA256)
        rep = run_redline(FLAGSHIP_5, receipts_dir=BLS_OCT_CORPUS)
        self.assertEqual(hashlib.sha256(FLAGSHIP_5.read_bytes()).hexdigest(), FLAGSHIP_5_FIXED_SHA256)

        kinds = {f["kind"] for f in rep["findings"]}
        self.assertIn("SCHEDULE_VS_COMPLETION_TENSE", kinds, rep["findings"])
        self.assertIn("UNSOURCED_NUMERIC_ASSERTION", kinds, rep["findings"])

        sched = next(f for f in rep["findings"] if f["kind"] == "SCHEDULE_VS_COMPLETION_TENSE")
        self.assertEqual(sched["line_no"], 13)
        self.assertEqual(sched["details"]["date_raw"], "August 28, 2026")
        self.assertEqual(sched["details"]["draft_verb"].lower(), "published")
        self.assertTrue(
            any(p in sched["details"]["source_quote"].lower() for p in ("will publish", "to be published")),
            sched["details"]["source_quote"],
        )

        unsourced = [f for f in rep["findings"] if f["kind"] == "UNSOURCED_NUMERIC_ASSERTION"]
        self.assertTrue(
            any(f["line_no"] == 13 and any("0.2" in fig for fig in f["details"]["figures"]) for f in unsourced),
            unsourced,
        )

        # Verify transparent erratum file exists, marks external URL unarchived, and avoids overstated claims
        self.assertTrue(FLAGSHIP_5_ERRATUM.is_file())
        err_txt = FLAGSHIP_5_ERRATUM.read_text(encoding="utf-8")
        self.assertIn("prebmk_08282026.htm", err_txt)
        self.assertIn("not yet archived", err_txt.lower())
        self.assertIn("August 28, 2026", err_txt)
        self.assertIn("0.2 percent", err_txt)
        self.assertIn("S001:L162", err_txt)

    def test_p1_7_p1_8_p2_8_clause_tense_negation_may_month_same_line_quote_and_line_citations(self) -> None:
        receipts = self.root / "receipts"
        receipts.mkdir()
        (receipts / "01_notice.txt").write_text(
            "At 10:00 a.m. on August 28, 2026, the Bureau will publish the preliminary annual benchmark revision.\n"
            "The Bureau confirmed that the baseline rate remained steady across regional offices.\n",
            encoding="utf-8",
        )

        # P1-7 False positive #1: "announced it will publish on August 28, 2026" -> 0 schedule findings
        d_fp1 = self.root / "fp1.md"
        d_fp1.write_text(
            "# Notice\n\nOn August 7, the Bureau announced it will publish the preliminary benchmark revision on August 28, 2026 [S001].\n",
            encoding="utf-8",
        )
        self.assertNotIn("SCHEDULE_VS_COMPLETION_TENSE", {f["kind"] for f in run_redline(d_fp1, receipts_dir=receipts)["findings"]})

        # P1-7 False positive #2: Negated past tense ("has not been published") -> 0 schedule findings
        d_fp2 = self.root / "fp2.md"
        d_fp2.write_text(
            "# Pending\n\nThe August 28, 2026 preliminary benchmark revision has not been published yet [S001].\n",
            encoding="utf-8",
        )
        self.assertNotIn("SCHEDULE_VS_COMPLETION_TENSE", {f["kind"] for f in run_redline(d_fp2, receipts_dir=receipts)["findings"]})

        # P1-7 False negative ("In May the Bureau published...") + P2-8 ("Aug. 28, 2026") -> CAUGHT!
        d_fn = self.root / "fn_may.md"
        d_fn.write_text(
            "# Slip\n\nIn May the Bureau published the Aug. 28, 2026 preliminary benchmark revision.\n",
            encoding="utf-8",
        )
        self.assertIn("SCHEDULE_VS_COMPLETION_TENSE", {f["kind"] for f in run_redline(d_fn, receipts_dir=receipts)["findings"]})

        # P1-8 Same-line quote MUST NOT exempt a fabricated 99.9% in the next sentence on the same line!
        d_bypass = self.root / "bypass.md"
        d_bypass.write_text(
            '# Bypass\n\n"The Bureau confirmed that the baseline rate remained steady across regional offices." [S001] Meanwhile unemployment jumped 99.9%.\n',
            encoding="utf-8",
        )
        rep_bp = run_redline(d_bypass, receipts_dir=receipts)
        self.assertIn("UNSOURCED_NUMERIC_ASSERTION", {f["kind"] for f in rep_bp["findings"]}, rep_bp["findings"])

        # P1-C (R2): Verified quoted percentage is exempt (with em-dash before it), while outside figure is flagged!
        (receipts / "02_pct.txt").write_text(
            "The absolute average benchmark revision for total nonfarm employment over the prior 10 years is 0.2 percent.\n",
            encoding="utf-8",
        )
        d_qpct = self.root / "quoted_pct.md"
        d_qpct.write_text(
            '# Quoted Pct\n\nAnother claim has a cite [S001].\n\n'
            'Intro — "The absolute average benchmark revision for total nonfarm employment over the prior 10 years is 0.2 percent."\n',
            encoding="utf-8",
        )
        rep_qpct = run_redline(d_qpct, receipts_dir=receipts)
        self.assertNotIn("UNSOURCED_NUMERIC_ASSERTION", {f["kind"] for f in rep_qpct["findings"]}, rep_qpct["findings"])

        d_qpct_plus = self.root / "quoted_pct_plus.md"
        d_qpct_plus.write_text(
            '# Quoted Pct Plus\n\nAnother claim has a cite [S001].\n\n'
            'Intro — "The absolute average benchmark revision for total nonfarm employment over the prior 10 years is 0.2 percent." Yet inflation hit 99.9%.\n',
            encoding="utf-8",
        )
        rep_qpct_plus = run_redline(d_qpct_plus, receipts_dir=receipts)
        self.assertIn("UNSOURCED_NUMERIC_ASSERTION", {f["kind"] for f in rep_qpct_plus["findings"]}, rep_qpct_plus["findings"])

        # P2-d & P2-e (R2): "would publish", "hasn't been published", "U.S. Bureau", and "$50M" after citation
        d_would = self.root / "would.md"
        d_would.write_text(
            "# Would\n\nOn August 7, the Bureau announced it would publish the preliminary benchmark revision on August 28, 2026 [S001].\n",
            encoding="utf-8",
        )
        self.assertNotIn("SCHEDULE_VS_COMPLETION_TENSE", {f["kind"] for f in run_redline(d_would, receipts_dir=receipts)["findings"]})
        d_hasnt = self.root / "hasnt.md"
        d_hasnt.write_text(
            "# Hasnt\n\nThe August 28, 2026 preliminary benchmark revision hasn't been published [S001].\n",
            encoding="utf-8",
        )
        self.assertNotIn("SCHEDULE_VS_COMPLETION_TENSE", {f["kind"] for f in run_redline(d_hasnt, receipts_dir=receipts)["findings"]})
        d_us = self.root / "us_bureau.md"
        d_us.write_text(
            "# US\n\nOn August 28, 2026, the U.S. Bureau published the preliminary benchmark revision.\n",
            encoding="utf-8",
        )
        self.assertIn("SCHEDULE_VS_COMPLETION_TENSE", {f["kind"] for f in run_redline(d_us, receipts_dir=receipts)["findings"]})

        # P1-8 [S001:L1] citation format MUST be accepted as inline attribution (no false positive)!
        d_cite = self.root / "cite_line.md"
        d_cite.write_text(
            "# Cited\n\nThe revision averaged 0.2 percent over the decade [S001:L1].\n",
            encoding="utf-8",
        )
        rep_ct = run_redline(d_cite, receipts_dir=receipts)
        self.assertNotIn("UNSOURCED_NUMERIC_ASSERTION", {f["kind"] for f in rep_ct["findings"]})


class ClosedLoopSelfLearningTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()

    def test_two_run_closed_loop_redline_learns_waives_and_avoids_self_repeat_on_same_draft(self) -> None:
        lessons_path = self.root / "state" / "editorial_lessons.jsonl"
        receipts = self.root / "receipts"
        receipts.mkdir()
        (receipts / "01_bls_notice.txt").write_text(
            "At 10:00 a.m. on August 28, 2026, the Bureau of Labor Statistics will publish the preliminary benchmark estimate.\n",
            encoding="utf-8",
        )
        bad_draft_1 = self.root / "draft_run1.md"
        bad_draft_1.write_text(
            "# Run 1 Draft\n\nOn August 28, 2026, the Bureau of Labor Statistics published the preliminary benchmark estimate.\n",
            encoding="utf-8",
        )

        # RUN 1: Warns & writes ledger + .head checkpoint
        r1 = run_redline(
            bad_draft_1,
            receipts_dir=receipts,
            lessons_path=lessons_path,
            record_lessons=True,
            run_id="run-01",
        )
        self.assertTrue(r1["ok"])
        self.assertFalse(r1["auto_revision_required"])
        self.assertEqual(r1["recorded_lessons"][0]["hit_count"], 1)

        # P2-5: Re-running the EXACT SAME unchanged draft does NOT falsely double-count or self-spike!
        r1_rerun = run_redline(
            bad_draft_1,
            receipts_dir=receipts,
            lessons_path=lessons_path,
            record_lessons=True,
            run_id="run-01-rerun",
        )
        self.assertTrue(r1_rerun["ok"])
        self.assertEqual(r1_rerun["recorded_lessons"][0]["hit_count"], 1)

        # Prompt injection into Revision Desk slot
        base_prompt = REVISION_DESK_PROMPT.read_text(encoding="utf-8")
        self.assertIn(LEARNED_GUARDRAILS_SLOT, base_prompt)
        injected = format_revision_guardrails(lessons_path, base_prompt=base_prompt)
        self.assertNotIn(LEARNED_GUARDRAILS_SLOT, injected)
        self.assertIn("schedule_vs_completion_tense", injected)

        # RUN 2 (Different draft repeating defect): Escalates to HARD BLOCK (SPIKE)
        bad_draft_2 = self.root / "draft_run2.md"
        bad_draft_2.write_text(
            "# Run 2 Draft\n\nOn August 28, 2026, the Bureau of Labor Statistics released the preliminary benchmark estimate.\n",
            encoding="utf-8",
        )
        r2 = run_redline(
            bad_draft_2,
            receipts_dir=receipts,
            lessons_path=lessons_path,
            record_lessons=True,
            run_id="run-02",
        )
        self.assertFalse(r2["ok"])
        self.assertTrue(r2["auto_revision_required"])
        self.assertEqual(r2["learned_hard_blocks"][0]["defect_class"], "schedule_vs_completion_tense")
        self.assertEqual(r2["recorded_lessons"][0]["hit_count"], 2)

        # P2-5: Operator waiver / retire_lesson clears the hard block cleanly while preserving chain integrity
        retire_lesson(lessons_path, defect_class="schedule_vs_completion_tense", reason="verified waiver")
        ok_chain, errs, _ = verify_lessons_chain(lessons_path)
        self.assertTrue(ok_chain, errs)
        self.assertNotIn("schedule_vs_completion_tense", load_active_lessons(lessons_path))

        # P2-4: lessons_path colliding with html_path or inside receipts_dir raises ValueError
        with self.assertRaises(ValueError):
            run_redline(
                bad_draft_1,
                receipts_dir=receipts,
                html_path=lessons_path,
                lessons_path=lessons_path,
                record_lessons=True,
            )
        with self.assertRaises(ValueError):
            run_redline(
                bad_draft_1,
                receipts_dir=receipts,
                lessons_path=receipts / "inside.jsonl",
                record_lessons=True,
            )

    def test_p1_6_p2_1_p2_3_truncation_deletion_concurrency_and_claim_diff_closed_loop(self) -> None:
        lessons_path = self.root / "state" / "diff_lessons.jsonl"
        v1 = self.root / "v1.md"
        v2a = self.root / "v2a.md"
        v2b = self.root / "v2b.md"
        v1.write_text("# Policy\n\nThe agency must audit all filings every year.\n", encoding="utf-8")
        v2a.write_text("# Policy\n\nThe agency may audit selected filings when feasible.\n", encoding="utf-8")
        v2b.write_text("# Policy\n\nThe agency might audit occasional filings if convenient.\n", encoding="utf-8")

        d1 = run_claim_diff(v1, v2a, lessons_path=lessons_path, record_lessons=True, run_id="diff-01")
        self.assertTrue(d1["ok"])
        d2 = run_claim_diff(v1, v2b, lessons_path=lessons_path, record_lessons=True, run_id="diff-02")
        self.assertFalse(d2["ok"])
        self.assertTrue(d2["auto_revision_required"])

        # P1-6: Truncating last line fails closed against .head checkpoint!
        orig_lines = lessons_path.read_text(encoding="utf-8").splitlines(keepends=True)
        lessons_path.write_text(orig_lines[0], encoding="utf-8")
        ok_trunc, errs_trunc, _ = verify_lessons_chain(lessons_path)
        self.assertFalse(ok_trunc)
        self.assertTrue(any("truncation/count mismatch" in e for e in errs_trunc), errs_trunc)
        with self.assertRaises(ValueError):
            load_active_lessons(lessons_path)

        # P1-6: Emptying or deleting ledger fails closed against .head checkpoint!
        lessons_path.write_text("", encoding="utf-8")
        self.assertFalse(verify_lessons_chain(lessons_path)[0])
        lessons_path.unlink()
        self.assertFalse(verify_lessons_chain(lessons_path)[0])

        # P2-1: Concurrent writes under flock preserve a valid, complete chain!
        conc_path = self.root / "state" / "concurrent.jsonl"
        thread_errors: list[Exception] = []

        def _worker(idx: int) -> None:
            try:
                record_lesson(
                    conc_path,
                    defect_class="falsifier_tripped",
                    signature=f"sig-{idx}",
                    source_run_id=f"run-{idx}",
                )
            except Exception as exc:  # pragma: no cover
                thread_errors.append(exc)

        threads = [threading.Thread(target=_worker, args=(i,)) for i in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(thread_errors, [])
        ok_c, errs_c, ents_c = verify_lessons_chain(conc_path)
        self.assertTrue(ok_c, errs_c)
        self.assertEqual(len(ents_c), 6)

        # Symlink & secret rejection
        sym = self.root / "sym_lessons.jsonl"
        sym.symlink_to(self.root / "outside.jsonl")
        with self.assertRaises(ValueError):
            record_lesson(sym, defect_class="falsifier_tripped")
        fake_tok = "ghp_" + "A" * 36
        with self.assertRaises(ValueError):
            record_lesson(self.root / "state" / "sec.jsonl", defect_class="falsifier_tripped", counter_rule=f"leak {fake_tok}")

    def test_m14c_modules_are_pure_stdlib(self) -> None:
        stdlib = sys.stdlib_module_names
        for rel in ("frontier/learning.py", "frontier/publish.py", "frontier/redline.py", "frontier/claim_diff.py"):
            tree = ast.parse((REPO_ROOT / rel).read_text(encoding="utf-8"), filename=rel)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertTrue(top in stdlib or top == "frontier", f"{rel}: non-stdlib import {top}")
                elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                    top = node.module.split(".")[0]
                    self.assertTrue(top in stdlib or top == "frontier", f"{rel}: non-stdlib import {top}")


if __name__ == "__main__":
    unittest.main()
