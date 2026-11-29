"""Milestone 14 Slice C Tests: Sentence-Span X-Ray, Schedule-vs-Completion Lint, Erratum & Cross-Run Self-Learning."""

from __future__ import annotations

import ast
import hashlib
import json
import shutil
import sys
import tempfile
import unittest
from html.parser import HTMLParser
from pathlib import Path

from frontier.claim_diff import run_claim_diff
from frontier.learning import (
    LEARNED_GUARDRAILS_SLOT,
    format_revision_guardrails,
    load_active_lessons,
    record_lesson,
    verify_lessons_chain,
)
from frontier.publish import (
    _classify_sentence_epistemic,
    _split_xray_sentences,
    publish_packets,
    render_broadsheet_html,
)
from frontier.redline import run_redline

REPO_ROOT = Path(__file__).resolve().parents[1]
FLAGSHIP_5 = REPO_ROOT / "examples" / "showcase" / "05_bls_july2026_double_reversal_columnist.md"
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

    def test_sentence_span_xray_separates_evidence_from_extrapolation_and_flags_unsourced_assertions_on_flagship5(
        self,
    ) -> None:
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

        # Full broadsheet publish with optional claim_diff drawer stays zero-JS & leaves draft.md byte-identical
        v1 = self.root / "v1.md"
        v2 = self.root / "v2.md"
        v1.write_text("# Policy\n\nAll agencies must publish all audits within 30 days.\n", encoding="utf-8")
        v2.write_text("# Policy\n\nSelected agencies may publish audits when feasible.\n", encoding="utf-8")
        diff_rep = run_claim_diff(v1, v2)
        diff_json = self.root / "diff.json"
        diff_json.write_text(json.dumps(diff_rep), encoding="utf-8")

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
        self.assertIn("SILENT_WALKBACK", article_html)

    def test_claims_lock_binds_sentence_to_evidence_and_diff_drawer_escapes_xss_and_private_text(self) -> None:
        sentence = "Nonfarm payroll employment fell 10,000 in July 2026."
        lock_doc = {
            "claims": [
                {
                    "source_id": "S003",
                    "line_start": 42,
                    "sentence": sentence,
                    "sentence_sha256": hashlib.sha256(sentence.encode("utf-8")).hexdigest(),
                    "source_quote": "July was revised down to -10,000.",
                }
            ]
        }
        k_unbound, _ = _classify_sentence_epistemic(sentence, [], [])
        self.assertEqual(k_unbound, "unsourced-assertion")
        k_bound, lbl_bound = _classify_sentence_epistemic(sentence, [], [], locked_claims=lock_doc["claims"])
        self.assertEqual(k_bound, "evidence")
        self.assertEqual(lbl_bound, "Evidence [S003:L42]")

        packet = {
            "slug": "test-xss",
            "run_id": "run-xss",
            "title": "Clean Title",
            "deck": "Clean deck.",
            "paragraphs": [sentence],
            "quotes": [
                {
                    "quote_id": "S009-L1",
                    "source_id": "S009",
                    "line_start": 1,
                    "source_tier": "subscription",
                    "private_brief_only": True,
                    "text": "Confidential embargoed revenue projection secret line",
                }
            ],
            "evidence_claims": [],
            "clean_source_records": [{"source_id": "S009", "rel_path": "subscription/secret.md", "private_brief_only": True}],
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
            "artifact_hashes": {},
        }
        xss_diff = {
            "before_name": "<script>alert(1)</script>.md",
            "after_name": "v2.md",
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
        rendered = render_broadsheet_html(packet, claim_diff=xss_diff, claims_lock=lock_doc)
        auditor = _ZeroJsAuditor()
        auditor.feed(rendered)
        self.assertEqual(auditor.violations, [])
        self.assertNotIn("<script>alert(1)</script>", rendered)
        self.assertNotIn("Confidential embargoed revenue projection", rendered)
        self.assertIn("Withheld: packet includes private-brief-only sources", rendered)


class ScheduleVsCompletionAndErratumTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()

    def test_redline_on_sealed_flagship5_catches_schedule_vs_completion_and_uncited_02_pct(self) -> None:
        f5_sha_before = hashlib.sha256(FLAGSHIP_5.read_bytes()).hexdigest()
        rep = run_redline(FLAGSHIP_5, receipts_dir=BLS_OCT_CORPUS)
        self.assertEqual(hashlib.sha256(FLAGSHIP_5.read_bytes()).hexdigest(), f5_sha_before)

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

        # Verify transparent erratum file exists and cites authentic primary BLS benchmark notice
        self.assertTrue(FLAGSHIP_5_ERRATUM.is_file())
        err_txt = FLAGSHIP_5_ERRATUM.read_text(encoding="utf-8")
        self.assertIn("prebmk_08282026.htm", err_txt)
        self.assertIn("August 28, 2026", err_txt)
        self.assertIn("0.2 percent", err_txt)
        self.assertIn("S001:L162", err_txt)

    def test_schedule_vs_completion_zero_false_positives_when_prospective_or_confirmed_past(self) -> None:
        receipts = self.root / "receipts"
        receipts.mkdir()
        (receipts / "01_notice.txt").write_text(
            "At 10:00 a.m. on August 28, 2026, the Bureau will publish the preliminary annual benchmark revision.\n",
            encoding="utf-8",
        )
        # 1) Prospective draft phrasing -> 0 schedule-vs-completion findings
        prospective_draft = self.root / "prospective.md"
        prospective_draft.write_text(
            "# Benchmark Schedule\n\nOn August 28, 2026, the Bureau will publish its preliminary annual benchmark revision [S001].\n",
            encoding="utf-8",
        )
        rep1 = run_redline(prospective_draft, receipts_dir=receipts)
        self.assertNotIn("SCHEDULE_VS_COMPLETION_TENSE", {f["kind"] for f in rep1["findings"]})

        # 2) Once the actual past-tense release is added to the corpus -> past-tense claim is verified, 0 findings
        (receipts / "02_release.txt").write_text(
            "On August 28, 2026, the Bureau published the preliminary annual benchmark revision showing a -300,000 estimate.\n",
            encoding="utf-8",
        )
        past_draft = self.root / "past.md"
        past_draft.write_text(
            "# Benchmark Out\n\nOn August 28, 2026, the Bureau published the preliminary annual benchmark revision [S002].\n",
            encoding="utf-8",
        )
        rep2 = run_redline(past_draft, receipts_dir=receipts)
        self.assertNotIn("SCHEDULE_VS_COMPLETION_TENSE", {f["kind"] for f in rep2["findings"]})


class ClosedLoopSelfLearningTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()

    def test_two_run_closed_loop_redline_learns_injects_guardrail_and_hard_blocks_repeat(self) -> None:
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

        # RUN 1: Encounters schedule_vs_completion_tense -> warns (ok=True non-strict), writes lessons.jsonl
        r1 = run_redline(
            bad_draft_1,
            receipts_dir=receipts,
            lessons_path=lessons_path,
            record_lessons=True,
            run_id="run-01",
        )
        self.assertTrue(r1["ok"])
        self.assertFalse(r1["auto_revision_required"])
        self.assertEqual(r1["learned_hard_blocks"], [])
        self.assertEqual(len(r1["recorded_lessons"]), 1)
        self.assertEqual(r1["recorded_lessons"][0]["defect_class"], "schedule_vs_completion_tense")
        self.assertEqual(r1["recorded_lessons"][0]["hit_count"], 1)
        self.assertEqual(r1["recorded_lessons"][0]["severity"], "warn")

        ok_chain, errs, entries = verify_lessons_chain(lessons_path)
        self.assertTrue(ok_chain, errs)
        self.assertEqual(len(entries), 1)

        # READ-BACK -> PROMPT INJECTION: Revision desk prompt gets learned guardrail injected cleanly
        base_prompt = REVISION_DESK_PROMPT.read_text(encoding="utf-8")
        self.assertIn(LEARNED_GUARDRAILS_SLOT, base_prompt)
        injected = format_revision_guardrails(lessons_path, base_prompt=base_prompt)
        self.assertNotIn(LEARNED_GUARDRAILS_SLOT, injected)
        self.assertIn("## Active Learned Guardrails (Cross-Run Memory)", injected)
        self.assertIn("schedule_vs_completion_tense", injected)
        self.assertIn("HARD BLOCK / SPIKE ON REPEAT", injected)

        # RUN 2 (Repeat Defect): Automatically reads lessons.jsonl and escalates to HARD BLOCK (SPIKE)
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
        self.assertFalse(r2["ok"], "Repeat defect must hard-block even when strict=False")
        self.assertTrue(r2["auto_revision_required"])
        self.assertEqual(len(r2["learned_hard_blocks"]), 1)
        self.assertEqual(r2["learned_hard_blocks"][0]["defect_class"], "schedule_vs_completion_tense")
        self.assertEqual(r2["findings"][0]["severity"], "hard_block")
        self.assertEqual(r2["recorded_lessons"][0]["hit_count"], 2)
        self.assertEqual(r2["recorded_lessons"][0]["severity"], "hard_block")
        self.assertIn("schedule_vs_completion_tense", r2["active_learned_guardrails"])

        ok_chain2, errs2, entries2 = verify_lessons_chain(lessons_path)
        self.assertTrue(ok_chain2, errs2)
        self.assertEqual(len(entries2), 2)
        self.assertEqual(entries2[1]["prev_hash"], entries2[0]["entry_hash"])

        # RUN 2 (Revised Clean Draft): Fixing tense clears the learned hard block!
        fixed_draft = self.root / "draft_run2_fixed.md"
        fixed_draft.write_text(
            "# Run 2 Fixed\n\nOn August 28, 2026, the Bureau of Labor Statistics will publish the preliminary benchmark estimate [S001].\n",
            encoding="utf-8",
        )
        r_fixed = run_redline(
            fixed_draft,
            receipts_dir=receipts,
            lessons_path=lessons_path,
            record_lessons=False,
            run_id="run-02-revised",
        )
        self.assertTrue(r_fixed["ok"], r_fixed["findings"])
        self.assertFalse(r_fixed["auto_revision_required"])
        self.assertEqual(r_fixed["learned_hard_blocks"], [])

    def test_claim_diff_closed_loop_learning_and_tamper_symlink_secret_fail_closed(self) -> None:
        lessons_path = self.root / "state" / "diff_lessons.jsonl"
        v1 = self.root / "v1.md"
        v2 = self.root / "v2.md"
        v1.write_text("# Policy\n\nThe agency must audit all filings every year.\n", encoding="utf-8")
        v2.write_text("# Policy\n\nThe agency may audit selected filings when feasible.\n", encoding="utf-8")

        d1 = run_claim_diff(v1, v2, lessons_path=lessons_path, record_lessons=True, run_id="diff-01")
        self.assertTrue(d1["ok"])
        self.assertFalse(d1["auto_revision_required"])
        self.assertEqual(d1["recorded_lessons"][0]["defect_class"], "silent_walkback")

        d2 = run_claim_diff(v1, v2, lessons_path=lessons_path, record_lessons=True, run_id="diff-02")
        self.assertFalse(d2["ok"])
        self.assertTrue(d2["auto_revision_required"])
        self.assertEqual(d2["learned_hard_blocks"][0]["defect_class"], "silent_walkback")

        # Tampering 1 character breaks SHA-256 chain and fails closed on load/record
        raw = lessons_path.read_text(encoding="utf-8")
        lessons_path.write_text(raw.replace("diff-01", "diff-99", 1), encoding="utf-8")
        ok, errs, _ = verify_lessons_chain(lessons_path)
        self.assertFalse(ok)
        self.assertTrue(any("entry_hash mismatch" in e for e in errs), errs)
        with self.assertRaises(ValueError):
            load_active_lessons(lessons_path)
        with self.assertRaises(ValueError):
            record_lesson(lessons_path, defect_class="falsifier_tripped", source_run_id="run-03")

        # Symlink lessons path fails closed
        sym = self.root / "sym_lessons.jsonl"
        sym.symlink_to(self.root / "outside.jsonl")
        with self.assertRaises(ValueError):
            record_lesson(sym, defect_class="falsifier_tripped")

        # Secret text in counter_rule fails closed (split token so push protection never trips)
        fake_tok = "ghp_" + "A" * 36
        fresh = self.root / "state" / "fresh.jsonl"
        with self.assertRaises(ValueError):
            record_lesson(fresh, defect_class="falsifier_tripped", counter_rule=f"leak {fake_tok}")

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
