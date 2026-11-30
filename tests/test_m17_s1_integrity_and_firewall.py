"""Milestone 17 Slice 1: release integrity and truth-firewall invariants ($0.00, offline, deterministic)."""

from __future__ import annotations

import builtins
import contextlib
import hashlib
import html
import io
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from frontier.claim_diff import render_claim_diff_html, run_claim_diff, run_git_claim_diff
from frontier.config import FrontierConfig
from frontier.corpus import ingest_corpus, ingest_corpus_file
from frontier.desk import FrontierDeskRunner
from frontier.dissent import run_dissent
from frontier.doctor import run_doctor
from frontier.learning import verify_lessons_chain
from frontier.pipeline import FrontierPipeline, verify_packet
from frontier.publish import (
    _dissent_free_text, _private_leak_needles, _read_confined_file_bytes, _render_dissent_drawer,
    publish_packets, render_broadsheet_html,
)
from frontier.redline import build_claims_lock, render_correction_box_html, run_recheck, run_redline
from frontier.safety.audit import AuditTrail
from frontier.safety.guardrails import ExecutionGuard
from frontier.safety.killswitch import KillSwitch, KillSwitchTripped
from frontier.safety.monitor import LiveMonitor
from frontier.socratic import run_socratic_seminar

REPO_ROOT = Path(__file__).resolve().parents[1]
CORPUS = REPO_ROOT / "examples" / "corpus"
SLA_DIR = REPO_ROOT / "examples" / "sla_walkback"
FROZEN_AS_OF = "2026-11-29T00:00:00Z"
ENV_HINT = "Found ./.env — pass --env-file .env to opt in"
VERIFIED_BADGE = "PACKET HASHES VERIFIED"
SCRIPT_CSP = "script-src 'none'"


def _config(root: Path) -> FrontierConfig:
    return FrontierConfig(
        workspace_root=root,
        backend="mock",
        state_dir=root / "state",
        output_dir=root / "output",
        traces_dir=root / "traces",
        site_dir=root / "site",
    )


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class _TempDirCase(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()


# --- redline.py ---


def _recheck_row(claim_id: str, status: str, sentence: str) -> dict:
    return {
        "claim_id": claim_id, "status": status, "sentence": sentence, "source_id": "S001",
        "source_sha256": "a" * 64, "line_start": 3, "falsifier": "Reopen if amended.",
        "detail": f"detail for {claim_id}", "new_quote": f"new wording for {claim_id}",
        "new_source_id": "S001", "new_source_sha256": "b" * 64, "new_line_start": 4,
    }


def _recheck_report(rows: list[dict]) -> dict:
    contradicted = {"SIGN_FLIP", "MAGNITUDE_DRIFT", "QUOTE_DRIFTED"}
    return {
        "draft_name": "draft.md", "held_count": 0, "checked_at_utc": FROZEN_AS_OF,
        "lock_seal_sha256": "c" * 64, "stale_claims": rows,
        "unverifiable_claims": [row for row in rows if row["status"] not in contradicted],
    }


class CorrectionBoxFirewallTests(unittest.TestCase):
    def test_unconfirmed_rows_are_never_struck_through(self):
        page = render_correction_box_html(_recheck_report([
            _recheck_row("C001", "UNVERIFIABLE", "Unconfirmed sentence one."),
            _recheck_row("C002", "SOURCE_QUARANTINED", "Unconfirmed sentence two."),
        ]))
        self.assertIn("<section class='unverifiable'><h2>Not re-confirmed</h2>", page)
        self.assertIn("Unconfirmed sentence one.", page)
        self.assertNotIn("<del", page)
        self.assertNotIn("<s>", page)

    def test_contradicted_rows_keep_del_and_unconfirmed_section_stays_clean(self):
        for status in ("SIGN_FLIP", "MAGNITUDE_DRIFT", "QUOTE_DRIFTED"):
            with self.subTest(status=status):
                page = render_correction_box_html(_recheck_report([
                    _recheck_row("C001", status, "Contradicted sentence."),
                    _recheck_row("C002", "UNVERIFIABLE", "Merely unconfirmed sentence."),
                ]))
                self.assertIn("<del>Contradicted sentence.</del>", page)
                unconfirmed = page.split("<section class='unverifiable'>", 1)[1]
                self.assertIn("Merely unconfirmed sentence.", unconfirmed)
                self.assertNotIn("<del", unconfirmed)
                self.assertNotIn("<s>", unconfirmed)

    def test_decision_frame_and_unknown_frame(self):
        report = _recheck_report([_recheck_row("C001", "SIGN_FLIP", "Flipped.")])
        self.assertIn("<h1>REVISIT DECISION</h1>", render_correction_box_html(report, frame="decision"))
        self.assertNotIn("REVISIT DECISION", render_correction_box_html(report))
        with self.assertRaises(ValueError):
            render_correction_box_html(report, frame="retraction")


class RedlineReceiptTests(_TempDirCase):
    QUOTE = "The county library recorded 1,200 returned books during the October audit window."

    def _draft_and_receipt(self) -> tuple[Path, Path]:
        receipt = self.root / "filing.md"
        receipt.write_text(
            f"# County Filing\n\n{self.QUOTE} Staff reviewed the ledger with two outside members present.\n",
            encoding="utf-8",
        )
        draft = self.root / "column.md"
        draft.write_text(
            "# Column\n\nMy argument is that the library board should publish its working ledger before "
            "the winter budget vote. Residents deserve to see how the headline figure was assembled, "
            "who checked it, and what would change their conclusion about the program.\n\n"
            f'The filing says "{self.QUOTE}" [S001]\n',
            encoding="utf-8",
        )
        return draft, receipt

    def test_single_file_receipt_verifies_quotes_and_rechecks(self):
        draft, receipt = self._draft_and_receipt()
        lock = self.root / "draft.claims.lock"
        report = run_redline(draft, receipts_dir=receipt, lock_path=lock)
        self.assertEqual(report["tier"], 2)
        self.assertEqual(report["sources"]["eligible"], 1)
        self.assertTrue(report["verified_quotes"])
        rechecked = run_recheck(lock, receipt)
        self.assertGreaterEqual(rechecked["held_count"], 1)
        self.assertEqual(rechecked["contradicted_count"], 0)

    def test_symlinked_single_file_receipt_is_rejected(self):
        draft, receipt = self._draft_and_receipt()
        link = self.root / "linked_filing.md"
        link.symlink_to(receipt)
        with self.assertRaisesRegex(ValueError, "symlink"):
            run_redline(draft, receipts_dir=link)

    def _recheck_against(self, name: str, filing_sentence: str) -> tuple[set[str], dict, str]:
        """Lock a quote and a numeric claim on October, then recheck them against one new filing sentence."""
        draft, receipt = self._draft_and_receipt()
        with draft.open("a", encoding="utf-8") as fh:
            fh.write("\nThe county library recorded 1,200 returned books in October, the county filing shows.\n")
        lock = self.root / f"{name}.claims.lock"
        run_redline(draft, receipts_dir=receipt, lock_path=lock)
        claim_types = {c["claim_type"] for c in json.loads(lock.read_text(encoding="utf-8"))["claims"]}
        self.assertEqual(claim_types, {"numeric", "quote"})
        filing = self.root / f"{name}.md"
        filing.write_text(f"# New County Filing\n\n{filing_sentence}\n", encoding="utf-8")
        box = self.root / f"{name}.html"
        report = run_recheck(lock, filing, correction_html_path=box)
        return {c["status"] for c in report["claims"]}, report, box.read_text(encoding="utf-8")

    def test_recheck_never_retracts_a_claim_over_another_reporting_period(self):
        statuses, report, page = self._recheck_against(
            "november", "The county library recorded 1,800 returned books during the November audit window.",
        )
        self.assertEqual(statuses, {"UNVERIFIABLE"})
        self.assertEqual(report["contradicted_count"], 0)
        self.assertNotIn("<del", page)

    def test_recheck_still_contradicts_a_change_within_the_same_period(self):
        statuses, report, page = self._recheck_against(
            "october", "The county library recorded 1,800 returned books during the October audit window.",
        )
        self.assertIn("MAGNITUDE_DRIFT", statuses)
        self.assertGreaterEqual(report["contradicted_count"], 1)
        self.assertIn("<del>", page)

    def test_later_release_naming_the_locked_month_still_flips_the_sign(self):
        filing = self.root / "august_release.md"
        filing.write_text(
            "# Release\n\nAugust nonfarm payroll employment changed by -23,000 jobs in preliminary tables.\n",
            encoding="utf-8",
        )
        draft = self.root / "payrolls.md"
        draft.write_text(
            "# Payroll Column\n\nEconomists noted August nonfarm payroll employment changed by -23,000 jobs "
            "in preliminary tables.\nSeparate commentary compares regional housing starts and transit trends.\n",
            encoding="utf-8",
        )
        lock = self.root / "payrolls.claims.lock"
        run_redline(draft, receipts_dir=filing, lock_path=lock)
        revision = self.root / "september_release.md"
        revision.write_text(
            "# September Release\n\nAugust nonfarm payroll employment was revised from -23,000 jobs to "
            "+21,000 jobs in the September release.\n",
            encoding="utf-8",
        )
        self.assertIn("SIGN_FLIP", {c["status"] for c in run_recheck(lock, revision)["contradicted_claims"]})

    def test_recheck_comparative_period_and_population_do_not_retract(self):
        # Case A: November figure compared against October's release must NOT retract locked October claim.
        filing = self.root / "oct_payrolls.md"
        filing.write_text("# Oct\n\nOctober nonfarm payrolls rose by +12,000 jobs in preliminary tables.\n", encoding="utf-8")
        draft = self.root / "oct_draft.md"
        draft.write_text("# Draft\n\nOctober nonfarm payrolls rose by +12,000 jobs in preliminary tables.\n", encoding="utf-8")
        lock = self.root / "oct.claims.lock"
        run_redline(draft, receipts_dir=filing, lock_path=lock)
        nov = self.root / "nov_release.md"
        nov.write_text(
            "# Nov\n\nIn November, nonfarm payrolls changed by -5,000 jobs, compared with October's release.\n",
            encoding="utf-8",
        )
        rep = run_recheck(lock, nov)
        self.assertEqual(rep["contradicted_count"], 0)
        self.assertNotIn("<del", render_correction_box_html(rep))

        # Case B: Women's rate expressed relative to men's rate must NOT retract locked men's rate.
        m_filing = self.root / "men_rate.md"
        m_filing.write_text("# Survey\n\nThe men's unemployment rate stood at 4.1% in October.\n", encoding="utf-8")
        m_draft = self.root / "men_draft.md"
        m_draft.write_text("# Draft\n\nThe men's unemployment rate stood at 4.1% in October.\n", encoding="utf-8")
        m_lock = self.root / "men.claims.lock"
        run_redline(m_draft, receipts_dir=m_filing, lock_path=m_lock)
        w_filing = self.root / "women_rate.md"
        w_filing.write_text("# Survey\n\nThe women's unemployment rate was 6.2% in October, higher than the men's rate.\n", encoding="utf-8")
        w_rep = run_recheck(m_lock, w_filing)
        self.assertEqual(w_rep["contradicted_count"], 0)
        self.assertNotIn("<del", render_correction_box_html(w_rep))

        # Case C: Mixed-period filing where October is unchanged and November is revised must NOT retract October.
        mixed = self.root / "mixed_release.md"
        mixed.write_text(
            "# Release\n\nThe October nonfarm payrolls figure of +12,000 jobs is unchanged, "
            "while November nonfarm payrolls were revised to -5,000 jobs.\n",
            encoding="utf-8",
        )
        m_rep = run_recheck(lock, mixed)
        self.assertEqual(m_rep["contradicted_count"], 0)
        self.assertGreaterEqual(m_rep["held_count"], 1)
        self.assertNotIn("<del", render_correction_box_html(m_rep))

        # Case D: November "revised from +12,000 to -5,000" stays HELD for October; reversed catches October SIGN_FLIP.
        mixed_rev = self.root / "mixed_rev.md"
        mixed_rev.write_text(
            "# Release\n\nThe October nonfarm payrolls figure of +12,000 jobs is unchanged, "
            "while November nonfarm payrolls were revised from +12,000 jobs to -5,000 jobs.\n",
            encoding="utf-8",
        )
        mr_rep = run_recheck(lock, mixed_rev)
        self.assertEqual(mr_rep["contradicted_count"], 0)
        self.assertNotIn("<del", render_correction_box_html(mr_rep))

        reversed_rev = self.root / "reversed_rev.md"
        reversed_rev.write_text(
            "# Release\n\nThe November nonfarm payrolls figure of +12,000 jobs is unchanged, "
            "while October nonfarm payrolls were revised from +12,000 jobs to -5,000 jobs.\n",
            encoding="utf-8",
        )
        rr_rep = run_recheck(lock, reversed_rev)
        self.assertIn("SIGN_FLIP", {c["status"] for c in rr_rep["contradicted_claims"]})

        # Case E: Forecast value (-5,000) in October's clause matching November's revision target must NOT flip October.
        forecast_collision = self.root / "forecast_collision.md"
        forecast_collision.write_text(
            "# Release\n\nThe October nonfarm payrolls figure of +12,000 jobs is unchanged, "
            "compared with a forecast of -5,000 jobs, while November nonfarm payrolls were revised "
            "from +12,000 jobs to -5,000 jobs.\n",
            encoding="utf-8",
        )
        fc_rep = run_recheck(lock, forecast_collision)
        self.assertEqual(fc_rep["contradicted_count"], 0)
        self.assertNotIn("<del", render_correction_box_html(fc_rep))

        # Case F: Many em dashes before November revision must NOT shift span offsets into October's clause.
        em_dash_filing = self.root / "em_dash_release.md"
        em_dash_filing.write_text(
            "# Release\n\nOctober nonfarm payrolls rose by +12,000 jobs "
            + ("— note " * 25)
            + "while November nonfarm payrolls were revised from +12,000 jobs to -5,000 jobs.\n",
            encoding="utf-8",
        )
        em_rep = run_recheck(lock, em_dash_filing)
        self.assertEqual(em_rep["contradicted_count"], 0)
        self.assertNotIn("<del", render_correction_box_html(em_rep))

        # Case G: Revision cue in November clause must NOT cross 'while' into October forecast.
        cross_clause = self.root / "cross_clause.md"
        cross_clause.write_text(
            "# Release\n\nOctober nonfarm payrolls rose by +12,000 jobs in preliminary tables.\n"
            "November nonfarm payrolls have been revised while the October payrolls forecast went "
            "from +12,000 jobs to -5,000 jobs.\n",
            encoding="utf-8",
        )
        cc_rep = run_recheck(lock, cross_clause)
        self.assertEqual(cc_rep["contradicted_count"], 0)
        self.assertNotIn("<del", render_correction_box_html(cc_rep))

        # Case H: Residual November 'correction' cue must NOT flip October when October actual is verbatim.
        residual_nov = self.root / "residual_nov.md"
        residual_nov.write_text(
            "# Release\n\nOctober nonfarm payrolls rose by +12,000 jobs in preliminary tables.\n"
            "An October forecast was -5,000 jobs and October manufacturing was revised from 1,000 jobs to 2,000 jobs; "
            "November issued a correction on shipping delays.\n",
            encoding="utf-8",
        )
        rn_rep = run_recheck(lock, residual_nov)
        self.assertEqual(rn_rep["contradicted_count"], 0)
        self.assertNotIn("<del", render_correction_box_html(rn_rep))

        # Case I: 25 em dashes BEFORE the October number must NOT shift extract_numbers spans into November.
        em_before = self.root / "em_before_oct.md"
        em_before.write_text(
            "# Release\n\n" + ("Note — " * 25)
            + "October nonfarm payrolls rose by +12,000 jobs, while November payrolls fell to -5,000 jobs.\n",
            encoding="utf-8",
        )
        eb_rep = run_recheck(lock, em_before)
        self.assertEqual(eb_rep["contradicted_count"], 0)
        self.assertNotIn("<del", render_correction_box_html(eb_rep))

        # Case J: Revision cue ('updated') in a separate clause must NOT join with forecast values in another clause.
        for sep in ("; ", " while ", " whereas "):
            with self.subTest(sep=sep):
                sep_filing = self.root / f"sep_{abs(hash(sep))}.md"
                sep_filing.write_text(
                    "# Release\n\nThe October bulletin was updated"
                    f"{sep}the October payrolls forecast range was +12,000 jobs to -5,000 jobs.\n",
                    encoding="utf-8",
                )
                sp_rep = run_recheck(lock, sep_filing)
                self.assertEqual(sp_rep["contradicted_count"], 0)
                self.assertNotIn("<del", render_correction_box_html(sp_rep))

        # Case K: Residual clause naming 'from November' must NOT inherit October scope from the prior clause.
        nov_from = self.root / "nov_from.md"
        nov_from.write_text(
            "# Release\n\nOctober nonfarm payrolls rose by +12,000 jobs in preliminary tables.\n"
            "An October forecast was 18,000 jobs; a correction applied only to nonfarm payroll figures from November.\n",
            encoding="utf-8",
        )
        nf_rep = run_recheck(lock, nov_from)
        self.assertEqual(nf_rep["contradicted_count"], 0)
        self.assertNotIn("<del", render_correction_box_html(nf_rep))

        # Case L: Quote recheck with 30+ 'Note — ' prefixes before November figure stays UNVERIFIABLE (no QUOTE_DRIFTED).
        q_old = "The county library recorded 1,200 returned books during the October audit window."
        q_src = self.root / "q_oct.md"
        q_src.write_text(f"# Oct\n\n{q_old}\n", encoding="utf-8")
        q_draft = self.root / "q_draft.md"
        q_draft.write_text(f'# Col\n\nThe filing says "{q_old}" [S001]\n', encoding="utf-8")
        q_lock = self.root / "q.claims.lock"
        run_redline(q_draft, receipts_dir=q_src, lock_path=q_lock)
        q_nov = self.root / "q_nov.md"
        q_nov.write_text(
            "# Nov\n\n" + ("Note — " * 35)
            + "The county library recorded 1,300 returned books during the November audit window; "
            "October records remain under review.\n",
            encoding="utf-8",
        )
        q_rep = run_recheck(q_lock, q_nov)
        self.assertEqual(q_rep["contradicted_count"], 0)
        self.assertNotIn("<del", render_correction_box_html(q_rep))

        # Case M: Forecast containing only the changed value in a separate clause from 'updated' stays HELD.
        for sep in ("; ", " while ", " whereas "):
            with self.subTest(sep_only_changed=sep):
                oc_filing = self.root / f"oc_{abs(hash(sep))}.md"
                oc_filing.write_text(
                    "# Release\n\nOctober nonfarm payrolls rose by +12,000 jobs in preliminary tables.\n"
                    f"The October bulletin was updated{sep}the October nonfarm payrolls forecast was -5,000 jobs.\n",
                    encoding="utf-8",
                )
                oc_rep = run_recheck(lock, oc_filing)
                self.assertEqual(oc_rep["contradicted_count"], 0)
                self.assertNotIn("<del", render_correction_box_html(oc_rep))

        # Case N: 'compared with October' yardstick in November's revision clause must NOT govern as subject.
        yardstick = self.root / "yardstick_nov.md"
        yardstick.write_text(
            "# Release\n\nOctober nonfarm payrolls rose by +12,000 jobs in preliminary tables.\n"
            "November's bulletin covered nonfarm payrolls; it revised those figures to -5,000 jobs "
            "compared with October.\n",
            encoding="utf-8",
        )
        ys_rep = run_recheck(lock, yardstick)
        self.assertEqual(ys_rep["contradicted_count"], 0)
        self.assertNotIn("<del", render_correction_box_html(ys_rep))

        # Case O: Single-period yardstick ('compared with October') stays UNVERIFIABLE even with prior October clause.
        for label, body in (
            ("bare", "The current month's nonfarm payrolls were revised to -5,000 jobs compared with October."),
            (
                "prefixed",
                "October remains the reporting benchmark; the current month's nonfarm payrolls were revised "
                "to -5,000 jobs compared with October.",
            ),
            (
                "nested_from",
                "October remains the reporting benchmark; the current month's nonfarm payrolls were revised "
                "to -5,000 jobs compared with figures from October.",
            ),
        ):
            with self.subTest(yardstick=label):
                single_yardstick = self.root / f"single_yardstick_{label}.md"
                single_yardstick.write_text(
                    f"# Release\n\nOctober nonfarm payrolls rose by +12,000 jobs in preliminary tables.\n{body}\n",
                    encoding="utf-8",
                )
                sy_rep = run_recheck(lock, single_yardstick)
                self.assertEqual(sy_rep["contradicted_count"], 0)
                self.assertNotIn("<del", render_correction_box_html(sy_rep))

        # Case P: Separate forecast (+10,000 or +12,000, joined with ';' or 'and', or revised forecast) must NOT
        # mask explicit actual correction; and a forecast correction alone must NOT retract an unchanged actual.
        for label, sentence in (
            (
                "semi_10k",
                "The October nonfarm payrolls forecast was +10,000 jobs; "
                "the October nonfarm payrolls figure was corrected to -5,000 jobs.",
            ),
            (
                "semi_12k",
                "The October nonfarm payrolls forecast was +12,000 jobs; "
                "the October nonfarm payrolls figure was corrected to -5,000 jobs.",
            ),
            (
                "and_10k",
                "The October nonfarm payrolls forecast was +10,000 jobs and "
                "the October nonfarm payrolls figure was corrected to -5,000 jobs.",
            ),
            (
                "forecast_rev_then_actual_corr",
                "The October nonfarm payrolls forecast was revised from +10,000 jobs to +12,000 jobs; "
                "the October nonfarm payrolls figure was corrected to -5,000 jobs.",
            ),
        ):
            with self.subTest(masked_corr=label):
                masked_corr = self.root / f"masked_corr_{label}.md"
                masked_corr.write_text(
                    "# Release\n\nOctober nonfarm payrolls rose by +12,000 jobs in preliminary tables.\n"
                    f"{sentence}\n",
                    encoding="utf-8",
                )
                mc_rep = run_recheck(lock, masked_corr)
                self.assertIn("SIGN_FLIP", {c["status"] for c in mc_rep["contradicted_claims"]})

        fc_only = self.root / "forecast_corrected_only.md"
        fc_only.write_text(
            "# Release\n\nOctober nonfarm payrolls rose by +12,000 jobs in preliminary tables.\n"
            "The October nonfarm payrolls forecast, after 2 rounds of seasonal and calendar adjustment, "
            "was corrected to -5,000 jobs.\n",
            encoding="utf-8",
        )
        self.assertEqual(run_recheck(lock, fc_only)["contradicted_count"], 0)

        for label, sentence in (
            (
                "although_forecast_with_appositive",
                "Although the October nonfarm payrolls forecast, after seasonal adjustment, was +10,000 jobs, "
                "the October nonfarm payrolls figure was corrected to -5,000 jobs.",
            ),
            (
                "alongside_earlier_sept_forecast",
                "The October nonfarm payrolls figure published alongside the earlier September forecast "
                "was corrected to -5,000 jobs.",
            ),
            (
                "vs_sept_forecast",
                "The October nonfarm payrolls figure published vs. the September forecast was corrected to -5,000 jobs.",
            ),
        ):
            with self.subTest(actual_vs_forecast=label):
                af_path = self.root / f"af_{label}.md"
                af_path.write_text(
                    "# Release\n\nOctober nonfarm payrolls rose by +12,000 jobs in preliminary tables.\n"
                    f"{sentence}\n",
                    encoding="utf-8",
                )
                self.assertIn("SIGN_FLIP", {c["status"] for c in run_recheck(lock, af_path)["contradicted_claims"]})

        # Actual claim ending in "beating the forecast" with subordinate forecast in backing quote stays HELD.
        beat_src = self.root / "beat_src.md"
        beat_src.write_text(
            "# Release\n\nAlthough the October nonfarm payrolls forecast was negative, "
            "October nonfarm payrolls rose by +12,000 jobs, beating the forecast.\n",
            encoding="utf-8",
        )
        beat_draft = self.root / "beat_draft.md"
        beat_draft.write_text(
            "# Col\n\nOctober nonfarm payrolls rose by +12,000 jobs, beating the forecast.\n",
            encoding="utf-8",
        )
        beat_lock = self.root / "beat.claims.lock"
        run_redline(beat_draft, receipts_dir=beat_src, lock_path=beat_lock)
        beat_upd = self.root / "beat_upd.md"
        beat_upd.write_text(
            "# Release\n\nAlthough the October nonfarm payrolls forecast was negative, "
            "October nonfarm payrolls rose by +12,000 jobs, beating the forecast.\n"
            "The October nonfarm payrolls forecast was corrected to -5,000 jobs.\n",
            encoding="utf-8",
        )
        self.assertEqual(run_recheck(beat_lock, beat_upd)["contradicted_count"], 0)

        # Case R: Numeric 'from .9%' / 'from + 0.9%' / 'from 2025 [new|full-time] jobs' keep June 2024 HELD.
        for label, line, draft_line in (
            (
                "dot_nine",
                "Seasonally adjusted unemployment rate rose to 1.0% from .9% in June.",
                "The rate stood at 1.0% in June.",
            ),
            (
                "plus_space",
                "Seasonally adjusted unemployment rate rose to 1.0% from + 0.9% in June.",
                "The rate stood at 1.0% in June.",
            ),
            (
                "count_2025",
                "Seasonally adjusted payroll employment rose to 2,100 jobs from 2025 jobs in June 2024.",
                "Seasonally adjusted payroll employment stood at 2,100 jobs in June 2024.",
            ),
            (
                "count_2025_new",
                "Seasonally adjusted payroll employment rose to 2,100 jobs from 2025 new jobs in June 2024.",
                "Seasonally adjusted payroll employment stood at 2,100 jobs in June 2024.",
            ),
            (
                "count_2025_fulltime",
                "Seasonally adjusted payroll employment rose to 2,100 jobs from 2025 new full-time jobs in June 2024.",
                "Seasonally adjusted payroll employment stood at 2,100 jobs in June 2024.",
            ),
        ):
            with self.subTest(num_from=label):
                nf_src = self.root / f"nf_{label}.md"
                nf_src.write_text(f"# BLS\n\n{line}\n", encoding="utf-8")
                nf_draft = self.root / f"nf_d_{label}.md"
                nf_draft.write_text(f"# Col\n\n{draft_line}\n", encoding="utf-8")
                nf_lock = self.root / f"nf_{label}.claims.lock"
                run_redline(nf_draft, receipts_dir=nf_src, lock_path=nf_lock)
                self.assertFalse(run_recheck(nf_lock, nf_src)["stale"])

        yr_src = self.root / "yr_2025.md"
        yr_src.write_text("# Annual\n\nAnnual 2025 nonfarm payrolls rose by +12,000 jobs.\n", encoding="utf-8")
        yr_draft = self.root / "yr_draft.md"
        yr_draft.write_text("# Col\n\nAnnual 2025 nonfarm payrolls rose by +12,000 jobs.\n", encoding="utf-8")
        yr_lock = self.root / "yr.claims.lock"
        run_redline(yr_draft, receipts_dir=yr_src, lock_path=yr_lock)
        yr_new = self.root / "yr_new.md"
        yr_new.write_text(
            "# Annual\n\nCurrent payrolls were revised to -5,000 jobs from 2025's final estimate.\n",
            encoding="utf-8",
        )
        self.assertEqual(run_recheck(yr_lock, yr_new)["contradicted_count"], 0)

        # Case Q: _normalize_quotes must stay linear-time on large space runs (with & without em dash) and idempotent.
        import time as _time
        from frontier.redline import _normalize_quotes

        for sample in (" " * 32768, " " * 32768 + "—"):
            t0 = _time.perf_counter()
            normalized = _normalize_quotes(sample)
            self.assertLess(_time.perf_counter() - t0, 0.05)
            self.assertEqual(_normalize_quotes(normalized), normalized)
        self.assertEqual(_normalize_quotes(_normalize_quotes("Note — text")), "Note — text")

    def test_round15_subclause_forecast_multi_number_and_month_year_regressions(self):
        # 1. Subordinate clause + main-clause forecast with appositive must stay HELD (0 <del>).
        src = self.root / "r15_src.md"
        src.write_text("# Release\n\nOctober nonfarm payrolls rose by +12,000 jobs in preliminary tables.\n", encoding="utf-8")
        draft = self.root / "r15_draft.md"
        draft.write_text("# Col\n\nOctober nonfarm payrolls rose by +12,000 jobs in preliminary tables.\n", encoding="utf-8")
        lock = self.root / "r15.claims.lock"
        run_redline(draft, receipts_dir=src, lock_path=lock)

        for label, body in (
            (
                "subord_then_forecast_appositive",
                "October nonfarm payrolls rose by +12,000 jobs in preliminary tables.\n"
                "Although the October figure stood unchanged, the October nonfarm payrolls forecast, "
                "after seasonal adjustment, was corrected to -5,000 jobs.",
            ),
            (
                "compound_predicate_forecast",
                "October nonfarm payrolls rose by +12,000 jobs in preliminary tables.\n"
                "The October nonfarm payrolls forecast was reviewed and was corrected to -5,000 jobs.",
            ),
            (
                "trailing_compared_with_forecast",
                "October nonfarm payrolls stood at +12,000 jobs, compared with the September forecast "
                "corrected to -5,000 jobs.",
            ),
        ):
            with self.subTest(held_case=label):
                upd = self.root / f"r15_held_{label}.md"
                upd.write_text(f"# Release\n\n{body}\n", encoding="utf-8")
                rep = run_recheck(lock, upd)
                self.assertEqual(rep["contradicted_count"], 0)
                self.assertNotIn("<del>", render_correction_box_html(rep))

        # 2. Trailing ", vs. the September forecast of -5,000 jobs" when actual disappears -> UNVERIFIABLE (0 <del>).
        vs_trail = self.root / "r15_vs_trail.md"
        vs_trail.write_text(
            "# Release\n\nOctober nonfarm payrolls stood unchanged, vs. the September forecast of -5,000 jobs.\n",
            encoding="utf-8",
        )
        vs_rep = run_recheck(lock, vs_trail)
        self.assertEqual(vs_rep["contradicted_count"], 0)
        self.assertEqual([c["status"] for c in vs_rep["unverifiable_claims"]], ["UNVERIFIABLE"])
        self.assertNotIn("<del>", render_correction_box_html(vs_rep))

        # 3. Subordinate clause with non-copula verb ("predicted") + actual main-clause correction -> SIGN_FLIP.
        pred_upd = self.root / "r15_pred_actual.md"
        pred_upd.write_text(
            "# Release\n\nOctober nonfarm payrolls rose by +12,000 jobs in preliminary tables.\n"
            "Although the October nonfarm payrolls forecast predicted +10,000 jobs, "
            "the October nonfarm payrolls figure was corrected to -5,000 jobs.\n",
            encoding="utf-8",
        )
        pred_rep = run_recheck(lock, pred_upd)
        self.assertIn("SIGN_FLIP", {c["status"] for c in pred_rep["contradicted_claims"]})

        # 4. Multi-number locked sentence: +12,000 actual claim evaluated at its own offset stays HELD on forecast revision.
        multi_src = self.root / "r15_multi_src.md"
        multi_src.write_text(
            "# Release\n\nAlthough the October nonfarm payrolls forecast was +10,000 jobs, "
            "October nonfarm payrolls rose by +12,000 jobs, beating the forecast.\n",
            encoding="utf-8",
        )
        multi_draft = self.root / "r15_multi_draft.md"
        multi_draft.write_text(
            "# Col\n\nOctober nonfarm payrolls rose by +12,000 jobs, beating the forecast.\n",
            encoding="utf-8",
        )
        multi_lock = self.root / "r15_multi.claims.lock"
        run_redline(multi_draft, receipts_dir=multi_src, lock_path=multi_lock)
        multi_upd = self.root / "r15_multi_upd.md"
        multi_upd.write_text(
            "# Release\n\nAlthough the October nonfarm payrolls forecast was +10,000 jobs, "
            "October nonfarm payrolls rose by +12,000 jobs, beating the forecast.\n"
            "The October nonfarm payrolls forecast was corrected to -5,000 jobs.\n",
            encoding="utf-8",
        )
        multi_rep = run_recheck(multi_lock, multi_upd)
        self.assertEqual(multi_rep["contradicted_count"], 0)
        self.assertNotIn("<del>", render_correction_box_html(multi_rep))

        # 5. "In June 2025 nonfarm payroll jobs were corrected to -5,000 jobs" != June 2024 claim -> HELD (0 <del>).
        j24_src = self.root / "r15_j24_src.md"
        j24_src.write_text("# BLS\n\nIn June 2024 nonfarm payroll jobs rose by +12,000 jobs.\n", encoding="utf-8")
        j24_draft = self.root / "r15_j24_draft.md"
        j24_draft.write_text("# Col\n\nIn June 2024 nonfarm payroll jobs rose by +12,000 jobs.\n", encoding="utf-8")
        j24_lock = self.root / "r15_j24.claims.lock"
        run_redline(j24_draft, receipts_dir=j24_src, lock_path=j24_lock)
        j24_upd = self.root / "r15_j24_upd.md"
        j24_upd.write_text(
            "# BLS\n\nIn June 2024 nonfarm payroll jobs rose by +12,000 jobs.\n"
            "In June 2025 nonfarm payroll jobs were corrected to -5,000 jobs.\n",
            encoding="utf-8",
        )
        j24_rep = run_recheck(j24_lock, j24_upd)
        self.assertEqual(j24_rep["contradicted_count"], 0)
        self.assertNotIn("<del>", render_correction_box_html(j24_rep))

    def test_round16_negation_relative_clause_repeated_values_series_and_spelled_quarters(self):
        src = self.root / "r16_src.md"
        src.write_text("# Release\n\nOctober nonfarm payrolls rose by +12,000 jobs in preliminary tables.\n", encoding="utf-8")
        draft = self.root / "r16_draft.md"
        draft.write_text("# Col\n\nOctober nonfarm payrolls rose by +12,000 jobs in preliminary tables.\n", encoding="utf-8")
        lock = self.root / "r16.claims.lock"
        run_redline(draft, receipts_dir=src, lock_path=lock)

        # 1) Negated, hypothetical, relative-clause forecast, compound-adverb forecast, and different-series -> HELD (0 <del>).
        for label, extra in (
            (
                "negated_revision",
                "October nonfarm payrolls were not corrected to -5,000 jobs.",
            ),
            (
                "hypothetical_revision",
                "October nonfarm payrolls would be corrected to -5,000 jobs if the alternative seasonal model were adopted.",
            ),
            (
                "conditional_lead_revision",
                "If the alternative seasonal model is adopted, October nonfarm payrolls are corrected to -5,000 jobs.",
            ),
            (
                "subordinate_forecast_with_relative_clause",
                "Although the October nonfarm payrolls forecast, which was published on Friday, was corrected to -5,000 jobs, "
                "October nonfarm payrolls rose by +12,000 jobs.",
            ),
            (
                "compound_adverb_forecast",
                "The October nonfarm payrolls forecast was reviewed and ultimately corrected to -5,000 jobs.",
            ),
            (
                "different_series_household",
                "October nonfarm payrolls rose by +12,000 jobs, but October household employment was corrected to -5,000 jobs.",
            ),
        ):
            with self.subTest(held_r16=label):
                upd = self.root / f"r16_held_{label}.md"
                upd.write_text(
                    "# Release\n\nOctober nonfarm payrolls rose by +12,000 jobs in preliminary tables.\n"
                    f"{extra}\n",
                    encoding="utf-8",
                )
                rep = run_recheck(lock, upd)
                self.assertEqual(rep["contradicted_count"], 0)
                self.assertNotIn("<del>", render_correction_box_html(rep))

        # 2) Positive controls: "While <forecast>, <actual> corrected" and "not seasonally adjusted" -> SIGN_FLIP.
        for label, extra in (
            (
                "while_forecast_actual_corrected",
                "While the October nonfarm payrolls forecast was +10,000 jobs, "
                "October nonfarm payrolls were corrected to -5,000 jobs.",
            ),
            (
                "not_seasonally_adjusted_affirmative",
                "October nonfarm payrolls, not seasonally adjusted, were corrected to -5,000 jobs.",
            ),
        ):
            with self.subTest(flip_r16=label):
                upd = self.root / f"r16_flip_{label}.md"
                upd.write_text(
                    "# Release\n\nOctober nonfarm payrolls rose by +12,000 jobs in preliminary tables.\n"
                    f"{extra}\n",
                    encoding="utf-8",
                )
                rep = run_recheck(lock, upd)
                self.assertIn("SIGN_FLIP", {c["status"] for c in rep["contradicted_claims"]})

        # 3) Repeated identical value (+12,000) in ONE locked draft sentence: forecast flips, actual stays HELD.
        rep_src = self.root / "r16_rep_src.md"
        rep_src.write_text(
            "# Release\n\n"
            "The October nonfarm payrolls forecast was +12,000 jobs.\n"
            "October nonfarm payrolls rose by +12,000 jobs.\n",
            encoding="utf-8",
        )
        rep_draft = self.root / "r16_rep_draft.md"
        rep_draft.write_text(
            "# Col\n\nAlthough the October nonfarm payrolls forecast was +12,000 jobs, "
            "October nonfarm payrolls rose by +12,000 jobs, matching the forecast.\n",
            encoding="utf-8",
        )
        rep_lock = self.root / "r16_rep.claims.lock"
        run_redline(rep_draft, receipts_dir=rep_src, lock_path=rep_lock)
        rep_upd = self.root / "r16_rep_upd.md"
        rep_upd.write_text(
            "# Release\n\n"
            "October nonfarm payrolls rose by +12,000 jobs.\n"
            "The October nonfarm payrolls forecast was corrected to -5,000 jobs.\n",
            encoding="utf-8",
        )
        rep_out = run_recheck(rep_lock, rep_upd)
        self.assertEqual(rep_out["contradicted_count"], 1)
        self.assertEqual(rep_out["held_count"], 1)
        self.assertEqual([c["claim_id"] for c in rep_out["contradicted_claims"]], ["C001"])

        # 4) Spelled-out quarter + year before unit nouns ("In the first quarter 2025 nonfarm payroll jobs...") != Q1 2024.
        q24_src = self.root / "r16_q24_src.md"
        q24_src.write_text("# BLS\n\nIn Q1 2024 nonfarm payroll jobs rose by +12,000 jobs.\n", encoding="utf-8")
        q24_draft = self.root / "r16_q24_draft.md"
        q24_draft.write_text("# Col\n\nIn Q1 2024 nonfarm payroll jobs rose by +12,000 jobs.\n", encoding="utf-8")
        q24_lock = self.root / "r16_q24.claims.lock"
        run_redline(q24_draft, receipts_dir=q24_src, lock_path=q24_lock)
        q24_upd = self.root / "r16_q24_upd.md"
        q24_upd.write_text(
            "# BLS\n\nIn Q1 2024 nonfarm payroll jobs rose by +12,000 jobs.\n"
            "In the first quarter 2025 nonfarm payroll jobs were corrected to -5,000 jobs.\n",
            encoding="utf-8",
        )
        q24_rep = run_recheck(q24_lock, q24_upd)
        self.assertEqual(q24_rep["contradicted_count"], 0)
        self.assertNotIn("<del>", render_correction_box_html(q24_rep))

    def test_round17_future_industry_long_relative_symmetric_forecast_and_mixed_month_sentence(self):
        src = self.root / "r17_src.md"
        src.write_text("# Release\n\nOctober nonfarm payrolls rose by +12,000 jobs in preliminary tables.\n", encoding="utf-8")
        draft = self.root / "r17_draft.md"
        draft.write_text("# Col\n\nOctober nonfarm payrolls rose by +12,000 jobs in preliminary tables.\n", encoding="utf-8")
        lock = self.root / "r17.claims.lock"
        run_redline(draft, receipts_dir=src, lock_path=lock)

        # 1-3) Future revisions ("will be", "may subsequently be"), industry sub-sector ("manufacturing payrolls"),
        # and >100-char relative clause inside subordinate forecast clause must all stay HELD (0 <del>).
        for label, extra in (
            (
                "future_will_be_corrected",
                "October nonfarm payrolls will be corrected to -5,000 jobs in the next release.",
            ),
            (
                "modal_may_subsequently_be",
                "October nonfarm payrolls may subsequently be corrected to -5,000 jobs in the next release.",
            ),
            (
                "capitalized_may_subsequently",
                "May subsequently be corrected to -5,000 jobs for October nonfarm payrolls.",
            ),
            (
                "industry_subsector_manufacturing",
                "October nonfarm payrolls rose by +12,000 jobs, but October manufacturing payrolls were corrected to -5,000 jobs.",
            ),
            (
                "long_relative_clause_forecast",
                "Although the October nonfarm payrolls forecast, which was published on Friday after the agency "
                "released preliminary benchmark data and discussed its revised seasonal model with analysts, "
                "was corrected to -5,000 jobs, October nonfarm payrolls rose by +12,000 jobs.",
            ),
        ):
            with self.subTest(held_r17=label):
                upd = self.root / f"r17_held_{label}.md"
                upd.write_text(
                    "# Release\n\nOctober nonfarm payrolls rose by +12,000 jobs in preliminary tables.\n"
                    f"{extra}\n",
                    encoding="utf-8",
                )
                rep = run_recheck(lock, upd)
                self.assertEqual(rep["contradicted_count"], 0)
                self.assertNotIn("<del>", render_correction_box_html(rep))

        # 4) Symmetric forecast/actual lock: actual revision flips ONLY C002, keeping forecast C001 HELD.
        sym_src = self.root / "r17_sym_src.md"
        sym_src.write_text(
            "# Release\n\n"
            "The October nonfarm payrolls forecast was +12,000 jobs.\n"
            "October nonfarm payrolls rose by +12,000 jobs.\n",
            encoding="utf-8",
        )
        sym_draft = self.root / "r17_sym_draft.md"
        sym_draft.write_text(
            "# Col\n\nAlthough the October nonfarm payrolls forecast was +12,000 jobs, "
            "October nonfarm payrolls rose by +12,000 jobs, matching the forecast.\n",
            encoding="utf-8",
        )
        sym_lock = self.root / "r17_sym.claims.lock"
        run_redline(sym_draft, receipts_dir=sym_src, lock_path=sym_lock)
        sym_upd = self.root / "r17_sym_upd.md"
        sym_upd.write_text(
            "# Release\n\n"
            "The October nonfarm payrolls forecast was +12,000 jobs.\n"
            "October nonfarm payrolls were corrected to -5,000 jobs.\n",
            encoding="utf-8",
        )
        sym_rep = run_recheck(sym_lock, sym_upd)
        self.assertEqual(sym_rep["held_count"], 1)
        self.assertEqual(sym_rep["contradicted_count"], 1)
        self.assertEqual([c["claim_id"] for c in sym_rep["contradicted_claims"]], ["C002"])

        # 5) Mixed-month single locked sentence: correcting October flips ONLY C002, keeping September C001 HELD.
        mix_src = self.root / "r17_mix_src.md"
        mix_src.write_text(
            "# Release\n\n"
            "September nonfarm payrolls rose by +12,000 jobs.\n"
            "October nonfarm payrolls rose by +12,000 jobs.\n",
            encoding="utf-8",
        )
        mix_draft = self.root / "r17_mix_draft.md"
        mix_draft.write_text(
            "# Col\n\nSeptember nonfarm payrolls rose by +12,000 jobs, "
            "and October nonfarm payrolls also rose by +12,000 jobs.\n",
            encoding="utf-8",
        )
        mix_lock = self.root / "r17_mix.claims.lock"
        run_redline(mix_draft, receipts_dir=mix_src, lock_path=mix_lock)
        mix_upd = self.root / "r17_mix_upd.md"
        mix_upd.write_text(
            "# Release\n\n"
            "September nonfarm payrolls rose by +12,000 jobs.\n"
            "October nonfarm payrolls were corrected to -5,000 jobs.\n",
            encoding="utf-8",
        )
        mix_rep = run_recheck(mix_lock, mix_upd)
        self.assertEqual(mix_rep["held_count"], 1)
        self.assertEqual(mix_rep["contradicted_count"], 1)
        self.assertEqual([c["claim_id"] for c in mix_rep["contradicted_claims"]], ["C002"])

    def test_round18_allcaps_subject_dotted_abbreviations_and_coordinated_conditionals(self):
        # 1) All-caps distinct-series subject ("OCTOBER MANUFACTURING PAYROLLS were corrected...") stays HELD.
        src = self.root / "r18_src.md"
        src.write_text("# Release\n\nOctober nonfarm payrolls rose by +12,000 jobs.\n", encoding="utf-8")
        draft = self.root / "r18_draft.md"
        draft.write_text("# Col\n\nOctober nonfarm payrolls rose by +12,000 jobs.\n", encoding="utf-8")
        lock = self.root / "r18.claims.lock"
        run_redline(draft, receipts_dir=src, lock_path=lock)

        caps_upd = self.root / "r18_caps.md"
        caps_upd.write_text(
            "# Release\n\nOctober nonfarm payrolls rose by +12,000 jobs.\n"
            "OCTOBER MANUFACTURING PAYROLLS were corrected to -5,000 jobs.\n",
            encoding="utf-8",
        )
        caps_rep = run_recheck(lock, caps_upd)
        self.assertEqual(caps_rep["contradicted_count"], 0)
        self.assertNotIn("<del>", render_correction_box_html(caps_rep))

        # 2) Dotted abbreviations ("U.S.") must NOT split clauses in a mixed-month sentence.
        us_src = self.root / "r18_us_src.md"
        us_src.write_text(
            "# Release\n\n"
            "September U.S. nonfarm payrolls rose by +12,000 jobs.\n"
            "October U.S. nonfarm payrolls rose by +12,000 jobs.\n",
            encoding="utf-8",
        )
        us_draft = self.root / "r18_us_draft.md"
        us_draft.write_text(
            "# Col\n\nSeptember U.S. nonfarm payrolls rose by +12,000 jobs, "
            "and October U.S. nonfarm payrolls also rose by +12,000 jobs.\n",
            encoding="utf-8",
        )
        us_lock = self.root / "r18_us.claims.lock"
        run_redline(us_draft, receipts_dir=us_src, lock_path=us_lock)
        us_upd = self.root / "r18_us_upd.md"
        us_upd.write_text(
            "# Release\n\n"
            "September U.S. nonfarm payrolls rose by +12,000 jobs.\n"
            "October U.S. nonfarm payrolls were corrected to -5,000 jobs.\n",
            encoding="utf-8",
        )
        us_rep = run_recheck(us_lock, us_upd)
        self.assertEqual(us_rep["held_count"], 1)
        self.assertEqual(us_rep["contradicted_count"], 1)
        self.assertEqual([c["claim_id"] for c in us_rep["contradicted_claims"]], ["C002"])

        # 3) A conditional in a later coordinated clause must NOT suppress an affirmative earlier correction.
        coord_upd = self.root / "r18_coord.md"
        coord_upd.write_text(
            "# Release\n\nOctober nonfarm payrolls rose by +12,000 jobs.\n"
            "October nonfarm payrolls were corrected to -5,000 jobs, "
            "and November payrolls will be revised if necessary.\n",
            encoding="utf-8",
        )
        coord_rep = run_recheck(lock, coord_upd)
        self.assertIn("SIGN_FLIP", {c["status"] for c in coord_rep["contradicted_claims"]})

        # 4) Round 19: dotted country codes ("U.K." != "U.S.") stay HELD (0 <del>).
        us_only_src = self.root / "r19_us_src.md"
        us_only_src.write_text("# Release\n\nOctober U.S. nonfarm payrolls rose by +12,000 jobs.\n", encoding="utf-8")
        us_only_draft = self.root / "r19_us_draft.md"
        us_only_draft.write_text("# Col\n\nOctober U.S. nonfarm payrolls rose by +12,000 jobs.\n", encoding="utf-8")
        us_only_lock = self.root / "r19_us.claims.lock"
        run_redline(us_only_draft, receipts_dir=us_only_src, lock_path=us_only_lock)
        uk_upd = self.root / "r19_uk_upd.md"
        uk_upd.write_text(
            "# Release\n\nOctober U.S. nonfarm payrolls rose by +12,000 jobs.\n"
            "October U.K. nonfarm payrolls were corrected to -5,000 jobs.\n",
            encoding="utf-8",
        )
        uk_rep = run_recheck(us_only_lock, uk_upd)
        self.assertEqual(uk_rep["contradicted_count"], 0)
        self.assertNotIn("<del>", render_correction_box_html(uk_rep))

        # 5) Round 19: coordinated clause using modal "may fall if..." must NOT suppress October's correction.
        may_coord_upd = self.root / "r19_may_coord.md"
        may_coord_upd.write_text(
            "# Release\n\nOctober nonfarm payrolls rose by +12,000 jobs.\n"
            "October nonfarm payrolls were corrected to -5,000 jobs, "
            "and November payrolls may fall if layoffs accelerate.\n",
            encoding="utf-8",
        )
        may_coord_rep = run_recheck(lock, may_coord_upd)
        self.assertIn("SIGN_FLIP", {c["status"] for c in may_coord_rep["contradicted_claims"]})

        # 6) Round 20: leading "UK October..." must NOT be stripped as a masthead -> stays HELD.
        uk_lead_upd = self.root / "r20_uk_lead.md"
        uk_lead_upd.write_text(
            "# Release\n\nOctober U.S. nonfarm payrolls rose by +12,000 jobs.\n"
            "UK October nonfarm payrolls were corrected to -5,000 jobs.\n",
            encoding="utf-8",
        )
        uk_lead_rep = run_recheck(us_only_lock, uk_lead_upd)
        self.assertEqual(uk_lead_rep["contradicted_count"], 0)
        self.assertNotIn("<del>", render_correction_box_html(uk_lead_rep))

        # 7) Round 20/21: real locked quote (distinct draft vs filing so P1-2 does not self-exclude):
        #    - Cross-country ("U.S." -> "U.K.") with shared acronym ("AI") -> UNVERIFIABLE (0 <del>) on C001.
        #    - Same-country ("U.S." + "AI") wording change -> QUOTE_DRIFTED (1 <del>) on C001.
        q_src = self.root / "r20_q_src.md"
        q_src.write_text(
            "NATIONAL LABOR OFFICE — OCTOBER BULLETIN\n\n"
            "Summary of regional hiring and sector conditions across reporting districts.\n"
            "The October U.S. labor market report noted rapid AI employment expansion across manufacturing firms.\n"
            "Supplemental tables cover seasonal revisions, survey response rates, and methodology notes.\n",
            encoding="utf-8",
        )
        q_draft = self.root / "r20_q_draft.md"
        q_draft.write_text(
            "# Weekly Editorial Column\n\n"
            "Analysts debating automation trends pointed directly to one line in the official release: "
            '"The October U.S. labor market report noted rapid AI employment expansion across manufacturing firms."\n'
            "Readers should watch next month's follow-up bulletin before drawing long-term conclusions.\n",
            encoding="utf-8",
        )
        q_lock = self.root / "r20_q.claims.lock"
        q_lock_rep = run_redline(q_draft, receipts_dir=q_src, lock_path=q_lock)
        self.assertEqual(q_lock_rep["locked_claims_count"], 1)

        q_uk = self.root / "r20_q_uk.md"
        q_uk.write_text(
            "NATIONAL LABOR OFFICE — NOVEMBER BULLETIN\n\n"
            "Summary of regional hiring and sector conditions across reporting districts.\n"
            "The October U.K. labor market report noted rapid AI employment expansion across manufacturing firms.\n",
            encoding="utf-8",
        )
        q_uk_rep = run_recheck(q_lock, q_uk)
        self.assertEqual(q_uk_rep["contradicted_count"], 0)
        self.assertEqual([(c["claim_id"], c["status"]) for c in q_uk_rep["unverifiable_claims"]], [("C001", "UNVERIFIABLE")])
        self.assertNotIn("<del>", render_correction_box_html(q_uk_rep))

        # U.K. quote mentioning U.S. only as a comparative yardstick must ALSO stay UNVERIFIABLE (0 <del>).
        q_uk_cmp = self.root / "r20_q_uk_cmp.md"
        q_uk_cmp.write_text(
            "NATIONAL LABOR OFFICE — NOVEMBER BULLETIN\n\n"
            "Summary of regional hiring and sector conditions across reporting districts.\n"
            "The October U.K. labor market report noted rapid AI employment expansion across manufacturing firms, "
            "compared with the U.S. outlook.\n",
            encoding="utf-8",
        )
        q_uk_cmp_rep = run_recheck(q_lock, q_uk_cmp)
        self.assertEqual(q_uk_cmp_rep["contradicted_count"], 0)
        self.assertEqual(
            [(c["claim_id"], c["status"]) for c in q_uk_cmp_rep["unverifiable_claims"]],
            [("C001", "UNVERIFIABLE")],
        )
        self.assertNotIn("<del>", render_correction_box_html(q_uk_cmp_rep))

        # Round 23: U.K. quote with comma-separated comparison list ("Canadian, Australian, and U.S. outlooks")
        # and leading shared acronym ("AI") must ALSO stay UNVERIFIABLE (0 <del>).
        q_ai_src = self.root / "r23_q_ai_src.md"
        q_ai_src.write_text(
            "NATIONAL LABOR OFFICE — OCTOBER BULLETIN\n\n"
            "Summary of regional hiring and sector conditions across reporting districts.\n"
            "The October AI labor market report for the U.S. noted rapid employment expansion across manufacturing firms.\n"
            "Supplemental tables cover seasonal revisions, survey response rates, and methodology notes.\n",
            encoding="utf-8",
        )
        q_ai_draft = self.root / "r23_q_ai_draft.md"
        q_ai_draft.write_text(
            "# Weekly Editorial Column\n\n"
            "Analysts reviewing automation trends cited the official release directly: "
            '"The October AI labor market report for the U.S. noted rapid employment expansion across manufacturing firms."\n'
            "Readers should monitor next month's follow-up bulletin before drawing long-term conclusions.\n",
            encoding="utf-8",
        )
        q_ai_lock = self.root / "r23_q_ai.claims.lock"
        self.assertEqual(run_redline(q_ai_draft, receipts_dir=q_ai_src, lock_path=q_ai_lock)["locked_claims_count"], 1)
        q_ai_uk = self.root / "r23_q_ai_uk.md"
        q_ai_uk.write_text(
            "NATIONAL LABOR OFFICE — NOVEMBER BULLETIN\n\n"
            "Summary of regional hiring and sector conditions across reporting districts.\n"
            "The October AI labor market report for the U.K. noted rapid employment expansion across manufacturing firms, "
            "compared with the Canadian, Australian, and U.S. outlooks.\n",
            encoding="utf-8",
        )
        q_ai_rep = run_recheck(q_ai_lock, q_ai_uk)
        self.assertEqual(q_ai_rep["contradicted_count"], 0)
        self.assertEqual(
            [(c["claim_id"], c["status"]) for c in q_ai_rep["unverifiable_claims"]],
            [("C001", "UNVERIFIABLE")],
        )
        self.assertNotIn("<del>", render_correction_box_html(q_ai_rep))

        # Round 24: non-acronym country ("Canada") with shared "AI" and comparative "U.S." stays UNVERIFIABLE (0 <del>).
        q_ai_ca = self.root / "r24_q_ai_ca.md"
        q_ai_ca.write_text(
            "NATIONAL LABOR OFFICE — NOVEMBER BULLETIN\n\n"
            "Summary of regional hiring and sector conditions across reporting districts.\n"
            "The October AI labor market report for Canada noted rapid employment expansion across manufacturing firms, "
            "compared with the Australian and U.S. outlooks.\n",
            encoding="utf-8",
        )
        q_ai_ca_rep = run_recheck(q_ai_lock, q_ai_ca)
        self.assertEqual(q_ai_ca_rep["contradicted_count"], 0)
        self.assertEqual(
            [(c["claim_id"], c["status"]) for c in q_ai_ca_rep["unverifiable_claims"]],
            [("C001", "UNVERIFIABLE")],
        )
        self.assertNotIn("<del>", render_correction_box_html(q_ai_ca_rep))

        # Round 25: a number ("by 5%") inside a Canada quote must NOT bypass the quote short-code check.
        q_ai_ca_pct = self.root / "r25_q_ai_ca_pct.md"
        q_ai_ca_pct.write_text(
            "NATIONAL LABOR OFFICE — NOVEMBER BULLETIN\n\n"
            "Summary of regional hiring and sector conditions across reporting districts.\n"
            "The October AI labor market report for Canada noted rapid employment expansion across manufacturing firms by 5%.\n",
            encoding="utf-8",
        )
        q_ai_ca_pct_rep = run_recheck(q_ai_lock, q_ai_ca_pct)
        self.assertEqual(q_ai_ca_pct_rep["contradicted_count"], 0)
        self.assertEqual(
            [(c["claim_id"], c["status"]) for c in q_ai_ca_pct_rep["unverifiable_claims"]],
            [("C001", "UNVERIFIABLE")],
        )
        self.assertNotIn("<del>", render_correction_box_html(q_ai_ca_pct_rep))

        q_us_drift = self.root / "r20_q_us_drift.md"
        q_us_drift.write_text(
            "NATIONAL LABOR OFFICE — NOVEMBER BULLETIN\n\n"
            "Summary of regional hiring and sector conditions across reporting districts.\n"
            "The October U.S. labor market report noted steep AI employment contraction across manufacturing firms.\n",
            encoding="utf-8",
        )
        q_drift_rep = run_recheck(q_lock, q_us_drift)
        self.assertEqual([(c["claim_id"], c["status"]) for c in q_drift_rep["contradicted_claims"]], [("C001", "QUOTE_DRIFTED")])
        self.assertIn("<del>", render_correction_box_html(q_drift_rep))

        # 8) Round 20: "Even if ..." hypothetical clause stays HELD (0 <del>).
        even_if_upd = self.root / "r20_even_if.md"
        even_if_upd.write_text(
            "# Release\n\nOctober nonfarm payrolls rose by +12,000 jobs.\n"
            "Even if October nonfarm payrolls were corrected to -5,000 jobs, the bulletin would still be issued.\n",
            encoding="utf-8",
        )
        even_if_rep = run_recheck(lock, even_if_upd)
        self.assertEqual(even_if_rep["contradicted_count"], 0)
        self.assertNotIn("<del>", render_correction_box_html(even_if_rep))

        # 9) Round 20: coordinated clause with arbitrary verb ("face further losses if...") does NOT mask October's flip.
        face_upd = self.root / "r20_face_coord.md"
        face_upd.write_text(
            "# Release\n\nOctober nonfarm payrolls rose by +12,000 jobs.\n"
            "October nonfarm payrolls were corrected to -5,000 jobs, "
            "and November payrolls face further losses if layoffs accelerate.\n",
            encoding="utf-8",
        )
        face_rep = run_recheck(lock, face_upd)
        self.assertIn("SIGN_FLIP", {c["status"] for c in face_rep["contradicted_claims"]})

    def test_arithmetic_drift_is_opt_in(self):
        draft = self.root / "bet.md"
        draft.write_text(
            "The initial October 2026 estimate of +165,000 stands. If the next release subtracts at least "
            "85,000 jobs from October 2026, pulling October's revised print below +48,000, the thesis collapses.\n",
            encoding="utf-8",
        )
        self.assertNotIn("ARITHMETIC_DRIFT", run_redline(draft)["finding_counts"])
        self.assertIn("ARITHMETIC_DRIFT", run_redline(draft, check_arithmetic=True)["finding_counts"])


# --- publish.py ---


class _TripOn:
    """Kill switch double that records every poll and trips on one action prefix."""

    def __init__(self, prefix: str | None = None):
        self.prefix = prefix
        self.actions: list[str] = []

    def assert_alive(self, stage: str, action: str, **_kwargs) -> None:
        self.actions.append(action)
        if self.prefix and action.startswith(self.prefix):
            raise KillSwitchTripped("operator stop", "cli", FROZEN_AS_OF, stage, action)


class PublishIntegrityTests(unittest.TestCase):
    """Two sealed mock editions are built once; each test mutates its own copy."""

    @classmethod
    def setUpClass(cls) -> None:
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.template = Path(tmp.name).resolve() / "template"
        cls.template.mkdir()
        cfg = _config(cls.template)
        first = FrontierPipeline(cfg).run(CORPUS, run_id="m17-edition-v1", as_of_utc=FROZEN_AS_OF)
        # The low-confidence brief seals a disclosure paragraph into v2, so the two drafts differ.
        second = FrontierPipeline(cfg).run(
            CORPUS, run_id="m17-edition-v2", as_of_utc=FROZEN_AS_OF,
            supersedes="m17-edition-v1", supersedes_reason="Refreshed the audit window",
            brief="Does the record predict reliability?",
        )
        if (first.status, second.status) != ("COMPLETED", "COMPLETED"):
            raise AssertionError(f"Template editions did not complete: {first.status}, {second.status}")

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve() / "ws"
        shutil.copytree(self.template, self.root)
        self.output = self.root / "output"
        self.v1 = self.output / "m17-edition-v1"
        self.v2 = self.output / "m17-edition-v2"

    def _publish(self, name: str = "site", **kwargs) -> tuple[dict, dict[str, str], str]:
        summary = publish_packets(self.output, self.root / name, as_of_utc=FROZEN_AS_OF, **kwargs)
        pages = {a["run_id"]: Path(a["html_path"]).read_text(encoding="utf-8") for a in summary["articles"]}
        return summary, pages, Path(summary["index_path"]).read_text(encoding="utf-8")

    def _tamper_head(self, run_id: str) -> None:
        head = self.root / "traces" / f"{run_id}.jsonl.head"
        marker = json.loads(head.read_text(encoding="utf-8"))
        marker["head_hash"] = "0" * 64
        head.write_text(json.dumps(marker), encoding="utf-8")

    def test_require_audit_publishes_intact_packets(self):
        summary, pages, _index = self._publish(require_audit=True)
        self.assertEqual(summary["articles_published"], 2)
        self.assertEqual(summary["skipped_unverified"], [])
        for page in pages.values():
            self.assertIn(VERIFIED_BADGE, page)

    def test_require_audit_fails_closed_on_tampered_head_missing_log_and_hash_drift(self):
        def drop_log() -> None:
            (self.root / "traces" / "m17-edition-v1.jsonl").unlink()
            (self.root / "traces" / "m17-edition-v1.jsonl.head").unlink()

        def drift_draft() -> None:
            with (self.v1 / "draft.md").open("a", encoding="utf-8") as fh:
                fh.write("\nTampered.\n")

        shutil.rmtree(self.v2)
        pristine = self.root.parent / "pristine"
        shutil.copytree(self.root, pristine)
        cases = (("head", lambda: self._tamper_head("m17-edition-v1")), ("log", drop_log), ("hash", drift_draft))
        for label, tamper in cases:
            with self.subTest(label=label):
                shutil.rmtree(self.root)
                shutil.copytree(pristine, self.root)
                tamper()
                summary, pages, index = self._publish(f"site-{label}", require_audit=True)
                self.assertEqual(pages, {})
                self.assertEqual([s["run_id"] for s in summary["skipped_unverified"]], ["m17-edition-v1"])
                self.assertNotIn(VERIFIED_BADGE, index)
                self.assertEqual(list((self.root / f"site-{label}" / "articles").iterdir()), [])

    def test_killswitch_is_polled_at_start_and_per_packet(self):
        watcher = _TripOn()
        self._publish(killswitch=watcher)
        self.assertEqual(watcher.actions[0], "start")
        for action in ("verify packet 1", "verify packet 2", "write packet 1", "write packet 2", "write index"):
            self.assertIn(action, watcher.actions)

        with self.assertRaises(KillSwitchTripped):
            publish_packets(self.output, self.root / "site-mid", killswitch=_TripOn("verify packet 2"))
        self.assertEqual(list((self.root / "site-mid" / "articles").iterdir()), [])
        self.assertFalse((self.root / "site-mid" / "index.html").exists())

        switch = KillSwitch(self.root / "kill-state", self.root)
        switch.trip("operator stop", "cli")
        with self.assertRaises(KillSwitchTripped):
            publish_packets(self.output, self.root / "site-killed", killswitch=switch)
        self.assertFalse((self.root / "site-killed").exists())

    def test_verified_lineage_marks_only_the_prior_edition_superseded(self):
        _summary, pages, index = self._publish()
        self.assertIn("SUPERSEDED by m17-edition-v2", pages["m17-edition-v1"])
        self.assertIn("Refreshed the audit window", pages["m17-edition-v1"])
        self.assertNotIn("SUPERSEDED by", pages["m17-edition-v2"])
        self.assertIn("SUPERSEDED by m17-edition-v2", index)

    def test_unverified_or_skipped_packet_cannot_supersede(self):
        self._tamper_head("m17-edition-v2")
        for require_audit, expected_articles in ((False, 2), (True, 1)):
            with self.subTest(require_audit=require_audit):
                summary, pages, index = self._publish(f"site-{require_audit}", require_audit=require_audit)
                self.assertEqual(summary["articles_published"], expected_articles)
                self.assertNotIn("SUPERSEDED by", "".join(pages.values()) + index)

    def test_receipt_lineage_without_audit_event_cannot_supersede(self):
        cfg = _config(self.root)
        outcome = FrontierPipeline(cfg).run(CORPUS, run_id="m17-forger", as_of_utc=FROZEN_AS_OF)
        shutil.rmtree(self.v2)
        prior = json.loads((self.v1 / "receipt.json").read_text(encoding="utf-8"))
        receipt = json.loads(outcome.receipt_path.read_text(encoding="utf-8"))
        receipt["lineage"] = {
            "supersedes": "m17-edition-v1", "prior_audit_head": prior["audit_head_hash"], "reason": "forged",
        }
        outcome.receipt_path.write_text(json.dumps(receipt), encoding="utf-8")
        verify_packet(outcome.output_dir)  # receipt.lineage alone is not sealed by the packet verifier
        summary, pages, index = self._publish(require_audit=True)
        self.assertEqual(summary["articles_published"], 2)
        self.assertNotIn("SUPERSEDED by", "".join(pages.values()) + index)

    def _lock_for(self, run_dir: Path) -> dict:
        return build_claims_lock(
            draft_path=run_dir / "draft.md", draft_sha256=_sha(run_dir / "draft.md"), draft_norm_sha256="",
            draft_shingles=[], sources=[], locked_claims=[], verified_quotes=[],
        )

    def _diff_for(self, run_dir: Path) -> dict:
        return {
            "after_sha256": _sha(run_dir / "draft.md"), "before_name": "v1.md", "after_name": "draft.md",
            "changes": [{
                "category": "SILENT_WALKBACK", "v1_line": 1, "v2_line": 2,
                "summary": "Autodiscovered walkback marker", "v1_clause": "shall", "v2_clause": "may",
            }],
        }

    def _publish_spying(self, name: str) -> tuple[dict[str, dict], dict[str, str]]:
        with patch("frontier.publish.render_broadsheet_html", wraps=render_broadsheet_html) as spy:
            _summary, pages, _index = self._publish(name)
        return {c.args[0]["run_id"]: c.kwargs for c in spy.call_args_list}, pages

    def test_sidecars_are_autodiscovered_per_packet_and_bound_to_its_draft(self):
        lock = self._lock_for(self.v1)
        (self.v1 / "draft.claims.lock").write_text(json.dumps(lock), encoding="utf-8")
        (self.output / "claim_diff.json").write_text(json.dumps(self._diff_for(self.v1)), encoding="utf-8")
        # Two editions must differ for the binding check to mean anything.
        self.assertNotEqual(_sha(self.v2 / "draft.md"), _sha(self.v1 / "draft.md"))
        calls, pages = self._publish_spying("site")
        self.assertEqual(calls["m17-edition-v1"]["claims_lock"], lock)
        self.assertIn("Autodiscovered walkback marker", pages["m17-edition-v1"])
        self.assertIn(SCRIPT_CSP, pages["m17-edition-v1"])
        self.assertIsNone(calls["m17-edition-v2"]["claims_lock"])
        self.assertIsNone(calls["m17-edition-v2"]["claim_diff"])
        self.assertNotIn("Autodiscovered walkback marker", pages["m17-edition-v2"])
        # Unrelated operator HTML in articles/ must never be deleted (even if it quotes broadsheet markers).
        site_dir = self.root / "site"
        operator_note = site_dir / "articles" / "01-operator-note.html"
        operator_note.write_text(
            '<!doctype html><!-- — The Frontier Broadsheet</title> id="eb-xray-toggle" --><h1>Operator Note</h1>',
            encoding="utf-8",
        )
        publish_packets(self.root / "does-not-exist", site_dir, as_of_utc=FROZEN_AS_OF)
        self.assertTrue(operator_note.is_file())
        self._publish("site", require_audit=True)
        self.assertTrue(operator_note.is_file())

    def _edit_receipt(self, run_dir: Path, **changes) -> None:
        path = run_dir / "receipt.json"
        receipt = json.loads(path.read_text(encoding="utf-8"))
        receipt.update(changes)
        path.write_text(json.dumps(receipt), encoding="utf-8")

    def test_same_site_republish_withdraws_the_rejected_article(self):
        summary, _pages, _index = self._publish(require_audit=True)
        paths = {a["run_id"]: Path(a["html_path"]) for a in summary["articles"]}
        articles = paths["m17-edition-v1"].parent
        hand_placed = articles / "about.html"
        hand_placed.write_text("operator page", encoding="utf-8")
        link = articles / "99-linked.html"
        link.symlink_to(hand_placed)

        self._tamper_head("m17-edition-v1")
        summary, pages, index = self._publish(require_audit=True)
        self.assertEqual([s["run_id"] for s in summary["skipped_unverified"]], ["m17-edition-v1"])
        self.assertEqual(sorted(pages), ["m17-edition-v2"])
        self.assertNotIn(f"articles/{paths['m17-edition-v1'].name}", index)
        self.assertFalse(paths["m17-edition-v1"].exists())
        self.assertTrue(paths["m17-edition-v2"].is_file())
        self.assertTrue(hand_placed.is_file())
        self.assertTrue(link.is_symlink())

        # Write-ahead manifest: killswitch tripping at write-index still lets next empty publish withdraw pages.
        interrupted_site = self.root / "site-interrupted"
        with self.assertRaises(KillSwitchTripped):
            publish_packets(
                self.output, interrupted_site, as_of_utc=FROZEN_AS_OF,
                require_audit=True, killswitch=_TripOn("write index"),
            )
        written_before_abort = list((interrupted_site / "articles").glob("*.html"))
        self.assertTrue(written_before_abort)
        empty_out = self.root / "empty-out"
        empty_out.mkdir()
        publish_packets(empty_out, interrupted_site, as_of_utc=FROZEN_AS_OF, require_audit=True)
        self.assertEqual(list((interrupted_site / "articles").glob("*.html")), [])

        # Large manifest (>4,500 article names) stays within symmetric reader/writer bounds.
        from frontier.publish import _load_published_manifest, _write_published_manifest

        big_names = {
            f"{i:04d}-edition-article-title-slug.html": [{"dev": 1, "ino": i + 1, "sha256": "a" * 64}]
            for i in range(4500)
        }
        big_site = self.root / "site-big-manifest"
        big_site.mkdir()
        _write_published_manifest(big_site, big_names)
        self.assertEqual(_load_published_manifest(big_site), big_names)

        # Legacy empty-digest manifest entries must be ignored (never delete an operator page).
        legacy_site = self.root / "site-legacy-empty"
        (legacy_site / "articles").mkdir(parents=True)
        op_legacy = legacy_site / "articles" / "01-operator-legacy.html"
        op_legacy.write_text("<h1>Operator Legacy</h1>", encoding="utf-8")
        (legacy_site / ".published_articles.json").write_text(
            json.dumps({"articles": {"01-operator-legacy.html": ""}}), encoding="utf-8",
        )
        publish_packets(empty_out, legacy_site, as_of_utc=FROZEN_AS_OF, require_audit=True)
        self.assertTrue(op_legacy.is_file())

        # Tripping at write packet 1 must NOT claim ownership of a pre-existing operator file at that slug.
        pre_site = self.root / "site-preplaced"
        (pre_site / "articles").mkdir(parents=True)
        first_slug = paths["m17-edition-v2"].name
        preplaced = pre_site / "articles" / first_slug
        preplaced.write_text("<h1>Operator Preplaced</h1>", encoding="utf-8")
        with self.assertRaises(KillSwitchTripped):
            publish_packets(
                self.output, pre_site, as_of_utc=FROZEN_AS_OF,
                require_audit=True, killswitch=_TripOn("write packet 1"),
            )
        publish_packets(empty_out, pre_site, as_of_utc=FROZEN_AS_OF, require_audit=True)
        self.assertTrue(preplaced.is_file())
        self.assertEqual(preplaced.read_text(encoding="utf-8"), "<h1>Operator Preplaced</h1>")

        # Transient PermissionError during withdrawal must report failed_withdrawals and keep ownership for retry;
        # successful withdrawal must archive pages into a private 0o700 dir outside site_root (zero unlink).
        retry_site = self.root / "site-unlink-retry"
        s_retry = publish_packets(self.output, retry_site, as_of_utc=FROZEN_AS_OF, require_audit=True)
        retry_pages = [Path(a["html_path"]) for a in s_retry["articles"]]
        orig_bytes = {p.name: p.read_bytes() for p in retry_pages}
        self.assertTrue(retry_pages)
        real_archive = publish_packets.__globals__["_archive_staged"]
        failed_once = {"done": False}

        def flaky_archive(*args, **kwargs):
            if not failed_once["done"]:
                failed_once["done"] = True
                raise PermissionError("transient lock")
            return real_archive(*args, **kwargs)

        with patch("frontier.publish._archive_staged", side_effect=flaky_archive):
            r_fail = publish_packets(empty_out, retry_site, as_of_utc=FROZEN_AS_OF, require_audit=True)
        self.assertEqual(len(r_fail["failed_withdrawals"]), 1)
        self.assertEqual(len(list((retry_site / "articles").glob("*.html"))), 1)
        # Second empty publish after PermissionError clears MUST withdraw the surviving owned page into private archive.
        r_ok = publish_packets(empty_out, retry_site, as_of_utc=FROZEN_AS_OF, require_audit=True)
        self.assertEqual(r_ok["failed_withdrawals"], [])
        self.assertEqual(list((retry_site / "articles").glob("*.html")), [])
        archive_dir = retry_site.parent / f".{retry_site.name}.withdrawn"
        self.assertTrue(archive_dir.is_dir())
        self.assertFalse(archive_dir.is_relative_to(retry_site))
        self.assertEqual(stat.S_IMODE(archive_dir.stat().st_mode), 0o700)
        archived_files = list(archive_dir.glob("*.withdrawn"))
        self.assertEqual(len(archived_files), len(orig_bytes))
        self.assertEqual({p.read_bytes() for p in archived_files}, set(orig_bytes.values()))

        # Read-only articles/ directory: strict republish must explicitly report failed withdrawals & retain for retry.
        ro_site = self.root / "site-readonly-articles"
        s_ro = publish_packets(self.output, ro_site, as_of_utc=FROZEN_AS_OF, require_audit=True)
        ro_articles = ro_site / "articles"
        ro_first = Path(s_ro["articles"][0]["html_path"])
        ro_bytes = ro_first.read_bytes()
        os.chmod(ro_articles, 0o555)
        try:
            r_ro = publish_packets(empty_out, ro_site, as_of_utc=FROZEN_AS_OF, require_audit=True)
            self.assertEqual(
                {item["file"] for item in r_ro["failed_withdrawals"]},
                {Path(a["html_path"]).name for a in s_ro["articles"]},
            )
            self.assertTrue(ro_first.is_file())
        finally:
            os.chmod(ro_articles, 0o755)
        r_ro_retry = publish_packets(empty_out, ro_site, as_of_utc=FROZEN_AS_OF, require_audit=True)
        self.assertEqual(r_ro_retry["failed_withdrawals"], [])
        self.assertEqual(list(ro_articles.glob("*.html")), [])
        ro_archive = ro_site.parent / f".{ro_site.name}.withdrawn"
        self.assertIn(ro_bytes, [p.read_bytes() for p in ro_archive.glob("*.withdrawn")])

        # Symlink at private withdrawal archive path must be refused (O_NOFOLLOW), reporting failure & retaining page.
        sym_site = self.root / "site-sym-archive"
        publish_packets(self.output, sym_site, as_of_utc=FROZEN_AS_OF, require_audit=True)
        decoy_dir = self.root / "decoy-archive-target"
        decoy_dir.mkdir()
        (sym_site.parent / f".{sym_site.name}.withdrawn").symlink_to(decoy_dir)
        r_sym = publish_packets(empty_out, sym_site, as_of_utc=FROZEN_AS_OF, require_audit=True)
        self.assertTrue(r_sym["failed_withdrawals"])
        self.assertEqual(list(decoy_dir.iterdir()), [])
        self.assertTrue(list((sym_site / "articles").glob("*.html")))

        # Withdrawn slug persisted immediately: tripping at write-index must NOT let next publish delete
        # a new operator file placed at the withdrawn filename.
        wd_site = self.root / "site-wd-abort"
        s_wd = publish_packets(self.output, wd_site, as_of_utc=FROZEN_AS_OF, require_audit=True)
        wd_first = Path(s_wd["articles"][0]["html_path"])
        with self.assertRaises(KillSwitchTripped):
            publish_packets(
                empty_out, wd_site, as_of_utc=FROZEN_AS_OF,
                require_audit=True, killswitch=_TripOn("write index"),
            )
        self.assertFalse(wd_first.exists())
        wd_first.write_text("<h1>Operator Replacement</h1>", encoding="utf-8")
        publish_packets(empty_out, wd_site, as_of_utc=FROZEN_AS_OF, require_audit=True)
        self.assertTrue(wd_first.is_file())

        # Temporary non-regular entry (directory) at an owned filename must NOT drop ownership from manifest.
        dir_site = self.root / "site-dir-collision"
        s_dir = publish_packets(self.output, dir_site, as_of_utc=FROZEN_AS_OF, require_audit=True)
        dir_target = Path(s_dir["articles"][0]["html_path"])
        backup_same_inode = dir_target.with_suffix(".bak")
        os.rename(dir_target, backup_same_inode)
        dir_target.mkdir()
        publish_packets(empty_out, dir_site, as_of_utc=FROZEN_AS_OF, require_audit=True)
        self.assertTrue(dir_target.is_dir())
        dir_target.rmdir()
        os.rename(backup_same_inode, dir_target)
        publish_packets(empty_out, dir_site, as_of_utc=FROZEN_AS_OF, require_audit=True)
        self.assertFalse(dir_target.exists())

        # Post-replace fsync failure in _atomic_write_tracked must retain ownership of the newly replaced page.
        fsync_site = self.root / "site-fsync-fail"
        real_tracked = publish_packets.__globals__["_atomic_write_tracked"]
        fsync_state = {"tripped": False}

        def post_replace_fail(path: Path, data: bytes, *, replaced: dict[str, bool], before_replace=None):
            entry = real_tracked(path, data, replaced=replaced, before_replace=before_replace)
            if not fsync_state["tripped"] and path.parent.name == "articles":
                fsync_state["tripped"] = True
                raise OSError("simulated post-replace dir fsync failure")
            return entry

        with patch("frontier.publish._atomic_write_tracked", side_effect=post_replace_fail):
            publish_packets(self.output, fsync_site, as_of_utc=FROZEN_AS_OF, require_audit=True)
        publish_packets(empty_out, fsync_site, as_of_utc=FROZEN_AS_OF, require_audit=True)
        self.assertEqual(list((fsync_site / "articles").glob("*.html")), [])

        # Even if BOTH os.replace AND manifest rollback fail on a byte-identical operator page, temp inode
        # binding ensures the operator page is NEVER deleted on a subsequent empty publish.
        same_bytes_site = self.root / "site-pre-replace-same-bytes"
        s_ref = publish_packets(self.output, self.root / "site-ref-bytes", as_of_utc=FROZEN_AS_OF, require_audit=True)
        ref_file = Path(s_ref["articles"][0]["html_path"])
        (same_bytes_site / "articles").mkdir(parents=True)
        op_identical = same_bytes_site / "articles" / ref_file.name
        op_identical.write_bytes(ref_file.read_bytes())

        real_replace = os.replace
        real_write_manifest = publish_packets.__globals__["_write_published_manifest"]
        rollback_block = {"fail_manifest": False}

        def fail_article_replace(src, dst, *args, **kwargs):
            if str(dst) == ref_file.name:
                rollback_block["fail_manifest"] = True
                raise OSError("simulated pre-replace failure")
            return real_replace(src, dst, *args, **kwargs)

        def fail_rollback_manifest(sr, entries):
            if rollback_block["fail_manifest"]:
                rollback_block["fail_manifest"] = False
                raise OSError("simulated manifest rollback failure")
            return real_write_manifest(sr, entries)

        with patch("frontier.publish.os.replace", side_effect=fail_article_replace), \
                patch("frontier.publish._write_published_manifest", side_effect=fail_rollback_manifest):
            publish_packets(self.output, same_bytes_site, as_of_utc=FROZEN_AS_OF, require_audit=True)
        publish_packets(empty_out, same_bytes_site, as_of_utc=FROZEN_AS_OF, require_audit=True)
        self.assertTrue(op_identical.is_file())

        # Failed republish over an ALREADY-owned page (both os.replace and rollback fail) must NOT orphan it.
        repub_site = self.root / "site-failed-repub-owned"
        s_repub = publish_packets(self.output, repub_site, as_of_utc=FROZEN_AS_OF, require_audit=True)
        owned_page = Path(s_repub["articles"][0]["html_path"])
        rollback_block["fail_manifest"] = False

        def fail_owned_replace(src, dst, *args, **kwargs):
            if str(dst) == owned_page.name:
                rollback_block["fail_manifest"] = True
                raise OSError("simulated republish replace failure")
            return real_replace(src, dst, *args, **kwargs)

        with patch("frontier.publish.os.replace", side_effect=fail_owned_replace), \
                patch("frontier.publish._write_published_manifest", side_effect=fail_rollback_manifest):
            publish_packets(self.output, repub_site, as_of_utc=FROZEN_AS_OF, require_audit=True)
        # Because the prior live inode remained in the manifest alongside the failed temp inode, the retry
        # iteration immediately withdrew the un-republishable prior page instead of leaving it orphaned.
        self.assertFalse(owned_page.exists())

        # Symlink & directory race during staged withdrawal restore must preserve symlinks and newer empty dirs.
        from frontier.publish import _restore_staged, directory_fd

        race_dir = self.root / "site-restore-race"
        race_dir.mkdir()
        target_file = race_dir / "operator.txt"
        target_file.write_text("operator data", encoding="utf-8")
        staged_sym = race_dir / ".frontier-rm-sym.tmp"
        staged_sym.symlink_to(target_file.name)
        with directory_fd(race_dir) as pfd:
            _restore_staged(pfd, staged_sym.name, "01-sym.html")
        restored_sym = race_dir / "01-sym.html"
        self.assertTrue(restored_sym.is_symlink())
        self.assertEqual(os.readlink(restored_sym), target_file.name)

        staged_dir = race_dir / ".frontier-rm-dir.tmp"
        staged_dir.mkdir()
        newer_empty = race_dir / "02-newer-dir.html"
        newer_empty.mkdir()
        newer_ino = newer_empty.stat().st_ino
        with directory_fd(race_dir) as pfd:
            _restore_staged(pfd, staged_dir.name, newer_empty.name)
        self.assertEqual(newer_empty.stat().st_ino, newer_ino)

        # Round 27: mode-000 unreadable article restores file, reports failed_withdrawals, retains ownership for retry.
        unreadable_site = self.root / "site-mode000"
        s_unr = publish_packets(self.output, unreadable_site, as_of_utc=FROZEN_AS_OF, require_audit=True)
        unr_first = Path(s_unr["articles"][0]["html_path"])
        os.chmod(unr_first, 0o000)
        try:
            r_unr = publish_packets(empty_out, unreadable_site, as_of_utc=FROZEN_AS_OF, require_audit=True)
            self.assertIn(unr_first.name, {item["file"] for item in r_unr["failed_withdrawals"]})
            self.assertTrue(unr_first.exists())
            self.assertEqual(list((unreadable_site / "articles").glob(".frontier-rm-*")), [])
        finally:
            os.chmod(unr_first, 0o644)
        r_unr_retry = publish_packets(empty_out, unreadable_site, as_of_utc=FROZEN_AS_OF, require_audit=True)
        self.assertEqual(r_unr_retry["failed_withdrawals"], [])
        self.assertFalse(unr_first.exists())

        # Round 27/28/29: RECURRING post-stage os.stat error must restore staged file on BOTH native renameat2
        # AND ENOSYS POSIX fallback (zero .frontier-rm-* stranded), report failure, retain ownership, and retry cleanly.
        import errno as _errno

        real_stat = os.stat

        def fail_all_staged_stat(path, *args, **kwargs):
            if isinstance(path, str) and path.startswith(".frontier-rm-"):
                raise OSError("simulated recurring post-stage stat error")
            return real_stat(path, *args, **kwargs)

        for label, use_enosys in (("native_renameat2", False), ("posix_enosys_fallback", True)):
            with self.subTest(staged_stat_recovery=label):
                stat_site = self.root / f"site-post-stage-stat-{label}"
                s_st = publish_packets(self.output, stat_site, as_of_utc=FROZEN_AS_OF, require_audit=True)
                st_first = Path(s_st["articles"][0]["html_path"])
                stack = contextlib.ExitStack()
                with stack:
                    stack.enter_context(patch("frontier.publish.os.stat", side_effect=fail_all_staged_stat))
                    if use_enosys:
                        stack.enter_context(
                            patch("frontier.publish._renameat2_noreplace", return_value=(False, _errno.ENOSYS))
                        )
                    r_st = publish_packets(empty_out, stat_site, as_of_utc=FROZEN_AS_OF, require_audit=True)
                self.assertTrue(r_st["failed_withdrawals"])
                self.assertTrue(st_first.is_file())
                self.assertEqual(list((stat_site / "articles").glob(".frontier-rm-*")), [])
                r_st_retry = publish_packets(empty_out, stat_site, as_of_utc=FROZEN_AS_OF, require_audit=True)
                self.assertEqual(r_st_retry["failed_withdrawals"], [])
                self.assertEqual(list((stat_site / "articles").glob("*.html")), [])

        # Round 28: archive parent-dir fsync failure on retry MUST still block until parent fsync succeeds.
        pf_site = self.root / "site-parent-fsync-fail"
        s_pf = publish_packets(self.output, pf_site, as_of_utc=FROZEN_AS_OF, require_audit=True)
        pf_first = Path(s_pf["articles"][0]["html_path"])
        pf_parent_ino = pf_site.parent.stat().st_ino
        real_fsync = os.fsync

        def fail_parent_fsync(fd):
            if os.fstat(fd).st_ino == pf_parent_ino:
                raise OSError("simulated parent fsync failure")
            return real_fsync(fd)

        with patch("frontier.publish.os.fsync", side_effect=fail_parent_fsync):
            r_pf1 = publish_packets(empty_out, pf_site, as_of_utc=FROZEN_AS_OF, require_audit=True)
            # Even on a second attempt when .site.withdrawn already exists, parent fsync must still be enforced!
            r_pf2 = publish_packets(empty_out, pf_site, as_of_utc=FROZEN_AS_OF, require_audit=True)
        self.assertTrue(r_pf1["failed_withdrawals"])
        self.assertTrue(r_pf2["failed_withdrawals"])
        self.assertTrue(pf_first.is_file())
        self.assertIn(pf_first.name, _load_published_manifest(pf_site))
        r_pf_ok = publish_packets(empty_out, pf_site, as_of_utc=FROZEN_AS_OF, require_audit=True)
        self.assertEqual(r_pf_ok["failed_withdrawals"], [])
        self.assertEqual(list((pf_site / "articles").glob("*.html")), [])

        # Round 27: archive-dir fsync failure must restore page, keep manifest ownership, report failure, retry cleanly.
        af_site = self.root / "site-arch-fsync-fail"
        s_af = publish_packets(self.output, af_site, as_of_utc=FROZEN_AS_OF, require_audit=True)
        af_first = Path(s_af["articles"][0]["html_path"])
        (af_site.parent / f".{af_site.name}.withdrawn").mkdir(mode=0o700)
        af_arch_inode = (af_site.parent / f".{af_site.name}.withdrawn").stat().st_ino

        def fail_arch_fsync(fd):
            if os.fstat(fd).st_ino == af_arch_inode:
                raise OSError("simulated archive fsync failure")
            return real_fsync(fd)

        with patch("frontier.publish.os.fsync", side_effect=fail_arch_fsync):
            r_af = publish_packets(empty_out, af_site, as_of_utc=FROZEN_AS_OF, require_audit=True)
        self.assertTrue(r_af["failed_withdrawals"])
        self.assertTrue(af_first.is_file())
        r_af_retry = publish_packets(empty_out, af_site, as_of_utc=FROZEN_AS_OF, require_audit=True)
        self.assertEqual(r_af_retry["failed_withdrawals"], [])
        self.assertEqual(list((af_site / "articles").glob("*.html")), [])

        # Round 27: ENOSYS portability fallback in _archive_staged uses os.link+unlink (no-overwrite guarantee).
        import errno as _errno
        from frontier.publish import _archive_staged

        fb_src = self.root / "fb-src"
        fb_dst = self.root / "fb-dst"
        fb_src.mkdir()
        fb_dst.mkdir(mode=0o700)
        (fb_src / ".frontier-rm-test.tmp").write_text("payload", encoding="utf-8")
        fixed_uuid = type("_U", (), {"hex": "deadbeefcafe0000"})()
        (fb_dst / "01-x.html.deadbeefcafe.withdrawn").write_text("existing archive", encoding="utf-8")
        with patch("frontier.publish._renameat2_noreplace", return_value=(False, _errno.ENOSYS)), \
                patch("frontier.publish.uuid4", return_value=fixed_uuid), \
                directory_fd(fb_src) as sfd, directory_fd(fb_dst) as dfd:
            with self.assertRaises(FileExistsError):
                _archive_staged(sfd, ".frontier-rm-test.tmp", "01-x.html", dfd)
        self.assertEqual((fb_dst / "01-x.html.deadbeefcafe.withdrawn").read_text(encoding="utf-8"), "existing archive")
        self.assertTrue((fb_src / ".frontier-rm-test.tmp").is_file())

        # Round 28/29: inject fsync failure ONLY on articles/ dir fd (manifest fsync stays enabled!) so any
        # premature manifest cleanup WOULD hit disk; assert ownership stays in manifest & operator replacement is safe.
        wdf_site = self.root / "site-wd-fsync-fail"
        s_wdf = publish_packets(self.output, wdf_site, as_of_utc=FROZEN_AS_OF, require_audit=True)
        wdf_first = Path(s_wdf["articles"][0]["html_path"])
        wdf_articles_ino = (wdf_site / "articles").stat().st_ino

        def fail_only_articles_dir_fsync(fd):
            if os.fstat(fd).st_ino == wdf_articles_ino:
                raise OSError("articles dir fsync failed")
            return real_fsync(fd)

        with patch("os.fsync", side_effect=fail_only_articles_dir_fsync):
            with self.assertRaises(OSError):
                publish_packets(empty_out, wdf_site, as_of_utc=FROZEN_AS_OF, require_audit=True)
        self.assertFalse(wdf_first.exists())
        # Ownership stays in manifest until articles-dir fsync succeeds (even though manifest fsync itself works!).
        self.assertIn(wdf_first.name, _load_published_manifest(wdf_site))
        wdf_first.write_text("<h1>Operator Post-Fsync Replacement</h1>", encoding="utf-8")
        publish_packets(empty_out, wdf_site, as_of_utc=FROZEN_AS_OF, require_audit=True)
        self.assertTrue(wdf_first.is_file())

        # Round 30: interrupted withdrawal leaving `.frontier-rm-*.tmp` in articles/ must be reconciled on retry
        # (and if archive fails on retry, must NOT clear manifest ownership!), PLUS ENOSYS unlink failure recovery.
        crash_site = self.root / "site-crash-staged"
        s_cr = publish_packets(self.output, crash_site, as_of_utc=FROZEN_AS_OF, require_audit=True)
        cr_first = Path(s_cr["articles"][0]["html_path"])
        cr_bytes = cr_first.read_bytes()
        stranded = cr_first.parent / ".frontier-rm-deadbeef0001.tmp"
        os.rename(cr_first, stranded)
        # If archive fails while reconciling stranded file, manifest ownership must stay intact.
        os.chmod(cr_first.parent, 0o555)
        try:
            r_cr_ro = publish_packets(empty_out, crash_site, as_of_utc=FROZEN_AS_OF, require_audit=True)
            self.assertIn(cr_first.name, {item["file"] for item in r_cr_ro["failed_withdrawals"]})
            self.assertIn(cr_first.name, _load_published_manifest(crash_site))
            self.assertTrue(stranded.is_file())
        finally:
            os.chmod(cr_first.parent, 0o755)
        # Once writable again, retry archives the stranded `.frontier-rm-*` file cleanly out of articles/.
        r_cr_ok = publish_packets(empty_out, crash_site, as_of_utc=FROZEN_AS_OF, require_audit=True)
        self.assertEqual(r_cr_ok["failed_withdrawals"], [])
        self.assertEqual(list((crash_site / "articles").glob(".frontier-rm-*")), [])
        self.assertEqual(list((crash_site / "articles").glob("*.html")), [])
        cr_arch = crash_site.parent / f".{crash_site.name}.withdrawn"
        self.assertIn(cr_bytes, [p.read_bytes() for p in cr_arch.glob("*.withdrawn")])

        # Round 30: ENOSYS fallback with failing os.unlink(staged) reports failure, keeps ownership, reconciles on retry.
        unlk_site = self.root / "site-enosys-unlink-fail"
        publish_packets(self.output, unlk_site, as_of_utc=FROZEN_AS_OF, require_audit=True)
        real_unlink = os.unlink

        def fail_rm_unlink(path, *args, **kwargs):
            if isinstance(path, str) and path.startswith(".frontier-rm-"):
                raise PermissionError("simulated ENOSYS unlink failure")
            return real_unlink(path, *args, **kwargs)

        with patch("frontier.publish._renameat2_noreplace", return_value=(False, _errno.ENOSYS)), \
                patch("frontier.publish.os.unlink", side_effect=fail_rm_unlink):
            r_unlk = publish_packets(empty_out, unlk_site, as_of_utc=FROZEN_AS_OF, require_audit=True)
        self.assertTrue(r_unlk["failed_withdrawals"])
        self.assertTrue(_load_published_manifest(unlk_site))
        r_unlk_ok = publish_packets(empty_out, unlk_site, as_of_utc=FROZEN_AS_OF, require_audit=True)
        self.assertEqual(r_unlk_ok["failed_withdrawals"], [])
        self.assertEqual(list((unlk_site / "articles").glob(".frontier-rm-*")), [])
        self.assertEqual(list((unlk_site / "articles").glob("*.html")), [])

        # Round 31: kept-filename republish must preserve staged-inode ownership across listdir/stat/archive-fsync EIO.
        real_listdir = os.listdir
        for fault_mode in ("listdir_eio", "staged_stat_eio", "archive_fsync_eio"):
            with self.subTest(kept_republish_fault=fault_mode):
                kp_site = self.root / f"site-kept-{fault_mode}"
                s_kp = publish_packets(self.output, kp_site, as_of_utc=FROZEN_AS_OF, require_audit=True)
                kp_first = Path(s_kp["articles"][0]["html_path"])
                kp_bytes = kp_first.read_bytes()
                kp_ino = kp_first.stat().st_ino
                kp_stranded = kp_first.parent / f".frontier-rm-kept-{fault_mode}.tmp"
                os.rename(kp_first, kp_stranded)
                kp_arch_dir = kp_site.parent / f".{kp_site.name}.withdrawn"

                if fault_mode == "listdir_eio":
                    kp_art_ino = kp_first.parent.stat().st_ino

                    def fail_kp_listdir(path=".", _art_ino=kp_art_ino):
                        if isinstance(path, int) and os.fstat(path).st_ino == _art_ino:
                            raise OSError(_errno.EIO, "simulated articles listdir EIO")
                        return real_listdir(path)

                    ctx = patch("frontier.publish.os.listdir", side_effect=fail_kp_listdir)
                elif fault_mode == "staged_stat_eio":
                    def fail_kp_stat(path, *args, **kwargs):
                        if isinstance(path, str) and path.startswith(".frontier-rm-"):
                            raise OSError(_errno.EIO, "simulated staged stat EIO")
                        return real_stat(path, *args, **kwargs)

                    ctx = patch("frontier.publish.os.stat", side_effect=fail_kp_stat)
                else:
                    def fail_kp_arch_fsync(fd, _arch=kp_arch_dir):
                        if _arch.exists() and os.fstat(fd).st_ino == _arch.stat().st_ino:
                            raise OSError(_errno.EIO, "simulated archive fsync EIO")
                        return real_fsync(fd)

                    ctx = patch("os.fsync", side_effect=fail_kp_arch_fsync)

                with ctx:
                    r_kp_fail = publish_packets(self.output, kp_site, as_of_utc=FROZEN_AS_OF, require_audit=True)
                self.assertIn(kp_first.name, {item["file"] for item in r_kp_fail["failed_withdrawals"]})
                self.assertTrue(kp_stranded.is_file())
                self.assertEqual(kp_stranded.stat().st_ino, kp_ino)
                manifest_inos = {e["ino"] for e in _load_published_manifest(kp_site).get(kp_first.name, [])}
                self.assertIn(kp_ino, manifest_inos)

                r_kp_retry = publish_packets(self.output, kp_site, as_of_utc=FROZEN_AS_OF, require_audit=True)
                self.assertEqual(r_kp_retry["failed_withdrawals"], [])
                self.assertEqual(list((kp_site / "articles").glob(".frontier-rm-*")), [])
                self.assertTrue(kp_first.is_file())
                self.assertIn(kp_bytes, [p.read_bytes() for p in kp_arch_dir.glob("*.withdrawn")])

        # Round 32: EIO or corruption reading `.published_articles.json` must fail closed (never drop staged ownership).
        from frontier.publish import _read_confined_file_bytes as _real_confined_read

        mf_site = self.root / "site-manifest-read-eio"
        s_mf = publish_packets(self.output, mf_site, as_of_utc=FROZEN_AS_OF, require_audit=True)
        mf_first = Path(s_mf["articles"][0]["html_path"])
        mf_bytes = mf_first.read_bytes()
        mf_stranded = mf_first.parent / ".frontier-rm-manifest-eio.tmp"
        os.rename(mf_first, mf_stranded)
        mf_before = (mf_site / ".published_articles.json").read_bytes()
        read_calls = {"n": 0}

        def fail_once_manifest_read(root_dir, rel_path, **kwargs):
            if Path(rel_path).name == ".published_articles.json":
                read_calls["n"] += 1
                if read_calls["n"] == 1:
                    raise OSError(_errno.EIO, "simulated manifest read EIO")
            return _real_confined_read(root_dir, rel_path, **kwargs)

        with patch("frontier.publish._read_confined_file_bytes", side_effect=fail_once_manifest_read):
            with self.assertRaises(OSError):
                publish_packets(self.output, mf_site, as_of_utc=FROZEN_AS_OF, require_audit=True)
        self.assertEqual((mf_site / ".published_articles.json").read_bytes(), mf_before)
        self.assertTrue(mf_stranded.is_file())
        r_mf_retry = publish_packets(self.output, mf_site, as_of_utc=FROZEN_AS_OF, require_audit=True)
        self.assertEqual(r_mf_retry["failed_withdrawals"], [])
        self.assertEqual(list((mf_site / "articles").glob(".frontier-rm-*")), [])
        mf_arch = mf_site.parent / f".{mf_site.name}.withdrawn"
        self.assertIn(mf_bytes, [p.read_bytes() for p in mf_arch.glob("*.withdrawn")])

        # Corrupt JSON in `.published_articles.json` must also fail closed without overwriting the manifest.
        bad_mf_site = self.root / "site-manifest-corrupt"
        publish_packets(self.output, bad_mf_site, as_of_utc=FROZEN_AS_OF, require_audit=True)
        (bad_mf_site / ".published_articles.json").write_text("{truncated", encoding="utf-8")
        with self.assertRaises(ValueError):
            publish_packets(self.output, bad_mf_site, as_of_utc=FROZEN_AS_OF, require_audit=True)
        self.assertEqual((bad_mf_site / ".published_articles.json").read_text(encoding="utf-8"), "{truncated")

        # Round 33: schema corruption inside ownership records (e.g. string `ino`) must fail closed
        # without rewriting `.published_articles.json`, and clean retry after restoring valid data must archive.
        sch_site = self.root / "site-manifest-schema-corrupt"
        s_sch = publish_packets(self.output, sch_site, as_of_utc=FROZEN_AS_OF, require_audit=True)
        sch_first = Path(s_sch["articles"][0]["html_path"])
        sch_bytes = sch_first.read_bytes()
        sch_stranded = sch_first.parent / ".frontier-rm-schema-corrupt.tmp"
        os.rename(sch_first, sch_stranded)
        sch_valid_bytes = (sch_site / ".published_articles.json").read_bytes()
        sch_doc = json.loads(sch_valid_bytes)
        sch_doc["articles"][sch_first.name][0]["ino"] = str(sch_doc["articles"][sch_first.name][0]["ino"])
        sch_bad_bytes = json.dumps(sch_doc).encode("utf-8")
        (sch_site / ".published_articles.json").write_bytes(sch_bad_bytes)
        sch_index_before = (sch_site / "index.html").read_bytes()
        with self.assertRaises(ValueError):
            publish_packets(empty_out, sch_site, as_of_utc=FROZEN_AS_OF, require_audit=True)
        self.assertEqual((sch_site / ".published_articles.json").read_bytes(), sch_bad_bytes)
        self.assertTrue(sch_stranded.is_file())
        # Round 34: missing output_dir must also fail closed on corrupt manifest without rewriting index.html.
        missing_out = self.root / "nonexistent-output-dir"
        with self.assertRaises(ValueError):
            publish_packets(missing_out, sch_site, as_of_utc=FROZEN_AS_OF, require_audit=True)
        self.assertEqual((sch_site / ".published_articles.json").read_bytes(), sch_bad_bytes)
        self.assertEqual((sch_site / "index.html").read_bytes(), sch_index_before)
        # Restore valid manifest and confirm retry archives the staged file with zero `.frontier-rm-*` left.
        (sch_site / ".published_articles.json").write_bytes(sch_valid_bytes)
        r_sch_ok = publish_packets(empty_out, sch_site, as_of_utc=FROZEN_AS_OF, require_audit=True)
        self.assertEqual(r_sch_ok["failed_withdrawals"], [])
        self.assertEqual(list((sch_site / "articles").glob(".frontier-rm-*")), [])
        self.assertEqual(list((sch_site / "articles").glob("*.html")), [])
        sch_arch = sch_site.parent / f".{sch_site.name}.withdrawn"
        self.assertIn(sch_bytes, [p.read_bytes() for p in sch_arch.glob("*.withdrawn")])

    def test_require_audit_rejects_receipt_metadata_that_disagrees_with_the_seal(self):
        pristine = (self.v1 / "receipt.json").read_bytes()
        score = json.loads(pristine)["voice_score"]
        for label, changes in (
            ("voice_score", {"voice_score": (score + 1) % 51}),
            ("as_of_utc", {"as_of_utc": "2099-01-01T00:00:00Z"}),
            ("backend", {"backend": "forged-backend"}),
            ("model", {"model": "forged-model"}),
        ):
            with self.subTest(label=label):
                (self.v1 / "receipt.json").write_bytes(pristine)
                self._edit_receipt(self.v1, **changes)
                verify_packet(self.v1)  # artifact files and .head are intact
                summary, pages, _index = self._publish(f"site-{label}", require_audit=True)
                self.assertEqual([s["run_id"] for s in summary["skipped_unverified"]], ["m17-edition-v1"])
                self.assertIn(label, summary["skipped_unverified"][0]["reason"])
                self.assertEqual(sorted(pages), ["m17-edition-v2"])
        (self.v1 / "receipt.json").write_bytes(pristine)

        # Edited lineage.reason on v2 must also be rejected when it disagrees with the audit event.
        pristine_v2 = (self.v2 / "receipt.json").read_bytes()
        v2_rec = json.loads(pristine_v2)
        v2_rec["lineage"] = {**v2_rec["lineage"], "reason": "forged supersession reason"}
        (self.v2 / "receipt.json").write_text(json.dumps(v2_rec), encoding="utf-8")
        verify_packet(self.v2)
        summary, pages, _index = self._publish("site-lineage-reason", require_audit=True)
        self.assertEqual([s["run_id"] for s in summary["skipped_unverified"]], ["m17-edition-v2"])
        self.assertEqual(sorted(pages), ["m17-edition-v1"])
        (self.v2 / "receipt.json").write_bytes(pristine_v2)

    def test_require_audit_ignores_receipt_fields_with_no_sealed_counterpart(self):
        self._edit_receipt(self.v1, urgent=True, cost_usd=987.0)
        summary, pages, index = self._publish(require_audit=True)
        self.assertEqual(summary["skipped_unverified"], [])
        self.assertNotIn(">URGENT</span>", index)
        self.assertNotIn("987.0000", pages["m17-edition-v1"] + index)

    def test_malformed_basis_quote_ids_skips_only_its_own_packet(self):
        ev_path = self.v1 / "evidence_packet.json"
        ev = json.loads(ev_path.read_text(encoding="utf-8"))
        ev["prior_position_review"] = [
            {"prior_run_id": "prior-1", "verdict": "REVISED", "basis_quote_ids": 12345}
        ]
        raw = json.dumps(ev).encode("utf-8")
        ev_path.write_bytes(raw)
        receipt = json.loads((self.v1 / "receipt.json").read_text(encoding="utf-8"))
        hashes = {**receipt["artifact_hashes"], "evidence_packet.json": hashlib.sha256(raw).hexdigest()}
        self._edit_receipt(self.v1, artifact_hashes=hashes)
        summary, pages, _index = self._publish("site-malformed-render")
        self.assertEqual([s["run_id"] for s in summary["skipped_unverified"]], ["m17-edition-v1"])
        self.assertEqual(sorted(pages), ["m17-edition-v2"])

    def test_require_audit_keeps_supersession_when_receipt_drops_its_lineage(self):
        path = self.v2 / "receipt.json"
        receipt = json.loads(path.read_text(encoding="utf-8"))
        del receipt["lineage"]
        path.write_text(json.dumps(receipt), encoding="utf-8")
        _summary, pages, _index = self._publish(require_audit=True)
        self.assertIn("SUPERSEDED by m17-edition-v2", pages["m17-edition-v1"])

    def test_missing_draft_is_reported_and_the_sibling_still_publishes(self):
        (self.v1 / "draft.md").unlink()
        summary, pages, _index = self._publish(require_audit=True)
        self.assertEqual([s["run_id"] for s in summary["skipped_unverified"]], ["m17-edition-v1"])
        self.assertEqual(sorted(pages), ["m17-edition-v2"])

    def test_undecodable_artifact_skips_only_its_own_packet(self):
        broken = b"\xff\xfe not json"
        (self.v1 / "evidence_packet.json").write_bytes(broken)
        receipt = json.loads((self.v1 / "receipt.json").read_text(encoding="utf-8"))
        hashes = {**receipt["artifact_hashes"], "evidence_packet.json": hashlib.sha256(broken).hexdigest()}
        self._edit_receipt(self.v1, artifact_hashes=hashes)
        summary, pages, _index = self._publish()
        self.assertEqual([s["run_id"] for s in summary["skipped_unverified"]], ["m17-edition-v1"])
        self.assertEqual(sorted(pages), ["m17-edition-v2"])

    def test_article_csp_blocks_scripts_on_strict_and_feature_pages(self):
        _summary, pages, _index = self._publish("site-strict", require_audit=True)
        for page in pages.values():
            self.assertIn(SCRIPT_CSP, page)
            self.assertIn("img-src data:", page)
        _summary, pages, _index = self._publish("site-default")
        self.assertIn(SCRIPT_CSP, pages["m17-edition-v1"])  # carries a supersession banner
        # A plain default page is left unchanged so the pinned showcase HTML still re-renders byte for byte.
        self.assertNotIn(SCRIPT_CSP, pages["m17-edition-v2"])

    def test_tampered_or_symlinked_claims_lock_is_ignored(self):
        tampered = {**self._lock_for(self.v1), "draft_name": "edited-after-seal.md"}
        (self.v1 / "draft.claims.lock").write_text(json.dumps(tampered), encoding="utf-8")
        calls, _pages = self._publish_spying("site-tampered")
        self.assertIsNone(calls["m17-edition-v1"]["claims_lock"])

        (self.v1 / "draft.claims.lock").unlink()
        outside = self.root / "outside.claims.lock"
        outside.write_text(json.dumps(self._lock_for(self.v1)), encoding="utf-8")
        (self.v1 / "draft.claims.lock").symlink_to(outside)
        calls, _pages = self._publish_spying("site-symlink")
        self.assertIsNone(calls["m17-edition-v1"]["claims_lock"])


class PublishDissentTests(_TempDirCase):
    RUN_ID = "evolve-02-library-erratum"

    def setUp(self) -> None:
        super().setUp()
        showcase = REPO_ROOT / "examples" / "showcase"
        self.majority = self.root / "output" / self.RUN_ID
        shutil.copytree(showcase / self.RUN_ID, self.majority)
        (self.root / "traces").mkdir()
        for suffix in (".jsonl", ".jsonl.head"):
            shutil.copy2(showcase / f"{self.RUN_ID}{suffix}", self.root / "traces" / f"{self.RUN_ID}{suffix}")
        self.dissent = run_dissent(
            packet_dir=self.majority,
            audit_trace=self.root / "traces" / f"{self.RUN_ID}.jsonl",
            config=_config(self.root),
        )

    def _publish(self, name: str) -> tuple[dict, str]:
        summary = publish_packets(self.root / "output", self.root / name, as_of_utc=FROZEN_AS_OF)
        self.assertEqual(summary["articles_published"], 1)
        return summary, Path(summary["articles"][0]["html_path"]).read_text(encoding="utf-8")

    def test_verified_sibling_and_nested_dissent_render_drawer(self):
        summary, page = self._publish("site-sibling")
        self.assertIn('<details class="dissent-drawer">', page)
        self.assertIn("Majority vs. Dissent", page)
        self.assertEqual(summary["skipped_dissents"], [])

        shutil.move(str(self.dissent.output_dir), str(self.majority / "dissent"))
        _summary, page = self._publish("site-nested")
        self.assertIn('<details class="dissent-drawer">', page)

    def test_tampered_dissent_fails_closed(self):
        with self.dissent.dissent_md_path.open("a", encoding="utf-8") as fh:
            fh.write("\nTampered epilogue.\n")
        summary, page = self._publish("site")
        self.assertNotIn('<details class="dissent-drawer">', page)
        self.assertNotIn("Tampered epilogue", page)
        self.assertEqual(len(summary["skipped_dissents"]), 1)

    def test_dissent_bound_to_another_majority_receipt_is_rejected(self):
        receipt = self.majority / "receipt.json"
        receipt.write_bytes(receipt.read_bytes() + b"\n")
        summary, page = self._publish("site")
        self.assertNotIn('<details class="dissent-drawer">', page)
        self.assertIn("not bound", summary["skipped_dissents"][0]["reason"])


class ConfinedReadTests(_TempDirCase):
    def test_regular_file_reads_and_unsafe_paths_are_rejected(self):
        base = self.root / "base"
        (base / "real").mkdir(parents=True)
        (base / "real" / "doc.json").write_bytes(b"{}")
        self.assertEqual(_read_confined_file_bytes(base, Path("real/doc.json")), b"{}")

        outside = self.root / "outside"
        outside.mkdir()
        (outside / "doc.json").write_bytes(b"{}")
        (base / "linked_dir").symlink_to(outside, target_is_directory=True)
        (base / "linked_file.json").symlink_to(outside / "doc.json")
        # The intermediate and leaf links both fail inside os.open, with no separate path check to race.
        for rel in ("linked_dir/doc.json", "linked_file.json"):
            with self.subTest(rel=rel), self.assertRaises(OSError):
                _read_confined_file_bytes(base, Path(rel))
        os.mkfifo(base / "pipe")
        for rel in ("../outside/doc.json", str(outside / "doc.json"), "pipe", "real"):
            with self.subTest(rel=rel), self.assertRaises(ValueError):
                _read_confined_file_bytes(base, Path(rel))
        with self.assertRaisesRegex(ValueError, "maximum allowed size"):
            _read_confined_file_bytes(base, Path("real/doc.json"), max_bytes=1)


class DissentDrawerPrivacyTests(unittest.TestCase):
    SECRET = "The confidential subscriber memo projects a nine percent circulation shortfall next quarter."
    QUOTES = [
        {"quote_id": "Q-PUB", "source_id": "S001", "text": "The board approved the audit schedule.",
         "source_sha256": "a" * 64, "line_start": 3},
        {"quote_id": "Q-PRIV", "source_id": "S009", "text": SECRET, "source_tier": "subscription",
         "private_brief_only": True, "quotable": False, "source_sha256": "f" * 64, "line_start": 4},
        {"quote_id": "Q-MARKED", "source_id": "S008", "text": "A privately marked remark.", "privacy": "private",
         "source_sha256": "e" * 64, "line_start": 5},
    ]

    def _dissent(self, **overrides) -> dict:
        return {
            "majority_voice": "critic", "dissent_voice": "polemicist", "title": "Counterpoint", "deck": "Deck.",
            "dissent_thesis": {"text": "Thesis.", "basis": "inference", "quote_ids": ["Q-PUB"]},
            "contested_bridge": {"why_contested": "Why.", "bridge_kind": "standpoint", "quote_ids": ["Q-PUB"]},
            "shared_quote_ids": ["Q-PUB", "Q-PRIV", "Q-MARKED"], "paragraphs": ["Body."], **overrides,
        }

    def _drawer(self, dissent: dict) -> str:
        return _render_dissent_drawer(dissent, self.QUOTES, _private_leak_needles(self.QUOTES), ())

    def test_shared_ledger_lists_only_public_quotable_quotes(self):
        page = self._drawer(self._dissent())
        self.assertIn("Q-PUB", page)
        self.assertIn("(1 locked quotes)", page)
        for hidden in ("Q-PRIV", "Q-MARKED", "S009", "S008", "f" * 64, "e" * 64):
            self.assertNotIn(hidden, page)

    def test_every_rendered_label_is_screened_for_private_text(self):
        screened = _dissent_free_text(self._dissent())
        for value in ("critic", "polemicist", "inference", "standpoint"):
            self.assertIn(value, screened)
        self.assertEqual(self._drawer(self._dissent(majority_voice=self.SECRET)), "")
        for key, name in (("dissent_thesis", "basis"), ("contested_bridge", "bridge_kind")):
            with self.subTest(name=name):
                dissent = self._dissent()
                dissent[key] = {**dissent[key], name: self.SECRET}
                self.assertIn(self.SECRET, _dissent_free_text(dissent))
                self.assertEqual(self._drawer(dissent), "")
        # Privacy: private quote text copied into dissent_voice or shared quote source_id must never render.
        self.assertEqual(self._drawer(self._dissent(dissent_voice="A privately marked remark.")), "")
        tainted_quotes = [
            {**self.QUOTES[0], "source_id": "A privately marked remark."},
            *self.QUOTES[1:],
        ]
        self.assertEqual(
            _render_dissent_drawer(self._dissent(), tainted_quotes, _private_leak_needles(tainted_quotes), ()),
            "",
        )
        # Single-word & short private identifiers must never appear in majority_thesis regardless of privacy flag.
        for ident in ("CANARY99", "Q7"):
            for flag in ({"privacy": "private"}, {"quotable": False}, {"private_brief_only": True}):
                with self.subTest(ident=ident, flag=flag):
                    id_quotes = [
                        self.QUOTES[0],
                        {"quote_id": "Q-ID", "source_id": "S010", "text": ident, "source_sha256": "c" * 64, **flag},
                    ]
                    drawer = _render_dissent_drawer(
                        self._dissent(majority_thesis=f"Leaked {ident} identifier."),
                        id_quotes,
                        _private_leak_needles(id_quotes),
                        (),
                    )
                    self.assertEqual(drawer, "")

    def test_labels_outside_the_vocabulary_are_refused(self):
        for key, name, bad in (
            ("dissent_thesis", "basis", "proven"), ("contested_bridge", "bridge_kind", "evidence"),
        ):
            with self.subTest(name=name):
                dissent = self._dissent()
                dissent[key] = {**dissent[key], name: bad}
                self.assertEqual(self._drawer(dissent), "")


# --- desk.py ---


class DeskSealedProseTests(_TempDirCase):
    TOPIC = "Do AI agent benchmarks predict enterprise inference cost and reliability?"

    def setUp(self) -> None:
        super().setUp()
        shutil.copytree(CORPUS, self.root / "corpus")
        shutil.copy2(REPO_ROOT / "config" / "profile.example.json", self.root / "profile.json")
        (self.root / "topics.txt").write_text(self.TOPIC + "\n", encoding="utf-8")

    def _run(self, desk_run_id: str, **runner_kwargs):
        return FrontierDeskRunner(_config(self.root), **runner_kwargs).run(
            self.root / "topics.txt", self.root / "profile.json", self.root / "corpus", desk_run_id=desk_run_id,
        )

    def test_brief_is_forwarded_and_published_prose_matches_the_sealed_draft(self):
        briefs: list[str | None] = []

        class _Spy(FrontierPipeline):
            def run(self, corpus_dir, **kwargs):
                briefs.append(kwargs.get("brief"))
                return super().run(corpus_dir, **kwargs)

        with patch("frontier.desk.FrontierPipeline", _Spy):
            outcome = self._run("m17-desk")
        self.assertEqual(briefs, [self.TOPIC])
        self.assertEqual(outcome.published_count, 1)

        packet = self.root / "output" / "m17-desk-t01"
        verify_packet(packet)
        receipt = json.loads((packet / "receipt.json").read_text(encoding="utf-8"))
        self.assertEqual(receipt["artifact_hashes"]["draft.md"], _sha(packet / "draft.md"))

        sealed = (packet / "draft.md").read_text(encoding="utf-8")
        after_title = sealed.split("\n# ", 1)[1].split("\n", 1)[1]
        deck, *paragraphs = [p.strip() for p in re.split(r"\n\s*\n", after_title.strip()) if p.strip()]
        page = (self.root / "site" / "articles" / f"{outcome.topics[0].slug}.html").read_text(encoding="utf-8")
        article = page.split('<article class="prose">', 1)[1].split("</article>", 1)[0]
        self.assertIn(f'<p class="deck">{html.escape(deck)}</p>', article)
        rendered = re.findall(r"<p>(.*?)</p>", article, re.S)
        self.assertEqual(rendered, [html.escape(p) for p in paragraphs])

    def test_draft_and_receipt_swapped_after_verification_are_never_published(self):
        forged = "UNSEALED FORGED PARAGRAPH"

        def verify_then_swap(run_dir, **kwargs):
            verify_packet(run_dir, **kwargs)
            draft = Path(run_dir) / "draft.md"
            draft.write_text(draft.read_text(encoding="utf-8").replace("\n## Sources", f"\n{forged}\n\n## Sources"),
                             encoding="utf-8")
            receipt_path = Path(run_dir) / "receipt.json"
            receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
            receipt["artifact_hashes"]["draft.md"] = _sha(draft)
            receipt_path.write_text(json.dumps(receipt), encoding="utf-8")

        with patch("frontier.desk.verify_packet", verify_then_swap), \
                self.assertRaisesRegex(ValueError, "changed after packet verification"):
            self._run("m17-desk-swap")
        self.assertIn(forged, (self.root / "output" / "m17-desk-swap-t01" / "draft.md").read_text(encoding="utf-8"))
        self.assertEqual(list((self.root / "site").rglob("*.html")), [])

    def test_low_intent_score_kills_without_rewriting(self):
        calls: list[int] = []

        def scorer(**kwargs):
            calls.append(kwargs["revision_count"])
            return 1, "off target"

        outcome = self._run("m17-desk-kill", intent_after_scorer=scorer)
        self.assertEqual((outcome.published_count, outcome.killed_count), (0, 1))
        self.assertEqual(calls, [0])
        trace = outcome.trace_path.read_text(encoding="utf-8")
        self.assertIn("intent_after_killed", trace)
        self.assertNotIn("intent_after_revised", trace)


# --- claim_diff.py and examples/sla_walkback ---


class SlaWalkbackTests(unittest.TestCase):
    def test_four_silent_walkbacks_and_one_disclosed_update(self):
        report = run_claim_diff(SLA_DIR / "v1_sla.md", SLA_DIR / "v2_sla.md", strict=True)
        self.assertFalse(report["ok"])
        self.assertEqual(report["silent_issue_count"], 4)
        self.assertEqual(
            report["category_counts"],
            {"SILENT_WALKBACK": 2, "MAGNITUDE_SHIFT": 2, "DISCLOSED_CORRECTION": 1},
        )
        summaries = "\n".join(change["summary"] for change in report["changes"])
        for fragment in (
            "'shall' -> 'may'", "24 hours -> 30 days", "'never' -> 'with partners'",
            "99.99% -> 99.5%", "2 days -> 5 days",
        ):
            self.assertIn(fragment, summaries)


@unittest.skipUnless(shutil.which("git"), "git is not installed")
class GitClaimDiffTests(_TempDirCase):
    def setUp(self) -> None:
        super().setUp()
        self.repo = self.root / "repo"
        self.repo.mkdir()
        self._git("init", "-q")
        for name in ("v1_sla.md", "v2_sla.md"):
            (self.repo / "sla.md").write_bytes((SLA_DIR / name).read_bytes())
            self._git("add", "sla.md")
            self._git("commit", "-q", "-m", name)

    def _git(self, *args: str) -> None:
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        env.update({"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"})
        subprocess.run(
            ["git", "-C", str(self.repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid",
             "-c", "commit.gpgsign=false", *args],
            check=True, capture_output=True, env=env, timeout=30,
        )

    def test_git_range_diff_records_lessons(self):
        lessons = self.root / "lessons.jsonl"
        report = run_git_claim_diff(
            self.repo, "HEAD~1..HEAD", "sla.md", strict_walkbacks=True,
            lessons_path=lessons, record_lessons=True,
        )
        self.assertEqual(report["silent_issue_count"], 4)
        self.assertEqual((report["before_rev"], report["after_rev"], report["rel_file"]), ("HEAD~1", "HEAD", "sla.md"))
        self.assertTrue(report["recorded_lessons"])
        ok, errors, entries = verify_lessons_chain(lessons)
        self.assertTrue(ok, errors)
        self.assertTrue(entries)

    def test_option_injection_and_path_traversal_are_rejected(self):
        marker = self.root / "pwned"
        for git_range in (f"--output={marker}..HEAD", "HEAD..-p", "HEAD...HEAD", "HEAD", "HEAD ..HEAD"):
            with self.subTest(git_range=git_range), self.assertRaises(ValueError):
                run_git_claim_diff(self.repo, git_range, "sla.md")
        for rel in ("--help", "../sla.md", "/etc/hostname", "a/../sla.md", "sla.md\x00"):
            with self.subTest(rel=rel), self.assertRaises(ValueError):
                run_git_claim_diff(self.repo, "HEAD~1..HEAD", rel)
        self.assertFalse(marker.exists())

    def test_crlf_blob_sha256_preserved_and_repo_writes_refused(self):
        v1_bytes = b"The service shall notify customers within 24 hours.\r\n"
        v2_bytes = b"The service may notify customers within 30 days.\r\n"
        target = self.repo / "crlf.md"
        target.write_bytes(v1_bytes)
        self._git("add", "crlf.md")
        self._git("commit", "-q", "-m", "crlf v1")
        target.write_bytes(v2_bytes)
        self._git("add", "crlf.md")
        self._git("commit", "-q", "-m", "crlf v2")

        report = run_git_claim_diff(self.repo, "HEAD~1..HEAD", "crlf.md", strict_walkbacks=True)
        self.assertEqual(report["before_sha256"], hashlib.sha256(v1_bytes).hexdigest())
        self.assertEqual(report["after_sha256"], hashlib.sha256(v2_bytes).hexdigest())

        in_repo_lessons = self.repo / "lessons.jsonl"
        for record_flag in (True, False):
            with self.subTest(record_lessons=record_flag), self.assertRaises(ValueError):
                run_git_claim_diff(
                    self.repo, "HEAD~1..HEAD", "crlf.md",
                    lessons_path=in_repo_lessons, record_lessons=record_flag,
                )
        self.assertFalse(in_repo_lessons.exists())
        self.assertFalse((self.repo / "lessons.jsonl.lock").exists())

        # Completely zero-repo-write even with external lessons ledger + cold tempfile cache + TMPDIR/cwd in repo.
        import tempfile as _tempfile

        ext_lessons = self.root / "ext_lessons.jsonl"
        in_repo_tmp = self.repo / "tmp_inside_repo"
        in_repo_tmp.mkdir()
        before_entries = set(in_repo_tmp.iterdir())
        repo_before = set(self.repo.iterdir())
        prev_tempdir = _tempfile.tempdir
        try:
            _tempfile.tempdir = None
            with contextlib.chdir(self.repo), patch.dict(
                os.environ, {"TMPDIR": str(in_repo_tmp), "TEMP": str(in_repo_tmp), "TMP": str(in_repo_tmp)}
            ):
                rep2 = run_git_claim_diff(
                    self.repo, "HEAD~1..HEAD", "crlf.md",
                    lessons_path=ext_lessons, record_lessons=False,
                )
        finally:
            _tempfile.tempdir = prev_tempdir
        self.assertEqual(rep2["before_sha256"], hashlib.sha256(v1_bytes).hexdigest())
        self.assertEqual(rep2["after_sha256"], hashlib.sha256(v2_bytes).hexdigest())
        self.assertEqual(set(in_repo_tmp.iterdir()), before_entries)
        self.assertEqual(set(self.repo.iterdir()), repo_before)

        # Bytes-valued tempfile.tempdir must also work without TypeError.
        try:
            _tempfile.tempdir = os.fsencode(str(self.root))
            rep3 = run_git_claim_diff(
                self.repo, "HEAD~1..HEAD", "crlf.md",
                lessons_path=ext_lessons, record_lessons=False,
            )
        finally:
            _tempfile.tempdir = prev_tempdir
        self.assertEqual(rep3["after_sha256"], hashlib.sha256(v2_bytes).hexdigest())


class ClaimDiffHtmlTests(unittest.TestCase):
    def test_broadsheet_style_csp_and_escaping(self):
        payload = "<script>alert('x')</script>"
        page = render_claim_diff_html({
            "before_name": payload, "after_name": "v2.md", "category_counts": {payload: 1},
            "git_range": payload, "rel_file": payload,
            "changes": [{
                "category": "SILENT_WALKBACK", "severity": "high", "v1_line": 1, "v2_line": 1,
                "v1_clause": payload, "v2_clause": payload, "summary": payload,
                "details": {"numeric_shifts": [{"before_raw": payload, "after_raw": payload}]},
            }],
        })
        self.assertIn("#FAF8F3", page)
        self.assertIn("#8B1E1E", page)
        self.assertIn("script-src 'none'", page)
        self.assertNotIn("<script", page)
        self.assertIn("&lt;script&gt;", page)


# --- socratic.py ---


class _NoReadStream(io.StringIO):
    def readline(self, *_args):
        raise AssertionError("stdin must not be read in non-interactive mode")


class SocraticModeTests(_TempDirCase):
    def setUp(self) -> None:
        super().setUp()
        outcome = FrontierPipeline(_config(self.root)).run(CORPUS, run_id="m17-soc", as_of_utc=FROZEN_AS_OF)
        self.packet = outcome.output_dir

    def _seminar(self, **kwargs) -> dict:
        return run_socratic_seminar(self.packet, state_dir=self.root / "state", **kwargs)

    def test_list_challenges_prints_four_without_reading_stdin(self):
        out = io.StringIO()
        session = self._seminar(list_challenges=True, stdin_stream=_NoReadStream(), stdout_stream=out)
        self.assertEqual(len(session["challenges"]), 4)
        self.assertEqual(session["turns"], [])
        self.assertEqual(len(re.findall(r"(?m)^Challenge \d \[", out.getvalue())), 4)
        self.assertNotIn("socratic> ", out.getvalue())

    def test_single_question_answers_once_without_reading_stdin(self):
        out = io.StringIO()
        session = self._seminar(question="What is the crux?", stdin_stream=_NoReadStream(), stdout_stream=out)
        self.assertEqual([t["question"] for t in session["turns"]], ["What is the crux?"])
        self.assertTrue(session["turns"][0]["cited_quote_ids"])
        self.assertEqual(out.getvalue(), "")
        with self.assertRaises(ValueError):
            self._seminar(question="   ")
        with self.assertRaises(ValueError):
            self._seminar(question="x", list_challenges=True)

    def test_interactive_prints_challenges_before_the_first_prompt(self):
        out = io.StringIO()
        seen: list[str] = []

        class _Observer(io.StringIO):
            def readline(self, *args):
                seen.append(out.getvalue())
                return super().readline(*args)

        self._seminar(stdin_stream=_Observer("quit\n"), stdout_stream=out)
        self.assertEqual(len(re.findall(r"(?m)^Challenge \d \[", seen[0])), 4)
        self.assertTrue(seen[0].endswith("socratic> "))

    def test_redirected_session_keeps_default_stdout_clean(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self._seminar(stdin_stream=io.StringIO("quit\n"))
        self.assertEqual(out.getvalue(), "")
        self.assertIn("Challenge 4 [", err.getvalue())
        self.assertIn("socratic> ", err.getvalue())

    def test_tty_json_mode_routes_challenges_and_prompt_to_stderr(self):
        class _TtyStream(io.StringIO):
            def isatty(self) -> bool:
                return True

        out, err = _TtyStream(), _TtyStream()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self._seminar(stdin_stream=_TtyStream("quit\n"), on_turn=None)
        self.assertEqual(out.getvalue(), "")
        self.assertEqual(len(re.findall(r"(?m)^Challenge \d \[", err.getvalue())), 4)
        self.assertIn("socratic> ", err.getvalue())


# --- config.py and doctor.py ---


class DotenvOptInHintTests(_TempDirCase):
    SENTINEL = "not-a-real-key-m17-sentinel"

    def _isolated_env(self) -> dict[str, str]:
        """Point every key lookup at a missing temp file so no operator credential is ever touched."""
        missing = str(self.root / "no-such-key-file")
        remote = "http://backend.invalid"  # non-loopback, so doctor skips the socket probe
        return {
            "GEMINI_API_KEY_FILE": missing, "KEENABLE_API_KEY_FILE": missing, "TAVILY_API_KEY_FILE": missing,
            "OLLAMA_API_BASE": remote, "OPENAI_API_BASE": remote, "SEARXNG_URL": remote,
        }

    @contextlib.contextmanager
    def _forbid_opening_dotenv(self):
        def guard(real):
            def opener(path, *args, **kwargs):
                if str(path).endswith(".env"):
                    raise AssertionError(".env must never be opened without --env-file")
                return real(path, *args, **kwargs)
            return opener

        with patch("os.open", guard(os.open)), patch("io.open", guard(io.open)), \
                patch("builtins.open", guard(builtins.open)):
            yield

    def test_config_error_hints_at_dotenv_without_reading_it(self):
        with patch.dict(os.environ, self._isolated_env(), clear=True), contextlib.chdir(self.root):
            with self.assertRaises(ValueError) as without:
                FrontierConfig.load(workspace_root=self.root, backend="gemini-api")
            self.assertNotIn(ENV_HINT, str(without.exception))
            (self.root / ".env").write_text(f"GEMINI_API_KEY={self.SENTINEL}\n", encoding="utf-8")
            with self._forbid_opening_dotenv(), self.assertRaises(ValueError) as hinted:
                FrontierConfig.load(workspace_root=self.root, backend="gemini-api")
            self.assertIn(ENV_HINT, str(hinted.exception))
            self.assertNotIn(self.SENTINEL, str(hinted.exception))
            (self.root / "other.env").write_text("FRONTIER_REVIEWER_NAME=Desk\n", encoding="utf-8")
            with self.assertRaises(ValueError) as explicit:
                FrontierConfig.load(
                    workspace_root=self.root, backend="gemini-api", env_file=self.root / "other.env",
                )
            self.assertNotIn(ENV_HINT, str(explicit.exception))

    def test_doctor_reports_hint_without_reading_dotenv(self):
        with patch.dict(os.environ, self._isolated_env(), clear=True), contextlib.chdir(self.root):
            self.assertEqual(run_doctor(REPO_ROOT)["hints"], [])
            (self.root / ".env").write_text(f"GEMINI_API_KEY={self.SENTINEL}\n", encoding="utf-8")
            with self._forbid_opening_dotenv():
                report = run_doctor(REPO_ROOT)
        self.assertEqual(report["hints"], [ENV_HINT])
        self.assertFalse(report["credentials"]["gemini_api_key_present"])
        self.assertNotIn(self.SENTINEL, json.dumps(report))


# --- corpus.py ---


class CorpusExtensionTests(_TempDirCase):
    SENTENCE = "The library board approved the audit schedule on Monday."

    def _harness(self):
        switch = KillSwitch(self.root / "state", self.root)
        audit = AuditTrail(self.root / "trace.jsonl", "m17-ingest")
        return ExecutionGuard(100), switch, audit, LiveMonitor(self.root / "state", "m17-ingest", switch)

    def test_new_text_extensions_ingest_and_pdf_gets_a_conversion_hint(self):
        corpus = self.root / "corpus"
        corpus.mkdir()
        files = {
            "a.yaml": f"note: ready\n\n{self.SENTENCE}\n",
            "b.yml": f"note: ready\n\n{self.SENTENCE}\n",
            "c.toml": f'title = "ledger"\n\n{self.SENTENCE}\n',
            "d.log": f"{self.SENTENCE}\n",
            "e.diff": f"--- a/notes\n+++ b/notes\n\n{self.SENTENCE}\n",
            "f.patch": f"--- a/notes\n+++ b/notes\n\n{self.SENTENCE}\n",
            "g.sql": f"SELECT total FROM ledger;\n\n{self.SENTENCE}\n",
        }
        for name, text in files.items():
            (corpus / name).write_text(text, encoding="utf-8")
        (corpus / "report.pdf").write_bytes(b"%PDF-1.7 placeholder")
        report = ingest_corpus(corpus, *self._harness())
        self.assertEqual(sorted(s.rel_path for s in report.sources), sorted(files))
        self.assertEqual(report.quarantined_sources, 0)
        self.assertEqual(report.unsupported_files, ["report.pdf"])
        self.assertEqual(len(report.hints), 1)
        self.assertIn("pdftotext", report.hints[0])
        self.assertIn("report.pdf", report.hints[0])

    def test_single_pdf_file_error_carries_the_hint(self):
        pdf = self.root / "report.pdf"
        pdf.write_bytes(b"%PDF-1.7 placeholder")
        with self.assertRaisesRegex(ValueError, "pdftotext"):
            ingest_corpus_file(pdf, *self._harness())


if __name__ == "__main__":
    unittest.main()
