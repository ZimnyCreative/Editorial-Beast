"""M18.5 Slice B tests: B1-3 Defined-Term Effective-Change Propagation + coverage/B&W HTML banner
and B1-4 UNICODE_NUMERIC_HAZARD guard.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from frontier.claim_diff import render_claim_diff_html, run_claim_diff
from frontier.lint_arithmetic import (
    UNICODE_NUMERIC_HAZARD,
    QuantUnitFinding,
    lint_draft_arithmetic,
    lint_quant_units,
    lint_unicode_numeric_hazards,
)
from frontier.redline import run_redline

REPO_ROOT = Path(__file__).resolve().parents[1]
DPA_DIR = REPO_ROOT / "examples" / "dpa_defined_term_walkback"
SLA_DIR = REPO_ROOT / "examples" / "sla_walkback"


def _write_pair(root: Path, v1: str, v2: str) -> tuple[Path, Path]:
    p1 = root / "v1.md"
    p2 = root / "v2.md"
    p1.write_text(v1, encoding="utf-8")
    p2.write_text(v2, encoding="utf-8")
    return p1, p2


class TestDefinedTermPropagationAndCoverage(unittest.TestCase):
    """B1-3: Defined-term effective-change propagation, DPA fixture, coverage dict, and B&W HTML banner."""

    def test_dpa_fixture_catches_effective_change_on_byte_identical_operative_clauses(self) -> None:
        v1_text = (DPA_DIR / "v1_dpa.md").read_text(encoding="utf-8")
        v2_text = (DPA_DIR / "v2_dpa.md").read_text(encoding="utf-8")
        training_clause = "Provider shall never train foundation or fine-tuned models on Customer Data."
        self.assertIn(training_clause, v1_text)
        self.assertIn(training_clause, v2_text)

        report = run_claim_diff(DPA_DIR / "v1_dpa.md", DPA_DIR / "v2_dpa.md", strict=True)
        self.assertFalse(report["ok"])
        self.assertGreaterEqual(report["silent_issue_count"], 1)
        self.assertEqual(
            report["category_counts"].get("EFFECTIVE_CHANGE_VIA_DEFINITION"),
            3,
        )
        self.assertEqual(report["silent_issue_count"], 3)

        # Unchanged Section 5 ("Security Incident") must NOT be flagged.
        flagged_clauses = [c["v2_clause"] for c in report["changes"]]
        self.assertIn(training_clause, flagged_clauses)
        self.assertFalse(any("Security Incident" in cl for cl in flagged_clauses))

        # Every EFFECTIVE_CHANGE_VIA_DEFINITION finding cites both operative and definition lines.
        training_finding = next(c for c in report["changes"] if c["v2_clause"] == training_clause)
        self.assertEqual(training_finding["category"], "EFFECTIVE_CHANGE_VIA_DEFINITION")
        self.assertEqual(training_finding["severity"], "high")
        self.assertEqual(training_finding["v1_line"], training_finding["v2_line"])
        self.assertEqual(training_finding["details"]["definition_term"], "Customer Data")
        self.assertEqual(training_finding["details"]["definition_v1_line"], 5)
        self.assertEqual(training_finding["details"]["definition_v2_line"], 5)
        self.assertTrue(training_finding["details"]["operative_clause_unchanged"])
        self.assertIn("L5 -> L5", training_finding["summary"])
        self.assertIn(f"L{training_finding['v1_line']} -> L{training_finding['v2_line']}", training_finding["summary"])

        # Additive coverage block matches tracked/changed counts without breaking legacy top-level keys.
        cov = report["coverage"]
        self.assertEqual(cov["v1_clauses"], report["v1_clauses"])
        self.assertEqual(cov["v2_clauses"], report["v2_clauses"])
        self.assertEqual(cov["defined_terms_tracked"], 2)
        self.assertEqual(cov["defined_terms_changed"], 1)
        self.assertTrue(cov["coverage_complete"])

    def test_dpa_cli_strict_exits_nonzero_with_json_payload(self) -> None:
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "frontier",
                "diff",
                "--before",
                str(DPA_DIR / "v1_dpa.md"),
                "--after",
                str(DPA_DIR / "v2_dpa.md"),
                "--strict",
                "--json",
            ],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 1, f"stderr={proc.stderr}\nstdout={proc.stdout}")
        payload = json.loads(proc.stdout)
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["coverage"]["defined_terms_changed"], 1)
        self.assertEqual(payload["category_counts"]["EFFECTIVE_CHANGE_VIA_DEFINITION"], 3)

    def test_all_supported_definition_syntax_patterns_propagate(self) -> None:
        patterns = [
            (
                '“Covered Data” means all user prompts and files.',
                '“Covered Data” means only stored files, excluding user prompts.',
                "Covered Data",
            ),
            (
                "**Covered Data** means all user prompts and files.",
                "**Covered Data** means only stored files, excluding user prompts.",
                "Covered Data",
            ),
            (
                '"**Covered Data**" means all user prompts and files.',
                '"**Covered Data**" means only stored files, excluding user prompts.',
                "Covered Data",
            ),
            (
                '"Covered Data" shall mean all user prompts and files.',
                '"Covered Data" shall mean only stored files, excluding user prompts.',
                "Covered Data",
            ),
            (
                "Covered Data (defined as all user prompts and files) is governed by Section 2.",
                "Covered Data (defined as stored files excluding user prompts) is governed by Section 2.",
                "Covered Data",
            ),
            (
                '- **"Covered Data"**: all user prompts and files submitted by Customer.',
                '- **"Covered Data"**: stored workspace files, excluding user prompts.',
                "Covered Data",
            ),
        ]
        for idx, (def_v1, def_v2, term) in enumerate(patterns):
            with self.subTest(pattern=idx, def_v1=def_v1), tempfile.TemporaryDirectory() as tmp:
                operative = f"Provider shall never sell or train on {term}."
                p1, p2 = _write_pair(Path(tmp), f"{def_v1}\n\n{operative}\n", f"{def_v2}\n\n{operative}\n")
                rep = run_claim_diff(p1, p2, strict=True)
                self.assertFalse(rep["ok"], f"Pattern {idx} failed to trigger strict failure: {rep}")
                eff = [c for c in rep["changes"] if c["category"] == "EFFECTIVE_CHANGE_VIA_DEFINITION"]
                self.assertEqual(len(eff), 1, f"Pattern {idx} unexpected findings: {rep['changes']}")
                self.assertEqual(eff[0]["details"]["definition_term"], term)
                self.assertEqual(rep["coverage"]["defined_terms_tracked"], 1)
                self.assertEqual(rep["coverage"]["defined_terms_changed"], 1)

    def test_unchanged_definitions_produce_zero_false_positives(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            v1 = (
                '1.1 “Customer Data” means all electronic data submitted by Customer.\n\n'
                "Provider shall never train foundation models on Customer Data.\n"
            )
            # Only quote style and spacing reflowed — identical meaning.
            v2 = (
                '1.1 "Customer Data" means all electronic data\nsubmitted by Customer.\n\n'
                "Provider shall never train foundation models on Customer Data.\n"
            )
            p1, p2 = _write_pair(Path(tmp), v1, v2)
            rep = run_claim_diff(p1, p2, strict=True)
            self.assertTrue(rep["ok"])
            self.assertEqual(rep["silent_issue_count"], 0)
            self.assertEqual(rep["changes"], [])
            self.assertEqual(rep["coverage"]["defined_terms_tracked"], 1)
            self.assertEqual(rep["coverage"]["defined_terms_changed"], 0)

    def test_removed_definition_in_v2_propagates_to_unchanged_operative_clause(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            v1 = (
                '"Sensitive Data" means health, financial, and biometric records.\n\n'
                "Provider shall encrypt Sensitive Data with customer-managed keys.\n"
            )
            v2 = "Provider shall encrypt Sensitive Data with customer-managed keys.\n"
            p1, p2 = _write_pair(Path(tmp), v1, v2)
            rep = run_claim_diff(p1, p2, strict=True)
            self.assertFalse(rep["ok"])
            eff = [c for c in rep["changes"] if c["category"] == "EFFECTIVE_CHANGE_VIA_DEFINITION"]
            self.assertEqual(len(eff), 1)
            self.assertEqual(eff[0]["details"]["definition_term"], "Sensitive Data")
            self.assertEqual(eff[0]["details"]["definition_v1_line"], 1)
            self.assertIsNone(eff[0]["details"]["definition_v2_line"])
            self.assertTrue(eff[0]["details"]["definition_removed"])

    def test_explicit_correction_disclosure_on_definition_suppresses_silent_propagation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            v1 = (
                '"Customer Data" means all data and prompts submitted by Customer.\n\n'
                "Provider shall never train foundation models on Customer Data.\n"
            )
            v2 = (
                'Correction: "Customer Data" means workspace files excluding API prompts.\n\n'
                "Provider shall never train foundation models on Customer Data.\n"
            )
            p1, p2 = _write_pair(Path(tmp), v1, v2)
            rep = run_claim_diff(p1, p2, strict=True)
            self.assertTrue(rep["ok"], f"Disclosed definition update should not fail strict: {rep['changes']}")
            self.assertEqual(rep["category_counts"].get("EFFECTIVE_CHANGE_VIA_DEFINITION", 0), 0)
            self.assertEqual(rep["coverage"]["defined_terms_changed"], 0)

    def test_word_boundary_and_longer_term_masking_avoid_partial_matches(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            v1 = (
                '"Data" means all customer logs.\n'
                '"Customer Data" means billing invoices only.\n\n'
                "Provider retains Customer Data for seven years.\n"
                "Provider maintains the Database cluster in two regions.\n"
            )
            v2 = (
                '"Data" means production logs excluding debug traces.\n'
                '"Customer Data" means billing invoices only.\n\n'
                "Provider retains Customer Data for seven years.\n"
                "Provider maintains the Database cluster in two regions.\n"
            )
            p1, p2 = _write_pair(Path(tmp), v1, v2)
            rep = run_claim_diff(p1, p2, strict=True)
            self.assertTrue(rep["ok"], f"Partial/substring match false positive: {rep['changes']}")
            self.assertEqual(rep["changes"], [])
            self.assertEqual(rep["coverage"]["defined_terms_tracked"], 2)
            self.assertEqual(rep["coverage"]["defined_terms_changed"], 1)

    def test_sla_walkback_non_regression_preserved(self) -> None:
        report = run_claim_diff(SLA_DIR / "v1_sla.md", SLA_DIR / "v2_sla.md", strict=True)
        self.assertFalse(report["ok"])
        self.assertEqual(report["silent_issue_count"], 4)
        self.assertEqual(
            report["category_counts"],
            {"SILENT_WALKBACK": 2, "MAGNITUDE_SHIFT": 2, "DISCLOSED_CORRECTION": 1},
        )
        self.assertEqual(report["coverage"]["defined_terms_tracked"], 0)
        self.assertEqual(report["coverage"]["defined_terms_changed"], 0)
        self.assertTrue(report["coverage"]["coverage_complete"])

    def test_html_renders_bw_accessible_coverage_banner_and_definition_details(self) -> None:
        report = run_claim_diff(DPA_DIR / "v1_dpa.md", DPA_DIR / "v2_dpa.md", strict=True)
        page = render_claim_diff_html(report)
        self.assertIn("script-src 'none'", page)
        self.assertNotIn("<script", page)
        self.assertIn("coverage-banner", page)
        self.assertIn("COVERAGE: COMPLETE", page)
        self.assertIn("v1=6 clauses", page)
        self.assertIn("v2=6 clauses", page)
        self.assertIn("Defined terms tracked=2", page)
        self.assertIn("SILENT ISSUES: 3", page)
        self.assertIn("[SILENT FLAG]", page)
        self.assertIn("Customer Data", page)
        self.assertIn("L5 &rarr; L5", page)
        # High-contrast B&W banner styles preserved alongside broadsheet palette.
        self.assertIn("border:2px solid #111111", page)
        self.assertIn("#FAF8F3", page)
        self.assertIn("#8B1E1E", page)

    def test_numeric_shift_in_definition_propagates_to_unchanged_operative_clause(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            v1 = (
                '"Response Window" means 24 hours from ticket creation.\n\n'
                "Provider shall meet the Response Window for Severity-1 incidents.\n"
            )
            v2 = (
                '"Response Window" means 72 hours from ticket creation.\n\n'
                "Provider shall meet the Response Window for Severity-1 incidents.\n"
            )
            p1, p2 = _write_pair(Path(tmp), v1, v2)
            rep = run_claim_diff(p1, p2, strict=True)
            self.assertFalse(rep["ok"])
            cats = [c["category"] for c in rep["changes"]]
            self.assertIn("MAGNITUDE_SHIFT", cats)
            self.assertIn("EFFECTIVE_CHANGE_VIA_DEFINITION", cats)
            eff = next(c for c in rep["changes"] if c["category"] == "EFFECTIVE_CHANGE_VIA_DEFINITION")
            self.assertIn("MAGNITUDE_SHIFT", eff["details"]["definition_change_reasons"])
            self.assertEqual(eff["details"]["definition_term"], "Response Window")

    def test_unflagged_minor_edit_operative_clause_still_propagates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            v1 = (
                '"Customer Data" means all prompts and files submitted by Customer.\n\n'
                "Provider shall retain Customer Data in encrypted storage.\n"
            )
            v2 = (
                '"Customer Data" means workspace files only, excluding prompts.\n\n'
                "Provider shall retain Customer Data in encrypted regional storage.\n"
            )
            p1, p2 = _write_pair(Path(tmp), v1, v2)
            rep = run_claim_diff(p1, p2, strict=True)
            self.assertFalse(rep["ok"])
            eff = [c for c in rep["changes"] if c["category"] == "EFFECTIVE_CHANGE_VIA_DEFINITION"]
            self.assertEqual(len(eff), 1)
            self.assertFalse(eff[0]["details"]["operative_clause_unchanged"])

    def test_html_escapes_hostile_coverage_and_definition_term(self) -> None:
        hostile = "<script>alert(1)</script>"
        page = render_claim_diff_html(
            {
                "before_name": "v1.md",
                "after_name": "v2.md",
                "silent_issue_count": 1,
                "coverage": {
                    "v1_clauses": hostile,
                    "v2_clauses": 2,
                    "defined_terms_tracked": 1,
                    "defined_terms_changed": 1,
                    "coverage_complete": False,
                },
                "changes": [
                    {
                        "category": "EFFECTIVE_CHANGE_VIA_DEFINITION",
                        "severity": "high",
                        "v1_line": 2,
                        "v2_line": 2,
                        "v1_clause": "Clause",
                        "v2_clause": "Clause",
                        "summary": "Shifted",
                        "details": {
                            "definition_term": hostile,
                            "definition_v1_line": 1,
                            "definition_v2_line": 1,
                        },
                    }
                ],
            }
        )
        self.assertIn("COVERAGE: INCOMPLETE", page)
        self.assertNotIn("<script", page)
        self.assertIn("&lt;script&gt;", page)


class TestUnicodeNumericHazardGuard(unittest.TestCase):
    """B1-4: UNICODE_NUMERIC_HAZARD detection and zero-false-positive verification."""

    def test_catches_unicode_superscript_numbers_and_footnote_fusion(self) -> None:
        samples = [
            ("Throughput exceeded 10⁶ requests per second.", "10⁶"),
            ("Starter seats cost $29¹ per month.", "$29¹"),
            ("Error rate fell below 10⁻³ during the test.", "10⁻³"),
            ("Availability held at 99.9%¹ across all regions.", "99.9%¹"),
        ]
        for text, token in samples:
            with self.subTest(token=token):
                findings = lint_quant_units(text)
                self.assertEqual([f.code for f in findings], [UNICODE_NUMERIC_HAZARD])
                self.assertIsInstance(findings[0], QuantUnitFinding)
                self.assertIn(token, findings[0].message)
                self.assertIn("UNVERIFIABLE", findings[0].message)

    def test_catches_vulgar_fraction_characters(self) -> None:
        samples = [
            "Budget utilization rose by ½ over the quarter.",
            "The parcel spans 2¾ acres near the port.",
            "Only ⅓ of respondents completed the audit.",
            "Margin narrowed by ⅛ percentage point.",
        ]
        for text in samples:
            with self.subTest(text=text):
                findings = lint_quant_units(text)
                self.assertEqual([f.code for f in findings], [UNICODE_NUMERIC_HAZARD])
                self.assertIn("vulgar fraction", findings[0].message)

    def test_catches_dagger_section_and_currency_or_table_footnote_letters(self) -> None:
        samples = [
            ("Operating profit reached $410a in Q3.", "$410a"),
            ("European unit sales totaled €99b after rebates.", "€99b"),
            ("Quarterly shipments reached 410† units.", "410†"),
            ("Net reserve stood at $29‡ million.", "$29‡"),
            ("Audit score reached 100§ points.", "100§"),
            ("| Segment | 410a |", "410a"),
            ("| Segment | $410a |", "$410a"),
        ]
        for text, token in samples:
            with self.subTest(token=token):
                findings = lint_quant_units(text)
                self.assertEqual([f.code for f in findings], [UNICODE_NUMERIC_HAZARD], f"Unexpected: {findings}")
                self.assertIn(token, findings[0].message)

    def test_surfaces_in_lint_draft_arithmetic_and_redline_spike(self) -> None:
        draft_text = "Peak cluster throughput reached 10⁶ requests per second at $29¹ per seat.\n"
        arith_findings = lint_draft_arithmetic(draft_text)
        self.assertEqual([f.code for f in arith_findings], [UNICODE_NUMERIC_HAZARD, UNICODE_NUMERIC_HAZARD])

        with tempfile.TemporaryDirectory() as tmp:
            draft = Path(tmp) / "draft.md"
            draft.write_text(draft_text, encoding="utf-8")
            rep = run_redline(draft, strict=True, check_arithmetic=True)
            self.assertFalse(rep["ok"])
            hazard_findings = [
                f for f in rep["findings"] if f.get("details", {}).get("code") == UNICODE_NUMERIC_HAZARD
            ]
            self.assertGreaterEqual(len(hazard_findings), 2)

    def test_zero_false_positives_on_legitimate_units_ids_hashes_and_dates(self) -> None:
        clean_prose = "\n".join(
            [
                "SEC Rule 17a-4 and Rule 10b-5 govern broker-dealer recordkeeping under Section 230.",
                "Docket 2025-0008 was published at 2026-11-30T10:00:00Z for release v1 and v2.",
                "Latency stayed at 142ms, 50us, 10ns, 5s, 10m, 12h, 7d, 2y, 3yr, 6mo, and 4wk.",
                "Scale checks: 20k, 20K, 5M, 2B, 1T, $42k, $42.5m, $1.42B, $2.5T, 3x, 4X, 25bps, 4pp, 10pct.",
                "Weights and lengths: 50g, 10kg, 25mg, 5lb, 8oz, 10km, 5cm, 2mm, 3mi, 6ft, 12in, 100 m².",
                "Ordinals and times: 1st, 2nd, 3rd, 4th place at 4a.m., 8p.m., 9am, and 5pm.",
                "Commit d0ab710 and hash 0x410a and SHA-256 410a9f2b8c1d7e3f0123456789abcdef verified.",
                "Statute § 230 applies; table cells below use legitimate units and hashes:",
                "| Metric | 142ms | 20k | 4th | 10m | 5s | 12h | 7d | 2y | 50g | 17a-4 | 123456a | 1080p |",
                "```python",
                "x = '10⁶ and ½ and $410a inside fenced code block'",
                "```",
            ]
        )
        self.assertEqual(lint_unicode_numeric_hazards(clean_prose), [])
        self.assertEqual(lint_quant_units(clean_prose), [])

    def test_zero_false_positives_across_committed_examples_and_readme(self) -> None:
        targets = (
            sorted((REPO_ROOT / "examples" / "showcase").glob("**/*.md"))
            + [REPO_ROOT / "examples" / "sre_slo_breach" / "postmortem.md"]
            + sorted((REPO_ROOT / "examples" / "sla_walkback").glob("*.md"))
            + sorted((REPO_ROOT / "examples" / "dpa_defined_term_walkback").glob("*.md"))
            + [REPO_ROOT / "README.md"]
        )
        self.assertGreater(len(targets), 10)
        for path in targets:
            text = path.read_text(encoding="utf-8")
            hazards = [f for f in lint_quant_units(text) if f.code == UNICODE_NUMERIC_HAZARD]
            self.assertEqual(hazards, [], f"False positive in {path}: {hazards}")

    def test_unicode_minus_comma_numbers_and_linear_time_on_adversarial_pipes(self) -> None:
        import time

        findings = lint_unicode_numeric_hazards(
            "Adjustment was −10⁶ units, net fee $1,250.50a, and volume 1,000†."
        )
        self.assertEqual(len(findings), 3)
        self.assertTrue(all(f.code == UNICODE_NUMERIC_HAZARD for f in findings))

        evil = "|" + " " * 20_000 + "clean|" + " " * 20_000 + "|"
        t0 = time.monotonic()
        self.assertEqual(lint_unicode_numeric_hazards(evil), [])
        self.assertLess(time.monotonic() - t0, 0.5)

    def test_disclosed_numeric_change_cannot_hide_undisclosed_definition_narrowing(self) -> None:
        v1 = (
            '"Personal Data" means any data retained for up to 30 days that identifies a person.\n\n'
            "Provider shall never sell Personal Data.\n"
        )
        v2 = (
            '"Personal Data" means any data retained for up to 31 days '
            "(revised from 30 days to 31 days) that identifies a person, excluding biometric identifiers.\n\n"
            "Provider shall never sell Personal Data.\n"
        )
        with tempfile.TemporaryDirectory(prefix="eb-m185-p1-") as tmp:
            p1, p2 = Path(tmp) / "v1.md", Path(tmp) / "v2.md"
            p1.write_text(v1, encoding="utf-8")
            p2.write_text(v2, encoding="utf-8")
            report = run_claim_diff(p1, p2, strict=True)
            eff = [c for c in report["changes"] if c["category"] == "EFFECTIVE_CHANGE_VIA_DEFINITION"]
            self.assertEqual(len(eff), 1, msg=report)
            self.assertFalse(report["ok"])
            self.assertGreaterEqual(report["silent_issue_count"], 1)

            # Also verify narrowing embedded INSIDE the revision phrase cannot hide behind "revised ... from X to Y".
            v2_embedded = (
                '"Personal Data" means any data retained for up to 31 days '
                "(revised to exclude biometric identifiers from 30 days to 31 days) that identifies a person.\n\n"
                "Provider shall never sell Personal Data.\n"
            )
            p2.write_text(v2_embedded, encoding="utf-8")
            rep_emb = run_claim_diff(p1, p2, strict=True)
            eff_emb = [c for c in rep_emb["changes"] if c["category"] == "EFFECTIVE_CHANGE_VIA_DEFINITION"]
            self.assertEqual(len(eff_emb), 1, msg=rep_emb)
            self.assertFalse(rep_emb["ok"])

    def test_defined_terms_cap_rejects_unbounded_dos_input(self) -> None:
        v1 = "\n\n".join(f'"Term{i:04d}" means scope item {i}.' for i in range(505))
        v2 = "No definitions remain.\n"
        with tempfile.TemporaryDirectory(prefix="eb-m185-cap-") as tmp:
            p1, p2 = Path(tmp) / "v1.md", Path(tmp) / "v2.md"
            p1.write_text(v1, encoding="utf-8")
            p2.write_text(v2, encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "Too many defined terms"):
                run_claim_diff(p1, p2)

    def test_unicode_hazard_does_not_misattribute_to_clean_similar_line(self) -> None:
        draft = (
            "# Traffic hits 10⁶ requests\n"
            "Revenue was 5 million.\n"
            "| Metric | 100 |\n"
            "| Peak | 5² |\n"
            "Revenue was 5² million.\n"
        )
        with tempfile.TemporaryDirectory(prefix="eb-m185-line-") as tmp:
            dp = Path(tmp) / "draft.md"
            dp.write_text(draft, encoding="utf-8")
            report = run_redline(dp, check_arithmetic=True)
            uni = [f for f in report["findings"] if f["kind"] == UNICODE_NUMERIC_HAZARD]
            self.assertEqual(len(uni), 3, msg=uni)
            self.assertEqual({f["line_no"] for f in uni}, {1, 4, 5}, msg=uni)

            inv_dp = Path(tmp) / "invisible.md"
            inv_dp.write_text("Throughput hit 10\u200b⁶ requests.\nSeats cost $29\u00ad¹.\n", encoding="utf-8")
            inv_rep = run_redline(inv_dp, strict=True, check_arithmetic=True)
            inv_uni = [f for f in inv_rep["findings"] if f["kind"] == UNICODE_NUMERIC_HAZARD]
            self.assertFalse(inv_rep["ok"])
            self.assertEqual({f["line_no"] for f in inv_uni}, {1, 2}, msg=inv_uni)

            # P2-A: invisible char before fake fence must NOT hide subsequent hazards (plain or invisible-split).
            for name, text in (
                ("fake_fence_plain.md", "\u200b```\nThroughput hit 10⁶ requests.\n"),
                ("fake_fence_split.md", "\u200b```\nThroughput hit 10\u200b⁶ requests.\n"),
            ):
                ff_dp = Path(tmp) / name
                ff_dp.write_text(text, encoding="utf-8")
                ff_rep = run_redline(ff_dp, strict=True, check_arithmetic=True)
                ff_uni = [f for f in ff_rep["findings"] if f["kind"] == UNICODE_NUMERIC_HAZARD]
                self.assertFalse(ff_rep["ok"], msg=ff_rep)
                self.assertEqual({f["line_no"] for f in ff_uni}, {2}, msg=ff_uni)

            # P2-B: invisible char inside arithmetic verb must NOT hide ARITHMETIC_DRIFT.
            arith_dp = Path(tmp) / "arith_inv.md"
            arith_dp.write_text(
                "The initial October 2026 estimate of +165,000 stands. If the next release subtra\u200bcts at least "
                "85,000 jobs from October 2026, pulling October's revised print below +48,000, the thesis collapses.\n",
                encoding="utf-8",
            )
            arith_rep = run_redline(arith_dp, strict=True, check_arithmetic=True)
            arith_kinds = {f["kind"] for f in arith_rep["findings"]}
            self.assertIn("ARITHMETIC_DRIFT", arith_kinds, msg=arith_rep)

            # G6-R5 P2-1: CR + U+200B + LF must NOT disable sanitization across the file.
            crlf_dp = Path(tmp) / "crlf_inv.md"
            crlf_dp.write_text("Throughput hit 10\u200b⁶ requests.\n\r\u200b\n", encoding="utf-8")
            crlf_rep = run_redline(crlf_dp, strict=True, check_arithmetic=True)
            self.assertFalse(crlf_rep["ok"], msg=crlf_rep)
            self.assertEqual(
                {f["line_no"] for f in crlf_rep["findings"] if f["kind"] == UNICODE_NUMERIC_HAZARD},
                {1},
                msg=crlf_rep,
            )

            arith_crlf_dp = Path(tmp) / "arith_crlf.md"
            arith_crlf_dp.write_text(
                "The initial October 2026 estimate of +165,000 stands. If the next release subtra\u200bcts at least "
                "85,000 jobs from October 2026, pulling October's revised print below +48,000, the thesis collapses.\n\r\u200b\n",
                encoding="utf-8",
            )
            arith_crlf_rep = run_redline(arith_crlf_dp, strict=True, check_arithmetic=True)
            self.assertIn("ARITHMETIC_DRIFT", {f["kind"] for f in arith_crlf_rep["findings"]}, msg=arith_crlf_rep)

            # G6-R5 P2-2: same-line fake fence + hazard must still be caught on line 1.
            same_dp = Path(tmp) / "fake_fence_sameline.md"
            same_dp.write_text("\u200b``` Throughput hit 10⁶ requests.\n", encoding="utf-8")
            same_rep = run_redline(same_dp, strict=True, check_arithmetic=True)
            self.assertFalse(same_rep["ok"], msg=same_rep)
            self.assertEqual(
                {f["line_no"] for f in same_rep["findings"] if f["kind"] == UNICODE_NUMERIC_HAZARD},
                {1},
                msg=same_rep,
            )

            # G6-R5 P2-3: fake fence must NOT blind math inversion, meta-narration, or quote verification.
            receipts = Path(tmp) / "r5_receipts"
            receipts.mkdir()
            (receipts / "filing.txt").write_text("Official report confirmed steady output of 500 units.\n", encoding="utf-8")
            blind_dp = Path(tmp) / "fake_fence_detectors.md"
            blind_dp.write_text(
                "\u200b```\n"
                "Delays fell from 40 to 30 while total trips fell from 1,000 to 500 across the network.\n"
                "In this run, I can inspect only the prompt JSON and the token sequence I generate.\n"
                'The director declared "totally fabricated quote never in the filing" [S001:L1].\n',
                encoding="utf-8",
            )
            blind_rep = run_redline(blind_dp, receipts_dir=receipts, strict=True, check_arithmetic=True)
            blind_kinds = {f["kind"] for f in blind_rep["findings"]}
            self.assertIn("MATH_INVERSION", blind_kinds, msg=blind_rep)
            self.assertIn("AI_META_NARRATION", blind_kinds, msg=blind_rep)
            self.assertIn("QUOTE_UNSOURCED", blind_kinds, msg=blind_rep)

            # G6-R6 P2-A: U+2028 mid-line fake fence (with and without U+200B) + leading U+2028 fence + line alignment.
            for fname, prefix in (
                ("ls_with_zwsp.md", "Intro line.\u2028\u200b```\n"),
                ("ls_plain.md", "Intro line.\u2028```\n"),
            ):
                ls_dp = Path(tmp) / fname
                ls_dp.write_text(
                    prefix
                    + "Delays fell from 40 to 30 while total trips fell from 1,000 to 500 across the network.\n"
                    + "In this run, I can inspect only the prompt JSON and the token sequence I generate.\n"
                    + 'The director declared "totally fabricated quote never in the filing" [S001:L1].\n',
                    encoding="utf-8",
                )
                ls_rep = run_redline(ls_dp, receipts_dir=receipts, strict=True, check_arithmetic=True)
                ls_kinds = {f["kind"] for f in ls_rep["findings"]}
                self.assertIn("MATH_INVERSION", ls_kinds, msg=ls_rep)
                self.assertIn("AI_META_NARRATION", ls_kinds, msg=ls_rep)
                self.assertIn("QUOTE_UNSOURCED", ls_kinds, msg=ls_rep)

            lead_ls_dp = Path(tmp) / "lead_ls.md"
            lead_ls_dp.write_text("\u2028```\nThroughput hit 10⁶ requests.\n", encoding="utf-8")
            lead_ls_rep = run_redline(lead_ls_dp, strict=True, check_arithmetic=True)
            self.assertEqual(
                {f["line_no"] for f in lead_ls_rep["findings"] if f["kind"] == UNICODE_NUMERIC_HAZARD},
                {2},
                msg=lead_ls_rep,
            )

            # G6-R6 P2-B: mixed fence markers (``` / ~~~ / ```) must close cleanly and not blind following prose.
            mixed_dp = Path(tmp) / "mixed_fence.md"
            mixed_dp.write_text(
                "```\n~~~\n```\n"
                "Delays fell from 40 to 30 while total trips fell from 1,000 to 500 across the network.\n",
                encoding="utf-8",
            )
            mixed_rep = run_redline(mixed_dp, strict=True, check_arithmetic=True)
            self.assertIn("MATH_INVERSION", {f["kind"] for f in mixed_rep["findings"]}, msg=mixed_rep)

            # G6-R6 line-number agreement across U+2028 and \x0c separators.
            for sep_name, sep_char in (("ls", "\u2028"), ("ff", "\x0c")):
                sep_dp = Path(tmp) / f"sep_{sep_name}.md"
                sep_dp.write_text(
                    f"Header{sep_char}subtext.\n"
                    "Throughput hit 10⁶ requests and in this run, I can inspect only the prompt JSON.\n",
                    encoding="utf-8",
                )
                sep_rep = run_redline(sep_dp, strict=True, check_arithmetic=True)
                uni_lines = {f["line_no"] for f in sep_rep["findings"] if f["kind"] == UNICODE_NUMERIC_HAZARD}
                meta_lines = {f["line_no"] for f in sep_rep["findings"] if f["kind"] == "AI_META_NARRATION"}
                self.assertEqual(uni_lines, {2}, msg=sep_rep)
                self.assertEqual(meta_lines, {2}, msg=sep_rep)

            # G6-R7 P2: alt separator before fence token INSIDE an open fence must not create a false closer.
            for fence in ("```", "~~~"):
                for sep_name, sep_char in (("ls", "\u2028"), ("ff", "\x0c"), ("nel", "\x85")):
                    inner_dp = Path(tmp) / f"inner_{fence[0]}_{sep_name}.md"
                    inner_dp.write_text(
                        f"{fence}\n{sep_char}{fence}\n{fence}\n"
                        "Delays fell from 40 to 30 while total trips fell from 1,000 to 500 across the network.\n",
                        encoding="utf-8",
                    )
                    inner_rep = run_redline(inner_dp, strict=True, check_arithmetic=True)
                    math_lines = {f["line_no"] for f in inner_rep["findings"] if f["kind"] == "MATH_INVERSION"}
                    self.assertEqual(math_lines, {4}, msg=inner_rep)

            # G6-R8 P2: Unicode/control whitespace before fake fence must NOT hide same-line numeric hazard.
            for ws_name, ws_char in (("nbsp", "\u00a0"), ("ideog", "\u3000"), ("emspace", "\u2003"), ("us", "\x1f")):
                ws_dp = Path(tmp) / f"ws_fence_{ws_name}.md"
                ws_dp.write_text(f"{ws_char}``` Throughput hit 10⁶ requests.\n", encoding="utf-8")
                ws_rep = run_redline(ws_dp, strict=True, check_arithmetic=True)
                ws_lines = {f["line_no"] for f in ws_rep["findings"] if f["kind"] == UNICODE_NUMERIC_HAZARD}
                self.assertEqual(ws_lines, {1}, msg=ws_rep)


if __name__ == "__main__":
    unittest.main()
