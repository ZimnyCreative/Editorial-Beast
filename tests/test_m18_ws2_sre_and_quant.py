"""M18 WS-2 golden tests: 3rd non-government SRE SLO fixture + Quant Unit Sectet."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from decimal import Decimal
from pathlib import Path

from frontier.falsifier import (
    CompositeFalsifier,
    EvidenceRecord,
    FalsifierVerdict,
    SealedConcession,
    evaluate_falsifier,
    evaluate_sealed_concession,
)
from frontier.lint_arithmetic import (
    BPS_PP_RELATIVE_PCT_CONFLATION,
    POWER_ENERGY_UNIT_MISMATCH,
    QUANT_UNVERIFIABLE,
    check_power_energy_unit_consistency,
    check_rate_delta_units,
    classify_cell_claim_against_receipt,
    compute_rate_delta_breakdown,
    detect_table_scale_headers,
    is_suppressed_value,
    lint_draft_arithmetic,
    lint_quant_units,
    parse_accounting_decimal,
    parse_quant_cell,
    reconcile_table_value,
    to_decimal,
)
from frontier.recall import run_recall, verify_recall_manifest
from frontier.reconcile import run_reconcile, verify_reconcile_decision
from frontier.redline import extract_numbers, run_recheck, run_redline, verify_claims_lock

REPO_ROOT = Path(__file__).resolve().parents[1]
SRE_ROOT = REPO_ROOT / "examples" / "sre_slo_breach"


def _load_sre_records(evidence_path: Path) -> list[EvidenceRecord]:
    payload = json.loads(evidence_path.read_text(encoding="utf-8"))
    records: list[EvidenceRecord] = []
    for item in payload["evidence"]:
        raw_bytes = (SRE_ROOT / item["evidence_path"]).read_bytes()
        records.append(EvidenceRecord.from_dict({**item, "evidence_bytes": raw_bytes}))
    return records


class TestSreSloBreachFixture(unittest.TestCase):
    """3rd non-government domain fixture evaluated end-to-end by unmodified engines."""

    def test_lockfile_and_redline_strict_pass_on_non_gov_json_and_csv_receipts(self) -> None:
        lock_doc = json.loads((SRE_ROOT / "draft.claims.lock").read_text(encoding="utf-8"))
        ok, errs = verify_claims_lock(lock_doc)
        self.assertTrue(ok, f"Lockfile failed verification: {errs}")
        self.assertGreaterEqual(len(lock_doc["claims"]), 3)

        source_exts = {Path(row["rel_path"]).suffix.casefold() for row in lock_doc["sources"]}
        self.assertIn(".json", source_exts)
        self.assertIn(".csv", source_exts)

        with tempfile.TemporaryDirectory() as tmp:
            rep = run_redline(
                SRE_ROOT / "postmortem.md",
                receipts_dir=SRE_ROOT / "receipts",
                lock_path=Path(tmp) / "fresh.claims.lock",
                strict=True,
            )
            self.assertTrue(rep["ok"], f"Unexpected redline findings: {rep['findings']}")
            self.assertEqual(rep["findings"], [])
            self.assertEqual(rep["locked_claims_count"], len(lock_doc["claims"]))

    def test_falsifier_and_sealed_concession_quiet_vs_breach_and_tamper(self) -> None:
        spec_raw = json.loads((SRE_ROOT / "falsifier.json").read_text(encoding="utf-8"))
        spec = CompositeFalsifier.from_dict(spec_raw)
        self.assertEqual(spec.predicate_sha256(), spec_raw["predicate_sha256"])
        for clause in spec.clauses:
            self.assertFalse(clause.source_authority_domain.endswith(".gov"))
            self.assertEqual(clause.source_authority_domain, "telemetry.acmecloud.example")

        concession = SealedConcession.from_dict(
            json.loads((SRE_ROOT / "sealed_concession.json").read_text(encoding="utf-8"))
        )
        expected_commit = concession.commitment_sha256()
        self.assertEqual(concession.declared_commitment_sha256, expected_commit)
        self.assertEqual(concession.pre_committed_at_utc, "2026-11-28T14:00:00Z")

        # 1) Quiet telemetry -> NO_NEW_EDITION_HELD + SealedConcession 'survives' ($0.00, 0 LLM calls)
        eval_quiet = evaluate_falsifier(
            spec,
            _load_sre_records(SRE_ROOT / "evidence_quiet.json"),
            now_utc="2026-11-29T18:05:00Z",
        )
        self.assertEqual(eval_quiet.verdict, FalsifierVerdict.NO_NEW_EDITION_HELD)
        sc_quiet = evaluate_sealed_concession(
            concession, eval_quiet, expected_commitment_sha256=expected_commit
        )
        self.assertTrue(sc_quiet.verified)
        self.assertEqual(sc_quiet.selected_outcome, "survives")
        self.assertEqual(sc_quiet.selected_text, concession.text_survives)
        self.assertEqual(sc_quiet.llm_calls, 0)
        self.assertEqual(sc_quiet.cost_usd, 0.0)

        # 2) Breaching telemetry -> FALSIFIER_MET + exact Decimal FlipDistance + SealedConcession 'falsified'
        eval_breach = evaluate_falsifier(
            spec,
            _load_sre_records(SRE_ROOT / "evidence_breach.json"),
            now_utc="2026-11-30T04:20:00Z",
        )
        self.assertEqual(eval_breach.verdict, FalsifierVerdict.FALSIFIER_MET)
        clause_by_id = {c.metric_id: c for c in eval_breach.clause_results}
        self.assertEqual(clause_by_id["checkout_api_p99_latency_ms"].delta_from_threshold, Decimal("18"))
        self.assertEqual(
            clause_by_id["checkout_api_error_budget_remaining_pct"].delta_from_threshold,
            Decimal("-8.6"),
        )
        sc_breach = evaluate_sealed_concession(
            concession, eval_breach, expected_commitment_sha256=expected_commit
        )
        self.assertTrue(sc_breach.verified)
        self.assertEqual(sc_breach.selected_outcome, "falsified")
        self.assertEqual(sc_breach.selected_text, concession.text_falsified)
        self.assertEqual(sc_breach.llm_calls, 0)
        self.assertEqual(sc_breach.cost_usd, 0.0)

        # 3) Pre-window evaluation -> PRE_EMBARGO_PENDING + SealedConcession 'halt'
        eval_early = evaluate_falsifier(
            spec,
            _load_sre_records(SRE_ROOT / "evidence_quiet.json"),
            now_utc="2026-11-28T23:59:59Z",
        )
        self.assertEqual(eval_early.verdict, FalsifierVerdict.PRE_EMBARGO_PENDING)
        sc_early = evaluate_sealed_concession(
            concession, eval_early, expected_commitment_sha256=expected_commit
        )
        self.assertTrue(sc_early.verified)
        self.assertEqual(sc_early.selected_outcome, "halt")

        # 4) 1-byte evidence tamper -> DATA_INVALID (fail closed)
        tampered = _load_sre_records(SRE_ROOT / "evidence_breach.json")
        bad_rec = EvidenceRecord(
            metric_id=tampered[0].metric_id,
            observed_value=tampered[0].observed_value,
            sha256_evidence=tampered[0].sha256_evidence,
            source_url=tampered[0].source_url,
            observed_at_utc=tampered[0].observed_at_utc,
            evidence_bytes=tampered[0].evidence_bytes + b" ",
            evidence_path=tampered[0].evidence_path,
        )
        eval_tampered = evaluate_falsifier(spec, [bad_rec, tampered[1]], now_utc="2026-11-30T04:20:00Z")
        self.assertEqual(eval_tampered.verdict, FalsifierVerdict.DATA_INVALID)

    def test_reconcile_and_recall_end_to_end_quiet_and_breach(self) -> None:
        lock_doc = json.loads((SRE_ROOT / "draft.claims.lock").read_text(encoding="utf-8"))
        lock_seal = lock_doc["lock_seal_sha256"]
        valid_ids = {c["claim_id"] for c in lock_doc["claims"]}

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            # Quiet telemetry -> HELD (exit 0) + recall SHIP (exit 0)
            rec_quiet = run_reconcile(
                lock_path=SRE_ROOT / "draft.claims.lock",
                feed_dir=SRE_ROOT / "telemetry_quiet",
                falsifier_spec_path=SRE_ROOT / "falsifier.json",
                evidence_json_path=SRE_ROOT / "evidence_quiet.json",
                as_of_utc="2026-11-28T14:00:00Z",
                now_utc="2026-11-29T18:05:00Z",
                out_path=t / "reconcile_quiet.json",
                state_dir=t / "state_quiet",
            )
            self.assertEqual(rec_quiet["disposition"], "HELD")
            self.assertEqual(rec_quiet["exit_code"], 0)
            self.assertEqual(rec_quiet["falsifier_evaluation"]["verdict"], "NO_NEW_EDITION_HELD")
            ok_dec, errs_dec = verify_reconcile_decision(
                rec_quiet, expect_lock_seal=lock_seal, valid_claim_ids=valid_ids
            )
            self.assertTrue(ok_dec, errs_dec)

            recall_quiet = run_recall(
                reconcile_path=t / "reconcile_quiet.json",
                lock_path=SRE_ROOT / "draft.claims.lock",
                scan_dir=SRE_ROOT / "downstream",
                manifest_path=t / "recall_quiet.json",
                state_dir=t / "state_quiet",
            )
            self.assertEqual(recall_quiet["exit_code"], 0)
            self.assertEqual(recall_quiet["summary"]["ship_count"], 2)
            self.assertEqual(recall_quiet["summary"]["halt_count"], 0)
            ok_man, errs_man = verify_recall_manifest(recall_quiet)
            self.assertTrue(ok_man, errs_man)

            # Breaching telemetry -> REVISED (exit 3) + recall HALT (exit 3)
            rec_breach = run_reconcile(
                lock_path=SRE_ROOT / "draft.claims.lock",
                feed_dir=SRE_ROOT / "telemetry_breach",
                falsifier_spec_path=SRE_ROOT / "falsifier.json",
                evidence_json_path=SRE_ROOT / "evidence_breach.json",
                as_of_utc="2026-11-28T14:00:00Z",
                now_utc="2026-11-30T04:20:00Z",
                out_path=t / "reconcile_breach.json",
                state_dir=t / "state_breach",
            )
            self.assertEqual(rec_breach["disposition"], "REVISED")
            self.assertEqual(rec_breach["exit_code"], 3)
            self.assertEqual(rec_breach["falsifier_evaluation"]["verdict"], "FALSIFIER_MET")
            self.assertEqual(rec_breach["then_vs_now"], "CHANGED_MIND")

            recall_breach = run_recall(
                reconcile_path=t / "reconcile_breach.json",
                lock_path=SRE_ROOT / "draft.claims.lock",
                scan_dir=SRE_ROOT / "downstream",
                manifest_path=t / "recall_breach.json",
                state_dir=t / "state_breach",
            )
            self.assertEqual(recall_breach["exit_code"], 3)
            self.assertEqual(recall_breach["summary"]["halt_count"], 2)
            self.assertEqual(recall_breach["summary"]["ship_count"], 0)
            file_statuses = {row["rel_path"]: row["status"] for row in recall_breach["files"]}
            self.assertEqual(
                file_statuses,
                {"customer_renewal_brief.md": "HALT", "runbook.md": "HALT"},
            )

    def test_cli_exit_codes_quiet_zero_and_breach_three(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            # CLI quiet reconcile -> exit 0
            p_q = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "frontier",
                    "reconcile",
                    "--lock",
                    str(SRE_ROOT / "draft.claims.lock"),
                    "--feed",
                    str(SRE_ROOT / "telemetry_quiet"),
                    "--falsifier-spec",
                    str(SRE_ROOT / "falsifier.json"),
                    "--evidence-json",
                    str(SRE_ROOT / "evidence_quiet.json"),
                    "--as-of",
                    "2026-11-28T14:00:00Z",
                    "--now",
                    "2026-11-29T18:05:00Z",
                    "--out",
                    str(t / "cli_quiet.json"),
                    "--state-dir",
                    str(t / "cli_state_q"),
                    "--json",
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_q.returncode, 0, f"stderr={p_q.stderr}\nstdout={p_q.stdout}")

            # CLI quiet recall -> exit 0
            p_rq = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "frontier",
                    "recall",
                    "--reconcile",
                    str(t / "cli_quiet.json"),
                    "--lock",
                    str(SRE_ROOT / "draft.claims.lock"),
                    "--scan",
                    str(SRE_ROOT / "downstream"),
                    "--manifest",
                    str(t / "cli_recall_q.json"),
                    "--state-dir",
                    str(t / "cli_state_q"),
                    "--json",
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_rq.returncode, 0, f"stderr={p_rq.stderr}\nstdout={p_rq.stdout}")

            # CLI breach reconcile -> exit 3
            p_b = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "frontier",
                    "reconcile",
                    "--lock",
                    str(SRE_ROOT / "draft.claims.lock"),
                    "--feed",
                    str(SRE_ROOT / "telemetry_breach"),
                    "--falsifier-spec",
                    str(SRE_ROOT / "falsifier.json"),
                    "--evidence-json",
                    str(SRE_ROOT / "evidence_breach.json"),
                    "--as-of",
                    "2026-11-28T14:00:00Z",
                    "--now",
                    "2026-11-30T04:20:00Z",
                    "--out",
                    str(t / "cli_breach.json"),
                    "--state-dir",
                    str(t / "cli_state_b"),
                    "--json",
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_b.returncode, 3, f"stderr={p_b.stderr}\nstdout={p_b.stdout}")

            # CLI breach recall -> exit 3
            p_rb = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "frontier",
                    "recall",
                    "--reconcile",
                    str(t / "cli_breach.json"),
                    "--lock",
                    str(SRE_ROOT / "draft.claims.lock"),
                    "--scan",
                    str(SRE_ROOT / "downstream"),
                    "--manifest",
                    str(t / "cli_recall_b.json"),
                    "--state-dir",
                    str(t / "cli_state_b"),
                    "--json",
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_rb.returncode, 3, f"stderr={p_rb.stderr}\nstdout={p_rb.stdout}")


class TestQuantUnitSectet(unittest.TestCase):
    """Golden tests for all 5 Quant Unit Sectet pillars in lint_arithmetic.py & redline.py."""

    # --- (a) bps vs pp vs relative % ---

    def test_bps_pp_relative_pct_breakdown_and_structured_checks(self) -> None:
        bd = compute_rate_delta_breakdown("4.50", "4.75")
        self.assertEqual(bd.delta_pp, Decimal("0.25"))
        self.assertEqual(bd.delta_bps, Decimal("25"))
        self.assertIsNotNone(bd.relative_pct)
        assert bd.relative_pct is not None
        self.assertEqual(round(bd.relative_pct, 2), Decimal("5.56"))

        # Valid statements in all 3 units
        self.assertEqual(
            check_rate_delta_units(before_pct="4.50", after_pct="4.75", claimed_change="25", claimed_unit="bps"),
            [],
        )
        self.assertEqual(
            check_rate_delta_units(before_pct="4.50", after_pct="4.75", claimed_change="0.25", claimed_unit="pp"),
            [],
        )
        self.assertEqual(
            check_rate_delta_units(before_pct="4.50", after_pct="4.75", claimed_change="5.56", claimed_unit="%"),
            [],
        )

        # Conflating +25 bps as +25%
        f_bps_as_pct = check_rate_delta_units(
            before_pct="4.50", after_pct="4.75", claimed_change="25", claimed_unit="%"
        )
        self.assertEqual([f.code for f in f_bps_as_pct], [BPS_PP_RELATIVE_PCT_CONFLATION])

        # Conflating +0.25 pp as +0.25% relative
        f_pp_as_pct = check_rate_delta_units(
            before_pct="4.50", after_pct="4.75", claimed_change="0.25", claimed_unit="%"
        )
        self.assertEqual([f.code for f in f_pp_as_pct], [BPS_PP_RELATIVE_PCT_CONFLATION])

        # High availability 99.99% -> 99.50%: unqualified "0.49% drop" flagged; pp/bps/relative pass
        f_avail_pct = check_rate_delta_units(
            before_pct="99.99", after_pct="99.50", claimed_change="-0.49", claimed_unit="%"
        )
        self.assertEqual([f.code for f in f_avail_pct], [BPS_PP_RELATIVE_PCT_CONFLATION])
        self.assertEqual(
            check_rate_delta_units(before_pct="99.99", after_pct="99.50", claimed_change="-0.49", claimed_unit="pp"),
            [],
        )
        self.assertEqual(
            check_rate_delta_units(before_pct="99.99", after_pct="99.50", claimed_change="-49", claimed_unit="bps"),
            [],
        )
        self.assertEqual(
            check_rate_delta_units(
                before_pct="99.99",
                after_pct="99.50",
                claimed_change="-0.49",
                claimed_unit="%",
                explicit_relative=True,
            ),
            [],
        )

    def test_bps_pp_relative_pct_prose_and_redline_tier1(self) -> None:
        bad_prose = (
            "The policy yield moved from 4.50% to 4.75%, so borrowing costs rose 25%.\n"
            "Service availability slipped from 99.99% to 99.50%, a 0.49% drop.\n"
            "Mortgage rates climbed from 4.50% to 4.75%, increasing by 0.25%.\n"
        )
        findings = lint_quant_units(bad_prose)
        self.assertEqual(len(findings), 3)
        self.assertTrue(all(f.code == BPS_PP_RELATIVE_PCT_CONFLATION for f in findings))

        good_prose = (
            "The policy yield moved from 4.50% to 4.75%, rising by 25 bps (+0.25 pp, or +5.56% relative).\n"
            "Service availability slipped from 99.99% to 99.50%, a 0.49 percentage point drop (-49 bps).\n"
        )
        self.assertEqual(lint_quant_units(good_prose), [])
        self.assertEqual(lint_draft_arithmetic(good_prose), [])

        with tempfile.TemporaryDirectory() as tmp:
            draft = Path(tmp) / "rates.md"
            draft.write_text(bad_prose, encoding="utf-8")
            rep = run_redline(draft, strict=True)
            self.assertFalse(rep["ok"])
            unit_findings = [f for f in rep["findings"] if f["kind"] == "UNIT_MISMATCH"]
            self.assertEqual(len(unit_findings), 3)

    # --- (b) Table scale-header awareness ---

    def test_table_scale_headers_unit_and_redline_reconcile(self) -> None:
        hdrs = detect_table_scale_headers(
            "Table 1. Payrolls (in thousands)\n"
            "Table 2. Consolidated Revenue ($ in millions)\n"
            "Table 3. Sovereign Debt (in billions)\n"
        )
        self.assertEqual([h.multiplier for h in hdrs], [Decimal("1000"), Decimal("1000000"), Decimal("1000000000")])
        self.assertEqual([h.currency for h in hdrs], [None, "$", None])

        ok1, val1, st1 = reconcile_table_value("31,000", "31", scale_header_text="Nonfarm payrolls (in thousands)")
        self.assertTrue(ok1)
        self.assertEqual(val1, Decimal("31000"))
        self.assertEqual(st1, "HELD")

        ok2, val2, st2 = reconcile_table_value("$1.42B", "1,420", scale_header_text="Revenue ($ in millions)")
        self.assertTrue(ok2)
        self.assertEqual(val2, Decimal("1420000000"))
        self.assertEqual(st2, "HELD")

        ok3, val3, st3 = reconcile_table_value("$1,420M", "$1.42B")
        self.assertTrue(ok3)
        self.assertEqual(val3, Decimal("1420000000"))
        self.assertEqual(st3, "HELD")

        ok4, val4, st4 = reconcile_table_value("-$42.5M", "(42.5)", scale_header_text="Operating loss ($ in millions)")
        self.assertTrue(ok4)
        self.assertEqual(val4, Decimal("-42500000"))
        self.assertEqual(st4, "HELD")

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            receipts = t / "receipts"
            receipts.mkdir()
            (receipts / "financials.md").write_text(
                "# Quarterly Financial Table ($ in millions)\n\n"
                "Cloud segment revenue totaled 1,420 in Q3 2026.\n"
                "Operating income in the retail division was (42.5) during Q3 2026.\n",
                encoding="utf-8",
            )
            draft = t / "brief.md"
            draft.write_text(
                "Cloud segment revenue totaled $1.42B in Q3 2026 [S001].\n"
                "Operating income in the retail division was ($42.5M) during Q3 2026 [S001].\n",
                encoding="utf-8",
            )
            lock_path = t / "draft.claims.lock"
            rep = run_redline(draft, receipts_dir=receipts, lock_path=lock_path, strict=True)
            self.assertTrue(rep["ok"], f"Unexpected findings: {rep['findings']}")
            self.assertEqual(rep["locked_claims_count"], 2)

            # Tier 3 recheck against same scaled table confirms both claims HELD
            recheck = run_recheck(lock_path, receipts)
            self.assertTrue(recheck["ok"], f"Unexpected stale claims: {recheck['stale_claims']}")
            self.assertEqual(recheck["held_count"], 2)

    # --- (c) Accounting parenthetical negatives + k/M/B/T suffixes ---

    def test_accounting_parenthetical_negatives_and_suffixes(self) -> None:
        self.assertEqual(parse_accounting_decimal("(1,250.00)"), (Decimal("-1250.00"), "count"))
        self.assertEqual(parse_accounting_decimal("($42.5M)"), (Decimal("-42500000"), "$"))
        self.assertEqual(parse_accounting_decimal("$1,420M"), (Decimal("1420000000"), "$"))
        self.assertEqual(parse_accounting_decimal("$1.42B"), (Decimal("1420000000"), "$"))
        self.assertEqual(parse_accounting_decimal("$2.5T"), (Decimal("2500000000000"), "$"))
        self.assertEqual(parse_accounting_decimal("42.5k"), (Decimal("42500"), "count"))
        with self.assertRaises(ValueError):
            parse_accounting_decimal(42.5)  # float refused

        nums = extract_numbers(
            "Operating loss was ($42.5M) and cash adjustment was (1,250.00); "
            "enterprise valuation reached $1.42B, or $1,420M, in a $2.5T market with 12.5k accounts."
        )
        pairs = [(n.raw, n.value, n.unit, n.sign) for n in nums]
        self.assertIn(("($42.5M)", Decimal("-42500000"), "$", -1), pairs)
        self.assertIn(("(1,250.00)", Decimal("-1250.00"), "count", -1), pairs)
        self.assertIn(("$1.42B", Decimal("1420000000"), "$", 1), pairs)
        self.assertIn(("$1,420M", Decimal("1420000000"), "$", 1), pairs)
        self.assertIn(("$2.5T", Decimal("2500000000000"), "$", 1), pairs)
        self.assertIn(("12.5k", Decimal("12500"), "count", 1), pairs)

        # Benign parens must NOT become accounting negatives
        benign = extract_numbers("In (2026), steps (1) and (2) grew modestly (5%) via (202) 691-5200 with (+31,000).")
        self.assertFalse(any(n.sign < 0 for n in benign), f"Unexpected negative in benign text: {benign}")

    # --- (d) Power vs energy unit mismatch ---

    def test_power_vs_energy_unit_mismatch_structured_prose_and_receipts(self) -> None:
        # Cross-dimension mismatches flagged
        for du, su in (("MW", "MWh"), ("MWh", "MW"), ("GW", "GWh"), ("kW", "kWh")):
            res = check_power_energy_unit_consistency(
                draft_value="500", draft_unit=du, source_value="500", source_unit=su
            )
            self.assertEqual([r.code for r in res], [POWER_ENERGY_UNIT_MISMATCH])

        # Same-dimension conversions pass exactly
        self.assertEqual(
            check_power_energy_unit_consistency(
                draft_value="1", draft_unit="MW", source_value="1000", source_unit="kW"
            ),
            [],
        )
        self.assertEqual(
            check_power_energy_unit_consistency(
                draft_value="1.5", draft_unit="GWh", source_value="1500", source_unit="MWh"
            ),
            [],
        )

        # In-prose semantic mismatch detection
        bad = (
            "The solar array generated 500 MW during July.\n"
            "The turbine has a nameplate capacity of 1.2 GWh.\n"
        )
        qf = lint_quant_units(bad)
        self.assertEqual(len(qf), 2)
        self.assertTrue(all(f.code == POWER_ENERGY_UNIT_MISMATCH for f in qf))

        # Valid energy/power prose stays quiet
        good = (
            "The solar array generated 500 MWh during July.\n"
            "The turbine has a nameplate capacity of 1.2 GW.\n"
            "The grid battery is rated at 100 MW / 400 MWh with storage capacity of 400 MWh.\n"
            "The peaker plant delivered 200 MW for 4 hours.\n"
        )
        self.assertEqual(lint_quant_units(good), [])

        # Receipt-backed Tier 2 mismatch (draft '250 MW' vs receipt '250 MWh')
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            receipts = t / "receipts"
            receipts.mkdir()
            (receipts / "grid_report.md").write_text(
                "The Moss Landing battery dispatched 250 MWh to the evening peak on August 12.\n",
                encoding="utf-8",
            )
            draft = t / "energy_draft.md"
            draft.write_text(
                "The Moss Landing battery dispatched 250 MW to the evening peak on August 12 [S001].\n",
                encoding="utf-8",
            )
            rep = run_redline(draft, receipts_dir=receipts, strict=True)
            self.assertFalse(rep["ok"])
            self.assertIn("UNIT_MISMATCH", [f["kind"] for f in rep["findings"]])

    # --- (e) Statistical suppression / missing-value tokens -> UNVERIFIABLE (never 0) ---

    def test_suppressed_tokens_classified_unverifiable_never_zero(self) -> None:
        suppressed = ("(NA)", "(D)", "(S)", "N/A", "—", "-", "*", "–", "NA")
        for tok in suppressed:
            self.assertTrue(is_suppressed_value(tok), f"Expected suppressed: {tok!r}")
            cell = parse_quant_cell(tok)
            self.assertEqual(cell.status, QUANT_UNVERIFIABLE)
            self.assertIsNone(cell.value)
            self.assertEqual(classify_cell_claim_against_receipt("0", tok), QUANT_UNVERIFIABLE)
            self.assertEqual(classify_cell_claim_against_receipt("42", tok), QUANT_UNVERIFIABLE)
            with self.assertRaises(ValueError):
                to_decimal(tok)
            with self.assertRaises(ValueError):
                parse_accounting_decimal(tok)

        # Numeric 0 is NOT suppressed
        self.assertFalse(is_suppressed_value("0"))
        zero_cell = parse_quant_cell("0")
        self.assertEqual(zero_cell.status, "NUMERIC")
        self.assertEqual(zero_cell.value, Decimal("0"))
        self.assertEqual(classify_cell_claim_against_receipt("0", "0"), "HELD")

        # Tier 2 redline flags coercing suppressed receipt cell (D) to 0
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            receipts = t / "receipts"
            receipts.mkdir()
            (receipts / "county_table.md").write_text(
                "Alpine County semiconductor employment in October 2026 was reported as (D) due to disclosure rules.\n",
                encoding="utf-8",
            )
            draft_zero = t / "draft_zero.md"
            draft_zero.write_text(
                "Alpine County semiconductor employment in October 2026 was 0 jobs [S001].\n",
                encoding="utf-8",
            )
            rep = run_redline(draft_zero, receipts_dir=receipts, strict=True)
            self.assertFalse(rep["ok"])
            sup_findings = [f for f in rep["findings"] if f["kind"] == "SUPPRESSED_VALUE_AS_ZERO"]
            self.assertEqual(len(sup_findings), 1)
            self.assertEqual(sup_findings[0]["details"]["classification"], "UNVERIFIABLE")
            self.assertEqual(sup_findings[0]["details"]["suppression_token"], "(D)")
            self.assertEqual(rep["locked_claims_count"], 0)

        # Tier 3 recheck: previously locked claim (even 0!) against new suppressed filing -> UNVERIFIABLE
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            v1 = t / "v1"
            v2 = t / "v2"
            v1.mkdir()
            v2.mkdir()
            (v1 / "county_v1.md").write_text(
                "QCEW Regional Labor Bulletin — Release 2026-10.\n"
                "Table 4 tracks quarterly county industry employment across small rural jurisdictions.\n"
                "Alpine County semiconductor payroll change in October 2026 stood at 0 jobs.\n",
                encoding="utf-8",
            )
            (v2 / "county_v2.md").write_text(
                "QCEW Regional Labor Bulletin — Revised Release 2026-11.\n"
                "Disclosure review updated several small-cell county rows.\n"
                "Alpine County semiconductor payroll change in October 2026 is withheld as (D) pending disclosure review.\n",
                encoding="utf-8",
            )
            draft = t / "draft.md"
            draft.write_text(
                "Analysts reviewing the rural tech cluster noted flat hiring.\n"
                "Alpine County semiconductor payroll change in October 2026 was 0 jobs [S001].\n",
                encoding="utf-8",
            )
            lock_path = t / "draft.claims.lock"
            rep = run_redline(draft, receipts_dir=v1, lock_path=lock_path, strict=True)
            self.assertTrue(rep["ok"], rep["findings"])
            self.assertEqual(rep["locked_claims_count"], 1)

            recheck = run_recheck(lock_path, v2)
            self.assertFalse(recheck["ok"])
            self.assertEqual(recheck["held_count"], 0)
            self.assertEqual(recheck["claims"][0]["status"], "UNVERIFIABLE")
            self.assertIn("(D)", recheck["claims"][0]["detail"])
            self.assertIn("never coerced to 0", recheck["claims"][0]["detail"])


class TestQuantG6Regressions(unittest.TestCase):
    """Explicit regression tests for every Cross-Lab G6 finding."""

    def test_p1_governing_scale_header_scoping_and_recheck_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            receipts = t / "receipts"
            receipts.mkdir()
            (receipts / "multi_table.md").write_text(
                "# Table 1: Cloud Segment ($ in millions)\n\n"
                "Cloud segment revenue totaled 31 in Q3 2026.\n\n"
                "# Table 2: Retail Segment ($ in billions)\n\n"
                "Retail segment revenue totaled 5 in Q3 2026.\n",
                encoding="utf-8",
            )
            # Cloud row 31 under ($ in millions) MUST NOT verify $31B using Table 2's billions header
            bad_draft = t / "bad.md"
            bad_draft.write_text("Cloud segment revenue totaled $31B in Q3 2026 [S001].\n", encoding="utf-8")
            bad_rep = run_redline(bad_draft, receipts_dir=receipts, strict=True)
            self.assertFalse(bad_rep["ok"])
            self.assertIn("NUMERIC_DRIFT", [f["kind"] for f in bad_rep["findings"]])

            # Payroll table (in thousands): unchanged 31 locks as 31000 and rechecks HELD (not MAGNITUDE_DRIFT)
            pay_dir = t / "payrolls"
            pay_dir.mkdir()
            (pay_dir / "bls.md").write_text(
                "# Table A: Payroll Gains (in thousands)\n\n"
                "Manufacturing payrolls gained 31 in October 2026.\n",
                encoding="utf-8",
            )
            pay_draft = t / "pay_draft.md"
            pay_draft.write_text("Manufacturing payrolls gained 31,000 in October 2026 [S001].\n", encoding="utf-8")
            lock_path = t / "pay.claims.lock"
            pay_rep = run_redline(pay_draft, receipts_dir=pay_dir, lock_path=lock_path, strict=True)
            self.assertTrue(pay_rep["ok"], pay_rep["findings"])
            recheck = run_recheck(lock_path, pay_dir)
            self.assertTrue(recheck["ok"], recheck["stale_claims"])
            self.assertEqual(recheck["held_count"], 1)

    def test_p1_scaled_accounting_loss_seals_scaled_signed_value_and_rechecks_held(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            receipts = t / "receipts"
            receipts.mkdir()
            (receipts / "income.md").write_text(
                "# Consolidated Income Statement ($ in millions)\n\n"
                "Retail division operating income was (42.5) during Q3 2026.\n",
                encoding="utf-8",
            )
            draft = t / "draft.md"
            draft.write_text(
                "Retail division operating loss was $42.5M during Q3 2026 [S001].\n",
                encoding="utf-8",
            )
            lock_path = t / "loss.claims.lock"
            rep = run_redline(draft, receipts_dir=receipts, lock_path=lock_path, strict=True)
            self.assertTrue(rep["ok"], rep["findings"])
            lock_doc = json.loads(lock_path.read_text(encoding="utf-8"))
            self.assertEqual(Decimal(lock_doc["claims"][0]["signed_value"]), Decimal("-42500000"))
            self.assertEqual(lock_doc["claims"][0]["sign"], -1)
            recheck = run_recheck(lock_path, receipts)
            self.assertTrue(recheck["ok"], recheck["stale_claims"])
            self.assertEqual(recheck["held_count"], 1)

    def test_p1_unrelated_zero_cannot_verify_suppressed_metric_and_bare_na_caught(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            receipts = t / "receipts"
            receipts.mkdir()
            (receipts / "mixed.md").write_text(
                "Alpine County semiconductor employment was (D), while mining employment recorded 0 jobs in October 2026.\n"
                "Alpine County aerospace employment was reported as NA in October 2026.\n",
                encoding="utf-8",
            )
            draft_semi = t / "semi.md"
            draft_semi.write_text(
                "Alpine County semiconductor employment was 0 jobs in October 2026 [S001].\n",
                encoding="utf-8",
            )
            rep_semi = run_redline(draft_semi, receipts_dir=receipts, strict=True)
            self.assertFalse(rep_semi["ok"])
            self.assertIn("SUPPRESSED_VALUE_AS_ZERO", [f["kind"] for f in rep_semi["findings"]])
            self.assertEqual(rep_semi["locked_claims_count"], 0)

            draft_aero = t / "aero.md"
            draft_aero.write_text(
                "Alpine County aerospace employment was 0 jobs in October 2026 [S001].\n",
                encoding="utf-8",
            )
            rep_aero = run_redline(draft_aero, receipts_dir=receipts, strict=True)
            self.assertFalse(rep_aero["ok"])
            self.assertIn("SUPPRESSED_VALUE_AS_ZERO", [f["kind"] for f in rep_aero["findings"]])

    def test_p1_sre_renewal_brief_pins_c003_and_halts_on_c003_only_revision(self) -> None:
        import shutil

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            feed = t / "feed"
            shutil.copytree(SRE_ROOT / "telemetry_quiet", feed)
            snap = feed / "prometheus_slo_snapshot.json"
            data = json.loads(snap.read_text(encoding="utf-8"))
            data["slo_p99_target_ms"] = 160
            data["revision"] = (
                "Regional checkout pods p99 latency objective was revised from 180 ms to 160 ms "
                "across the November 28 observation window."
            )
            snap.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
            rec = run_reconcile(
                lock_path=SRE_ROOT / "draft.claims.lock",
                feed_dir=feed,
                falsifier_spec_path=SRE_ROOT / "falsifier.json",
                evidence_json_path=SRE_ROOT / "evidence_quiet.json",
                as_of_utc="2026-11-28T14:00:00Z",
                now_utc="2026-11-29T18:05:00Z",
                out_path=t / "reconcile.json",
                state_dir=t / "state",
            )
            self.assertEqual(rec["disposition"], "REVISED")
            recall = run_recall(
                reconcile_path=t / "reconcile.json",
                lock_path=SRE_ROOT / "draft.claims.lock",
                scan_dir=SRE_ROOT / "downstream",
                manifest_path=t / "recall.json",
                state_dir=t / "state",
            )
            statuses = {row["rel_path"]: row["status"] for row in recall["files"]}
            self.assertEqual(statuses["customer_renewal_brief.md"], "HALT")
            self.assertEqual(statuses["runbook.md"], "SHIP")

    def test_p1_linear_time_on_adversarial_whitespace_inputs(self) -> None:
        import time

        evil = "(" + " " * 5000 + "in" + " " * 5000 + "millions!"
        t0 = time.monotonic()
        self.assertEqual(detect_table_scale_headers(evil), [])
        with self.assertRaises(ValueError):
            parse_accounting_decimal("(" + " " * 500 + "$123!")
        self.assertLess(time.monotonic() - t0, 0.2)

    def test_p2_parenthetical_measurement_not_negative(self) -> None:
        nums = extract_numbers("Transfer time improved (5.0 ms) during testing.")
        self.assertEqual(len(nums), 1)
        self.assertEqual(nums[0].value, Decimal("5.0"))
        self.assertEqual(nums[0].unit, "ms")
        self.assertEqual(nums[0].sign, 1)

    def test_p2_rate_lint_clause_isolation_zero_baseline_and_exact_boundary(self) -> None:
        # Cross-clause unrelated metric must NOT trigger false positive
        unrelated = "Default rates moved from 4% to 5%, while revenue grew 10%."
        self.assertEqual(lint_quant_units(unrelated), [])

        # Undefined relative % from 0% baseline MUST be flagged
        zero_base = "Utilization rose by 42% from 0% to 5%."
        self.assertEqual([f.code for f in lint_quant_units(zero_base)], [BPS_PP_RELATIVE_PCT_CONFLATION])

        # Exact Decimal boundary: 100.500000000000000000000000000000000001 bps > 100 + 0.5 MUST fail
        boundary = check_rate_delta_units(
            before_pct="1.00",
            after_pct="2.00",
            claimed_change="100.500000000000000000000000000000000001",
            claimed_unit="bps",
        )
        self.assertEqual([f.code for f in boundary], [BPS_PP_RELATIVE_PCT_CONFLATION])

    def test_p2_power_energy_same_dim_drift_and_local_dual_exemption(self) -> None:
        # Same sentence has valid dual spec 20 MW / 40 MWh AND separate 1 GWh nameplate-capacity error
        mixed = "The battery is rated 20 MW / 40 MWh and the adjacent turbine has a nameplate capacity of 1 GWh."
        self.assertEqual([f.code for f in lint_quant_units(mixed)], [POWER_ENERGY_UNIT_MISMATCH])

        # Cited 3 MWh vs 2,500 kWh (2.5 MWh) MUST trigger NUMERIC_DRIFT
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            receipts = t / "receipts"
            receipts.mkdir()
            (receipts / "grid.md").write_text(
                "The substation battery delivered 2,500 kWh during the evening peak.\n",
                encoding="utf-8",
            )
            draft = t / "draft.md"
            draft.write_text(
                "The substation battery delivered 3 MWh during the evening peak [S001].\n",
                encoding="utf-8",
            )
            rep = run_redline(draft, receipts_dir=receipts, strict=True)
            self.assertFalse(rep["ok"])
            self.assertIn("NUMERIC_DRIFT", [f["kind"] for f in rep["findings"]])

    def test_r2_all_nine_regressions(self) -> None:
        import time

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            # R2 P1 #1: Unrelated 0 under (in thousands) must NOT verify suppressed (D) metric
            r1 = t / "r1"
            r1.mkdir()
            (r1 / "table.md").write_text(
                "# Table 1: Regional Jobs (in thousands)\n\n"
                "Alpine County semiconductor employment was (D), while mining employment recorded 0 in October 2026.\n",
                encoding="utf-8",
            )
            d1 = t / "d1.md"
            d1.write_text("Alpine County semiconductor employment was 0 jobs in October 2026 [S001].\n", encoding="utf-8")
            rep1 = run_redline(d1, receipts_dir=r1, strict=True)
            self.assertFalse(rep1["ok"])
            self.assertIn("SUPPRESSED_VALUE_AS_ZERO", [f["kind"] for f in rep1["findings"]])
            self.assertEqual(rep1["locked_claims_count"], 0)

            # R2 P1 #2: Scale header does NOT leak into next unscaled table
            r2 = t / "r2"
            r2.mkdir()
            (r2 / "tables.md").write_text(
                "# Table 1: Cloud ($ in millions)\n\n"
                "Cloud segment revenue totaled $31 in Q3 2026.\n\n"
                "# Table 2: Retail\n\n"
                "Retail segment fee totaled $31 in Q3 2026.\n",
                encoding="utf-8",
            )
            d2 = t / "d2.md"
            d2.write_text("Retail segment fee totaled $31M in Q3 2026 [S001].\n", encoding="utf-8")
            rep2 = run_redline(d2, receipts_dir=r2, strict=True)
            self.assertFalse(rep2["ok"])
            self.assertIn("NUMERIC_DRIFT", [f["kind"] for f in rep2["findings"]])

            # R2 P1 #3: Raw equality does NOT bypass governing scale in redline or recheck
            d3 = t / "d3.md"
            d3.write_text("Cloud segment revenue totaled $31 in Q3 2026 [S001].\n", encoding="utf-8")
            rep3 = run_redline(d3, receipts_dir=r2, strict=True)
            self.assertFalse(rep3["ok"])
            self.assertIn("NUMERIC_DRIFT", [f["kind"] for f in rep3["findings"]])

            p_v1 = t / "pv1"
            p_v2 = t / "pv2"
            p_v1.mkdir()
            p_v2.mkdir()
            (p_v1 / "p.md").write_text(
                "# Table A (in thousands)\n\nManufacturing payrolls gained 31 in October 2026.\n",
                encoding="utf-8",
            )
            (p_v2 / "p.md").write_text(
                "# Table A (in thousands)\n\nManufacturing payrolls gained 31,000 in October 2026.\n",
                encoding="utf-8",
            )
            pd = t / "pd.md"
            pd.write_text("Manufacturing payrolls gained 31,000 in October 2026 [S001].\n", encoding="utf-8")
            plock = t / "p.lock"
            prep = run_redline(pd, receipts_dir=p_v1, lock_path=plock, strict=True)
            self.assertTrue(prep["ok"], prep["findings"])
            precheck = run_recheck(plock, p_v2)
            self.assertFalse(precheck["ok"])
            self.assertEqual(precheck["claims"][0]["status"], "MAGNITUDE_DRIFT")

            # R2 P1 #4: Padded accounting parens ( 42.5 ) stay negative
            r4 = t / "r4"
            r4.mkdir()
            (r4 / "inc.md").write_text(
                "# Income ($ in millions)\n\nRetail division operating income was ( 42.5 ) in Q3 2026.\n",
                encoding="utf-8",
            )
            d4 = t / "d4.md"
            d4.write_text("Retail division operating income was $42.5M in Q3 2026 [S001].\n", encoding="utf-8")
            rep4 = run_redline(d4, receipts_dir=r4, strict=True)
            self.assertFalse(rep4["ok"])
            self.assertIn("NUMERIC_DRIFT", [f["kind"] for f in rep4["findings"]])
            self.assertTrue(rep4["findings"][0]["details"]["sign_flip"])

        # R2 P2 #5: Linear scaling on large parenthesized rows (no O(n^2) prefix slicing)
        big_row = " | ".join(["(1,250.00)"] * 4000)
        t0 = time.monotonic()
        extracted = extract_numbers(big_row)
        elapsed = time.monotonic() - t0
        self.assertEqual(len(extracted), 4000)
        self.assertLess(elapsed, 1.0)

        # R2 P2 #6: Independent clauses joined by 'and' do not cross-pair
        self.assertEqual(lint_quant_units("Default rates moved from 4% to 5% and revenue grew 10%."), [])

        # R2 P2 #7: >12 fractional digits parsed and flagged at exact boundary
        self.assertEqual(
            [f.code for f in lint_quant_units("Rates moved from 1% to 2%, rising by 100.5000000000001 bps.")],
            [BPS_PP_RELATIVE_PCT_CONFLATION],
        )

        # R2 P2 #8: 0% -> 0% claimed as 0% relative change is undefined and flagged
        self.assertEqual(
            [f.code for f in check_rate_delta_units(before_pct="0", after_pct="0", claimed_change="0", claimed_unit="%")],
            [BPS_PP_RELATIVE_PCT_CONFLATION],
        )

        # R2 P2 #9: Duration in another clause does NOT exempt a power unit in an energy context
        self.assertEqual(
            [f.code for f in lint_quant_units("The utility consumed 5 MW, and the generator ran for 2 hours.")],
            [POWER_ENERGY_UNIT_MISMATCH],
        )

    def test_r3_all_eleven_regressions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            # R3 P1 #1: Explicit revision phrase under (in thousands) scales target before comparison
            rv1 = t / "rv1"
            rv2 = t / "rv2"
            rv1.mkdir()
            rv2.mkdir()
            (rv1 / "p.md").write_text(
                "# Table A (in thousands)\n\nManufacturing payrolls gained 31 in October 2026.\n",
                encoding="utf-8",
            )
            (rv2 / "p.md").write_text(
                "# Table A (in thousands)\n\nManufacturing payrolls were revised from 31 to 31,000 in October 2026.\n",
                encoding="utf-8",
            )
            pd = t / "pd.md"
            pd.write_text("Manufacturing payrolls gained 31,000 in October 2026 [S001].\n", encoding="utf-8")
            plock = t / "p.lock"
            self.assertTrue(run_redline(pd, receipts_dir=rv1, lock_path=plock, strict=True)["ok"])
            rec = run_recheck(plock, rv2)
            self.assertFalse(rec["ok"])
            self.assertEqual(rec["claims"][0]["status"], "MAGNITUDE_DRIFT")

            # R3 P1 #2: Draft sentence mentioning another industry in second clause still catches suppressed zero
            r_sup = t / "r_sup"
            r_sup.mkdir()
            (r_sup / "s.md").write_text(
                "Alpine County semiconductor employment was (D), while mining employment was 0 in October 2026.\n",
                encoding="utf-8",
            )
            d_sup = t / "d_sup.md"
            d_sup.write_text(
                "Alpine County semiconductor employment was 0 jobs while mining employment was weak in October 2026 [S001].\n",
                encoding="utf-8",
            )
            rep_sup = run_redline(d_sup, receipts_dir=r_sup, strict=True)
            self.assertFalse(rep_sup["ok"])
            self.assertIn("SUPPRESSED_VALUE_AS_ZERO", [f["kind"] for f in rep_sup["findings"]])

            # R3 P1 #3: Setext headings ('===') reset governing scale headers
            r_setext = t / "r_setext"
            r_setext.mkdir()
            (r_setext / "st.md").write_text(
                "Cloud ($ in millions)\n"
                "=====================\n\n"
                "Cloud segment revenue totaled $31 in Q3 2026.\n\n"
                "Retail\n"
                "======\n\n"
                "Retail segment fee totaled $31 in Q3 2026.\n",
                encoding="utf-8",
            )
            d_setext = t / "d_setext.md"
            d_setext.write_text("Retail segment fee totaled $31M in Q3 2026 [S001].\n", encoding="utf-8")
            rep_setext = run_redline(d_setext, receipts_dir=r_setext, strict=True)
            self.assertFalse(rep_setext["ok"])
            self.assertIn("NUMERIC_DRIFT", [f["kind"] for f in rep_setext["findings"]])

            # R3 P1 #4: Bare parenthesized integer (42) under ($ in millions) is negative -$42M
            r_int = t / "r_int"
            r_int.mkdir()
            (r_int / "i.md").write_text(
                "# Income ($ in millions)\n\nRetail division operating income was (42) in Q3 2026.\n",
                encoding="utf-8",
            )
            d_int = t / "d_int.md"
            d_int.write_text("Retail division operating income was $42M in Q3 2026 [S001].\n", encoding="utf-8")
            rep_int = run_redline(d_int, receipts_dir=r_int, strict=True)
            self.assertFalse(rep_int["ok"])
            self.assertIn("NUMERIC_DRIFT", [f["kind"] for f in rep_int["findings"]])
            self.assertTrue(rep_int["findings"][0]["details"]["sign_flip"])

            # R3 P1 #5: Padded explicit suffix ($42.5M ) is NOT double-scaled under ($ in millions)
            r_pad = t / "r_pad"
            r_pad.mkdir()
            (r_pad / "pad.md").write_text(
                "# Income ($ in millions)\n\nRetail division operating income was ($42.5M ) in Q3 2026.\n",
                encoding="utf-8",
            )
            d_pad = t / "d_pad.md"
            d_pad.write_text("Retail division operating loss was $42.5T in Q3 2026 [S001].\n", encoding="utf-8")
            rep_pad = run_redline(d_pad, receipts_dir=r_pad, strict=True)
            self.assertFalse(rep_pad["ok"])
            self.assertIn("NUMERIC_DRIFT", [f["kind"] for f in rep_pad["findings"]])

            # R3 P1 #6: Non-scaled unit (%) under ($ in millions) still detects NUMERIC_DRIFT
            r_pct = t / "r_pct"
            r_pct.mkdir()
            (r_pct / "pct.md").write_text(
                "# Summary ($ in millions)\n\nGross margin for Cloud stood at 12% in Q3 2026.\n",
                encoding="utf-8",
            )
            d_pct = t / "d_pct.md"
            d_pct.write_text("Gross margin for Cloud stood at 22% in Q3 2026 [S001].\n", encoding="utf-8")
            rep_pct = run_redline(d_pct, receipts_dir=r_pct, strict=True)
            self.assertFalse(rep_pct["ok"])
            self.assertIn("NUMERIC_DRIFT", [f["kind"] for f in rep_pct["findings"]])

            # R3 P2 #8: Base W vs Wh caught as UNIT_MISMATCH
            r_w = t / "r_w"
            r_w.mkdir()
            (r_w / "w.md").write_text("The portable battery pack delivered 250 Wh in testing.\n", encoding="utf-8")
            d_w = t / "d_w.md"
            d_w.write_text("The portable battery pack delivered 250 W in testing [S001].\n", encoding="utf-8")
            rep_w = run_redline(d_w, receipts_dir=r_w, strict=True)
            self.assertFalse(rep_w["ok"])
            self.assertIn("UNIT_MISMATCH", [f["kind"] for f in rep_w["findings"]])

        # R3 P1 #7: reconcile_table_value does NOT hold raw "$31" under "($ in millions)"
        ok_raw, val_raw, st_raw = reconcile_table_value("$31", "$31", scale_header_text="Revenue ($ in millions)")
        self.assertFalse(ok_raw)
        self.assertEqual(val_raw, Decimal("31000000"))
        self.assertEqual(st_raw, "MAGNITUDE_DRIFT")

        # R3 P2 #8: Base W vs Wh prose check
        self.assertEqual(
            [f.code for f in lint_quant_units("The charger consumed 250 W during the cycle.")],
            [POWER_ENERGY_UNIT_MISMATCH],
        )

        # R3 P2 #9: 'and a competing bank' splits cleanly
        self.assertEqual(
            lint_quant_units("Default rates moved from 4% to 5%, and a competing bank grew 10%."),
            [],
        )

        # R3 P2 #10: causal 'because' clause does not exempt power unit in energy context
        self.assertEqual(
            [f.code for f in lint_quant_units("The utility consumed 5 MW because the generator ran for 2 hours.")],
            [POWER_ENERGY_UNIT_MISMATCH],
        )

        # R3 P2 #11: Negative baseline -2% -> -1% gives -50% relative change (not direction mismatch)
        self.assertEqual(
            check_rate_delta_units(before_pct="-2", after_pct="-1", claimed_change="-50", claimed_unit="%"),
            [],
        )

    def test_r4_all_seven_regressions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            # R4 P1 #1: Compact suffixes ($42k and ($42.5m )) are NOT double-scaled under ($ in millions)
            r_k = t / "r_k"
            r_k.mkdir()
            (r_k / "inc.md").write_text(
                "# Income ($ in millions)\n\nRetail division operating income was $42k in Q3 2026.\n",
                encoding="utf-8",
            )
            d_k = t / "d_k.md"
            d_k.write_text("Retail division operating income was $42B in Q3 2026 [S001].\n", encoding="utf-8")
            rep_k = run_redline(d_k, receipts_dir=r_k, strict=True)
            self.assertFalse(rep_k["ok"])
            self.assertIn("NUMERIC_DRIFT", [f["kind"] for f in rep_k["findings"]])

            r_m = t / "r_m"
            r_m.mkdir()
            (r_m / "inc.md").write_text(
                "# Income ($ in millions)\n\nRetail division operating income was ($42.5m ) in Q3 2026.\n",
                encoding="utf-8",
            )
            d_m = t / "d_m.md"
            d_m.write_text("Retail division operating loss was $42.5T in Q3 2026 [S001].\n", encoding="utf-8")
            rep_m = run_redline(d_m, receipts_dir=r_m, strict=True)
            self.assertFalse(rep_m["ok"])
            self.assertIn("NUMERIC_DRIFT", [f["kind"] for f in rep_m["findings"]])

            # Also verify structured helper does NOT double-scale $42k or ($42.5m )
            self.assertFalse(reconcile_table_value("$42B", "$42k", scale_header_text="Income ($ in millions)")[0])
            self.assertFalse(reconcile_table_value("-$42.5T", "($42.5m )", scale_header_text="Income ($ in millions)")[0])

            # R4 P1 #2: Sibling series in the same sentence must NOT verify a scaled claim for another division
            r_sib = t / "r_sib"
            r_sib.mkdir()
            (r_sib / "inc.md").write_text(
                "# Income ($ in millions)\n\n"
                "Cloud division operating income was $31 in Q3 2026, while Retail division operating income was $42 in Q3 2026.\n",
                encoding="utf-8",
            )
            d_sib = t / "d_sib.md"
            d_sib.write_text("Retail division operating income was $31M in Q3 2026 [S001].\n", encoding="utf-8")
            rep_sib = run_redline(d_sib, receipts_dir=r_sib, strict=True)
            self.assertFalse(rep_sib["ok"])
            self.assertIn("NUMERIC_DRIFT", [f["kind"] for f in rep_sib["findings"]])

            # R4 P1 #3: Scaling must NOT change unit ($31 cannot verify locked 31,000 jobs; 31000000% cannot verify 31)
            r_u1 = t / "r_u1"
            r_u2 = t / "r_u2"
            r_u1.mkdir()
            r_u2.mkdir()
            (r_u1 / "p.md").write_text(
                "# Payroll (in thousands)\n\nManufacturing payrolls gained 31 in October 2026.\n",
                encoding="utf-8",
            )
            (r_u2 / "p.md").write_text(
                "# Payroll (in thousands)\n\nManufacturing payrolls gained $31 in October 2026.\n",
                encoding="utf-8",
            )
            d_u = t / "d_u.md"
            d_u.write_text("Manufacturing payrolls gained 31,000 jobs in October 2026 [S001].\n", encoding="utf-8")
            l_u = t / "u.lock"
            self.assertTrue(run_redline(d_u, receipts_dir=r_u1, lock_path=l_u, strict=True)["ok"])
            rec_u = run_recheck(l_u, r_u2)
            self.assertFalse(rec_u["ok"])
            self.assertNotEqual(rec_u["claims"][0]["status"], "HELD")

            ok_pct_tbl, _val_pct_tbl, st_pct_tbl = reconcile_table_value(
                "31000000%", "31", scale_header_text="Revenue ($ in millions)"
            )
            self.assertFalse(ok_pct_tbl)
            self.assertEqual(st_pct_tbl, "UNIT_MISMATCH")

            # R4 P1 #4: Explicit revision from 31 to (D) must return UNVERIFIABLE, not HELD
            r_s1 = t / "r_s1"
            r_s2 = t / "r_s2"
            r_s1.mkdir()
            r_s2.mkdir()
            (r_s1 / "e.md").write_text(
                "# Employment (in thousands)\n\nAlpine County semiconductor employment was 31 in October 2026.\n",
                encoding="utf-8",
            )
            (r_s2 / "e.md").write_text(
                "# Employment (in thousands)\n\nAlpine County semiconductor employment was revised from 31 to (D) in October 2026.\n",
                encoding="utf-8",
            )
            d_s = t / "d_s.md"
            d_s.write_text("Alpine County semiconductor employment was 31,000 in October 2026 [S001].\n", encoding="utf-8")
            l_s = t / "s.lock"
            self.assertTrue(run_redline(d_s, receipts_dir=r_s1, lock_path=l_s, strict=True)["ok"])
            rec_s = run_recheck(l_s, r_s2)
            self.assertFalse(rec_s["ok"])
            self.assertEqual(rec_s["claims"][0]["status"], "UNVERIFIABLE")

        # R4 P2 #5: Exact relative change 100% -> 99% = 1% decrease passes cleanly
        self.assertEqual(
            lint_quant_units("The annual default rate moved from 100% to 99%, a 1% decrease."),
            [],
        )

        # R4 P2 #6: Power stated over sub-hour durations ('for 30 minutes') passes cleanly
        self.assertEqual(
            lint_quant_units("The satellite produced 400 W for 30 minutes."),
            [],
        )

        # R4 P2 #7: Structured cell parser accepts '250 W'
        cell_w = parse_quant_cell("250 W")
        self.assertEqual(cell_w.status, "NUMERIC")
        self.assertEqual(cell_w.value, Decimal("250"))
        self.assertEqual(cell_w.unit, "W")

    def test_r5_all_six_regressions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            # R5 P1 #1: Revision from 31 to em-dash '—' returns UNVERIFIABLE (not HELD)
            r_d1 = t / "r_d1"
            r_d2 = t / "r_d2"
            r_d1.mkdir()
            r_d2.mkdir()
            (r_d1 / "e.md").write_text(
                "# Employment (in thousands)\n\nAlpine County semiconductor employment was 31 in October 2026.\n",
                encoding="utf-8",
            )
            (r_d2 / "e.md").write_text(
                "# Employment (in thousands)\n\nAlpine County semiconductor employment was revised from 31 to — in October 2026.\n",
                encoding="utf-8",
            )
            d_d = t / "d_d.md"
            d_d.write_text("Alpine County semiconductor employment was 31,000 in October 2026 [S001].\n", encoding="utf-8")
            l_d = t / "d.lock"
            self.assertTrue(run_redline(d_d, receipts_dir=r_d1, lock_path=l_d, strict=True)["ok"])
            rec_d = run_recheck(l_d, r_d2)
            self.assertFalse(rec_d["ok"])
            self.assertEqual(rec_d["claims"][0]["status"], "UNVERIFIABLE")

            # R5 P1 #2: Currency header ($ in thousands) must NOT verify a job count (31,000 jobs)
            r_c1 = t / "r_c1"
            r_c2 = t / "r_c2"
            r_c1.mkdir()
            r_c2.mkdir()
            (r_c1 / "p.md").write_text(
                "# Payroll (in thousands)\n\nManufacturing payrolls gained 31 in October 2026.\n",
                encoding="utf-8",
            )
            (r_c2 / "p.md").write_text(
                "# Payroll ($ in thousands)\n\nManufacturing payrolls gained 31 in October 2026.\n",
                encoding="utf-8",
            )
            d_c = t / "d_c.md"
            d_c.write_text("Manufacturing payrolls gained 31,000 jobs in October 2026 [S001].\n", encoding="utf-8")
            l_c = t / "c.lock"
            self.assertTrue(run_redline(d_c, receipts_dir=r_c1, lock_path=l_c, strict=True)["ok"])
            rec_c = run_recheck(l_c, r_c2)
            self.assertFalse(rec_c["ok"])
            self.assertNotEqual(rec_c["claims"][0]["status"], "HELD")

            # R5 P1 #3: Shared-predicate scaled figures ('$31 for Cloud and $42 for Retail') isolate per series
            r_sp = t / "r_sp"
            r_sp.mkdir()
            (r_sp / "inc.md").write_text(
                "# Income ($ in millions)\n\nOperating income was $31 for Cloud and $42 for Retail in Q3 2026.\n",
                encoding="utf-8",
            )
            d_sp = t / "d_sp.md"
            d_sp.write_text("Retail division operating income was $31M in Q3 2026 [S001].\n", encoding="utf-8")
            rep_sp = run_redline(d_sp, receipts_dir=r_sp, strict=True)
            self.assertFalse(rep_sp["ok"])
            self.assertIn("NUMERIC_DRIFT", [f["kind"] for f in rep_sp["findings"]])

            # R5 P1 #4: Power conversion must NOT cross equipment (75 MW battery vs 250 kW solar)
            r_pe = t / "r_pe"
            r_pe.mkdir()
            (r_pe / "grid.md").write_text(
                "The battery is rated 75 MW, while the solar array is rated 250 kW.\n",
                encoding="utf-8",
            )
            d_pe = t / "d_pe.md"
            d_pe.write_text("The battery is rated 0.25 MW [S001].\n", encoding="utf-8")
            rep_pe = run_redline(d_pe, receipts_dir=r_pe, strict=True)
            self.assertFalse(rep_pe["ok"])
            self.assertIn("NUMERIC_DRIFT", [f["kind"] for f in rep_pe["findings"]])

            # R5 P2 #6: Noun-first rate phrasing ('an increase of 25%' / 'a relative increase of 25%') caught
            for phrasing in ("an increase of 25%", "a relative increase of 25%"):
                d_rt = t / f"rt_{len(phrasing)}.md"
                d_rt.write_text(f"The default rate moved from 4.5% to 4.75%, {phrasing}.\n", encoding="utf-8")
                rep_rt = run_redline(d_rt, strict=True, check_arithmetic=True)
                self.assertFalse(rep_rt["ok"], phrasing)
                self.assertIn("UNIT_MISMATCH", [f["kind"] for f in rep_rt["findings"]])

        # R5 P2 #5: classify_cell_claim_against_receipt enforces units & does NOT double-scale explicit suffixes
        self.assertEqual(classify_cell_claim_against_receipt("250 W", "250 Wh"), "UNIT_MISMATCH")
        self.assertEqual(
            classify_cell_claim_against_receipt("$42B", "$42k", scale_multiplier=Decimal("1000000")),
            "MAGNITUDE_DRIFT",
        )
        self.assertEqual(classify_cell_claim_against_receipt("0.25 MW", "250 kW"), "HELD")

    def test_r6_all_six_regressions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            # R6 P1 #1: Recheck isolates sibling series under shared predicate AND power conversion
            r_s1 = t / "r_s1"
            r_s2 = t / "r_s2"
            r_s1.mkdir()
            r_s2.mkdir()
            (r_s1 / "inc.md").write_text(
                "# Income ($ in millions)\n\nRetail division operating income was $31 in Q3 2026.\n",
                encoding="utf-8",
            )
            (r_s2 / "inc.md").write_text(
                "# Income ($ in millions)\n\nOperating income was $31 for Cloud and $42 for Retail in Q3 2026.\n",
                encoding="utf-8",
            )
            d_s = t / "d_s.md"
            d_s.write_text("Retail division operating income was $31M in Q3 2026 [S001].\n", encoding="utf-8")
            l_s = t / "s.lock"
            self.assertTrue(run_redline(d_s, receipts_dir=r_s1, lock_path=l_s, strict=True)["ok"])
            rec_s = run_recheck(l_s, r_s2)
            self.assertFalse(rec_s["ok"])
            self.assertEqual(rec_s["claims"][0]["status"], "MAGNITUDE_DRIFT")

            r_p1 = t / "r_p1"
            r_p2 = t / "r_p2"
            r_p1.mkdir()
            r_p2.mkdir()
            (r_p1 / "grid.md").write_text(
                "# Substation Telemetry Spec\n\nThe battery is rated 0.25 MW in Q3.\n",
                encoding="utf-8",
            )
            (r_p2 / "grid.md").write_text(
                "# Substation Telemetry Spec\n\nThe battery is rated 75 MW in Q3, while the solar array is rated 250 kW in Q3.\n",
                encoding="utf-8",
            )
            d_p = t / "d_p.md"
            d_p.write_text("The battery is rated 0.25 MW in Q3 [S001].\n", encoding="utf-8")
            l_p = t / "p.lock"
            rep_p1 = run_redline(d_p, receipts_dir=r_p1, lock_path=l_p, strict=True)
            self.assertTrue(rep_p1["ok"])
            self.assertEqual(rep_p1["locked_claims_count"], 1)
            rec_p = run_recheck(l_p, r_p2)
            self.assertFalse(rec_p["ok"])
            self.assertEqual(rec_p["claims"][0]["status"], "MAGNITUDE_DRIFT")

            # R6 P1 #2: Currency header ($ in thousands) blocks raw equality in redline, recheck, & helper
            r_cur = t / "r_cur"
            r_cur.mkdir()
            (r_cur / "p.md").write_text(
                "# Payroll ($ in thousands)\n\nManufacturing payrolls gained 31,000 in October 2026.\n",
                encoding="utf-8",
            )
            d_cur = t / "d_cur.md"
            d_cur.write_text("Manufacturing payrolls gained 31,000 jobs in October 2026 [S001].\n", encoding="utf-8")
            rep_cur = run_redline(d_cur, receipts_dir=r_cur, strict=True)
            self.assertFalse(rep_cur["ok"])

            r_c1 = t / "r_c1"
            r_c1.mkdir()
            (r_c1 / "p.md").write_text(
                "# Payroll\n\nManufacturing payrolls gained 31,000 in October 2026.\n",
                encoding="utf-8",
            )
            d_cnt = t / "d_cnt.md"
            d_cnt.write_text("Manufacturing payrolls gained 31,000 in October 2026 [S001].\n", encoding="utf-8")
            l_cnt = t / "cnt.lock"
            self.assertTrue(run_redline(d_cnt, receipts_dir=r_c1, lock_path=l_cnt, strict=True)["ok"])
            rec_cnt = run_recheck(l_cnt, r_cur)
            self.assertFalse(rec_cnt["ok"])
            self.assertNotEqual(rec_cnt["claims"][0]["status"], "HELD")

            self.assertFalse(reconcile_table_value("31000", "31k", scale_header_text="Payroll ($ in thousands)")[0])

            # R6 P1 #3: Revisions to '**' and '..' return UNVERIFIABLE (never HELD)
            for idx_tok, tok in enumerate(("**", "..")):
                r_t1 = t / f"rt1_{idx_tok}"
                r_t2 = t / f"rt2_{idx_tok}"
                r_t1.mkdir()
                r_t2.mkdir()
                (r_t1 / "e.md").write_text(
                    "# Employment (in thousands)\n\nAlpine County semiconductor employment was 31 in October 2026.\n",
                    encoding="utf-8",
                )
                (r_t2 / "e.md").write_text(
                    f"# Employment (in thousands)\n\nAlpine County semiconductor employment was revised from 31 to {tok} in October 2026.\n",
                    encoding="utf-8",
                )
                d_t = t / f"dt_{idx_tok}.md"
                d_t.write_text("Alpine County semiconductor employment was 31,000 in October 2026 [S001].\n", encoding="utf-8")
                l_t = t / f"t_{idx_tok}.lock"
                self.assertTrue(run_redline(d_t, receipts_dir=r_t1, lock_path=l_t, strict=True)["ok"])
                rec_t = run_recheck(l_t, r_t2)
                self.assertFalse(rec_t["ok"], tok)
                self.assertEqual(rec_t["claims"][0]["status"], "UNVERIFIABLE", tok)

            # R6 P1 #4: Explicit revision from 250 W to incompatible unit 250 Wh triggers MAGNITUDE_DRIFT (not HELD)
            r_w1 = t / "r_w1"
            r_w2 = t / "r_w2"
            r_w1.mkdir()
            r_w2.mkdir()
            (r_w1 / "g.md").write_text(
                "# Grid Battery Spec Sheet\n\nGrid battery power rating was 250 W in Q3.\n",
                encoding="utf-8",
            )
            (r_w2 / "g.md").write_text(
                "# Grid Battery Spec Sheet\n\nGrid battery power rating was revised from 250 W to 250 Wh in Q3.\n",
                encoding="utf-8",
            )
            d_w = t / "d_w.md"
            d_w.write_text("Grid battery power rating was 250 W in Q3 [S001].\n", encoding="utf-8")
            l_w = t / "w.lock"
            rep_w1 = run_redline(d_w, receipts_dir=r_w1, lock_path=l_w, strict=True)
            self.assertTrue(rep_w1["ok"])
            self.assertEqual(rep_w1["locked_claims_count"], 1)
            rec_w = run_recheck(l_w, r_w2)
            self.assertFalse(rec_w["ok"])
            self.assertEqual(rec_w["claims"][0]["status"], "MAGNITUDE_DRIFT")

            # R6 P2 #5: 'and a relative increase of 25% was recorded' stays joined to the transition clause
            d_r = t / "d_r.md"
            d_r.write_text(
                "The default rate moved from 4.5% to 4.75% and a relative increase of 25% was recorded.\n",
                encoding="utf-8",
            )
            rep_r = run_redline(d_r, strict=True, check_arithmetic=True)
            self.assertFalse(rep_r["ok"])
            self.assertIn("UNIT_MISMATCH", [f["kind"] for f in rep_r["findings"]])

        # R6 P2 #6: 250 MW vs 250 mW preserves SI mega vs milli (MAGNITUDE_DRIFT, never HELD)
        self.assertEqual(classify_cell_claim_against_receipt("250 MW", "250 mW"), "MAGNITUDE_DRIFT")
        self.assertEqual(classify_cell_claim_against_receipt("1 W", "1000 mW"), "HELD")

    def test_r7_all_six_regressions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            # R7 P1 #1: Revisions to 'n.a.' and '— jobs' return UNVERIFIABLE (never HELD)
            for idx_tok, rev_tok in enumerate(("n.a.", "— jobs")):
                r1 = t / f"rs1_{idx_tok}"
                r2 = t / f"rs2_{idx_tok}"
                r1.mkdir()
                r2.mkdir()
                (r1 / "e.md").write_text(
                    "# Employment (in thousands)\n\nAlpine County semiconductor employment was 31 in October 2026.\n",
                    encoding="utf-8",
                )
                (r2 / "e.md").write_text(
                    f"# Employment (in thousands)\n\nAlpine County semiconductor employment was revised from 31 to {rev_tok} in October 2026.\n",
                    encoding="utf-8",
                )
                d_s = t / f"ds_{idx_tok}.md"
                d_s.write_text("Alpine County semiconductor employment was 31,000 in October 2026 [S001].\n", encoding="utf-8")
                l_s = t / f"ls_{idx_tok}.lock"
                self.assertTrue(run_redline(d_s, receipts_dir=r1, lock_path=l_s, strict=True)["ok"])
                rec = run_recheck(l_s, r2)
                self.assertFalse(rec["ok"], rev_tok)
                self.assertEqual(rec["claims"][0]["status"], "UNVERIFIABLE", rev_tok)

            # R7 P1 #2: mW / mWh parsed cleanly in redline & recheck (250 W -> 250 mWh triggers MAGNITUDE_DRIFT; 250 mW vs 250 mWh triggers UNIT_MISMATCH)
            r_mw1 = t / "r_mw1"
            r_mw2 = t / "r_mw2"
            r_mw1.mkdir()
            r_mw2.mkdir()
            (r_mw1 / "g.md").write_text("# Grid Spec\n\nGrid battery power rating was 250 W in Q3.\n", encoding="utf-8")
            (r_mw2 / "g.md").write_text("# Grid Spec\n\nGrid battery power rating was revised from 250 W to 250 mWh in Q3.\n", encoding="utf-8")
            d_mw = t / "d_mw.md"
            d_mw.write_text("Grid battery power rating was 250 W in Q3 [S001].\n", encoding="utf-8")
            l_mw = t / "mw.lock"
            self.assertEqual(run_redline(d_mw, receipts_dir=r_mw1, lock_path=l_mw, strict=True)["locked_claims_count"], 1)
            rec_mw = run_recheck(l_mw, r_mw2)
            self.assertFalse(rec_mw["ok"])
            self.assertEqual(rec_mw["claims"][0]["status"], "MAGNITUDE_DRIFT")

            r_mm = t / "r_mm"
            r_mm.mkdir()
            (r_mm / "m.md").write_text("# Sensor Spec\n\nThe sensor consumed 250 mWh in standby.\n", encoding="utf-8")
            d_mm = t / "d_mm.md"
            d_mm.write_text("The sensor consumed 250 mW in standby [S001].\n", encoding="utf-8")
            rep_mm = run_redline(d_mm, receipts_dir=r_mm, strict=True)
            self.assertFalse(rep_mm["ok"])
            self.assertIn("UNIT_MISMATCH", [f["kind"] for f in rep_mm["findings"]])

            # R7 P1 #3: Single-target correction to incompatible unit ('corrected to 250 Wh ... previously 250 W') triggers MAGNITUDE_DRIFT
            r_c2 = t / "r_c2"
            r_c2.mkdir()
            (r_c2 / "g.md").write_text(
                "# Grid Spec\n\nGrid battery power rating was corrected to 250 Wh in Q3 (previously reported as 250 W).\n",
                encoding="utf-8",
            )
            rec_c2 = run_recheck(l_mw, r_c2)
            self.assertFalse(rec_c2["ok"])
            self.assertEqual(rec_c2["claims"][0]["status"], "MAGNITUDE_DRIFT")

            # R7 P1 #4: Explicit suffix ($31M for Cloud and $42M for Retail) still isolates subject in strict redline
            r_ex = t / "r_ex"
            r_ex.mkdir()
            (r_ex / "inc.md").write_text(
                "# Income ($ in millions)\n\nOperating income was $31M for Cloud and $42M for Retail in Q3 2026.\n",
                encoding="utf-8",
            )
            d_ex = t / "d_ex.md"
            d_ex.write_text("Retail division operating income was $31M in Q3 2026 [S001].\n", encoding="utf-8")
            rep_ex = run_redline(d_ex, receipts_dir=r_ex, strict=True)
            self.assertFalse(rep_ex["ok"])
            self.assertIn("NUMERIC_DRIFT", [f["kind"] for f in rep_ex["findings"]])

            # R7 P2 #5: 'and the relative increase was 25%' caught by strict arithmetic redline
            d_cop = t / "d_cop.md"
            d_cop.write_text(
                "The default rate moved from 4.5% to 4.75% and the relative increase was 25%.\n",
                encoding="utf-8",
            )
            rep_cop = run_redline(d_cop, strict=True, check_arithmetic=True)
            self.assertFalse(rep_cop["ok"])
            self.assertIn("UNIT_MISMATCH", [f["kind"] for f in rep_cop["findings"]])

        # R7 P2 #6: reconcile_table_value rejects bare count vs Wh and accepts SI-equivalent 1 W == 1000 mW
        self.assertEqual(reconcile_table_value("250", "250 Wh"), (False, Decimal("250"), "UNIT_MISMATCH"))
        self.assertEqual(reconcile_table_value("1 W", "1000 mW"), (True, Decimal("1000"), "HELD"))

    def test_r8_all_five_regressions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            # R8 P1 #1: Recheck isolates '$31M for Cloud and $42M for Retail' even WITHOUT a scale header
            r_c1 = t / "r_c1"
            r_c2 = t / "r_c2"
            r_c1.mkdir()
            r_c2.mkdir()
            (r_c1 / "inc.md").write_text(
                "# Income Statement\n\nRetail division operating income was $31M in Q3 2026.\n",
                encoding="utf-8",
            )
            (r_c2 / "inc.md").write_text(
                "# Income Statement\n\nOperating income was $31M for Cloud and $42M for Retail in Q3 2026.\n",
                encoding="utf-8",
            )
            d_c = t / "d_c.md"
            d_c.write_text("Retail division operating income was $31M in Q3 2026 [S001].\n", encoding="utf-8")
            l_c = t / "c.lock"
            self.assertEqual(run_redline(d_c, receipts_dir=r_c1, lock_path=l_c, strict=True)["locked_claims_count"], 1)
            rec_c = run_recheck(l_c, r_c2)
            self.assertFalse(rec_c["ok"])
            self.assertEqual(rec_c["claims"][0]["status"], "MAGNITUDE_DRIFT")

            # R8 P1 #2: Same-unit power match (250 W solar) does NOT seal battery 250 W when battery is 500 mW
            r_pw = t / "r_pw"
            r_pw.mkdir()
            (r_pw / "g.md").write_text(
                "# Primary Filing\n\nGrid battery power rating was 500 mW and solar array power rating was 250 W in Q3.\n",
                encoding="utf-8",
            )
            d_pw = t / "d_pw.md"
            d_pw.write_text("The grid battery power rating was 250 W in Q3 [S001].\n", encoding="utf-8")
            rep_pw = run_redline(d_pw, receipts_dir=r_pw, strict=True)
            self.assertFalse(rep_pw["ok"])
            self.assertIn("NUMERIC_DRIFT", [f["kind"] for f in rep_pw["findings"]])

            # R8 P1 #3: Strict redline refuses to seal figure superseded by suppression ('revised from 31 to n.a.')
            r_sup = t / "r_sup"
            r_sup.mkdir()
            (r_sup / "e.md").write_text(
                "# Employment (in thousands)\n\nAlpine County semiconductor employment was revised from 31 to n.a. in October 2026.\n",
                encoding="utf-8",
            )
            d_sup = t / "d_sup.md"
            d_sup.write_text("Alpine County semiconductor employment was 31,000 in October 2026 [S001].\n", encoding="utf-8")
            rep_sup = run_redline(d_sup, receipts_dir=r_sup, strict=True)
            self.assertFalse(rep_sup["ok"])
            self.assertEqual(rep_sup["locked_claims_count"], 0)

            # R8 P2 #4: Revision pair across SI prefixes ('revised from 1 kW to 250000 mW') holds 250 W lock
            r_si1 = t / "r_si1"
            r_si2 = t / "r_si2"
            r_si1.mkdir()
            r_si2.mkdir()
            (r_si1 / "g.md").write_text("# Grid Spec\n\nGrid battery power rating was 250 W in Q3.\n", encoding="utf-8")
            (r_si2 / "g.md").write_text(
                "# Grid Spec\n\nGrid battery power rating was revised from 1 kW to 250000 mW in Q3.\n",
                encoding="utf-8",
            )
            d_si = t / "d_si.md"
            d_si.write_text("Grid battery power rating was 250 W in Q3 [S001].\n", encoding="utf-8")
            l_si = t / "si.lock"
            self.assertEqual(run_redline(d_si, receipts_dir=r_si1, lock_path=l_si, strict=True)["locked_claims_count"], 1)
            rec_si = run_recheck(l_si, r_si2)
            self.assertTrue(rec_si["ok"], rec_si)
            self.assertEqual(rec_si["claims"][0]["status"], "HELD")

            # R8 P2 #5: Correctly rounded relative increase ('2.04% to 2.05%, an increase of 0.5% relative') passes
            d_rnd = t / "d_rnd.md"
            d_rnd.write_text(
                "The default rate rose from 2.04% to 2.05%, an increase of 0.5% relative.\n",
                encoding="utf-8",
            )
            rep_rnd = run_redline(d_rnd, strict=True, check_arithmetic=True)
            self.assertTrue(rep_rnd["ok"], rep_rnd["findings"])

    def test_r9_all_six_regressions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            # R9 P1 #1: Qualifier ('approximately') before incompatible correction target triggers MAGNITUDE_DRIFT
            r_q1 = t / "r_q1"
            r_q2 = t / "r_q2"
            r_q1.mkdir()
            r_q2.mkdir()
            (r_q1 / "g.md").write_text("# Grid Spec\n\nGrid battery power rating was 250 W in Q3.\n", encoding="utf-8")
            (r_q2 / "g.md").write_text(
                "# Grid Spec\n\nGrid battery power rating was corrected to approximately 250 Wh in Q3 (previously reported as 250 W).\n",
                encoding="utf-8",
            )
            d_q = t / "d_q.md"
            d_q.write_text("Grid battery power rating was 250 W in Q3 [S001].\n", encoding="utf-8")
            l_q = t / "q.lock"
            self.assertEqual(run_redline(d_q, receipts_dir=r_q1, lock_path=l_q, strict=True)["locked_claims_count"], 1)
            rec_q = run_recheck(l_q, r_q2)
            self.assertFalse(rec_q["ok"])
            self.assertEqual(rec_q["claims"][0]["status"], "MAGNITUDE_DRIFT")

            # R9 P1 #2: Strict redline refuses to seal superseded old value from 'revised from 250 W to 250 Wh'
            r_old = t / "r_old"
            r_old.mkdir()
            (r_old / "g.md").write_text(
                "# Grid Spec\n\nGrid battery power rating was revised from 250 W to 250 Wh in Q3.\n",
                encoding="utf-8",
            )
            rep_old = run_redline(d_q, receipts_dir=r_old, strict=True)
            self.assertFalse(rep_old["ok"])
            self.assertEqual(rep_old["locked_claims_count"], 0)
            self.assertIn("UNIT_MISMATCH", [f["kind"] for f in rep_old["findings"]])

            # R9 P1 #3: Uncited power figure does NOT match sibling equipment (500 mW battery vs 250 W solar)
            r_unc = t / "r_unc"
            r_unc.mkdir()
            (r_unc / "g.md").write_text(
                "# Primary Filing\n\nGrid battery power rating was 500 mW and solar array power rating was 250 W in Q3.\n",
                encoding="utf-8",
            )
            d_unc = t / "d_unc.md"
            d_unc.write_text("The grid battery power rating was 250 W in Q3.\n", encoding="utf-8")
            rep_unc = run_redline(d_unc, receipts_dir=r_unc, strict=True)
            self.assertFalse(rep_unc["ok"])
            self.assertIn("NUMERIC_DRIFT", [f["kind"] for f in rep_unc["findings"]])

            # R9 P2 #4: Prior suppression '(previously reported as n.a.)' does NOT reject new valid 31,000 claim
            r_prev = t / "r_prev"
            r_prev.mkdir()
            (r_prev / "e.md").write_text(
                "# Employment (in thousands)\n\nAlpine County semiconductor employment was revised to 31 in October 2026 (previously reported as n.a.).\n",
                encoding="utf-8",
            )
            d_prev = t / "d_prev.md"
            d_prev.write_text("Alpine County semiconductor employment was 31,000 in October 2026 [S001].\n", encoding="utf-8")
            rep_prev = run_redline(d_prev, receipts_dir=r_prev, strict=True)
            self.assertTrue(rep_prev["ok"], rep_prev["findings"])
            self.assertEqual(rep_prev["locked_claims_count"], 1)

            # R9 P2 #5: 'an increase of approximately 25% relative' is caught on 4.5% -> 4.75%
            d_apx = t / "d_apx.md"
            d_apx.write_text(
                "The default rate rose from 4.5% to 4.75%, an increase of approximately 25% relative.\n",
                encoding="utf-8",
            )
            rep_apx = run_redline(d_apx, strict=True, check_arithmetic=True)
            self.assertFalse(rep_apx["ok"])
            self.assertIn("UNIT_MISMATCH", [f["kind"] for f in rep_apx["findings"]])

            # R9 P2 #6: Correctly rounded relative increase '98% to 99%, an increase of 1.02%' passes cleanly
            d_98 = t / "d_98.md"
            d_98.write_text("The default rate rose from 98% to 99%, an increase of 1.02%.\n", encoding="utf-8")
            rep_98 = run_redline(d_98, strict=True, check_arithmetic=True)
            self.assertTrue(rep_98["ok"], rep_98["findings"])

    def test_r10_all_five_regressions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            # R10 P1 #1: 'revised from 250 W to approximately 250 Wh' fails both strict redline and recheck
            r_a1 = t / "r_a1"
            r_a2 = t / "r_a2"
            r_a1.mkdir()
            r_a2.mkdir()
            (r_a1 / "g.md").write_text("# Grid Spec\n\nGrid battery power rating was 250 W in Q3.\n", encoding="utf-8")
            (r_a2 / "g.md").write_text(
                "# Grid Spec\n\nGrid battery power rating was revised from 250 W to approximately 250 Wh in Q3.\n",
                encoding="utf-8",
            )
            d_a = t / "d_a.md"
            d_a.write_text("Grid battery power rating was 250 W in Q3 [S001].\n", encoding="utf-8")
            l_a = t / "a.lock"
            self.assertEqual(run_redline(d_a, receipts_dir=r_a1, lock_path=l_a, strict=True)["locked_claims_count"], 1)
            rec_a = run_recheck(l_a, r_a2)
            self.assertFalse(rec_a["ok"])
            self.assertEqual(rec_a["claims"][0]["status"], "MAGNITUDE_DRIFT")
            rep_a_fresh = run_redline(d_a, receipts_dir=r_a2, strict=True)
            self.assertFalse(rep_a_fresh["ok"])
            self.assertEqual(rep_a_fresh["locked_claims_count"], 0)

            # R10 P1 #2: Same-unit superseded revision 'revised from 250 W to 500 W' fails strict redline with NUMERIC_DRIFT
            r_same = t / "r_same"
            r_same.mkdir()
            (r_same / "g.md").write_text(
                "# Grid Spec\n\nGrid battery power rating was revised from 250 W to 500 W in Q3.\n",
                encoding="utf-8",
            )
            rep_same = run_redline(d_a, receipts_dir=r_same, strict=True)
            self.assertFalse(rep_same["ok"])
            self.assertEqual(rep_same["locked_claims_count"], 0)
            self.assertIn("NUMERIC_DRIFT", [f["kind"] for f in rep_same["findings"]])

            # R10 P1 #3: Uncited 250 W claim rejected against 'revised from 250 W to 250 Wh'
            d_unc = t / "d_unc.md"
            d_unc.write_text("Grid battery power rating was 250 W in Q3.\n", encoding="utf-8")
            rep_unc = run_redline(d_unc, receipts_dir=r_a2, strict=True)
            self.assertFalse(rep_unc["ok"])
            self.assertEqual(rep_unc["locked_claims_count"], 0)

            # R10 P2 #4: Sibling metric's revision in second clause does NOT reject valid unchanged battery claim
            r_sib = t / "r_sib"
            r_sib.mkdir()
            (r_sib / "g.md").write_text(
                "# Grid Spec\n\nGrid battery power rating was 250 W in Q3; solar array power rating was revised from 250 W to 250 Wh in Q3.\n",
                encoding="utf-8",
            )
            rep_sib = run_redline(d_a, receipts_dir=r_sib, strict=True)
            self.assertTrue(rep_sib["ok"], rep_sib["findings"])
            self.assertEqual(rep_sib["locked_claims_count"], 1)

            # R10 P2 #5: 'approx.' does NOT split sentence in strict arithmetic redline
            d_ap = t / "d_ap.md"
            d_ap.write_text(
                "The default rate rose from 4% to 5%, an increase of approx. 100% relative.\n",
                encoding="utf-8",
            )
            rep_ap = run_redline(d_ap, strict=True, check_arithmetic=True)
            self.assertFalse(rep_ap["ok"])
            self.assertIn("UNIT_MISMATCH", [f["kind"] for f in rep_ap["findings"]])

    def test_r11_all_six_regressions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            d_w = t / "d_w.md"
            d_w.write_text("Grid battery power rating was 250 W in Q3 [S001].\n", encoding="utf-8")
            r_base = t / "r_base"
            r_base.mkdir()
            (r_base / "g.md").write_text("# Grid Spec\n\nGrid battery power rating was 250 W in Q3.\n", encoding="utf-8")
            l_w = t / "w.lock"
            self.assertEqual(run_redline(d_w, receipts_dir=r_base, lock_path=l_w, strict=True)["locked_claims_count"], 1)

            # R11 P1 #1: 'changed from 250 W to about 250 Wh' rejected by BOTH strict redline and recheck
            r_chg = t / "r_chg"
            r_chg.mkdir()
            (r_chg / "g.md").write_text(
                "# Grid Spec\n\nGrid battery power rating changed from 250 W to about 250 Wh in Q3.\n",
                encoding="utf-8",
            )
            self.assertFalse(run_redline(d_w, receipts_dir=r_chg, strict=True)["ok"])
            self.assertEqual(run_recheck(l_w, r_chg)["claims"][0]["status"], "MAGNITUDE_DRIFT")

            # R11 P1 #2: 'revised from 250 W to approx. 250 Wh' rejoined in quote pool (Markdown, JSON, CSV)
            for fmt_name, fname, content in (
                ("md", "g.md", "# Grid Spec\n\nGrid battery power rating was revised from 250 W to approx. 250 Wh in Q3.\n"),
                ("json", "g.json", '{"summary": "Grid battery power rating was revised from 250 W to approx. 250 Wh in Q3."}\n'),
                ("csv", "g.csv", 'metric,summary\nbattery,"Grid battery power rating was revised from 250 W to approx. 250 Wh in Q3."\n'),
            ):
                r_apx = t / f"r_apx_{fmt_name}"
                r_apx.mkdir()
                (r_apx / fname).write_text(content, encoding="utf-8")
                self.assertFalse(run_redline(d_w, receipts_dir=r_apx, strict=True)["ok"], fmt_name)
                self.assertEqual(run_recheck(l_w, r_apx)["claims"][0]["status"], "MAGNITUDE_DRIFT", fmt_name)

            # R11 P1 #3: Same-unit direct correction 'corrected to 500 W (previously reported as 250 W)' fails strict redline
            r_dir = t / "r_dir"
            r_dir.mkdir()
            (r_dir / "g.md").write_text(
                "# Grid Spec\n\nGrid battery power rating was corrected to 500 W (previously reported as 250 W) in Q3.\n",
                encoding="utf-8",
            )
            rep_dir = run_redline(d_w, receipts_dir=r_dir, strict=True)
            self.assertFalse(rep_dir["ok"])
            self.assertIn("NUMERIC_DRIFT", [f["kind"] for f in rep_dir["findings"]])

            # R11 P1 #4: Uncited non-PE incompatible revision ('142 ms' vs 'revised from 142 ms to 2 minutes') emits UNIT_MISMATCH (no TypeError)
            r_ms = t / "r_ms"
            r_ms.mkdir()
            (r_ms / "m.md").write_text(
                "# Latency Log\n\nCheckout p99 latency was revised from 142 ms to 2 minutes in Q3.\n",
                encoding="utf-8",
            )
            d_ms = t / "d_ms.md"
            d_ms.write_text("Checkout p99 latency was 142 ms in Q3.\n", encoding="utf-8")
            rep_ms = run_redline(d_ms, receipts_dir=r_ms, strict=True)
            self.assertFalse(rep_ms["ok"])
            self.assertIn("UNIT_MISMATCH", [f["kind"] for f in rep_ms["findings"]])

            # R11 P2 #5: Negated/hypothetical revisions and wrong-period revisions do NOT block valid 250 W claim
            for idx_n, sentence in enumerate(
                (
                    "Grid battery power rating was 250 W in Q3, and was not revised from 250 W to 500 W.",
                    "Although grid battery power rating was not revised from 250 W to 500 W, grid battery power rating was 250 W in Q3.",
                    "Grid battery power rating was revised from 250 W to 500 W in Q2; grid battery power rating was 250 W in Q3.",
                )
            ):
                r_neg = t / f"r_neg_{idx_n}"
                r_neg.mkdir()
                (r_neg / "g.md").write_text(f"# Grid Spec\n\n{sentence}\n", encoding="utf-8")
                rep_neg = run_redline(d_w, receipts_dir=r_neg, strict=True)
                self.assertTrue(rep_neg["ok"], (sentence, rep_neg["findings"]))
                self.assertEqual(rep_neg["locked_claims_count"], 1, sentence)

            # R11 P2 #6: Uppercase 'APPROX.' does NOT split sentence in strict arithmetic redline
            d_up = t / "d_up.md"
            d_up.write_text(
                "The default rate rose from 4% to 5%, an increase of APPROX. 100% relative.\n",
                encoding="utf-8",
            )
            rep_up = run_redline(d_up, strict=True, check_arithmetic=True)
            self.assertFalse(rep_up["ok"])
            self.assertIn("UNIT_MISMATCH", [f["kind"] for f in rep_up["findings"]])

    def test_r12_all_five_regressions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            d_w = t / "d_w.md"
            d_w.write_text("Grid battery power rating was 250 W in Q3 [S001].\n", encoding="utf-8")
            d_w_unc = t / "d_w_unc.md"
            d_w_unc.write_text("Grid battery power rating was 250 W in Q3.\n", encoding="utf-8")
            r_base = t / "r_base"
            r_base.mkdir()
            (r_base / "g.md").write_text("# Grid Spec\n\nGrid battery power rating was 250 W in Q3.\n", encoding="utf-8")
            l_w = t / "w.lock"
            self.assertEqual(run_redline(d_w, receipts_dir=r_base, lock_path=l_w, strict=True)["locked_claims_count"], 1)

            # R12 P1 #1: 'amended from 250 W to 250 Wh' rejected by cited redline, uncited redline, and recheck
            r_am = t / "r_am"
            r_am.mkdir()
            (r_am / "g.md").write_text(
                "# Grid Spec\n\nGrid battery power rating was amended from 250 W to 250 Wh in Q3.\n",
                encoding="utf-8",
            )
            self.assertFalse(run_redline(d_w, receipts_dir=r_am, strict=True)["ok"])
            self.assertFalse(run_redline(d_w_unc, receipts_dir=r_am, strict=True)["ok"])
            self.assertEqual(run_recheck(l_w, r_am)["claims"][0]["status"], "MAGNITUDE_DRIFT")

            # R12 P1 #2: Separate JSON fields / CSV rows ending in 'approx.' are NEVER stitched across records
            r_jf = t / "r_jf"
            r_jf.mkdir()
            (r_jf / "s.json").write_text(
                '{"checkout_note": "Checkout throughput budget remained stable approx.", '
                '"search_service": "142 ms recorded for search_service."}\n',
                encoding="utf-8",
            )
            d_jf = t / "d_jf.md"
            d_jf.write_text("Checkout throughput budget measured 142 ms.\n", encoding="utf-8")
            rep_jf = run_redline(d_jf, receipts_dir=r_jf, strict=True)
            self.assertEqual(rep_jf["locked_claims_count"], 0)

            r_cf = t / "r_cf"
            r_cf.mkdir()
            (r_cf / "s.csv").write_text(
                'service,summary\ncheckout,"Checkout throughput budget remained stable approx."\n'
                'search,"142 ms recorded for search_service."\n',
                encoding="utf-8",
            )
            rep_cf = run_redline(d_jf, receipts_dir=r_cf, strict=True)
            self.assertEqual(rep_cf["locked_claims_count"], 0)

            # R12 P1 #3: Separate-sentence correction overrides earlier exact match in both cited & uncited redline
            r_sep = t / "r_sep"
            r_sep.mkdir()
            (r_sep / "g.md").write_text(
                "# Grid Spec\n\nGrid battery power rating was 250 W in Q3. "
                "Grid battery power rating was corrected to 500 W in Q3.\n",
                encoding="utf-8",
            )
            rep_sep_c = run_redline(d_w, receipts_dir=r_sep, strict=True)
            self.assertFalse(rep_sep_c["ok"])
            self.assertIn("NUMERIC_DRIFT", [f["kind"] for f in rep_sep_c["findings"]])
            rep_sep_u = run_redline(d_w_unc, receipts_dir=r_sep, strict=True)
            self.assertFalse(rep_sep_u["ok"])
            self.assertIn("NUMERIC_DRIFT", [f["kind"] for f in rep_sep_u["findings"]])

            # R12 P1 #4: Sole receipt with Q2 revision or negated revision does NOT seal Q3 250 W claim
            for idx_sole, sole_sent in enumerate(
                (
                    "Grid battery power rating was revised from 250 W to 500 W in Q2.",
                    "Grid battery power rating was not revised from 250 W to 500 W in Q3.",
                )
            ):
                r_sole = t / f"r_sole_{idx_sole}"
                r_sole.mkdir()
                (r_sole / "g.md").write_text(f"# Grid Spec\n\n{sole_sent}\n", encoding="utf-8")
                rep_sole = run_redline(d_w, receipts_dir=r_sole, strict=True)
                self.assertEqual(rep_sole["locked_claims_count"], 0, sole_sent)

            # R12 P2 #5: Cited non-PE unit mismatch ('142 ms' vs 'revised from 142 ms to 2 minutes') reports actual unit 'minute'
            r_min = t / "r_min"
            r_min.mkdir()
            (r_min / "m.md").write_text(
                "# Latency Log\n\nCheckout p99 latency was revised from 142 ms to 2 minutes in Q3.\n",
                encoding="utf-8",
            )
            d_min = t / "d_min.md"
            d_min.write_text("Checkout p99 latency was 142 ms in Q3 [S001].\n", encoding="utf-8")
            rep_min = run_redline(d_min, receipts_dir=r_min, strict=True)
            self.assertFalse(rep_min["ok"])
            self.assertEqual(rep_min["findings"][0]["kind"], "UNIT_MISMATCH")
            self.assertEqual(rep_min["findings"][0]["details"]["source_unit"], "minute")


if __name__ == "__main__":
    unittest.main()
