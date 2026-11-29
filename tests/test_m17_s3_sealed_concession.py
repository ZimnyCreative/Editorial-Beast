"""Offline $0.00 tests for M17-S3: the pre-committed sealed concession and signed arithmetic flip distance."""

from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import re
import subprocess
import sys
import tempfile
import unittest
import urllib.request
from dataclasses import replace
from decimal import Context, Decimal, localcontext
from fractions import Fraction
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from frontier.falsifier import (
    ClauseEvaluation,
    CompositeFalsifier,
    EvidenceRecord,
    FalsifierEvaluation,
    FalsifierPredicate,
    FalsifierVerdict,
    FlipDistance,
    SealedConcession,
    SealedConcessionEvaluation,
    compute_flip_distance,
    evaluate_falsifier,
    evaluate_sealed_concession,
    lint_draft_arithmetic,
    parse_utc_timestamp,
)
from frontier.lint_arithmetic import extract_delta_claims

SHOWCASE = REPO_ROOT / "examples" / "showcase"
BET_DIR = SHOWCASE / "08-dec4-live-bls-bet"
BET_JSON = BET_DIR / "bet_falsifier.json"
BET_MD = BET_DIR / "PRE_REGISTERED_BET.md"
CONCESSION_JSON = BET_DIR / "sealed_concession.json"
VERIFY_BET = BET_DIR / "verify_bet.py"
OCT_RELEASE = (
    SHOWCASE / "06-bls-dissent-correction" / "corpus" / "03_employment_situation_october_2026_usdl_26_1632.txt"
)

ORACLE = "24edc6a527af9d294439889dc18e4d7c685607287e927d317c6a1a256be00f03"
SEP_METRIC = "bls_ces_sep2026_second_revision_delta"
OCT_METRIC = "bls_ces_oct2026_first_revision_delta"
PRE = "2026-11-29T20:00:00Z"
POST = "2026-12-04T13:35:00Z"
WINDOW = {"start_utc": "2026-12-04T13:30:00Z", "end_utc": "2026-12-15T23:59:59Z"}
NR0 = "https://www.bls.gov/news.release/empsit.nr0.htm"
RAW = b"synthetic evidence"
HELD = FalsifierVerdict.NO_NEW_EDITION_HELD
MET = FalsifierVerdict.FALSIFIER_MET
PENDING = FalsifierVerdict.PRE_EMBARGO_PENDING
INVALID = FalsifierVerdict.DATA_INVALID
NETWORK_MODES = ({"live": True}, {"use_gather": True}, {"live": True, "use_gather": True})


def _predicate(metric="m", comparator="<=", threshold="-31000", unit="jobs", **overrides) -> FalsifierPredicate:
    values = {
        "metric_id": metric,
        "comparator": comparator,
        "threshold": threshold,
        "baseline_value": None,
        "window_utc": dict(WINDOW),
        "source_authority_domain": "bls.gov",
        "unit": unit,
    }
    values.update(overrides)
    return FalsifierPredicate(**values)


def _record(value, metric="m", observed_pass=None) -> EvidenceRecord:
    return EvidenceRecord(
        metric_id=metric,
        observed_value=Decimal(value),
        sha256_evidence=hashlib.sha256(RAW).hexdigest(),
        source_url=NR0,
        observed_at_utc="2026-12-04T13:30:00Z",
        observed_pass=observed_pass,
        evidence_bytes=RAW,
    )


def _single(comparator, threshold, observed, unit="jobs") -> FalsifierEvaluation:
    spec = _predicate(comparator=comparator, threshold=threshold, unit=unit)
    return evaluate_falsifier(spec, _record(observed), now_utc=POST)


def _composite(logic, observed, *, units=("jobs", "jobs"), blocked=(), now=POST) -> FalsifierEvaluation:
    """Evaluate two ``<= 0`` clauses named ``a`` and ``b``; blocked clauses are on the wrong pass."""
    clauses = tuple(
        _predicate(name, "<=", "0", unit, required_pass="final" if name in blocked else None)
        for name, unit in zip(("a", "b"), units)
    )
    spec = CompositeFalsifier(falsifier_id="composite", logic=logic, clauses=clauses)
    records = [
        _record(value, name, "early" if name in blocked else None) for name, value in zip(("a", "b"), observed)
    ]
    return evaluate_falsifier(spec, records, now_utc=now)


def _bet_spec() -> CompositeFalsifier:
    return CompositeFalsifier.from_dict(json.loads(BET_JSON.read_text(encoding="utf-8")))


def _bet_evaluation(sep="0", oct_="0", now=POST, with_evidence=True) -> FalsifierEvaluation:
    records = [_record(sep, SEP_METRIC, "second_final_pass"), _record(oct_, OCT_METRIC, "first_revision_pass")]
    return evaluate_falsifier(_bet_spec(), records if with_evidence else None, now_utc=now)


def _concession_document() -> dict:
    return json.loads(CONCESSION_JSON.read_text(encoding="utf-8"))


def _unsealed_document() -> dict:
    document = _concession_document()
    del document["commitment_sha256"]
    return document


def _sealed() -> SealedConcession:
    """The committed content, sealed in memory so these checks do not depend on the stored digest."""
    return SealedConcession.from_dict(_unsealed_document()).with_commitment()


def _rules_for(evaluation: FalsifierEvaluation) -> dict:
    """The smallest complete ``comparison_rules`` for an evaluation."""
    clauses = {
        item.metric_id: {
            "comparator": item.comparator,
            "threshold": str(item.threshold),
            "tie_triggers": item.comparator in ("<=", ">=", "=="),
        }
        for item in evaluation.clause_results or (evaluation,)
    }
    return {"clauses": clauses} if evaluation.logic is None else {"logic": evaluation.logic, "clauses": clauses}


def _apply_rules(evaluation: FalsifierEvaluation, rules: dict) -> SealedConcessionEvaluation:
    """Seal ``rules`` for an evaluation's predicate, so only the rules themselves can cause a refusal."""
    document = {**_unsealed_document(), "predicate_sha256": evaluation.predicate_sha256, "comparison_rules": rules}
    return evaluate_sealed_concession(SealedConcession.from_dict(document).with_commitment(), evaluation)


def _release(sep_delta, oct_delta) -> bytes:
    def clause(previous, delta):
        if delta == 0:
            return f"was unrevised at {previous:+,}"
        direction = "up" if delta > 0 else "down"
        return f"was revised {direction} by {abs(delta):,}, from {previous:+,} to {previous + delta:+,}"

    return (
        "SYNTHETIC TEST FIXTURE - NOT A BLS RELEASE\n"
        "Transmission is embargoed until 8:30 a.m. (ET) Friday, December 4, 2026\n"
        "USDL-26-0000\n"
        "THE EMPLOYMENT SITUATION -- NOVEMBER 2026\n"
        "Total nonfarm payroll employment rose by 50,000 in November, the U.S. Bureau of Labor Statistics "
        "reported today.\n"
        f"The change in total nonfarm payroll employment for September {clause(60000, sep_delta)}, "
        f"and the change for October {clause(165000, oct_delta)}.\n"
    ).encode("utf-8")


# --- Flip distance ---------------------------------------------------------


class FlipDistanceTests(unittest.TestCase):
    def test_all_comparators_and_tie_semantics(self):
        # comparator, threshold, observed, verdict, observed - threshold, signed margin, direction, summary
        cases = [
            ("<=", "-31000", "0", HELD, "31000", "31000", "down",
             "HELD · +31,000 jobs above <= -31,000 falsifier"),
            ("<=", "-31000", "-35000", MET, "-4000", "-4000", "up",
             "FALSIFIED · -4,000 jobs past <= -31,000 threshold"),
            ("<=", "-31000", "-31000", MET, "0", "0", "up",
             "FALSIFIED · 0 jobs at <= -31,000 threshold (inclusive tie triggers)"),
            ("<", "-31000", "-31000", HELD, "0", "0", "down",
             "HELD · 0 jobs at < -31,000 falsifier (strict tie holds)"),
            ("<", "-31000", "-30000", HELD, "1000", "1000", "down",
             "HELD · +1,000 jobs above < -31,000 falsifier"),
            ("<", "-31000", "-32000", MET, "-1000", "-1000", "up",
             "FALSIFIED · -1,000 jobs past < -31,000 threshold"),
            (">=", "30000", "29000", HELD, "-1000", "1000", "up",
             "HELD · -1,000 jobs below >= 30,000 falsifier"),
            (">=", "30000", "31000", MET, "1000", "-1000", "down",
             "FALSIFIED · +1,000 jobs past >= 30,000 threshold"),
            (">=", "30000", "30000", MET, "0", "0", "down",
             "FALSIFIED · 0 jobs at >= 30,000 threshold (inclusive tie triggers)"),
            (">", "30000", "30000", HELD, "0", "0", "up",
             "HELD · 0 jobs at > 30,000 falsifier (strict tie holds)"),
            (">", "30000", "29000", HELD, "-1000", "1000", "up",
             "HELD · -1,000 jobs below > 30,000 falsifier"),
            (">", "30000", "31000", MET, "1000", "-1000", "down",
             "FALSIFIED · +1,000 jobs past > 30,000 threshold"),
            ("==", "30000", "30000", MET, "0", "0", "nonzero",
             "FALSIFIED · 0 jobs at == 30,000 threshold (equality match triggers)"),
            ("==", "30000", "31000", HELD, "1000", "1000", "down",
             "HELD · +1,000 jobs from == 30,000 falsifier"),
            ("==", "30000", "29000", HELD, "-1000", "1000", "up",
             "HELD · -1,000 jobs from == 30,000 falsifier"),
            ("!=", "30000", "30000", HELD, "0", "0", "nonzero",
             "HELD · 0 jobs at != 30,000 falsifier (equality match holds)"),
            ("!=", "30000", "31000", MET, "1000", "-1000", "down",
             "FALSIFIED · +1,000 jobs past != 30,000 threshold"),
            ("!=", "30000", "29000", MET, "-1000", "-1000", "up",
             "FALSIFIED · -1,000 jobs past != 30,000 threshold"),
        ]
        rules = {
            "<=": (True, "inclusive_tie_triggers"),
            ">=": (True, "inclusive_tie_triggers"),
            "<": (False, "strict_tie_holds"),
            ">": (False, "strict_tie_holds"),
            "==": (True, "equality_match_triggers"),
            "!=": (False, "inequality_match_holds"),
        }
        for comparator, threshold, observed, verdict, distance, margin, direction, summary in cases:
            with self.subTest(comparator=comparator, observed=observed):
                evaluation = _single(comparator, threshold, observed)
                flip = evaluation.flip_distance
                self.assertEqual(flip.verdict, verdict)
                self.assertEqual(flip.summary, summary)
                data = flip.to_dict()
                self.assertEqual(data["signed_distance_to_threshold"], distance)
                self.assertEqual(data["signed_margin_to_flip"], margin)
                self.assertEqual(data["distance_to_flip"], margin.lstrip("-"))
                self.assertEqual(flip.flip_direction, direction)
                self.assertIs(flip.at_boundary, observed == threshold)
                self.assertEqual((flip.tie_triggers, flip.boundary_rule), rules[comparator])
                self.assertEqual(json.loads(json.dumps(data)), data)

    def test_high_precision_is_never_rounded(self):
        exact = Fraction(10**40) - Fraction(1, 10**40)
        for comparator, threshold, observed, sign in [("<", "1e40", "1e-40", -1), (">=", "1e-40", "1e40", 1)]:
            with self.subTest(comparator=comparator):
                evaluation = _single(comparator, threshold, observed)
                with localcontext(Context(prec=3)):
                    flip = compute_flip_distance(evaluation)
                self.assertEqual(Fraction(flip.signed_distance_to_threshold), sign * exact)
                self.assertEqual(Fraction(flip.signed_margin_to_flip), -exact)
                self.assertEqual(Fraction(flip.distance_to_flip), exact)
                self.assertIn("9" * 3, flip.summary.replace(",", ""))

    def test_a_carry_past_the_widest_exact_context_never_raises(self):
        # observed - threshold carries into a new leading digit, so the margin is one digit wider than its inputs.
        threshold = "-9." + "0" * 9983 + "1"
        exact = Fraction(18) + Fraction(1, 10**9984)
        verdicts = {"<": HELD, "<=": HELD, ">": MET, ">=": MET, "==": HELD, "!=": MET}
        for comparator, verdict in verdicts.items():
            with self.subTest(comparator=comparator):
                evaluation = _single(comparator, threshold, "9")
                self.assertEqual(evaluation.verdict, verdict, evaluation.reason_codes)
                with localcontext(Context(prec=3)):
                    flip = compute_flip_distance(evaluation)
                sign = 1 if verdict == HELD else -1
                self.assertEqual(Fraction(flip.signed_distance_to_threshold), exact)
                self.assertEqual(Fraction(flip.signed_margin_to_flip), sign * exact)
                self.assertEqual(Fraction(flip.distance_to_flip), exact)
                self.assertIs(flip.at_boundary, False)
                json.dumps(evaluation.to_dict(include_flip_distance=True), allow_nan=False)

    def test_fractions_keep_their_digits_and_unit_override(self):
        evaluation = _single(">=", "1234.5", "1235", unit="")
        self.assertEqual(evaluation.flip_distance.summary, "FALSIFIED · +0.5 past >= 1,234.5 threshold")
        labeled = compute_flip_distance(evaluation, unit="points")
        self.assertEqual(labeled.summary, "FALSIFIED · +0.5 points past >= 1,234.5 threshold")
        self.assertEqual(labeled.unit, "points")

    def test_pass_stage_not_met_pending_and_invalid_have_no_distance(self):
        spec = _predicate(required_pass="final")
        cases = [
            (evaluate_falsifier(spec, _record("-99000", observed_pass="early"), now_utc=POST),
             "HELD · required pass stage not met", "none"),
            (evaluate_falsifier(spec, None, now_utc=PRE), "PENDING · pre-embargo (not yet evaluated)", None),
            (evaluate_falsifier(spec, None, now_utc=POST),
             "HALTED · data invalid (PRIMARY_EVIDENCE_MISSING)", None),
        ]
        for evaluation, summary, direction in cases:
            with self.subTest(summary=summary):
                flip = evaluation.flip_distance
                self.assertEqual(flip.summary, summary)
                self.assertEqual(flip.flip_direction, direction)
                self.assertIsNone(flip.signed_distance_to_threshold)
                self.assertIsNone(flip.signed_margin_to_flip)
                self.assertIsNone(flip.distance_to_flip)
                self.assertIs(flip.at_boundary, False)

    def test_composite_bottleneck_for_every_logic_and_verdict(self):
        cases = [
            ("OR", ("5", "2"), HELD, "b", "2"),
            ("OR", ("-5", "-2"), MET, "a", "-5"),
            ("OR", ("100", "-2"), MET, "b", "-2"),
            ("AND", ("-5", "-2"), MET, "b", "-2"),
            ("AND", ("5", "2"), HELD, "a", "5"),
            ("AND", ("-900", "3"), HELD, "b", "3"),
        ]
        for logic, observed, verdict, bottleneck, margin in cases:
            with self.subTest(logic=logic, observed=observed):
                flip = _composite(logic, observed).flip_distance
                self.assertEqual(flip.verdict, verdict)
                self.assertEqual(flip.bottleneck_metric_id, bottleneck)
                self.assertIsNone(flip.metric_id)
                self.assertEqual(flip.to_dict()["signed_margin_to_flip"], margin)
                chosen = next(item for item in flip.clause_distances if item.metric_id == bottleneck)
                self.assertEqual(flip.summary, f"{chosen.summary} [{bottleneck}]")
                for field in (
                    "comparator", "threshold", "observed_value", "unit", "signed_distance_to_threshold",
                    "distance_to_flip", "at_boundary", "tie_triggers", "boundary_rule", "flip_direction",
                ):
                    self.assertEqual(getattr(flip, field), getattr(chosen, field), field)
                self.assertEqual([item.metric_id for item in flip.clause_distances], ["a", "b"])
                self.assertIs(flip.mixed_units, False)

    def test_composite_single_clause_summary_has_no_suffix(self):
        spec = CompositeFalsifier(falsifier_id="one", logic="OR", clauses=(_predicate(),))
        flip = evaluate_falsifier(spec, [_record("0")], now_utc=POST).flip_distance
        self.assertEqual(flip.summary, "HELD · +31,000 jobs above <= -31,000 falsifier")
        self.assertEqual(flip.bottleneck_metric_id, "m")

    def test_blocked_composites(self):
        held_and = _composite("AND", ("-5", "7"), blocked=("a",)).flip_distance
        self.assertEqual(held_and.bottleneck_metric_id, "a")
        self.assertEqual(held_and.summary, "HELD · required pass stage not met [a]")
        self.assertIsNone(held_and.signed_margin_to_flip)
        all_blocked = _composite("OR", ("-5", "-7"), blocked=("a", "b")).flip_distance
        self.assertEqual(all_blocked.summary, "HELD · required pass stage not met")
        self.assertIsNone(all_blocked.bottleneck_metric_id)
        one_blocked = _composite("OR", ("-5", "7"), blocked=("a",)).flip_distance
        self.assertEqual(one_blocked.bottleneck_metric_id, "b")

    def test_mixed_units_are_never_compared(self):
        for units in [("jobs", "percent"), ("jobs", "")]:
            for logic, observed in [("OR", ("5", "2")), ("AND", ("-5", "-2"))]:
                with self.subTest(units=units, logic=logic):
                    flip = _composite(logic, observed, units=units).flip_distance
                    self.assertIs(flip.mixed_units, True)
                    self.assertIsNone(flip.bottleneck_metric_id)
                    self.assertIsNone(flip.signed_distance_to_threshold)
                    self.assertIsNone(flip.signed_margin_to_flip)
                    self.assertIsNone(flip.distance_to_flip)
                    for item in flip.clause_distances:
                        self.assertIn(f"{item.summary} [{item.metric_id}]", flip.summary)
        # Only one clause fired, so nothing is compared across units.
        lone = _composite("OR", ("100", "-2"), units=("jobs", "percent")).flip_distance
        self.assertIs(lone.mixed_units, False)
        self.assertEqual((lone.bottleneck_metric_id, lone.unit), ("b", "percent"))

    def test_pending_and_invalid_composites(self):
        pending = _composite("OR", ("1", "1"), now=PRE).flip_distance
        halted = _bet_evaluation(with_evidence=False).flip_distance
        self.assertEqual(pending.summary, "PENDING · pre-embargo (not yet evaluated)")
        self.assertEqual(halted.summary, "HALTED · data invalid (PRIMARY_EVIDENCE_MISSING)")
        for flip in (pending, halted):
            self.assertIsNone(flip.bottleneck_metric_id)
            self.assertIsNone(flip.signed_margin_to_flip)
            self.assertEqual(len(flip.clause_distances), 2)

    def test_default_to_dict_is_unchanged_and_flip_distance_is_opt_in(self):
        evaluation = _bet_evaluation("-35000", "0")
        base_keys = {
            "verdict", "predicate_sha256", "logic", "comparator", "threshold", "baseline_value", "observed_value",
            "margin", "delta_from_threshold", "window_utc", "source_authority_domain", "sha256_evidence",
            "reason_codes", "evaluated_at_utc", "clause_results",
        }
        plain = evaluation.to_dict()
        self.assertEqual(set(plain), base_keys | {"falsifier_id"})
        for clause in plain["clause_results"]:
            self.assertEqual(set(clause), base_keys | {"metric_id"})
        rich = evaluation.to_dict(include_flip_distance=True)
        self.assertIsInstance(rich.pop("flip_distance"), dict)
        for clause in rich["clause_results"]:
            self.assertIsInstance(clause.pop("flip_distance"), dict)
        self.assertEqual(rich, plain)
        self.assertIs(ClauseEvaluation, FalsifierEvaluation)
        self.assertEqual(evaluation.unit, "jobs")
        self.assertEqual([item.unit for item in evaluation.clause_results], ["jobs", "jobs"])
        self.assertEqual(_composite("OR", ("1", "1"), units=("jobs", "percent")).unit, "")
        self.assertIsInstance(evaluation.flip_distance, FlipDistance)
        with self.assertRaises(TypeError):
            compute_flip_distance(plain)


# --- Sealed concession -----------------------------------------------------


class SealedConcessionTests(unittest.TestCase):
    def test_canonical_commitment_and_round_trip(self):
        concession = _sealed()
        canonical = json.dumps(
            _unsealed_document(), sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False
        ).encode("utf-8")
        self.assertEqual(concession.commitment_sha256(), hashlib.sha256(canonical).hexdigest())
        self.assertEqual(concession.spec_dict(), _unsealed_document())
        self.assertEqual(concession.to_dict()["commitment_sha256"], concession.commitment_sha256())
        self.assertEqual(SealedConcession.from_dict(concession.to_dict()), concession)
        unsealed = SealedConcession.from_dict(_unsealed_document())
        self.assertIsNone(unsealed.declared_commitment_sha256)
        self.assertEqual(unsealed.to_dict(), concession.to_dict())

    def test_rules_are_read_only_and_text_is_verbatim(self):
        concession = _sealed()
        with self.assertRaises(TypeError):
            concession.comparison_rules["logic"] = "AND"
        with self.assertRaises(TypeError):
            concession.comparison_rules["clauses"][SEP_METRIC]["threshold"] = "0"
        document = _unsealed_document()
        document["text_halt"] = "  padded text \n"
        self.assertEqual(SealedConcession.from_dict(document).text_halt, "  padded text \n")

    def test_malformed_documents_are_rejected(self):
        changes = [
            {"extra": 1},
            {"declared_commitment_sha256": "0" * 64},
            {"comparison_rules": {}},
            {"comparison_rules": []},
            {"comparison_rules": {"threshold": 1.5}},
            {"comparison_rules": {"nested": [{"value": 0.0}]}},
            {"comparison_rules": {1: "x"}},
            {"comparison_rules": {"value": Decimal("1")}},
            {"text_falsified": ""},
            {"text_survives": "   "},
            {"text_halt": None},
            {"concession_id": 7},
            {"predicate_sha256": ORACLE.upper()},
            {"pre_committed_at_utc": "2026-11-29 20:00"},
            {"commitment_sha256": "abc"},
        ]
        for change in changes:
            with self.subTest(change=change):
                with self.assertRaises(ValueError):
                    SealedConcession.from_dict({**_unsealed_document(), **change})
        for key in (
            "concession_id", "predicate_sha256", "comparison_rules", "text_falsified", "text_survives", "text_halt",
        ):
            with self.subTest(missing=key):
                document = _unsealed_document()
                del document[key]
                with self.assertRaises(ValueError):
                    SealedConcession.from_dict(document)

    def test_each_verdict_selects_its_pre_committed_text(self):
        concession = _sealed()
        cases = [
            (_bet_evaluation("0", "0"), HELD, "survives", concession.text_survives),
            (_bet_evaluation("-31000", "0"), MET, "falsified", concession.text_falsified),
            (_bet_evaluation(now=PRE, with_evidence=False), PENDING, "halt", concession.text_halt),
            (_bet_evaluation(with_evidence=False), INVALID, "halt", concession.text_halt),
        ]
        for evaluation, verdict, outcome, text in cases:
            with self.subTest(verdict=verdict):
                result = evaluate_sealed_concession(concession, evaluation)
                self.assertIsInstance(result, SealedConcessionEvaluation)
                self.assertIs(result.verified, True)
                self.assertEqual(
                    (result.verdict, result.selected_outcome, result.selected_text), (verdict, outcome, text)
                )
                self.assertEqual((result.llm_calls, result.cost_usd), (0, 0.0))
                self.assertEqual(result.predicate_sha256, ORACLE)
                self.assertEqual(result.flip_distance, evaluation.flip_distance)
                json.dumps(result.to_dict(), allow_nan=False)

    def _assert_refused(self, result, reason):
        self.assertIs(result.verified, False)
        self.assertEqual(result.verdict, INVALID)
        self.assertIsNone(result.selected_outcome)
        self.assertIsNone(result.selected_text)
        self.assertEqual(result.reason_codes, (reason,))

    def test_single_byte_tamper_fails_closed(self):
        sealed = _sealed()
        rules = _unsealed_document()["comparison_rules"]
        rules["clauses"][SEP_METRIC]["threshold"] = "-31001"
        tampered = [
            replace(sealed, text_falsified=sealed.text_falsified.replace("R", "r", 1)),
            replace(sealed, text_survives=sealed.text_survives + " "),
            replace(sealed, text_halt=sealed.text_halt[:-1]),
            replace(sealed, comparison_rules=rules),
        ]
        for concession in tampered:
            for evaluation in (_bet_evaluation("0", "0"), _bet_evaluation("-35000", "0")):
                with self.subTest(concession=concession.commitment_sha256()):
                    self._assert_refused(
                        evaluate_sealed_concession(concession, evaluation), "CONCESSION_HASH_MISMATCH"
                    )

    def test_pin_predicate_and_missing_commitment(self):
        sealed = _sealed()
        evaluation = _bet_evaluation()
        for pin in ("0" * 64, "", "abc", sealed.commitment_sha256().upper(), 7):
            with self.subTest(pin=pin):
                result = evaluate_sealed_concession(sealed, evaluation, expected_commitment_sha256=pin)
                self._assert_refused(result, "CONCESSION_PIN_MISMATCH")
                json.dumps(result.to_dict(), allow_nan=False)
        rebound = replace(sealed, predicate_sha256="1" * 64).with_commitment()
        self._assert_refused(evaluate_sealed_concession(rebound, evaluation), "CONCESSION_PREDICATE_MISMATCH")
        unsealed = SealedConcession.from_dict(_unsealed_document())
        self._assert_refused(evaluate_sealed_concession(unsealed, evaluation), "CONCESSION_COMMITMENT_MISSING")
        pinned_only = evaluate_sealed_concession(
            unsealed, evaluation, expected_commitment_sha256=unsealed.commitment_sha256()
        )
        self.assertIs(pinned_only.verified, True)

    def test_rules_must_agree_with_the_evaluation(self):
        def edit_clause(key, value):
            def apply(rules):
                rules["clauses"][SEP_METRIC][key] = value

            return apply

        mutations = {
            "logic": lambda rules: rules.update(logic="AND"),
            "comparator": edit_clause("comparator", "<"),
            "threshold": edit_clause("threshold", "-30000"),
            "threshold_text": edit_clause("threshold", "many"),
            "tie_false": edit_clause("tie_triggers", False),
            "tie_integer": edit_clause("tie_triggers", 1),
            "missing_clause": lambda rules: rules["clauses"].pop(OCT_METRIC),
            "extra_clause": lambda rules: rules["clauses"].update(other={}),
            "clause_list": lambda rules: rules.update(clauses=[SEP_METRIC]),
            "clause_scalar": lambda rules: rules["clauses"].update({SEP_METRIC: "<="}),
        }
        for name, mutate in mutations.items():
            with self.subTest(name=name):
                document = _unsealed_document()
                mutate(document["comparison_rules"])
                concession = SealedConcession.from_dict(document).with_commitment()
                self._assert_refused(
                    evaluate_sealed_concession(
                        concession, _bet_evaluation(), expected_commitment_sha256=concession.commitment_sha256()
                    ),
                    "CONCESSION_RULES_MISMATCH",
                )

    def test_incomplete_contradictory_or_unknown_rules_are_refused(self):
        def top(**changes):
            return lambda rules: rules.update(changes)

        def drop(key):
            return lambda rules: rules.pop(key)

        def clause(**changes):
            return lambda rules: rules["clauses"][SEP_METRIC].update(changes)

        def drop_clause_key(key):
            return lambda rules: rules["clauses"][SEP_METRIC].pop(key)

        mutations = [
            ("clauses omitted", drop("clauses")),
            ("clauses empty", top(clauses={})),
            ("logic omitted on a composite", drop("logic")),
            ("logic null", top(logic=None)),
            ("tie_policy strict", top(tie_policy="strict_holds")),
            ("tie_policy mixed", top(tie_policy="mixed")),
            ("tie_policy unknown", top(tie_policy="sometimes")),
            ("tie_policy not text", top(tie_policy={"value": "inclusive_triggers"})),
            ("wrong baseline_value", clause(baseline_value="60001")),
            ("null baseline_value", clause(baseline_value=None)),
            ("unreadable baseline_value", clause(baseline_value="many")),
            ("wrong required_pass", clause(required_pass="first_revision_pass")),
            ("null required_pass", clause(required_pass=None)),
            ("wrong unit", clause(unit="percent")),
            ("null unit", clause(unit=None)),
            ("unknown top-level key", top(note="x")),
            ("unknown clause key", clause(note="x")),
            ("comparator omitted", drop_clause_key("comparator")),
            ("threshold omitted", drop_clause_key("threshold")),
            ("tie_triggers omitted", drop_clause_key("tie_triggers")),
        ]
        evaluations = [_bet_evaluation(), _bet_evaluation(now=PRE, with_evidence=False)]
        for name, mutate in mutations:
            for evaluation in evaluations:
                with self.subTest(name=name, verdict=evaluation.verdict):
                    rules = _unsealed_document()["comparison_rules"]
                    mutate(rules)
                    self._assert_refused(_apply_rules(evaluation, rules), "CONCESSION_RULES_MISMATCH")

    def test_optional_rules_may_be_left_out(self):
        for evaluation in (_bet_evaluation(), _single("<=", "-31000", "0")):
            with self.subTest(logic=evaluation.logic):
                result = _apply_rules(evaluation, _rules_for(evaluation))
                self.assertIs(result.verified, True, result.reason_codes)

    def test_single_clause_rules(self):
        evaluation = _single("<=", "-31000", "0")
        for name, changes in [
            ("logic on a single clause", {"logic": "OR"}),
            ("null logic on a single clause", {"logic": None}),
            ("another metric", {"clauses": {"other": _rules_for(evaluation)["clauses"]["m"]}}),
        ]:
            with self.subTest(name=name):
                self._assert_refused(
                    _apply_rules(evaluation, {**_rules_for(evaluation), **changes}), "CONCESSION_RULES_MISMATCH"
                )
        # A null baseline_value or required_pass agrees only with a clause that has none.
        rules = _rules_for(evaluation)
        rules["clauses"]["m"].update(baseline_value=None, required_pass=None, unit="jobs")
        self.assertIs(_apply_rules(evaluation, rules).verified, True)

    def test_tie_policy_must_describe_every_clause(self):
        policies = ("inclusive_triggers", "strict_holds", "mixed")
        cases = [(("<=", ">="), "inclusive_triggers"), (("<", ">"), "strict_holds"), (("<=", "<"), "mixed")]
        for comparators, accepted in cases:
            clauses = tuple(_predicate(name, comparator, "0") for name, comparator in zip(("a", "b"), comparators))
            spec = CompositeFalsifier(falsifier_id="ties", logic="OR", clauses=clauses)
            evaluation = evaluate_falsifier(spec, [_record("1", "a"), _record("1", "b")], now_utc=POST)
            for policy in policies:
                with self.subTest(comparators=comparators, policy=policy):
                    result = _apply_rules(evaluation, {**_rules_for(evaluation), "tie_policy": policy})
                    if policy == accepted:
                        self.assertIs(result.verified, True, result.reason_codes)
                    else:
                        self._assert_refused(result, "CONCESSION_RULES_MISMATCH")

    def test_a_refused_concession_returns_a_halted_flip_distance(self):
        for evaluation in (_bet_evaluation("-35000", "0"), _bet_evaluation("0", "0"), _single("<=", "0", "-4000")):
            with self.subTest(verdict=evaluation.verdict, logic=evaluation.logic):
                result = evaluate_sealed_concession(_sealed(), evaluation, expected_commitment_sha256="0" * 64)
                self._assert_refused(result, "CONCESSION_PIN_MISMATCH")
                self.assertEqual(
                    result.flip_distance,
                    FlipDistance(
                        verdict=INVALID,
                        summary="HALTED · data invalid (CONCESSION_PIN_MISMATCH)",
                        metric_id=evaluation.metric_id,
                        falsifier_id=evaluation.falsifier_id,
                        logic=evaluation.logic,
                        flip_direction="none",
                    ),
                )
                document = result.to_dict()
                self.assertNotIn(MET.value, json.dumps(document, allow_nan=False))
                flip_json = json.dumps(document["flip_distance"])
                for leaked in (HELD.value, "-4000", "31000"):
                    self.assertNotIn(leaked, flip_json)

    def test_wrong_argument_types_raise(self):
        with self.assertRaises(TypeError):
            evaluate_sealed_concession(_concession_document(), _bet_evaluation())
        with self.assertRaises(TypeError):
            evaluate_sealed_concession(_sealed(), _bet_evaluation().to_dict())

    def test_committed_rules_mirror_the_registered_bet(self):
        document = _concession_document()
        spec = _bet_spec()
        self.assertEqual(document["predicate_sha256"], ORACLE)
        self.assertEqual(document["comparison_rules"]["logic"], spec.logic)
        declared = document["comparison_rules"]["clauses"]
        self.assertEqual(set(declared), {clause.metric_id for clause in spec.clauses})
        for clause in spec.clauses:
            expected = clause.spec_dict()
            for key in ("comparator", "threshold", "baseline_value", "required_pass", "unit"):
                self.assertEqual(declared[clause.metric_id][key], expected[key], key)
            self.assertIs(declared[clause.metric_id]["tie_triggers"], True)


# --- December 4 bet, end to end --------------------------------------------


class BetConcessionEndToEndTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("m17_s3_verify_bet", VERIFY_BET)
        cls.vb = importlib.util.module_from_spec(spec)
        previous = sys.dont_write_bytecode
        sys.dont_write_bytecode = True
        try:
            spec.loader.exec_module(cls.vb)
        finally:
            sys.dont_write_bytecode = previous

    def setUp(self):
        def refuse(*args, **kwargs):
            raise AssertionError("A test attempted a real network request")

        patcher = mock.patch.object(urllib.request.HTTPSHandler, "https_open", refuse)
        patcher.start()
        self.addCleanup(patcher.stop)
        scratch = tempfile.TemporaryDirectory(prefix="m17-s3-")
        self.addCleanup(scratch.cleanup)
        self.scratch = Path(scratch.name)

    def _write(self, name: str, data: bytes) -> Path:
        path = self.scratch / name
        path.write_bytes(data)
        return path

    def _simulate(self, sep_delta, oct_delta, **kwargs) -> dict:
        return self.vb.evaluate_bet_release_bytes(
            _release(sep_delta, oct_delta), as_of_utc=POST, simulate=True, **kwargs
        )

    def _main(self, argv) -> tuple[int, str]:
        with contextlib.redirect_stdout(io.StringIO()) as stdout:
            code = self.vb.main(argv)
        return code, stdout.getvalue()

    def _assert_selected(self, result, outcome):
        text = _concession_document()[f"text_{outcome}"]
        self.assertIs(result["concession_verified"], True, result["sealed_concession"])
        self.assertEqual(result["concession_sha256"], self.vb.EXPECTED_CONCESSION_SHA256)
        self.assertEqual(result["expected_concession_sha256"], self.vb.EXPECTED_CONCESSION_SHA256)
        sealed = result["sealed_concession"]
        self.assertIs(sealed["verified"], True)
        self.assertEqual((sealed["selected_outcome"], sealed["selected_text"]), (outcome, text))
        self.assertEqual(sealed["flip_distance"], result["flip_distance"])
        self.assertEqual((sealed["llm_calls"], sealed["cost_usd"], result["cost_usd"]), (0, 0.0, 0.0))
        self.assertFalse([key for key in result if key.startswith("_")])
        json.dumps(result, allow_nan=False)

    def _assert_failed_closed(self, result, code):
        self.assertEqual(result["verdict"], "DATA_INVALID")
        self.assertEqual(result["reason_codes"], [code])
        self.assertIs(result["definitive_judgment"], False)
        self.assertIs(result["concession_verified"], False)
        self.assertIsNone(result["concession_sha256"])
        sealed = result["sealed_concession"]
        self.assertIs(sealed["verified"], False)
        self.assertIsNone(sealed["selected_outcome"])
        self.assertIsNone(sealed["selected_text"])
        self.assertEqual(sealed["reason_codes"], [code])
        self.assertEqual(result["flip_distance"]["summary"], f"HALTED · data invalid ({code})")
        self.assertEqual(self.vb.exit_code_for(result), 2)
        rendered = self.vb.render_receipt(result)
        self.assertNotIn("concession_text=", rendered)
        document = _concession_document()
        for key in ("text_falsified", "text_survives", "text_halt"):
            self.assertNotIn(document[key], rendered + json.dumps(result, ensure_ascii=False))

    def test_pins_agree(self):
        pin = self.vb.EXPECTED_CONCESSION_SHA256
        self.assertRegex(pin, re.compile(r"\A[0-9a-f]{64}\Z"))
        document = _concession_document()
        self.assertEqual(document["commitment_sha256"], pin)
        self.assertEqual(SealedConcession.from_dict(document).commitment_sha256(), pin)
        brief = BET_MD.read_text(encoding="utf-8")
        self.assertIn(f"EXPECTED_CONCESSION_SHA256 = {pin}", brief)
        self.assertIn(f"REGISTERED_BET_PREDICATE_SHA256 = {ORACLE}", brief)
        self.assertEqual(_bet_spec().predicate_sha256(), ORACLE)
        self.assertEqual(json.loads(BET_JSON.read_text(encoding="utf-8"))["predicate_sha256"], ORACLE)
        self.assertEqual(self.vb.CONCESSION_BOUND_PREDICATE_SHA256, ORACLE)

    def test_brief_arithmetic_claims_are_unchanged(self):
        brief = BET_MD.read_text(encoding="utf-8")
        self.assertEqual(lint_draft_arithmetic(brief), [])
        claims = extract_delta_claims(brief)
        self.assertTrue(all(claim.checked for claim in claims))
        self.assertEqual(
            sorted(
                (c.target_period, c.claimed_delta, c.target_comparator, c.target_threshold, c.baseline_value)
                for c in claims
            ),
            [("2026-09", -31000, "<=", 29000, 60000), ("2026-10", -118000, "<=", 47000, 165000)],
        )

    def test_default_pre_embargo(self):
        result = self.vb.verify_bet(as_of=PRE)
        self.assertEqual(result["verdict"], "PRE_EMBARGO_PENDING")
        self.assertEqual(result["reason_codes"], ["PRE_EMBARGO"])
        self._assert_selected(result, "halt")
        self.assertEqual(result["flip_distance"]["summary"], "PENDING · pre-embargo (not yet evaluated)")
        self.assertIsNone(result["flip_distance"]["signed_margin_to_flip"])
        self.assertEqual(self.vb.exit_code_for(result), 0)

    def test_survives_with_exact_bottleneck_distance(self):
        for sep, oct_, margin, shown in [(-30000, -117000, "1000", "+1,000"), (0, 0, "31000", "+31,000")]:
            with self.subTest(sep=sep, oct=oct_):
                result = self._simulate(sep, oct_)
                self.assertEqual(result["verdict"], "NO_NEW_EDITION_HELD", result["reason_codes"])
                self._assert_selected(result, "survives")
                flip = result["flip_distance"]
                self.assertEqual(flip["signed_margin_to_flip"], margin)
                self.assertEqual(flip["bottleneck_metric_id"], SEP_METRIC)
                self.assertEqual(
                    flip["summary"], f"HELD · {shown} jobs above <= -31,000 falsifier [{SEP_METRIC}]"
                )
                self.assertTrue(all(item["flip_distance"] for item in result["clause_results"]))

    def test_exact_ties_fire_each_clause(self):
        for sep, oct_, metric in [(-31000, 0, SEP_METRIC), (0, -118000, OCT_METRIC)]:
            with self.subTest(metric=metric):
                result = self._simulate(sep, oct_)
                self.assertEqual(result["verdict"], "FALSIFIER_MET", result["reason_codes"])
                self._assert_selected(result, "falsified")
                flip = result["flip_distance"]
                self.assertEqual(flip["bottleneck_metric_id"], metric)
                self.assertIs(flip["at_boundary"], True)
                self.assertIs(flip["tie_triggers"], True)
                self.assertEqual(flip["signed_margin_to_flip"], "0")
                self.assertIs(result["definitive_judgment"], False)

    def test_past_threshold_through_the_cli(self):
        release = self._write("release.txt", _release(-35000, 0))
        argv = ["--release-file", str(release), "--simulate", "--as-of", POST]
        code, output = self._main([*argv, "--json"])
        self.assertEqual(code, 0)
        result = json.loads(output)
        self.assertEqual(result["verdict"], "FALSIFIER_MET")
        self._assert_selected(result, "falsified")
        self.assertIn("FALSIFIED · -4,000 jobs past <= -31,000 threshold", result["flip_distance"]["summary"])
        code, text = self._main(argv)
        self.assertEqual(code, 0)
        for line in (
            "concession_verified=true",
            f"concession_sha256={self.vb.EXPECTED_CONCESSION_SHA256}",
            f"flip_distance=FALSIFIED · -4,000 jobs past <= -31,000 threshold [{SEP_METRIC}]",
            "concession_selected_outcome=falsified",
            f"concession_text={_concession_document()['text_falsified']}",
        ):
            self.assertIn(line, text.splitlines())
        self.assertNotIn(str(self.scratch), text)

    def test_isolated_cli_pre_embargo(self):
        completed = subprocess.run(
            [sys.executable, "-I", "-B", str(VERIFY_BET), "--as-of", PRE, "--json"],
            cwd=REPO_ROOT.anchor, capture_output=True, text=True, timeout=60, check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self._assert_selected(json.loads(completed.stdout), "halt")

    def test_data_invalid_evidence_keeps_its_reason_and_selects_halt(self):
        result = self.vb.verify_bet(release_file=OCT_RELEASE, as_of=POST, simulate=True)
        self.assertEqual(result["verdict"], "DATA_INVALID")
        self.assertEqual(result["reason_codes"], ["RELEASE_MONTH_MISMATCH"])
        self._assert_selected(result, "halt")
        self.assertEqual(result["flip_distance"]["summary"], "HALTED · data invalid (RELEASE_MONTH_MISMATCH)")

    def test_gate_failures(self):
        gated = self._simulate(0, 0, expected_predicate_sha256="0" * 64)
        self.assertEqual(gated["reason_codes"], ["REGISTERED_PREDICATE_HASH_MISMATCH"])
        self._assert_selected(gated, "halt")
        unreadable = self.vb.verify_bet(bet_file=self.scratch / "absent.json", as_of=PRE)
        self.assertEqual(unreadable["reason_codes"], ["BET_FILE_INVALID"])
        self.assertIs(unreadable["concession_verified"], False)
        self.assertIsNone(unreadable["sealed_concession"])
        self.assertIsNone(unreadable["flip_distance"])

    def test_single_byte_tamper_of_the_concession_file(self):
        original = CONCESSION_JSON.read_bytes()
        self.assertEqual(original.count(b'"RETRACTION.'), 1)
        path = self._write("sealed_concession.json", original.replace(b'"RETRACTION.', b'"RETRACTION!'))
        for name, result in [
            ("pending", self.vb.verify_bet(as_of=PRE, concession_file=path)),
            ("held", self._simulate(0, 0, concession_file=path)),
            ("met", self._simulate(-35000, 0, concession_file=path)),
        ]:
            with self.subTest(name=name):
                self._assert_failed_closed(result, "CONCESSION_HASH_MISMATCH")
        code, output = self._main(["--as-of", PRE, "--concession-file", str(path), "--json"])
        self.assertEqual(code, 2)
        self._assert_failed_closed(json.loads(output), "CONCESSION_HASH_MISMATCH")

    def _resealed_copy(self, **changes) -> tuple[Path, str]:
        document = {**_unsealed_document(), **changes}
        concession = SealedConcession.from_dict(document).with_commitment()
        data = json.dumps(concession.to_dict()).encode("utf-8")
        return self._write("resealed.json", data), concession.commitment_sha256()

    def test_resealed_concession_fails_the_registered_pin(self):
        path, digest = self._resealed_copy(text_falsified="We were basically right.")
        self.assertNotEqual(digest, self.vb.EXPECTED_CONCESSION_SHA256)
        self._assert_failed_closed(self._simulate(-35000, 0, concession_file=path), "CONCESSION_PIN_MISMATCH")
        code, output = self._main(["--as-of", PRE, "--concession-file", str(path), "--json"])
        self.assertEqual(code, 2)
        self._assert_failed_closed(json.loads(output), "CONCESSION_PIN_MISMATCH")

    def test_an_overridden_concession_pin_is_never_definitive(self):
        path, digest = self._resealed_copy(text_survives="A different survival notice.")
        data = _release(0, 0)
        result = self.vb.evaluate_bet_release_bytes(
            data, as_of_utc=POST, expected_sha256=hashlib.sha256(data).hexdigest(),
            concession_file=path, expected_concession_sha256=digest,
        )
        self.assertEqual(result["verdict"], "NO_NEW_EDITION_HELD")
        self.assertIs(result["concession_verified"], True)
        self.assertEqual(result["expected_concession_sha256"], digest)
        self.assertIs(result["definitive_judgment"], False)

    def test_other_explicit_failures_fail_closed(self):
        invalid = self._write("invalid.json", b"{not json")
        cases = [
            ({"concession_file": self.scratch / "absent.json"}, "CONCESSION_FILE_INVALID"),
            ({"concession_file": invalid}, "CONCESSION_FILE_INVALID"),
            ({"expected_concession_sha256": "0" * 64}, "CONCESSION_PIN_MISMATCH"),
            ({"expected_concession_sha256": ""}, "CONCESSION_PIN_MISMATCH"),
        ]
        for options, code in cases:
            with self.subTest(options=options):
                self._assert_failed_closed(self._simulate(0, 0, **options), code)
        for changes, code in [
            ({"predicate_sha256": "1" * 64}, "CONCESSION_PREDICATE_MISMATCH"),
            ({"comparison_rules": {"logic": "AND"}}, "CONCESSION_RULES_MISMATCH"),
        ]:
            with self.subTest(code=code):
                path, digest = self._resealed_copy(**changes)
                result = self._simulate(0, 0, concession_file=path, expected_concession_sha256=digest)
                self._assert_failed_closed(result, code)

    def test_a_tampered_concession_keeps_an_earlier_invalid_reason(self):
        result = self.vb.verify_bet(
            release_file=OCT_RELEASE, as_of=POST, simulate=True, concession_file=self.scratch / "absent.json"
        )
        self.assertEqual(result["reason_codes"], ["RELEASE_MONTH_MISMATCH"])
        self.assertIs(result["concession_verified"], False)
        self.assertIsNone(result["sealed_concession"]["selected_text"])
        self.assertEqual(result["sealed_concession"]["reason_codes"], ["CONCESSION_FILE_INVALID"])

    def test_a_rebound_default_concession_cannot_exempt_the_registered_bet(self):
        rebound = replace(_sealed(), predicate_sha256="1" * 64).with_commitment()
        for loaded, code in [(rebound, "CONCESSION_PIN_MISMATCH"), (None, "CONCESSION_FILE_INVALID")]:
            with self.subTest(code=code), mock.patch.object(self.vb, "_load_concession", return_value=loaded):
                self._assert_failed_closed(self._simulate(0, 0), code)

    def test_a_different_bet_keeps_its_own_verdict(self):
        document = json.loads(BET_JSON.read_text(encoding="utf-8"))
        document["clauses"][0]["threshold"] = "-1000"
        digest = CompositeFalsifier.from_dict(document).predicate_sha256()
        document["predicate_sha256"] = digest
        path = self._write("other_bet.json", json.dumps(document).encode("utf-8"))
        result = self._simulate(-1000, 0, bet_path=path, expected_predicate_sha256=digest)
        self.assertEqual(result["verdict"], "FALSIFIER_MET", result["reason_codes"])
        self.assertIs(result["concession_verified"], False)
        self.assertIs(result["sealed_concession"]["verified"], False)
        self.assertEqual(result["sealed_concession"]["reason_codes"], ["CONCESSION_PREDICATE_MISMATCH"])
        self.assertIsNone(result["sealed_concession"]["selected_text"])
        self.assertEqual(result["flip_distance"]["signed_margin_to_flip"], "0")
        explicit = self._simulate(
            -1000, 0, bet_path=path, expected_predicate_sha256=digest,
            expected_concession_sha256=self.vb.EXPECTED_CONCESSION_SHA256,
        )
        self.assertEqual(explicit["verdict"], "DATA_INVALID")
        self.assertIs(explicit["definitive_judgment"], False)

    def _clock(self, instant):
        return mock.patch.object(self.vb, "_real_utc_now", return_value=parse_utc_timestamp(instant))

    def _spy(self):
        calls = []

        def spy(*args, **kwargs):
            calls.append(args)
            raise self.vb.FetchError("FETCH_TRANSPORT_ERROR")

        return calls, spy

    def _assert_refused_before_network(self, result, code, calls):
        self.assertEqual(result["verdict"], "DATA_INVALID")
        self.assertEqual(result["reason_codes"], [code])
        self.assertIs(result["network_fetch_attempted"], False)
        self.assertIs(result["definitive_judgment"], False)
        self.assertEqual(result["fetch_attempts"], [])
        self.assertEqual(calls, [])
        self.assertEqual(self.vb.exit_code_for(result), 2)

    @contextlib.contextmanager
    def _registered_concession_at(self, path):
        """Serve ``path`` wherever the verifier reads the registered concession; any other read fails the test."""
        real = self.vb._load_concession

        def load(requested):
            self.assertIs(requested, self.vb.DEFAULT_CONCESSION_FILE)
            return real(path)

        with mock.patch.object(self.vb, "_load_concession", load):
            yield

    def test_network_modes_refuse_any_concession_override(self):
        resealed, digest = self._resealed_copy(text_falsified="We were basically right.")
        pin = self.vb.EXPECTED_CONCESSION_SHA256
        overrides = [
            {"concession_file": resealed},
            {"concession_file": resealed, "expected_concession_sha256": digest},
            {"concession_file": str(CONCESSION_JSON)},
            {"concession_file": self.scratch / "absent.json"},
            {"expected_concession_sha256": digest},
            {"expected_concession_sha256": pin},
            {"expected_concession_sha256": ""},
        ]
        for options in overrides:
            for mode in NETWORK_MODES:
                for instant in (PRE, POST):
                    with self.subTest(options=options, mode=mode, instant=instant):
                        calls, spy = self._spy()
                        # The path check proves that the supplied file is never read.
                        with self._clock(instant), self._registered_concession_at(CONCESSION_JSON):
                            result = self.vb.verify_bet(fetcher=spy, gatherer=spy, **mode, **options)
                        self._assert_refused_before_network(result, "CONCESSION_OVERRIDE_FORBIDDEN_WITH_LIVE", calls)
                        self.assertEqual(result["expected_concession_sha256"], pin)
                        self.assertEqual(result["sealed_concession"]["selected_outcome"], "halt")

    def test_cli_network_modes_refuse_concession_override_flags(self):
        flags = [
            ["--concession-file", str(CONCESSION_JSON)],
            ["--expected-concession-sha256", self.vb.EXPECTED_CONCESSION_SHA256],
            ["--expected-concession-sha256", "0" * 64],
        ]
        for extra in flags:
            for mode in (["--live"], ["--use-gather"], ["--live", "--use-gather"]):
                with self.subTest(extra=extra[0], mode=mode):
                    calls, spy = self._spy()
                    with self._clock(POST), mock.patch.object(self.vb, "fetch_authorized_https", spy):
                        with mock.patch.object(self.vb, "gather_bls_candidates", spy):
                            code, output = self._main([*mode, *extra, "--json"])
                    self.assertEqual(code, 2)
                    self._assert_refused_before_network(
                        json.loads(output), "CONCESSION_OVERRIDE_FORBIDDEN_WITH_LIVE", calls
                    )

    def _assert_registered_seal_blocks_network(self, path, code):
        for mode in NETWORK_MODES:
            with self.subTest(code=code, mode=mode):
                calls, spy = self._spy()
                with self._clock(POST), self._registered_concession_at(path):
                    result = self.vb.verify_bet(fetcher=spy, gatherer=spy, **mode)
                self._assert_refused_before_network(result, code, calls)
                self._assert_failed_closed(result, code)

    def test_a_bad_registered_concession_halts_network_modes_before_any_request(self):
        original = CONCESSION_JSON.read_bytes()
        tampered = self._write("tampered.json", original.replace(b'"RETRACTION.', b'"RETRACTION!'))
        self._assert_registered_seal_blocks_network(self.scratch / "absent.json", "CONCESSION_FILE_INVALID")
        self._assert_registered_seal_blocks_network(
            self._write("invalid.json", b"{not json"), "CONCESSION_FILE_INVALID"
        )
        self._assert_registered_seal_blocks_network(tampered, "CONCESSION_HASH_MISMATCH")
        resealed, _ = self._resealed_copy(text_falsified="We were basically right.")
        self._assert_registered_seal_blocks_network(resealed, "CONCESSION_PIN_MISMATCH")
        # Moving the pin reaches the checks that run after it.
        for changes, code in [
            ({"predicate_sha256": "1" * 64}, "CONCESSION_PREDICATE_MISMATCH"),
            ({"comparison_rules": {"logic": "OR"}}, "CONCESSION_RULES_MISMATCH"),
        ]:
            path, digest = self._resealed_copy(**changes)
            with mock.patch.object(self.vb, "EXPECTED_CONCESSION_SHA256", digest):
                self._assert_registered_seal_blocks_network(path, code)

    def test_an_intact_registered_concession_lets_network_modes_fetch(self):
        for mode in NETWORK_MODES:
            with self.subTest(mode=mode):
                calls, spy = self._spy()
                with self._clock(POST):
                    result = self.vb.verify_bet(fetcher=spy, gatherer=spy, **mode)
                self.assertTrue(calls)
                self.assertIs(result["network_fetch_attempted"], True)
                self.assertEqual(result["reason_codes"][0], "LIVE_FETCH_FAILED")
                self._assert_selected(result, "halt")

    def test_an_incomplete_concession_file_is_invalid(self):
        pin = self.vb.EXPECTED_CONCESSION_SHA256
        documents = {}
        for key in ("schema_version", "commitment_sha256"):
            missing, null = _concession_document(), _concession_document()
            del missing[key]
            null[key] = None
            documents[f"{key} missing"] = missing
            documents[f"{key} null"] = null
        documents["not an object"] = [_concession_document()]
        for name, document in documents.items():
            path = self._write("incomplete.json", json.dumps(document).encode("utf-8"))
            for options in ({}, {"expected_concession_sha256": pin}):
                with self.subTest(name=name, options=options):
                    self._assert_failed_closed(
                        self._simulate(0, 0, concession_file=path, **options), "CONCESSION_FILE_INVALID"
                    )
            self._assert_registered_seal_blocks_network(path, "CONCESSION_FILE_INVALID")

    def test_network_modes_refuse_a_bet_that_carries_observations(self):
        for index in (0, 1):
            for field, value in [("sha256_evidence", "b" * 64), ("observed_value", "0")]:
                document = json.loads(BET_JSON.read_text(encoding="utf-8"))
                document["clauses"][index][field] = value
                # The predicate hash does not cover these fields, so the registered pin still matches.
                self.assertEqual(CompositeFalsifier.from_dict(document).predicate_sha256(), ORACLE)
                path = self._write("observed_bet.json", json.dumps(document).encode("utf-8"))
                for mode in NETWORK_MODES:
                    for instant in (PRE, POST):
                        with self.subTest(index=index, field=field, mode=mode, instant=instant):
                            calls, spy = self._spy()
                            with self._clock(instant):
                                result = self.vb.verify_bet(bet_file=path, fetcher=spy, gatherer=spy, **mode)
                            self._assert_refused_before_network(result, "BET_OBSERVATION_FORBIDDEN_WITH_LIVE", calls)


if __name__ == "__main__":
    unittest.main()
