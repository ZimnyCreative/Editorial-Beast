"""Tests for dual voices, expanded AI-tell lint, capped rewrite, specimens, and fresh-reader test."""

import unittest
from pathlib import Path

from frontier.analysis import BestCaseAgainst, ClaimInput, analyze_evidence
from frontier.contracts import (
    EvidenceTable,
    IntentAngle,
    IntentBeforePlan,
    IntentReading,
    ResearchSource,
    load_reader_profile,
)
from frontier.verdict import build_personal_verdict
from frontier.voice import (
    audit_editorial_draft,
    capped_rewrite_pass,
    compare_to_specimens,
    lint_ai_tells,
    run_fresh_reader_test,
)
from frontier.writer.composer import compose_draft
from frontier.writer.voices import load_voice_profile

REPO_ROOT = Path(__file__).resolve().parent.parent


def _fixture_inputs():
    profile = load_reader_profile(REPO_ROOT / "config" / "profile.example.json")
    readings = (
        IntentReading("R1", "Cost economics of local vs API inference", 0.58),
        IntentReading("R2", "Hardware supply chain risks", 0.24),
        IntentReading("R3", "Data privacy compliance", 0.18),
    )
    angles = (
        IntentAngle("contrarian", "When does self-hosting cost more than APIs?"),
        IntentAngle("historical", "How did earlier cloud vs on-prem shifts resolve?"),
        IntentAngle("practical", "What token volume reaches break-even for a 5-person team?"),
        IntentAngle("stakeholder", "How do API pricing tiers shape vendor lock-in?"),
    )
    plan = IntentBeforePlan("local vs API inference", readings, "R1", angles)
    q = angles[0].sub_question
    table = EvidenceTable(sources=(
        ResearchSource("S001", q, "arxiv:2601.100", "https://arxiv.org/abs/2601.100", "primary", "2026-01-10"),
        ResearchSource("S002", q, "bench:semi", "https://bench.example/gpu", "supporting", "2026-02-01"),
        ResearchSource("S003", q, "ops:rebuttal", "https://ops.example/hidden", "critical", "2026-02-15"),
    ))
    packet = analyze_evidence(
        plan.topic,
        table,
        (
            ClaimInput(
                "Utilization below 40% erases hardware savings once ops staffing is counted",
                ("S001", "S002", "S003"),
            ),
        ),
        BestCaseAgainst(
            paragraph=(
                "The strongest case against local hosting comes from operations logs in [S003], "
                "which document 18 hours per week of driver patching and idle overnight GPU clusters."
            ),
            cited_source_ids=("S003",),
            crux="Sustained utilization above 45% without adding headcount would reverse the call.",
        ),
    )
    verdict = build_personal_verdict(
        profile,
        packet,
        rating="worth your attention",
        confidence=0.78,
        cited_goal_ids=("G1", "G3"),
        reason="Advances G1 by separating hardware math from vendor pitch decks and G3 by sizing lock-in.",
    )
    quotes = [
        "idle overnight GPU clusters erase 62% of nominal hardware discounts",
        "API tier commitments lock small teams into single-provider prompt caches",
    ]
    return profile, plan, table, packet, verdict, quotes


class DualVoicesAndSlopTests(unittest.TestCase):
    def test_both_voice_profiles_load_with_influences_and_frozen_specimens(self):
        pol = load_voice_profile("polemicist")
        exp = load_voice_profile("explainer")
        self.assertEqual(pol.name, "polemicist")
        self.assertEqual(exp.name, "explainer")
        self.assertTrue({"hitchens", "buckley", "heller"}.issubset({i.casefold() for i in pol.influences}))
        self.assertTrue({"orwell", "tolstoy", "the frontier"}.issubset({i.casefold() for i in exp.influences}))
        self.assertGreaterEqual(len(pol.specimens), 2)
        self.assertGreaterEqual(len(exp.specimens), 2)
        self.assertNotEqual(pol.top_influence, exp.top_influence)

    def test_compose_draft_produces_distinct_passing_essays_for_both_voices(self):
        profile, plan, table, packet, verdict, quotes = _fixture_inputs()
        pol_draft = compose_draft("polemicist", plan, table, packet, verdict, profile, verified_quotes=quotes)
        exp_draft = compose_draft("explainer", plan, table, packet, verdict, profile, verified_quotes=quotes)

        self.assertNotEqual(pol_draft.body, exp_draft.body)
        # Opening disclosure required because chosen reading confidence 0.58 < 0.65.
        self.assertIn("Hardware supply chain risks", pol_draft.body)
        self.assertIn("Hardware supply chain risks", exp_draft.body)
        self.assertIn("[S003]", pol_draft.body)
        self.assertIn("G1", pol_draft.body)
        self.assertIn("G1", exp_draft.body)
        # R2 P2 #10: Composer prose must not invent unconditional circularity/contradiction claims.
        self.assertNotIn("circularity shows at once", pol_draft.body)
        self.assertNotIn("teams pay twice", pol_draft.body)
        self.assertNotIn("do not square at first glance", exp_draft.body)

        quotes_by_source = {"S001": {quotes[0]}, "S002": {quotes[1]}}
        for voice_name, draft in (("polemicist", pol_draft), ("explainer", exp_draft)):
            audit = audit_editorial_draft(draft.markdown, quotes_by_source)
            self.assertTrue(audit.passed, f"{voice_name} failed audit: {audit.violations} {audit.warnings}")
            tell_report = lint_ai_tells(draft.markdown, quotes)
            self.assertEqual(tell_report.findings, [], f"{voice_name} had AI tells: {tell_report.findings}")
            cmp_res = compare_to_specimens(draft.markdown, voice_name)
            self.assertGreaterEqual(cmp_res.similarity, 0.55, f"{voice_name} drifted: {cmp_res.diagnostics}")

    def test_ai_tell_lint_and_capped_rewrite_pass(self):
        sloppy = (
            "Here's the thing: in today's fast-paced world, teams must delve into the pivotal AI landscape. "
            "It is not just hardware, but a testament to seamless transformation. "
            "Some might say GPUs are costly, and it could be argued that perhaps only time will tell.\n\n"
            "This marks a pivotal moment that underscores the importance of robust planning."
        )
        report = lint_ai_tells(sloppy)
        categories = {f.category for f in report.findings}
        self.assertIn("prestige_diction", categories)
        self.assertIn("staged_runup", categories)
        self.assertIn("automatic_contrast", categories)
        self.assertIn("phantom_opponent", categories)
        self.assertIn("inflated_significance", categories)
        self.assertIn("slogan_closer", categories)

        outcome = capped_rewrite_pass(sloppy, verified_quotes={}, max_passes=2)
        self.assertLessEqual(outcome.passes_run, 2)
        self.assertGreaterEqual(outcome.passes_run, 1)
        self.assertLess(len(outcome.after_tells.findings), len(outcome.before_tells.findings))

        with self.assertRaises(ValueError):
            capped_rewrite_pass(sloppy, verified_quotes={}, max_passes=3)

    def test_fresh_reader_test_returns_validated_intent_after_review(self):
        profile, plan, table, packet, verdict, quotes = _fixture_inputs()
        draft = compose_draft("explainer", plan, table, packet, verdict, profile, verified_quotes=quotes)

        good_review = run_fresh_reader_test(draft.markdown, plan, profile, revision_count=0)
        self.assertTrue(good_review.passed)
        self.assertEqual(good_review.action, "publish")

        # Empty/off-topic draft triggers revise on pass 0 and kill with logged reason on pass 1.
        off_topic = "A brief unrelated note about gardening and rain barrels in spring."
        revise_review = run_fresh_reader_test(off_topic, plan, profile, revision_count=0)
        self.assertEqual(revise_review.action, "revise")

        kill_review = run_fresh_reader_test(off_topic, plan, profile, revision_count=1)
        self.assertEqual(kill_review.action, "kill")
        self.assertIsNotNone(kill_review.kill_reason)


if __name__ == "__main__":
    unittest.main()
