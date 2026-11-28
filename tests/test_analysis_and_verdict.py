"""Tests for frontier.analysis (claim grading + best-case-against) and frontier.verdict."""

import unittest
from pathlib import Path

from frontier.analysis import (
    BestCaseAgainst,
    ClaimInput,
    analyze_evidence,
    grade_claim,
)
from frontier.contracts import EvidenceTable, ResearchSource, load_reader_profile
from frontier.verdict import build_personal_verdict, synthesize_personal_verdict

REPO_ROOT = Path(__file__).resolve().parent.parent


def _build_evidence() -> EvidenceTable:
    q = "What is the break-even volume for local inference?"
    return EvidenceTable(sources=(
        ResearchSource("S001", q, "arxiv:2601.100", "https://arxiv.org/abs/2601.100", "primary", "2026-01-10"),
        ResearchSource("S002", q, "arxiv:2601.100", "https://mirror.example/2601.100", "supporting", "2026-01-12"),
        ResearchSource("S003", q, "bench:semianalysis", "https://bench.example/gpu", "supporting", "2026-02-01"),
        ResearchSource("S004", q, "ops:rebuttal", "https://ops.example/hidden-costs", "critical", "2026-02-15"),
    ))


class AnalysisTests(unittest.TestCase):
    def test_grade_claim_dedups_origins_and_enforces_ceiling(self):
        table = _build_evidence()
        # S001 and S002 share arxiv:2601.100 -> only 1 independent origin -> weak!
        weak = grade_claim(
            ClaimInput("Local GPUs beat APIs at 1M tokens/day", ("S001", "S002")),
            table,
        )
        self.assertEqual(weak.evidence_grade, "weak")
        self.assertEqual(weak.verdict_strength, "weak")
        self.assertEqual(weak.origin_ids, ("arxiv:2601.100",))

        # Requesting strong verdict on weak evidence raises when strict=True.
        with self.assertRaises(ValueError):
            grade_claim(
                ClaimInput("Local GPUs beat APIs at 1M tokens/day", ("S001", "S002"), requested_strength="strong"),
                table,
                strict=True,
            )

        # Clamped mode caps verdict_strength at evidence_grade without exceeding evidence.
        clamped = grade_claim(
            ClaimInput("Local GPUs beat APIs at 1M tokens/day", ("S001", "S002"), requested_strength="strong"),
            table,
            strict=False,
        )
        self.assertEqual(clamped.evidence_grade, "weak")
        self.assertEqual(clamped.verdict_strength, "weak")

        # Three independent origins -> strong.
        strong = grade_claim(
            ClaimInput("Break-even depends heavily on utilization and ops staffing", ("S001", "S003", "S004")),
            table,
        )
        self.assertEqual(strong.evidence_grade, "strong")
        self.assertEqual(strong.verdict_strength, "strong")

    def test_analyze_evidence_enforces_cited_best_case_against_paragraph(self):
        table = _build_evidence()
        claims = (
            ClaimInput("Break-even depends on utilization", ("S001", "S003", "S004")),
            ClaimInput("Small teams underestimate ops overhead", ("S003", "S004")),
        )
        good_against = BestCaseAgainst(
            paragraph=(
                "The strongest case against local inference for a five-person team comes from ops "
                "telemetry in [S004], which shows on-call maintenance, idle night capacity, and driver "
                "upgrades erase raw token savings below 40% sustained utilization."
            ),
            cited_source_ids=("S004",),
            crux="Sustained utilization above 45% with zero extra headcount would flip the conclusion.",
        )
        packet = analyze_evidence("local vs API inference", table, claims, good_against)
        self.assertEqual(packet.strongest_evidence_grade, "strong")
        self.assertEqual(packet.weakest_evidence_grade, "moderate")
        self.assertEqual(packet.best_case_against.cited_source_ids, ("S004",))

        # Uncited best-case-against must fail closed.
        with self.assertRaises(ValueError):
            analyze_evidence(
                "local vs API inference",
                table,
                claims,
                BestCaseAgainst(
                    paragraph="Some critics argue self-hosting is harder than expected.",
                    cited_source_ids=("S004",),
                    crux="Utilization rate",
                ),
            )

        # Unknown source ID in best-case-against must fail closed.
        with self.assertRaises(ValueError):
            analyze_evidence(
                "local vs API inference",
                table,
                claims,
                BestCaseAgainst(
                    paragraph="Critics in [S999] say it fails.",
                    cited_source_ids=("S999",),
                    crux="Utilization rate",
                ),
            )

        # Non-critical citation when critical sources exist must fail closed.
        with self.assertRaises(ValueError):
            analyze_evidence(
                "local vs API inference",
                table,
                claims,
                BestCaseAgainst(
                    paragraph="Supporting evidence in [S003] notes variance.",
                    cited_source_ids=("S003",),
                    crux="Utilization rate",
                ),
            )


class VerdictTests(unittest.TestCase):
    def test_build_personal_verdict_enforces_goal_citation_and_evidence_cap(self):
        profile = load_reader_profile(REPO_ROOT / "config" / "profile.example.json")
        table = _build_evidence()
        weak_packet = analyze_evidence(
            "local vs API inference",
            table,
            (ClaimInput("Single-origin claim", ("S001",)),),
            BestCaseAgainst(
                paragraph="Ops data in [S004] challenges raw GPU savings for small teams.",
                cited_source_ids=("S004",),
                crux="Utilization threshold",
            ),
        )
        # Weak evidence caps confidence at <= 0.55.
        with self.assertRaises(ValueError):
            build_personal_verdict(
                profile,
                weak_packet,
                rating="worth your attention",
                confidence=0.90,
                cited_goal_ids=("G1",),
                reason="Directly advances G1 by showing durable inference cost shifts.",
            )

        ok = build_personal_verdict(
            profile,
            weak_packet,
            rating="worth your attention",
            confidence=0.50,
            cited_goal_ids=("G1",),
            reason="Directly advances G1 by testing whether local inference is a durable shift.",
        )
        self.assertEqual(ok.rating, "worth your attention")
        self.assertEqual(ok.cited_goal_ids, ("G1",))

        # Reason without citing goal ID must fail closed.
        with self.assertRaises(ValueError):
            build_personal_verdict(
                profile,
                weak_packet,
                rating="hype",
                confidence=0.50,
                cited_goal_ids=("G1",),
                reason="Looks like short-term marketing noise with weak data.",
            )

    def test_synthesize_personal_verdict_binds_to_reader_goals(self):
        profile = load_reader_profile(REPO_ROOT / "config" / "profile.example.json")
        table = _build_evidence()
        packet = analyze_evidence(
            "local vs API inference",
            table,
            (ClaimInput("API pricing tiers shift lock-in risk", ("S001", "S003", "S004")),),
            BestCaseAgainst(
                paragraph="Ops data in [S004] shows small teams pay hidden staffing overhead.",
                cited_source_ids=("S004",),
                crux="Sustained utilization above 45%.",
            ),
        )
        verdict = synthesize_personal_verdict(
            profile,
            packet,
            topic_keywords=("lock-in", "pricing", "architectural", "agents"),
            hype_score=0.15,
        )
        verdict.validate_against(profile)
        self.assertEqual(verdict.rating, "worth your attention")
        self.assertTrue(any(gid in verdict.reason for gid in verdict.cited_goal_ids))


if __name__ == "__main__":
    unittest.main()
