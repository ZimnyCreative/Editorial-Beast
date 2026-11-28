"""Superpowers TDD tests for Module 3: Benchmark & Source Critical Weighting."""

import unittest

from frontier.analysis import (
    BestCaseAgainst,
    ClaimInput,
    EvidenceStudyAudit,
    analyze_evidence,
    audit_evidence_study,
    grade_claim,
)
from frontier.contracts import EvidenceTable, ResearchSource


class BenchmarkWeightingTests(unittest.TestCase):
    def _table(self) -> EvidenceTable:
        q = "Does model X outperform baseline Y on real operator workflows?"
        return EvidenceTable(sources=(
            ResearchSource("S1", q, "org-vendor", "https://vendor.example/bench", "primary", "2026-10-01"),
            ResearchSource("S2", q, "org-lab-a", "https://lab-a.example/eval", "supporting", "2026-10-15"),
            ResearchSource("S3", q, "org-critic", "https://critic.example/audit", "critical", "2026-11-01"),
            ResearchSource("S4", q, "org-old-poll", "https://poll.example/2024", "supporting", "2024-02-01"),
        ))

    def test_vendor_sponsored_benchmark_never_reaches_strong_and_caps_claim(self):
        table = self._table()
        s1 = table.sources[0]
        audit_s1 = audit_evidence_study(
            s1,
            study_type="benchmark",
            as_of_utc="2026-11-28T00:00:00Z",
            sponsor_overlap=True,
            methodology_gaps=("training_data_contamination_untested",),
            independent_replications=0,
        )
        self.assertIsInstance(audit_s1, EvidenceStudyAudit)
        self.assertEqual(audit_s1.max_allowed_grade, "weak")
        self.assertTrue(audit_s1.sponsor_conflict)
        self.assertIn("sponsor_conflict", audit_s1.flags)
        self.assertIn("unreplicated_benchmark", audit_s1.flags)

        # Even with 3 distinct origins, if all relied-on studies are capped at weak, claim caps at weak!
        audits = {
            "S1": audit_s1,
            "S2": audit_evidence_study(
                table.sources[1], study_type="benchmark", as_of_utc="2026-11-28T00:00:00Z",
                sponsor_overlap=True, methodology_gaps=(), independent_replications=0,
            ),
            "S3": audit_evidence_study(
                table.sources[2], study_type="benchmark", as_of_utc="2026-11-28T00:00:00Z",
                sponsor_overlap=False, methodology_gaps=("small_sample_n12",), independent_replications=0,
            ),
        }
        claim = ClaimInput("Model X beats baseline Y by 30%.", ("S1", "S2", "S3"))
        graded = grade_claim(claim, table, study_audits=audits)
        self.assertEqual(graded.evidence_grade, "weak")
        self.assertEqual(graded.verdict_strength, "weak")

        # Requesting "strong" under strict=True must raise ValueError!
        with self.assertRaises(ValueError):
            grade_claim(
                ClaimInput("Model X beats baseline Y.", ("S1", "S2", "S3"), requested_strength="strong"),
                table, study_audits=audits, strict=True,
            )

    def test_stale_poll_downgrades_while_independently_replicated_study_allows_strong(self):
        table = self._table()
        stale_poll = audit_evidence_study(
            table.sources[3],
            study_type="poll",
            as_of_utc="2026-11-28T00:00:00Z",
            sponsor_overlap=False,
            methodology_gaps=(),
            independent_replications=1,
            stale_days=180,
        )
        self.assertEqual(stale_poll.recency_status, "Stale")
        self.assertIn(stale_poll.max_allowed_grade, {"weak", "moderate"})
        self.assertNotEqual(stale_poll.max_allowed_grade, "strong")

        # Independently replicated non-sponsored current empirical studies allow "strong".
        strong_audits = {
            sid: audit_evidence_study(
                src, study_type="clinical_or_empirical", as_of_utc="2026-11-28T00:00:00Z",
                sponsor_overlap=False, methodology_gaps=(), independent_replications=2,
            )
            for sid, src in zip(("S1", "S2", "S3"), table.sources[:3])
        }
        self.assertTrue(all(a.max_allowed_grade == "strong" for a in strong_audits.values()))

        bca = BestCaseAgainst(
            paragraph="Critics in [S3] argue real-world latency swamps benchmark throughput gains.",
            cited_source_ids=("S3",),
            crux="Measured p99 production latency on uncached queries.",
        )
        packet = analyze_evidence(
            "Model X vs Y",
            table,
            [ClaimInput("Independent evals replicate throughput gains.", ("S1", "S2", "S3"))],
            bca,
            study_audits=strong_audits,
        )
        self.assertEqual(packet.strongest_evidence_grade, "strong")


if __name__ == "__main__":
    unittest.main()
