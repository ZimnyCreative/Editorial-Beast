"""Superpowers TDD tests for Milestone 8: Pulitzer 4-pillar craft, critic register, full-desk beats, culture/media showcase."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from frontier.analysis import BestCaseAgainst, ClaimInput, analyze_evidence
from frontier.cli import _parser
from frontier.config import BEATS, FrontierConfig
from frontier.contracts import (
    VOICES,
    EvidenceTable,
    IntentAngle,
    IntentBeforePlan,
    IntentReading,
    ResearchSource,
    load_reader_profile,
)
from frontier.llm import MockCarbonBackend
from frontier.pipeline import FrontierPipeline, detect_editorial_beat, verify_packet
from frontier.verdict import build_personal_verdict
from frontier.voice import (
    VoiceAssessment,
    audit_editorial_draft,
    compare_to_specimens,
    lint_ai_tells,
)
from frontier.writer.composer import compose_draft
from frontier.writer.voices import load_voice_profile

REPO_ROOT = Path(__file__).resolve().parents[1]
CULTURE_CORPUS = REPO_ROOT / "examples" / "corpus_culture_media"
POLITICS_CORPUS = REPO_ROOT / "examples" / "corpus_world_politics"


class M8PulitzerAndBeatsTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()

    def test_beats_config_cli_and_auto_detector_cover_full_publication_slate(self):
        self.assertEqual(BEATS, ("auto", "politics", "markets", "culture", "law", "science", "tech", "general"))
        cfg = FrontierConfig(workspace_root=self.root)
        self.assertEqual(cfg.beat, "auto")
        with self.assertRaises(ValueError):
            FrontierConfig(workspace_root=self.root, beat="horoscope")

        parser = _parser()
        args = parser.parse_args(["run", "--beat", "culture", "--voice", "critic"])
        self.assertEqual(args.beat, "culture")
        self.assertEqual(args.voice, "critic")

        # Auto-detection across distinct beats (domain-broad, never locked to tech)
        class _Doc:
            def __init__(self, title, clean_text):
                self.title = title
                self.clean_text = clean_text

        self.assertEqual(
            detect_editorial_beat([_Doc("Antitrust Ruling", "The federal court issued an injunction on statutory precedent.")]),
            "law",
        )
        self.assertEqual(
            detect_editorial_beat([_Doc("Q3 Earnings", "Quarterly revenue, operating margin, and dividend yield shifted on bond pricing.")]),
            "markets",
        )
        self.assertEqual(
            detect_editorial_beat([_Doc("Clinical Cohort", "The peer-reviewed clinical trial replicated the laboratory assay across cohorts.")]),
            "science",
        )
        self.assertEqual(
            detect_editorial_beat([_Doc("Short Note", "A brief ordinary memo with no domain keywords.")]),
            "general",
        )

    def test_critic_voice_registered_loads_and_composes_distinct_passing_essay(self):
        self.assertEqual(VOICES, ("polemicist", "explainer", "critic"))
        critic = load_voice_profile("critic")
        self.assertEqual(critic.name, "critic")
        self.assertEqual(sum(critic.influence_weights.values()), 100)
        self.assertGreaterEqual(len(critic.specimens), 2)
        lowered_spec = critic.raw_markdown.casefold()
        self.assertIn("understated", lowered_spec)
        self.assertIn("editorial beast", lowered_spec)

        profile = load_reader_profile(REPO_ROOT / "config" / "profile.example.json")
        readings = (
            IntentReading("R1", "Streaming buyouts vs theatrical backend residuals", 0.72),
            IntentReading("R2", "Independent cinema real estate pressure", 0.16),
            IntentReading("R3", "Talent agency packaging economics", 0.12),
        )
        angles = (
            IntentAngle("contrarian", "Do upfront streaming buyouts actually leave mid-budget filmmakers worse off?"),
            IntentAngle("historical", "How did DVD residuals compare with streaming buyouts?"),
            IntentAngle("practical", "What box-office threshold flips the backend math?"),
            IntentAngle("stakeholder", "Who captures upside when theatrical windows collapse?"),
        )
        plan = IntentBeforePlan("streaming theatrical buyouts", readings, "R1", angles)
        q = angles[0].sub_question
        table = EvidenceTable(sources=(
            ResearchSource("S001", q, "sec:studio", "https://sec.example/buyout", "primary", "2026-10-18"),
            ResearchSource("S002", q, "guild:ledger", "https://guild.example/residuals", "supporting", "2026-10-29"),
            ResearchSource("S003", q, "studio:rebuttal", "https://studio.example/finance", "critical", "2026-11-12"),
        ))
        packet = analyze_evidence(
            plan.topic,
            table,
            (
                ClaimInput(
                    "Fixed buyouts cap creative upside once hits cross forty million at the box office",
                    ("S001", "S002", "S003"),
                ),
            ),
            BestCaseAgainst(
                paragraph=(
                    "The strongest case for buyouts in [S003] is that studios finance mid-budget scripts "
                    "upfront that traditional theatrical distributors declined to greenlight."
                ),
                cited_source_ids=("S003",),
                crux="Audited guild statements showing net creator payouts rising after buyouts would reverse the call.",
            ),
        )
        verdict = build_personal_verdict(
            profile,
            packet,
            rating="worth your attention",
            confidence=0.80,
            cited_goal_ids=("G1",),
            reason="Advances G1 by separating guaranteed production checks from long-tail residual loss.",
        )
        quotes = (
            "Theatrical window buyouts replaced backend participation on 64 percent of mid-budget releases.",
            "Independent cinemas logged a 19 percent drop in holdover weeks after 17-day streaming windows.",
        )
        critic_draft = compose_draft("critic", plan, table, packet, verdict, profile, verified_quotes=quotes)
        pol_draft = compose_draft("polemicist", plan, table, packet, verdict, profile, verified_quotes=quotes)
        self.assertNotEqual(critic_draft.body, pol_draft.body)
        audit = audit_editorial_draft(critic_draft.markdown, {"S001": {quotes[0]}, "S002": {quotes[1]}})
        self.assertIsInstance(audit, VoiceAssessment)
        self.assertTrue(audit.passed, (audit.violations, audit.warnings))
        self.assertEqual(lint_ai_tells(critic_draft.markdown, quotes).findings, [])
        cmp_res = compare_to_specimens(critic_draft.markdown, "critic")
        self.assertGreaterEqual(cmp_res.similarity, 0.55, cmp_res.diagnostics)

    def test_pulitzer_4_pillar_craft_gate_embedded_in_prompts_and_voice_assessment(self):
        voice_prompt = (REPO_ROOT / "prompts" / "frontier_voice.md").read_text(encoding="utf-8").casefold()
        playbook_prompt = (REPO_ROOT / "prompts" / "reasoning_playbook.md").read_text(encoding="utf-8").casefold()
        for doc in (voice_prompt, playbook_prompt):
            self.assertIn("clearness of style", doc)
            self.assertIn("moral", doc)
            self.assertIn("sound reasoning", doc)
            self.assertIn("persuasive power", doc)

        verified = {"S001": {"Theatrical window buyouts replaced backend participation on 64 percent of mid-budget releases."}}
        sample = (
            "# Buying Out the Balcony\n\n"
            "On a rainy Tuesday in October 2026, an independent cinema owner in Evanston counted twelve ticket stubs "
            "for a film already streaming on kitchen tablets. “Theatrical window buyouts replaced backend participation "
            "on 64 percent of mid-budget releases.” [S001] Studio treasurers pocket predictable quarterly amortization, "
            "while directors and neighborhood exhibitors absorb the vanished long tail.\n\n"
            "The procedural ledger shows who benefits and who pays. When a distributor replaces a 45-day theatrical "
            "run with a flat buyout fee, accountants cap bonus exposure before opening weekend even begins. "
            "Small theaters lose holdover weeks and concession revenue, while streaming executives keep exclusive "
            "subscriber retention metrics behind closed dashboards.\n\n"
            "Critics of theatrical exclusivity offer a serious objection worth stating at full strength. "
            "The strongest case for upfront buyouts is that streaming balance sheets greenlight mid-budget dramas "
            "traditional distributors passed on after 2020. That alternative hypothesis rests on a concrete crux "
            "we can falsify: if audited guild statements show total creator earnings rose across buyout slates, "
            "the studio defense wins on the record.\n\n"
            "Until those ledgers open, a flat check is not generosity; it is a quiet ceiling on the public square."
        )
        audit = audit_editorial_draft(sample, verified)
        self.assertEqual(audit.max_score, 50)
        self.assertEqual(
            set(audit.pulitzer_craft.keys()),
            {
                "clearness_of_style",
                "moral_public_stakes",
                "sound_reasoning_steelman",
                "persuasive_narrative_propulsion",
            },
        )
        for pillar, val in audit.pulitzer_craft.items():
            self.assertIsInstance(val, int)
            self.assertTrue(0 <= val <= 10, (pillar, val))
        self.assertGreaterEqual(audit.pulitzer_craft["sound_reasoning_steelman"], 8)
        self.assertGreaterEqual(audit.pulitzer_craft["moral_public_stakes"], 6)

    def test_culture_media_showcase_corpus_runs_end_to_end_quarantines_pr_spin_and_detects_beat(self):
        self.assertTrue(CULTURE_CORPUS.is_dir(), "examples/corpus_culture_media missing")
        seen_sys: dict[str, str] = {}
        orig = MockCarbonBackend.generate

        def capture(backend, request):
            seen_sys[request.stage] = request.system_prompt
            return orig(backend, request)

        cfg = FrontierConfig(workspace_root=self.root, beat="auto", voice="critic")
        with patch.object(MockCarbonBackend, "generate", capture):
            outcome = FrontierPipeline(cfg).run(CULTURE_CORPUS, run_id="m8-culture-demo")
        self.assertEqual(outcome.status, "COMPLETED")
        self.assertEqual(outcome.sources_clean, 5)
        self.assertEqual(outcome.sources_quarantined, 1)
        verify_packet(outcome.output_dir)

        receipt = json.loads((outcome.output_dir / "receipt.json").read_text(encoding="utf-8"))
        packet = json.loads((outcome.output_dir / "evidence_packet.json").read_text(encoding="utf-8"))
        self.assertEqual(receipt["beat"], "culture")
        self.assertEqual(packet["beat"], "culture")
        self.assertIn("pulitzer_craft", receipt)
        self.assertEqual(len(receipt["pulitzer_craft"]), 4)
        # Stage 4 prompt must include beat + critic voice + Pulitzer 4-pillar guidance.
        self.assertIn("culture", seen_sys["draft"].casefold())
        self.assertIn("critic", seen_sys["draft"].casefold())
        self.assertIn("pulitzer", seen_sys["draft"].casefold())

        memo = (outcome.output_dir / "editorial_memo.md").read_text(encoding="utf-8")
        self.assertIn("Pulitzer", memo)
        self.assertIn("Beat: culture", memo)


if __name__ == "__main__":
    unittest.main()
