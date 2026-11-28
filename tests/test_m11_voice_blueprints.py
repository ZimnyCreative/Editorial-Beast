"""Milestone 11 Commit 2 tests: 3 incompatible voice blueprints, frozen specimens, and revision-desk split."""

import re
import unittest
from pathlib import Path

from frontier.intent_before import expand_headline_brief, infer_beat_from_text
from frontier.writer.voices import load_voice_profile

REPO_ROOT = Path(__file__).resolve().parents[1]
BANNED_RUBRIC_STEMS = re.compile(
    r"\b(?:crux(?:es)?|falsif\w*|strongest|counterarguments?|objections?|testable|rival)\b",
    re.I,
)


def _sentences(paragraph: str) -> list[str]:
    return [s.strip() for s in re.split(r"(?<=[.!?])\s+", paragraph.strip()) if s.strip()]


class M11VoiceBlueprintsTests(unittest.TestCase):
    def test_three_voice_blueprints_split_draft_and_revision_desk_cleanly(self):
        revision_desk = (REPO_ROOT / "prompts" / "revision_desk.md").read_text(encoding="utf-8")
        self.assertIn("Galley rule:", revision_desk)
        self.assertIn("## Revision passes", revision_desk)
        self.assertIn("## Anti-slop", revision_desk)

        spines: dict[str, str] = {}
        for name in ("polemicist", "explainer", "critic"):
            profile = load_voice_profile(name)
            self.assertEqual(sum(profile.influence_weights.values()), 100)
            self.assertGreaterEqual(len(profile.specimens), 3)
            self.assertIn("## Frozen Specimens", profile.draft_markdown)
            self.assertNotIn("## Revision Passes", profile.draft_markdown)
            self.assertIn("## Revision Passes", profile.revision_markdown)
            self.assertNotIn("## Frozen Specimens", profile.revision_markdown)
            # Header blockquote must NOT leak into specimens tuple
            for spec in profile.specimens:
                self.assertFalse(spec.startswith(">"))
                self.assertNotIn("Specimens are invented", spec)
                self.assertIsNone(
                    BANNED_RUBRIC_STEMS.search(spec),
                    f"{name} specimen contained banned rubric stem: {spec}",
                )
            spine_line = next(
                (ln for ln in profile.draft_markdown.splitlines() if "Distinct editorial spine" in ln),
                "",
            )
            self.assertTrue(spine_line, f"Missing spine line in {name}.md")
            spines[name] = spine_line.casefold()

        # Incompatibility rule: opposing case sits in different locations across the 3 spines
        self.assertIn("open on the institution's own best claim", spines["polemicist"])
        self.assertIn("give the rival account to someone inside the system", spines["explainer"])
        self.assertIn("second movement", spines["critic"])
        self.assertEqual(len(set(spines.values())), 3)

    def test_specimens_match_structural_signatures(self):
        pol = load_voice_profile("polemicist")
        exp = load_voice_profile("explainer")
        crit = load_voice_profile("critic")

        # Polemicist: 4 paragraphs, last sentence contains "I will"
        self.assertEqual(len(pol.specimens), 4)
        pol_last_sent = _sentences(pol.specimens[-1])[-1]
        self.assertRegex(pol_last_sent, r"\bI will\b")

        # Explainer: 3 paragraphs, last sentence does NOT start with "If"
        self.assertEqual(len(exp.specimens), 3)
        exp_last_sent = _sentences(exp.specimens[-1])[-1]
        self.assertFalse(exp_last_sent.startswith("If "), exp_last_sent)

        # Critic: 3 paragraphs; falsifier measurement is NOT the last sentence of P3 (last returns to opening image)
        self.assertEqual(len(crit.specimens), 3)
        crit_p3_sents = _sentences(crit.specimens[-1])
        self.assertGreaterEqual(len(crit_p3_sents), 3)
        self.assertIn("dwell time", crit_p3_sents[0].casefold())
        self.assertIn("clouds", crit_p3_sents[-1].casefold())
        self.assertNotIn("dwell time", crit_p3_sents[-1].casefold())

    def test_library_fine_amnesty_routes_to_culture_critic_without_tech_collision(self):
        brief = expand_headline_brief("library fine amnesty")
        self.assertEqual(brief.suggested_beat, "culture")
        self.assertEqual(brief.suggested_voice, "critic")
        self.assertTrue(brief.plan.requires_opening_disclosure)

        # P2 #22 + R2 P2 #11: Software/hyphenated library headlines must NEVER misroute to culture!
        tech_probe = "Open-source compiler and GPU inference library cuts kernel latency"
        self.assertEqual(infer_beat_from_text(tech_probe, min_hits=1), "tech")
        self.assertNotEqual(infer_beat_from_text("Rust compression library", min_hits=1), "culture")
        self.assertNotEqual(infer_beat_from_text("Compiler library", min_hits=1), "culture")
        self.assertNotEqual(infer_beat_from_text("Rust library fine-grained locking", min_hits=1), "culture")
        self.assertNotEqual(infer_beat_from_text("training library fine-tuning", min_hits=1), "culture")
        self.assertNotEqual(infer_beat_from_text("library system calls", min_hits=1), "culture")
        self.assertEqual(infer_beat_from_text("county library system", min_hits=1), "culture")
        # R3 P2-B: Plural multiword beat keywords still match cleanly alongside hyphenated exclusions!
        self.assertEqual(infer_beat_from_text("higher interest rates and balance sheets", min_hits=2), "markets")
        self.assertEqual(infer_beat_from_text("quarterly filings after box offices rebound", min_hits=2), "general")
        self.assertEqual(infer_beat_from_text("summer box offices", min_hits=2), "culture")
        self.assertEqual(infer_beat_from_text("library branches and library boards ended library fines", min_hits=2), "culture")


if __name__ == "__main__":
    unittest.main()
