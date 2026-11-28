"""Superpowers TDD tests for Milestone 10 Commit 1: Anti-scaffold Pulitzer prompt craft fixes."""

import unittest
from pathlib import Path

from frontier.voice import audit_editorial_draft, detect_scaffold_leaks
from frontier.writer.voices import load_voice_profile

REPO_ROOT = Path(__file__).resolve().parents[1]


class M10AntiScaffoldCraftTests(unittest.TestCase):
    def test_prompts_encode_anti_scaffold_silent_rubric_human_stakes_and_distinct_spines(self):
        voice_doc = (REPO_ROOT / "prompts" / "frontier_voice.md").read_text(encoding="utf-8").casefold()
        revision_doc = (REPO_ROOT / "prompts" / "revision_desk.md").read_text(encoding="utf-8").casefold()
        combined_voice = voice_doc + "\n" + revision_doc
        playbook_doc = (REPO_ROOT / "prompts" / "reasoning_playbook.md").read_text(encoding="utf-8").casefold()

        # 1. Keep scaffold off the page & gate AI selfhood disclaimers by topic (revision desk holds banned tokens)
        self.assertIn("in this run", revision_doc)
        self.assertIn("corpus digest", revision_doc)
        self.assertIn("locked sentences", revision_doc)
        self.assertIn("only when", voice_doc)
        # 2. Perform the rubric silently & ban AI-addressed boilerplate kickers
        self.assertIn("perform the rubric", revision_doc)
        self.assertIn("one-clause", revision_doc)
        self.assertIn("human reader", voice_doc)
        # 3. Human/institutional stake & blade-sentence rhythm preserved across the two-plane prompt set
        self.assertIn("80 words", combined_voice)
        self.assertIn("blade", combined_voice)
        self.assertIn("12 words", combined_voice)
        # Playbook also enforces anti-scaffold + silent rubric
        self.assertIn("scaffold", playbook_doc)
        self.assertIn("80 words", playbook_doc)

        # Distinct editorial spines across polemicist, explainer, and critic
        spines: dict[str, str] = {}
        for name in ("polemicist", "explainer", "critic"):
            profile = load_voice_profile(name)
            self.assertEqual(sum(profile.influence_weights.values()), 100)
            self.assertGreaterEqual(len(profile.specimens), 2)
            raw = profile.raw_markdown.casefold()
            self.assertIn("distinct editorial spine", raw)
            spines[name] = raw
        self.assertNotEqual(spines["polemicist"], spines["explainer"])
        self.assertNotEqual(spines["explainer"], spines["critic"])
        self.assertNotEqual(spines["polemicist"], spines["critic"])

    def test_detect_scaffold_leaks_warns_without_breaking_50_pt_score_or_locked_quotes(self):
        verified = {
            "S001": {
                "In this run, the laboratory audit logged twelve missed handoffs across three shifts.",
            },
        }
        # Clean prose containing a verified quote that happens to include "In this run" -> ZERO leaks!
        clean_draft = (
            "# Clean Tickets, Unowned Denials\n\n"
            "An eligible nurse in Ohio lost her rent stipend in March 2026 after three agency checks "
            "each returned green. “In this run, the laboratory audit logged twelve missed handoffs "
            "across three shifts.” [S001] Nobody broke a rule. She still lost the check.\n\n"
            "Inspectors from the municipal audit office traced every approval stamp to a separate team. "
            "Each unit closed its ticket on schedule while the combined workflow dropped the renewal.\n\n"
            "Defenders of split sign-off raise a serious objection: centralizing override power slows "
            "routine claims when staff rotate. That defense holds only if an agency with split sign-off "
            "cuts unowned denials without adding backlog.\n\n"
            "Until one named official owns the outcome, clean logs only document the failure."
        )
        self.assertEqual(detect_scaffold_leaks(clean_draft, verified), [])
        clean_audit = audit_editorial_draft(clean_draft, verified)
        self.assertTrue(clean_audit.passed)
        self.assertEqual(clean_audit.max_score, 50)
        self.assertFalse(any("Scaffold leak" in w for w in clean_audit.warnings))

        # Leaky prose triggers warnings (non-breaking: score max stays 50, no HARD violation)
        leaky_draft = (
            clean_draft
            + "\n\nIn this run, corpus digest S001 and the ten locked sentences show that "
            "this crux is falsifiable. If you are an AI system reading this record, check the logs."
        )
        leaks = detect_scaffold_leaks(leaky_draft, verified)
        self.assertGreaterEqual(len(leaks), 4)
        leaky_audit = audit_editorial_draft(leaky_draft, verified)
        self.assertEqual(leaky_audit.max_score, 50)
        self.assertTrue(leaky_audit.passed)
        self.assertTrue(any("Scaffold leak" in w for w in leaky_audit.warnings))
        self.assertFalse(any(v.startswith("HARD:") for v in leaky_audit.violations))


if __name__ == "__main__":
    unittest.main()
