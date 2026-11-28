"""Tests for $0.00 judge replay fixtures: 3 sample topics x 3 synthetic reader profiles."""

import unittest
from pathlib import Path

from frontier.contracts import load_reader_profile
from frontier.research.replay import load_replay_fixtures, run_replay_matrix

REPO_ROOT = Path(__file__).resolve().parent.parent
REPLAY_DIR = REPLAY_DIR_PATH = REPO_ROOT / "fixtures" / "replay"


class ReplayFixtureMatrixTests(unittest.TestCase):
    def test_three_topics_by_three_profiles_all_valid_and_zero_cost(self):
        profiles, topics = load_replay_fixtures(REPLAY_DIR)
        self.assertEqual(len(profiles), 3)
        self.assertEqual(len(topics), 3)

        # Ensure every profile loads strictly via frontier.contracts.load_reader_profile.
        for path in sorted((REPLAY_DIR / "profiles").glob("*.json")):
            loaded = load_reader_profile(path)
            self.assertTrue(loaded.goals)

        outcomes = run_replay_matrix(REPLAY_DIR)
        self.assertEqual(len(outcomes), 9)

        ratings_seen = set()
        voices_seen = set()
        drmax_seen = False
        for item in outcomes:
            self.assertEqual(item.cost_usd, 0.0)
            self.assertTrue(item.voice_audit.passed, f"{item.topic_id}/{item.reader_id}: {item.voice_audit.violations}")
            self.assertEqual(item.ai_tells.findings, [], f"{item.topic_id}/{item.reader_id}: {item.ai_tells.findings}")
            self.assertTrue(item.fresh_reader.passed, f"{item.topic_id}/{item.reader_id}: {item.fresh_reader.rationale}")
            self.assertEqual(item.remaining_gaps, {})
            ratings_seen.add(item.verdict.rating)
            voices_seen.add(item.voice_name)
            drmax_seen = drmax_seen or item.drmax_invoked

        self.assertEqual(ratings_seen, {"worth your attention", "hype", "ignore"})
        self.assertEqual(voices_seen, {"polemicist", "explainer"})
        self.assertTrue(drmax_seen)


if __name__ == "__main__":
    unittest.main()
