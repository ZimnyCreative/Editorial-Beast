"""Hardening tests for frontier.publish: slugs, draft parsing, freshness badge, sandbox site."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from frontier.contracts import (
    REQUIRED_ANGLES,
    VERDICT_RATINGS,
    IntentAfterReview,
    IntentAngle,
    IntentBeforePlan,
    IntentReading,
    PersonalVerdict,
)
from frontier.publish import (
    _PRIVATE_BANNER,
    DeskRejectRecord,
    PublishedArticle,
    _format_freshness_display_badge,
    _parse_draft_markdown,
    publish_sandbox_site,
    slugify_topic,
)


def _article(slug: str = "01-x", title: str = "T <b>") -> PublishedArticle:
    readings = (
        IntentReading(reading_id="R1", interpretation="Primary", confidence=0.7),
        IntentReading(reading_id="R2", interpretation="Alt", confidence=0.2),
        IntentReading(reading_id="R3", interpretation="Other", confidence=0.1),
    )
    angles = tuple(IntentAngle(angle=a, sub_question=f"{a}?") for a in sorted(REQUIRED_ANGLES))
    return PublishedArticle(
        run_id="run-1", slug=slug, topic="Topic", title=title, deck="deck", body="One.\n\nTwo.",
        voice="v", cost_usd=0.0,
        intent_before=IntentBeforePlan(topic="Topic", readings=readings, chosen_reading_id="R1", angles=angles),
        intent_after=IntentAfterReview(reviewer_role="r", reviewer_model="m", score=5, rationale="ok"),
        verdict=PersonalVerdict(
            rating=sorted(VERDICT_RATINGS)[0], confidence=0.9, cited_goal_ids=("G1",), reason="why"
        ),
        audit_head_hash="d" * 64, artifact_hashes={"draft.md": "e" * 64},
    )


class HardeningPublishTests(unittest.TestCase):
    def test_slug_has_no_trailing_hyphen_after_truncation(self) -> None:
        slug = slugify_topic("hello world " * 10)
        self.assertFalse(slug.endswith("-"))
        self.assertRegex(slug, r"\d{2,}-[a-z0-9-]+")

    def test_slug_rejects_negative_index(self) -> None:
        with self.assertRaises(ValueError):
            slugify_topic("x", -1)

    def test_blockquoted_private_banner_does_not_swallow_title(self) -> None:
        title, _deck, paras = _parse_draft_markdown(f"> {_PRIVATE_BANNER}\n\n# Real Title\n\nbody one\n\nbody two")
        self.assertEqual(title, "Real Title")
        self.assertNotIn(_PRIVATE_BANNER, " ".join(paras))

    def test_freshness_badge_tolerates_malformed_counts(self) -> None:
        for bad in ("x", None, float("inf"), [1], -4):
            out = _format_freshness_display_badge({"summary": {"current": bad, "stale": "2"}})
            self.assertIn("Freshness:", out)
            self.assertIn("2 Stale", out)

    def test_sandbox_site_rejects_duplicate_slugs_and_writes_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            arts = [_article(), _article()]
            with self.assertRaises(ValueError):
                publish_sandbox_site(root / "site", root, desk_run_id="d", reader_id="r", articles=arts)
            self.assertFalse((root / "site" / "articles").exists())

    def test_sandbox_index_has_csp_and_escapes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            publish_sandbox_site(
                root / "site", root, desk_run_id="d<", reader_id="r&",
                articles=[_article()],
                rejects=[DeskRejectRecord(topic="<script>", status="Q", reason="\"x\"")],
            )
            index = (root / "site" / "index.html").read_text(encoding="utf-8")
        self.assertIn("Content-Security-Policy", index)
        self.assertNotIn("<script>", index)
        self.assertIn("T &lt;b&gt;", index)

    def test_sandbox_site_rejects_traversal_slug(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            arts = [_article(slug="../evil")]
            with self.assertRaises(ValueError):
                publish_sandbox_site(root / "site", root, desk_run_id="d", reader_id="r", articles=arts)


if __name__ == "__main__":
    unittest.main()
