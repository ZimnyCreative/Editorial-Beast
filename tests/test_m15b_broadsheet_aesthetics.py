"""M15-2 tests: Gemini broadsheet aesthetic polish, ZC_Logo_4 colophon seal, WCAG contrast, and closing card template."""

from __future__ import annotations

import ast
import base64
import hashlib
import json
import re
import struct
import sys
import tempfile
import unittest
from pathlib import Path

from frontier._brand_assets import (
    ZC_PUBLISHER_NAME,
    ZC_SEAL_ALT,
    ZC_SEAL_DATA_URI,
    ZC_SEAL_HEIGHT,
    ZC_SEAL_PNG_B64,
    ZC_SEAL_SHA256,
    ZC_SEAL_WIDTH,
    zc_seal_png_bytes,
)
from frontier.publish import (
    BROADSHEET_CSS,
    DeskRejectRecord,
    PersonalVerdict,
    PublishedArticle,
    _render_edition_index_html,
    publish_packets,
    publish_sandbox_site,
    render_broadsheet_html,
)
from frontier.contracts import (
    REQUIRED_ANGLES,
    VERDICT_RATINGS,
    IntentAfterReview,
    IntentAngle,
    IntentBeforePlan,
    IntentReading,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
F6_DIR = REPO_ROOT / "examples" / "showcase" / "06-bls-dissent-correction"
CLOSING_CARD_PATH = REPO_ROOT / "docs" / "video_signature_card_template.html"

_CSS_VAR_RE = re.compile(r"(--[a-z0-9-]+)\s*:\s*(#[0-9A-Fa-f]{6})\b")
_FORBIDDEN_JS_RE = re.compile(r"(?:<script\b|javascript:|\bon[a-z]+\s*=)", re.IGNORECASE)
_EXTERNAL_ASSET_RE = re.compile(
    r"""(?:(?:src|href)\s*=\s*["']\s*(?:https?:)?//|url\(\s*["']?\s*(?:https?:)?//)""",
    re.IGNORECASE,
)


def _hex_to_rgb(hex_color: str) -> tuple[float, float, float]:
    h = hex_color.lstrip("#")
    return tuple(int(h[i : i + 2], 16) / 255.0 for i in (0, 2, 4))


def _relative_luminance(hex_color: str) -> float:
    def _lin(c: float) -> float:
        return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4

    r, g, b = (_lin(v) for v in _hex_to_rgb(hex_color))
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def _contrast_ratio(fg: str, bg: str) -> float:
    l1 = _relative_luminance(fg)
    l2 = _relative_luminance(bg)
    hi, lo = (l1, l2) if l1 >= l2 else (l2, l1)
    return (hi + 0.05) / (lo + 0.05)


def _sample_packet() -> dict:
    return {
        "run_id": "m15b-sample-run",
        "slug": "01-sample-broadsheet",
        "title": "Sample Broadsheet Verification Title",
        "deck": "A crisp offline deck for aesthetic and contrast verification.",
        "paragraphs": [
            "According to the official release, payroll employment rose by 112,000 in October.",
            "Markets should therefore price a slower pace of cuts rather than an emergency pivot.",
        ],
        "quotes": [
            {
                "source_id": "S1",
                "quote_id": "Q1",
                "line_start": 10,
                "source_sha256": "a" * 64,
                "text": "payroll employment rose by 112,000 in October",
            }
        ],
        "claims": [
            {
                "claim_id": "C1",
                "text": "Payroll employment rose by 112,000 in October.",
                "quote_ids": ["Q1"],
            }
        ],
        "backend": "replay",
        "model": "gemini-4-carbon",
        "cost_usd": 0.0,
        "voice_score": 50,
        "clean_sources": 2,
        "quarantined_sources": 1,
        "quarantined_details": [
            {"source_id": "S_BAD", "reason": "Prompt injection payload detected at Gate 2."}
        ],
        "audit_head_hash": "b" * 64,
        "artifact_hashes": {"draft.md": "c" * 64},
        "as_of_utc": "2026-11-06T18:00:00Z",
    }


class TestM15BBroadsheetAesthetics(unittest.TestCase):
    def test_brand_asset_is_pure_stdlib_valid_png_and_lightweight(self) -> None:
        stdlib = sys.stdlib_module_names
        for rel in ("frontier/_brand_assets.py", "frontier/publish.py"):
            tree = ast.parse((REPO_ROOT / rel).read_text(encoding="utf-8"), filename=rel)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertTrue(
                            top in stdlib or top == "frontier",
                            f"Non-stdlib import {alias.name!r} in {rel}",
                        )
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    self.assertTrue(
                        top in stdlib or top == "frontier",
                        f"Non-stdlib import {node.module!r} in {rel}",
                    )

        self.assertTrue(ZC_SEAL_DATA_URI.startswith("data:image/png;base64,"))
        self.assertLess(
            len(ZC_SEAL_DATA_URI),
            35_000,
            f"Embedded seal data URI exceeds 35 KB cap: {len(ZC_SEAL_DATA_URI)} bytes",
        )
        raw = zc_seal_png_bytes()
        self.assertEqual(raw[:8], b"\x89PNG\r\n\x1a\n")
        width, height = struct.unpack(">II", raw[16:24])
        self.assertEqual((width, height), (ZC_SEAL_WIDTH, ZC_SEAL_HEIGHT))
        self.assertEqual((width, height), (160, 160))
        self.assertEqual(hashlib.sha256(raw).hexdigest(), ZC_SEAL_SHA256)
        self.assertEqual(base64.b64encode(raw).decode("ascii"), ZC_SEAL_PNG_B64)

    def test_all_broadsheet_renderers_embed_colophon_seal_and_stay_zero_js_offline(self) -> None:
        pkt = _sample_packet()
        article_html = render_broadsheet_html(pkt)
        index_html = _render_edition_index_html([pkt])

        with tempfile.TemporaryDirectory(prefix="eb-m15b-sandbox-") as tmp:
            root = Path(tmp).resolve()
            site_dir = root / "site"
            readings = (
                IntentReading(reading_id="R1", interpretation="Primary macro policy reading", confidence=0.72),
                IntentReading(reading_id="R2", interpretation="Alternative revision noise reading", confidence=0.18),
                IntentReading(reading_id="R3", interpretation="Structural labor reallocation reading", confidence=0.10),
            )
            angles = tuple(
                IntentAngle(angle=a, sub_question=f"What does {a} evidence show?")
                for a in sorted(REQUIRED_ANGLES)
            )
            pub_article = PublishedArticle(
                run_id="m15b-sandbox-run",
                slug="01-sandbox-test",
                topic="Labor Revisions",
                title="Sandbox Broadsheet Verification",
                deck="Offline sandbox deck",
                body="First sandbox paragraph.\n\nSecond sandbox paragraph.",
                voice="polemicist",
                cost_usd=0.0,
                intent_before=IntentBeforePlan(
                    topic="Labor Revisions",
                    readings=readings,
                    chosen_reading_id="R1",
                    angles=angles,
                ),
                intent_after=IntentAfterReview(
                    reviewer_role="chief-editor",
                    reviewer_model="gemini-4-carbon",
                    score=5,
                    rationale="Clean alignment",
                ),
                verdict=PersonalVerdict(
                    rating=sorted(VERDICT_RATINGS)[0],
                    confidence=0.95,
                    cited_goal_ids=("G1",),
                    reason="Direct policy relevance for G1",
                ),
                audit_head_hash="d" * 64,
                artifact_hashes={"draft.md": "e" * 64},
            )
            publish_sandbox_site(
                site_dir,
                root,
                desk_run_id="desk-m15b",
                reader_id="reader-01",
                articles=[pub_article],
                rejects=[DeskRejectRecord(topic="Spoofed Feed", status="QUARANTINED", reason="Gate 2 block")],
            )
            sandbox_index = (site_dir / "index.html").read_text(encoding="utf-8")
            sandbox_article = (site_dir / "articles" / "01-sandbox-test.html").read_text(encoding="utf-8")

        for label, rendered in (
            ("packet_article", article_html),
            ("edition_index", index_html),
            ("sandbox_article", sandbox_article),
            ("sandbox_index", sandbox_index),
        ):
            with self.subTest(renderer=label):
                self.assertIn('class="zc-seal-wrap"', rendered)
                self.assertIn('class="zc-seal-img"', rendered)
                self.assertIn(ZC_SEAL_DATA_URI, rendered)
                self.assertIn(ZC_PUBLISHER_NAME, rendered)
                self.assertIn(f'alt="{ZC_SEAL_ALT}"', rendered)
                self.assertIn('width="64" height="64"', rendered)
                self.assertIn("@media (max-width:780px)", rendered)
                self.assertIn("@media print", rendered)
                self.assertIsNone(_FORBIDDEN_JS_RE.search(rendered), f"Forbidden JS pattern in {label}")
                self.assertIsNone(_EXTERNAL_ASSET_RE.search(rendered), f"External network asset in {label}")

    def test_wcag_aa_contrast_ratios_across_reader_and_xray_modes(self) -> None:
        tokens = dict(_CSS_VAR_RE.findall(BROADSHEET_CSS))
        for key in (
            "--paper-canvas",
            "--paper-surface",
            "--paper-rule-strong",
            "--ink-primary",
            "--ink-secondary",
            "--ink-muted",
            "--editorial-red",
            "--verified-green",
            "--verified-bg",
            "--amber-ink",
            "--amber-bg",
        ):
            self.assertIn(key, tokens, f"Missing CSS token {key}")

        checks = [
            ("ink-primary on paper-surface", tokens["--ink-primary"], tokens["--paper-surface"], 14.0),
            ("ink-primary on paper-canvas", tokens["--ink-primary"], tokens["--paper-canvas"], 14.0),
            ("ink-secondary on paper-surface", tokens["--ink-secondary"], tokens["--paper-surface"], 7.0),
            ("ink-muted on paper-surface", tokens["--ink-muted"], tokens["--paper-surface"], 6.0),
            ("ink-muted on paper-canvas", tokens["--ink-muted"], tokens["--paper-canvas"], 6.0),
            ("editorial-red on paper-surface", tokens["--editorial-red"], tokens["--paper-surface"], 5.5),
            ("editorial-red on standpoint tint", tokens["--editorial-red"], "#FEE2E2", 4.5),
            ("verified-green on verified-bg", tokens["--verified-green"], tokens["--verified-bg"], 6.0),
            ("amber-ink on amber-bg", tokens["--amber-ink"], tokens["--amber-bg"], 6.0),
            ("unsourced badge white on editorial-red", "#FFFDF8", tokens["--editorial-red"], 5.5),
            ("xray-switch checked text on strong rule", tokens["--paper-surface"], tokens["--paper-rule-strong"], 15.0),
        ]
        for label, fg, bg, min_ratio in checks:
            ratio = _contrast_ratio(fg, bg)
            self.assertGreaterEqual(
                ratio,
                min_ratio,
                f"WCAG contrast failure for {label} ({fg} on {bg}): {ratio:.2f} < {min_ratio:.1f}",
            )

    def test_flagship6_galley_text_plane_and_sha256_untainted(self) -> None:
        pkt_dir = F6_DIR / "packet" / "flagship-06-bls-dissent-correction"
        receipt = json.loads((pkt_dir / "receipt.json").read_text(encoding="utf-8"))
        draft_bytes = (pkt_dir / "draft.md").read_bytes()
        draft_sha = hashlib.sha256(draft_bytes).hexdigest()
        self.assertEqual(draft_sha, receipt["artifact_hashes"]["draft.md"])

        committed_article = (
            F6_DIR / "site" / "articles" / "01-flagship-06-bls-dissent-correction.html"
        ).read_text(encoding="utf-8")
        committed_index = (F6_DIR / "site" / "index.html").read_text(encoding="utf-8")

        with tempfile.TemporaryDirectory(prefix="eb-m15b-f6-") as tmp:
            tmp_site = Path(tmp).resolve() / "site"
            publish_packets(
                F6_DIR / "packet",
                tmp_site,
                claim_diff=F6_DIR / "claim_diff.json",
                claims_lock=F6_DIR / "draft.claims.lock",
                as_of_utc=receipt["as_of_utc"],
                workspace_root=REPO_ROOT,
            )
            rerendered_article = (
                tmp_site / "articles" / "01-flagship-06-bls-dissent-correction.html"
            ).read_text(encoding="utf-8")
            rerendered_index = (tmp_site / "index.html").read_text(encoding="utf-8")

        self.assertEqual(committed_article, rerendered_article)
        self.assertEqual(committed_index, rerendered_index)
        self.assertIn(ZC_SEAL_DATA_URI, committed_article)
        self.assertIn(ZC_SEAL_DATA_URI, committed_index)
        self.assertIsNone(_FORBIDDEN_JS_RE.search(committed_article))
        self.assertIsNone(_FORBIDDEN_JS_RE.search(committed_index))
        self.assertIsNone(_EXTERNAL_ASSET_RE.search(committed_article))

        # Verify colophon/seal stays strictly inside <header class="masthead"> and never bleeds into <article class="prose">.
        prose_match = re.search(r'<article class="prose">(.*?)</article>', committed_article, re.DOTALL)
        self.assertIsNotNone(prose_match)
        prose_html = prose_match.group(1)
        self.assertNotIn("zc-seal", prose_html)
        self.assertNotIn(ZC_PUBLISHER_NAME, prose_html)
        self.assertNotIn("data:image/png", prose_html)

    def test_video_signature_card_template_is_self_contained_and_matches_spec(self) -> None:
        self.assertTrue(CLOSING_CARD_PATH.is_file(), f"Missing {CLOSING_CARD_PATH}")
        html_text = CLOSING_CARD_PATH.read_text(encoding="utf-8")
        self.assertIsNone(_FORBIDDEN_JS_RE.search(html_text))
        self.assertIsNone(_EXTERNAL_ASSET_RE.search(html_text))
        self.assertNotIn("/tmp/", html_text)
        for token in (
            "ZIMNYCREATIVE",
            "EDITORIAL BEAST",
            "Revise.",
            "Spike.",
            "Halt.",
            "1920px",
            "1080px",
            "github.com/ZimnyCreative/Editorial-Beast",
        ):
            self.assertIn(token, html_text)

        m = re.search(r'src="data:image/png;base64,([A-Za-z0-9+/=]+)"', html_text)
        self.assertIsNotNone(m, "Closing card template missing embedded PNG data URI")
        raw = base64.b64decode(m.group(1), validate=True)
        self.assertEqual(raw[:8], b"\x89PNG\r\n\x1a\n")
        w, h = struct.unpack(">II", raw[16:24])
        self.assertEqual((w, h), (360, 360))

    def test_t2_split_verification_pills_private_draft_banner_and_undated_freshness_label(self) -> None:
        # 1. Unreviewed private draft (like Flagship #6) splits VERIFIED and renders visible PRIVATE DRAFT strip.
        private_pkt = {
            **_sample_packet(),
            "private_draft": True,
            "freshness": {
                "summary": {"current": 2, "stale": 1, "missing": 3, "unverifiable": 0},
                "sources": [
                    {"source_id": "S001", "freshness_status": "Stale", "source_missing": False, "published_at": "2026-08-28", "age_days": 70},
                    {"source_id": "S004", "freshness_status": "Missing", "source_missing": False, "published_at": None, "age_days": None},
                ],
            },
        }
        priv_art = render_broadsheet_html(private_pkt)
        priv_idx = _render_edition_index_html([private_pkt])

        for label, html_out in (("private_article", priv_art), ("private_index", priv_idx)):
            with self.subTest(view=label):
                self.assertIn("PACKET HASHES VERIFIED", html_out)
                self.assertIn("EDITORIAL REVIEW: UNREVIEWED GALLEY", html_out)
                self.assertNotIn('<span class="pill">VERIFIED</span>', html_out)
                self.assertNotIn("EDITORIAL REVIEW: PASSED", html_out)

        self.assertIn("1 Hash-Verified Article(s)", priv_idx)
        self.assertIn('class="draft-banner"', priv_art)
        self.assertIn("PRIVATE DRAFT — UNREVIEWED GALLEY", priv_art)
        self.assertNotIn("PRIVATE DRAFT — FOR HUMAN EDITORIAL REVIEW ONLY", priv_art)
        self.assertIn("Freshness: 2 Current · 1 Stale · 3 Undated", priv_art)
        self.assertNotIn("3 Missing", priv_art)

        # 2. Fail-closed: missing, REJECTED, PENDING, or XSS status with private_draft=False MUST stay UNREVIEWED GALLEY.
        for bad_status in (None, "", "REJECTED", "FAILED", "PENDING", "<script>alert(1)</script>"):
            with self.subTest(bad_status=bad_status):
                pkt = {**_sample_packet(), "private_draft": False}
                if bad_status is not None:
                    pkt["editorial_review_status"] = bad_status
                art = render_broadsheet_html(pkt)
                idx = _render_edition_index_html([pkt])
                self.assertIn("EDITORIAL REVIEW: UNREVIEWED GALLEY", art)
                self.assertIn("EDITORIAL REVIEW: UNREVIEWED GALLEY", idx)
                self.assertNotIn("EDITORIAL REVIEW: PASSED", art)
                self.assertIn('class="draft-banner"', art)
                self.assertNotIn("<script>", art)

        # 3. Private draft with conflicting PASSED status stays UNREVIEWED GALLEY so pill and banner always agree.
        conflict_pkt = {**_sample_packet(), "private_draft": True, "editorial_review_status": "PASSED"}
        conflict_art = render_broadsheet_html(conflict_pkt)
        self.assertIn("EDITORIAL REVIEW: UNREVIEWED GALLEY", conflict_art)
        self.assertNotIn("EDITORIAL REVIEW: PASSED", conflict_art)
        self.assertIn("PRIVATE DRAFT — UNREVIEWED GALLEY", conflict_art)

        # 4. Blockquoted `> PRIVATE DRAFT` header is also recognized as private draft.
        from frontier.publish import _has_private_draft_header

        self.assertTrue(_has_private_draft_header("> PRIVATE DRAFT — INTERNAL\n\n# Title\n"))
        self.assertFalse(_has_private_draft_header("# Published Title\n\nBody text.\n"))

        # 5. Explicitly attested published flagship (private_draft=False + editorial_review_status="PASSED") shows PASSED and no draft banner.
        published_pkt = {
            **_sample_packet(),
            "private_draft": False,
            "editorial_review_status": "PASSED",
            "freshness": {
                "summary": {"current": 4, "stale": 0, "missing": 0, "unverifiable": 0},
                "sources": [
                    {"source_id": "S001", "freshness_status": "Current", "source_missing": False, "published_at": "2026-11-05", "age_days": 1},
                ],
            },
        }
        pub_art = render_broadsheet_html(published_pkt)
        pub_idx = _render_edition_index_html([published_pkt])
        for label, html_out in (("published_article", pub_art), ("published_index", pub_idx)):
            with self.subTest(view=label):
                self.assertIn("PACKET HASHES VERIFIED", html_out)
                self.assertIn("EDITORIAL REVIEW: PASSED", html_out)
                self.assertNotIn("UNREVIEWED GALLEY", html_out)
        self.assertNotIn('class="draft-banner"', pub_art)
        self.assertIn('<span class="pill">Freshness: 4 Current · 0 Stale · 0 Undated</span>', pub_art)

        # 6. Freshness breakdown: deleted stale file never hides undated source; future-dated & invalid dates are separated and warned.
        mixed_pkt = {
            **_sample_packet(),
            "private_draft": False,
            "editorial_review_status": "PASSED",
            "freshness": {
                "summary": {"current": 0, "stale": 1, "missing": 4, "unverifiable": 0},
                "sources": [
                    {"source_id": "S1", "freshness_status": "Stale", "source_missing": True, "published_at": "2026-08-01", "age_days": 97},
                    {"source_id": "S2", "freshness_status": "Missing", "source_missing": False, "published_at": None, "age_days": None},
                    {"source_id": "S3", "freshness_status": "Missing", "source_missing": False, "published_at": "2026-12-01", "age_days": -25},
                    {"source_id": "S4", "freshness_status": "Missing", "source_missing": False, "published_at": "not-a-date", "age_days": None},
                    {"source_id": "S5", "freshness_status": "Missing", "source_missing": True, "published_at": "2026-11-05", "age_days": 1},
                ],
            },
        }
        mixed_art = render_broadsheet_html(mixed_pkt)
        self.assertIn(
            '<span class="pill-warn">Freshness: 0 Current · 1 Stale (1 Missing File) · '
            '1 Undated · 1 Future-dated · 1 Invalid Date · 1 Missing File</span>',
            mixed_art,
        )

        # All-undated packet gets pill-warn (never green pill).
        undated_only_pkt = {
            **_sample_packet(),
            "freshness": {
                "summary": {"current": 0, "stale": 0, "missing": 2, "unverifiable": 0},
                "sources": [
                    {"source_id": "S1", "freshness_status": "Missing", "source_missing": False, "published_at": None, "age_days": None},
                    {"source_id": "S2", "freshness_status": "Missing", "source_missing": False, "published_at": None, "age_days": None},
                ],
            },
        }
        self.assertIn('<span class="pill-warn">Freshness: 0 Current · 0 Stale · 2 Undated</span>', render_broadsheet_html(undated_only_pkt))

        # 7. Unauthenticated receipt.json cannot forge EDITORIAL REVIEW: PASSED during publish_packets.
        with tempfile.TemporaryDirectory(prefix="eb-m15b-unauth-") as tmp:
            root = Path(tmp).resolve()
            pkt_dir = root / "out" / "run-1"
            pkt_dir.mkdir(parents=True)
            draft_text = "# Clean Headline\n\nClean deck.\n\nClean body paragraph.\n"
            ev_bytes = json.dumps({"verified_quotes": [], "counts": {"clean_sources": 0, "quarantined_sources": 0}}).encode("utf-8")
            (pkt_dir / "draft.md").write_text(draft_text, encoding="utf-8")
            (pkt_dir / "evidence_packet.json").write_bytes(ev_bytes)
            receipt = {
                "run_id": "run-1",
                "status": "COMPLETED",
                "editorial_review_status": "PASSED",  # Unauthenticated field in receipt.json must be ignored!
                "artifact_hashes": {
                    "draft.md": hashlib.sha256(draft_text.encode("utf-8")).hexdigest(),
                    "evidence_packet.json": hashlib.sha256(ev_bytes).hexdigest(),
                },
            }
            (pkt_dir / "receipt.json").write_text(json.dumps(receipt), encoding="utf-8")
            site_out = root / "site"
            publish_packets(root / "out", site_out, workspace_root=root)
            rendered = (site_out / "articles" / "01-run-1.html").read_text(encoding="utf-8")
            self.assertIn("EDITORIAL REVIEW: UNREVIEWED GALLEY", rendered)
            self.assertNotIn("EDITORIAL REVIEW: PASSED", rendered)

        # 8. Long 64-char sandbox reader_id stays wrapped cleanly via CSS rules.
        self.assertIn(".masthead-actions{display:flex;align-items:center;gap:14px;flex-shrink:1;min-width:0;", BROADSHEET_CSS)
        self.assertIn(".masthead-actions .meta{max-width:100%;overflow-wrap:anywhere}", BROADSHEET_CSS)

        # 9. Committed Flagship #6 site/ reflects split pills, draft banner, Hash-Verified count, and Undated label.
        f6_index = (F6_DIR / "site" / "index.html").read_text(encoding="utf-8")
        f6_article = (
            F6_DIR / "site" / "articles" / "01-flagship-06-bls-dissent-correction.html"
        ).read_text(encoding="utf-8")
        self.assertIn("PACKET HASHES VERIFIED", f6_index)
        self.assertIn("EDITORIAL REVIEW: UNREVIEWED GALLEY", f6_index)
        self.assertIn("1 Hash-Verified Article(s)", f6_index)
        self.assertIn("PRIVATE DRAFT — UNREVIEWED GALLEY", f6_article)
        self.assertIn("3 Undated", f6_article)
        self.assertNotIn("3 Missing", f6_article)


if __name__ == "__main__":
    unittest.main()
