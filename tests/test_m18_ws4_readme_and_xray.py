"""Milestone 18 WS-4 tests: Screen-1 README positioning, FRESHNESS.md, and 2-second pure-CSS X-Ray legibility."""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from frontier.falsifier import SealedConcession
from frontier.publish import (
    _XRAY_V2_CSS,
    _flip_distance_binds,
    _format_safe_decimal_str,
    _reconcile_report_binds,
    _sealed_concession_binds,
    publish_packets,
    render_broadsheet_html,
)
from frontier.reconcile import compute_reconcile_seal, run_reconcile
from frontier.redline import run_redline
from frontier.safety.audit import has_secret_text

REPO_ROOT = Path(__file__).resolve().parents[1]
README_PATH = REPO_ROOT / "README.md"
FRESHNESS_PATH = REPO_ROOT / "FRESHNESS.md"

_FORBIDDEN_JS_RE = re.compile(r"<script\b|javascript:|\bon[a-z]{2,20}\s*=", re.I)
_EXTERNAL_ASSET_RE = re.compile(r"""(?:src|href)\s*=\s*["']https?://|url\(\s*["']?https?://""", re.I)
_FORBIDDEN_CODENAME_RE = re.compile(
    r"\b(?:Carbon|Neon|Hydrogen|Sol|Astra|Fable|Moon\s*2|ZCC|Ed25519)\b",
    re.I,
)


def _hex_to_rgb(color: str) -> tuple[float, float, float]:
    h = color.lstrip("#")
    return tuple(int(h[i : i + 2], 16) / 255.0 for i in (0, 2, 4))


def _relative_luminance(color: str) -> float:
    def _chan(c: float) -> float:
        return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4

    r, g, b = _hex_to_rgb(color)
    return 0.2126 * _chan(r) + 0.7152 * _chan(g) + 0.0722 * _chan(b)


def _contrast_ratio(fg: str, bg: str) -> float:
    l1, l2 = _relative_luminance(fg), _relative_luminance(bg)
    hi, lo = max(l1, l2), min(l1, l2)
    return (hi + 0.05) / (lo + 0.05)


def _base_packet(*, private_draft: bool = True) -> dict:
    body = "September payrolls moved from +29,000 to +60,000, clearing the +30,000 threshold by +1,000 jobs."
    draft_md = f"# Revision Test\n\nDeck line.\n\n{body}\n"
    draft_sha = hashlib.sha256(draft_md.encode("utf-8")).hexdigest()
    return {
        "slug": "01-ws4-test",
        "run_id": "ws4-test-01",
        "title": "Revision Test",
        "deck": "Deck line.",
        "paragraphs": [body],
        "quotes": [
            {
                "quote_id": "Q001",
                "source_id": "S001",
                "line_start": 42,
                "source_sha256": "a" * 64,
                "text": "September payrolls moved from +29,000 to +60,000",
            }
        ],
        "evidence_claims": [],
        "clean_source_records": [{"source_id": "S001", "rel_path": "bls_release.txt", "sha256": "a" * 64}],
        "quarantined_source_records": [],
        "prior_position_review": [],
        "memory_consulted": [],
        "socratic_challenges": [],
        "backend": "replay",
        "model": "deterministic-replay",
        "as_of_utc": "2026-11-06T18:00:00Z",
        "voice_score": 50,
        "cost_usd": 0.0,
        "clean_sources": 1,
        "quarantined_sources": 0,
        "audit_head_hash": "b" * 64,
        "artifact_hashes": {"draft.md": draft_sha, "evidence_packet.json": "c" * 64},
        "private_draft": private_draft,
    }


class ReadmeAndFreshnessWS4Tests(unittest.TestCase):
    def test_readme_top_20_positioning_lifecycle_and_zero_key_commands(self) -> None:
        text = README_PATH.read_text(encoding="utf-8")
        top20 = "\n".join(text.splitlines()[:20])
        for needle in (
            "Dependabot for your conclusions",
            "python3 -m frontier proof",
            "python3 -m frontier redteam",
            "python3 -m frontier gauntlet --json",
            "1. Lock",
            "2. Audit & Diff",
            "3. Watch & Abstain",
            "4. Retract, Recall & Halt",
            "FRESHNESS.md",
        ):
            self.assertIn(needle, top20, f"README top 20 missing: {needle}")

        # Risk-Control Translation Table (5 rows) + compact falsifier JSON + FlipDistance + Release Gate + scope boundaries.
        for needle in (
            "Practitioners' Risk-Control Translation Table",
            "Executable Dependency Lockfile for Prose",
            "Silent-Walkback & Regression Gate",
            "Automated Circuit-Breaker & Restraint Watchdog",
            "Incident Retraction & Downstream Recall Cascade",
            "Intentional Human Release Gate & Hard Kill Boundary",
            "signed_distance_to_threshold = observed_value - threshold",
            "signed_margin_to_flip",
            "external_publishing = false",
            "examples/sre_slo_breach/",
            "Friday, December 4, 2026 at `13:30 UTC`",
            "<details>",
            "Full Subcommand Index (28 Commands)",
            "</details>",
        ):
            self.assertIn(needle, text, f"README missing required WS-4 section/element: {needle}")

        # Declarative JSON example in README must parse cleanly and match falsifier predicate keys.
        json_blocks = re.findall(r"^```json\n(.*?)^```$", text, re.M | re.S)
        self.assertGreaterEqual(len(json_blocks), 1, "README must include a declarative falsifier JSON example")
        predicate = json.loads(json_blocks[0])
        for key in ("metric_id", "comparator", "threshold", "source_authority_domain", "window_utc"):
            self.assertIn(key, predicate)

    def test_freshness_md_exists_concise_and_accurate(self) -> None:
        self.assertTrue(FRESHNESS_PATH.is_file(), "FRESHNESS.md must exist at repo root")
        text = FRESHNESS_PATH.read_text(encoding="utf-8")
        non_empty = [ln for ln in text.splitlines() if ln.strip()]
        self.assertGreaterEqual(len(non_empty), 5)
        self.assertLessEqual(len(non_empty), 10)
        for needle in (
            "72-hour",
            "Agentware 2026",
            "M1",
            "M18",
            "06",
            "06b",
            "07",
            "sre_slo_breach",
            "December 4, 2026",
            "13:30 UTC",
            "SHA-256 hash-sealed",
        ):
            self.assertIn(needle, text, f"FRESHNESS.md missing: {needle}")
        self.assertFalse(has_secret_text(text))

    def test_no_internal_codenames_or_ed25519_claims_in_ws4_docs(self) -> None:
        for path in (README_PATH, FRESHNESS_PATH):
            text = path.read_text(encoding="utf-8")
            match = _FORBIDDEN_CODENAME_RE.search(text)
            self.assertIsNone(match, f"{path.name} leaked forbidden term: {match.group(0) if match else ''}")

    def test_self_receipts_check_5_of_5_held(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-I", str(REPO_ROOT / "scripts" / "build_self_receipts.py"), "--check", "--json"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["claims_count"], 5)
        self.assertEqual(payload["held_count"], 5)
        self.assertEqual(payload["stale_count"], 0)


class XRayTwoSecondVisualLegibilityTests(unittest.TestCase):
    def test_revised_changed_mind_strip_badges_flip_distance_concession_and_footer(self) -> None:
        pkt = _base_packet()
        draft_sha = pkt["artifact_hashes"]["draft.md"]
        pred_sha = "1" * 64
        report = {
            "disposition": "REVISED",
            "then_vs_now": "CHANGED_MIND",
            "draft_sha256": draft_sha,
            "predicate_sha256": pred_sha,
            "claims": [
                {
                    "claim_id": "C001",
                    "status": "HELD",
                    "source_id": "S001",
                    "line_start": 42,
                    "source_sha256": "a" * 64,
                    "sentence": "August held at +186,000 jobs.",
                },
                {
                    "claim_id": "C002",
                    "status": "UNVERIFIABLE",
                    "source_id": "S002",
                    "line_start": 10,
                    "source_sha256": "d" * 64,
                    "sentence": "Secondary consensus was unavailable.",
                },
                {
                    "claim_id": "C003",
                    "status": "SIGN_FLIP",
                    "source_id": "S001",
                    "line_start": 44,
                    "source_sha256": "a" * 64,
                    "sentence": "September revised upward by +31,000 jobs.",
                },
            ],
        }
        fd = {
            "verdict": "FALSIFIER_MET",
            "signed_margin_to_flip": "-1000",
            "unit": "jobs",
            "flip_direction": "down",
            "draft_sha256": draft_sha,
        }
        concession = SealedConcession(
            concession_id="ws4-concession-01",
            predicate_sha256=pred_sha,
            comparison_rules={"logic": "AND", "tie_policy": "inclusive_triggers", "clauses": []},
            text_falsified="Thesis retracted cleanly.",
            text_survives="Thesis held.",
            text_halt="Halted pending primary data.",
        ).with_commitment()
        commit_sha = concession.commitment_sha256()
        sc = {**concession.to_dict(), "draft_sha256": draft_sha}
        diff = {
            "before_name": "v1.md",
            "after_name": "v2.md",
            "after_sha256": draft_sha,
            "changes": [
                {
                    "category": "SILENT_WALKBACK",
                    "v1_line": 1,
                    "v2_line": 1,
                    "summary": "Modal softened",
                    "v1_clause": "must fail",
                    "v2_clause": "may fail",
                }
            ],
        }
        page = render_broadsheet_html(
            pkt,
            claim_diff=diff,
            reconcile_report=report,
            flip_distance=fd,
            sealed_concession=sc,
        )
        self.assertIn("DISPOSITION: REVISED · CHANGED_MIND", page)
        self.assertIn('class="eb-status-strip eb-status-revised"', page)
        self.assertIn('class="eb-pill eb-pill-verified">VERIFIED (1) · S001:L42 · sha256:aaaaaaaaaa</span>', page)
        self.assertIn('class="eb-pill eb-pill-unverifiable">UNVERIFIABLE — Not Re-Confirmed (1)</span>', page)
        self.assertIn('class="eb-pill eb-pill-falsified">FALSIFIED (1)</span>', page)
        self.assertIn('class="eb-pill eb-pill-falsified">SILENT WALKBACK (1)</span>', page)
        self.assertIn("FlipDistance: -1000 jobs (FALSIFIER_MET · dir: down)", page)
        self.assertIn(f"SealedConcession · sha256:{commit_sha[:12]}… · predicate:{pred_sha[:8]}… MATCH", page)
        self.assertIn("CSP: script-src 'none' · 0 external requests · external_publishing = false", page)
        self.assertIn("SHA-256 hash-sealed", page)
        self.assertNotIn('<span class="pill">VERIFIED</span>', page)
        self.assertIsNone(_FORBIDDEN_JS_RE.search(page))
        self.assertIsNone(_EXTERNAL_ASSET_RE.search(page))
        self.assertIsNone(_FORBIDDEN_CODENAME_RE.search(page))

    def test_held_and_superseded_dispositions_and_fail_closed_validation(self) -> None:
        pkt = _base_packet()
        held_html = render_broadsheet_html(pkt, disposition="HELD")
        self.assertIn("DISPOSITION: HELD", held_html)
        self.assertIn('class="eb-status-strip eb-status-held"', held_html)

        sup_html = render_broadsheet_html(pkt, superseded_by={"run_id": "run-02", "href": "02-run-02.html"})
        self.assertIn("DISPOSITION: SUPERSEDED", sup_html)
        self.assertIn('class="eb-status-strip eb-status-superseded"', sup_html)

        # Untrusted/XSS disposition, NaN FlipDistance, invalid hex SealedConcession must fail closed.
        bad_html = render_broadsheet_html(
            pkt,
            disposition="<script>alert(1)</script>",
            flip_distance={"verdict": "FALSIFIER_MET", "signed_margin_to_flip": "NaN", "unit": "<svg/onload=1>"},
            sealed_concession={"commitment_sha256": "not-hex", "predicate_sha256": "also-not-hex"},
        )
        self.assertNotIn("<script>", bad_html)
        self.assertNotIn("<svg", bad_html)
        self.assertNotIn("SealedConcession", bad_html)
        self.assertIsNone(_FORBIDDEN_JS_RE.search(bad_html))

    def test_private_sources_withhold_reconcile_claim_free_text(self) -> None:
        pkt = _base_packet()
        secret_phrase = "Proprietary desk memo alpha-9981"
        pkt["quotes"].append(
            {
                "quote_id": "Q009",
                "source_id": "S009",
                "line_start": 1,
                "source_tier": "subscription",
                "private_brief_only": True,
                "text": secret_phrase,
            }
        )
        report = {
            "disposition": "REVISED",
            "then_vs_now": "CHANGED_MIND",
            "claims": [{"claim_id": "C001", "status": "SIGN_FLIP", "sentence": secret_phrase}],
        }
        html_out = render_broadsheet_html(pkt, reconcile_report=report)
        self.assertNotIn(secret_phrase, html_out)
        self.assertIn("[Withheld: private-brief-only content]", html_out)

    def test_publish_packets_explicit_sidecars_ignore_stale_disk_files_and_reject_tampered(self) -> None:
        with tempfile.TemporaryDirectory(prefix="eb-ws4-pub-") as tmp:
            root = Path(tmp).resolve()
            pkt_dir = root / "out" / "run-ws4"
            pkt_dir.mkdir(parents=True)
            draft_text = "# Bound Sidecar Test\n\nDeck.\n\nBody sentence.\n"
            ev_bytes = json.dumps({"verified_quotes": [], "counts": {"clean_sources": 0, "quarantined_sources": 0}}).encode("utf-8")
            (pkt_dir / "draft.md").write_text(draft_text, encoding="utf-8")
            (pkt_dir / "evidence_packet.json").write_bytes(ev_bytes)
            draft_sha = hashlib.sha256(draft_text.encode("utf-8")).hexdigest()
            receipt = {
                "run_id": "run-ws4",
                "status": "COMPLETED",
                "artifact_hashes": {
                    "draft.md": draft_sha,
                    "evidence_packet.json": hashlib.sha256(ev_bytes).hexdigest(),
                },
            }
            (pkt_dir / "receipt.json").write_text(json.dumps(receipt), encoding="utf-8")
            pred_sha = "e" * 64
            canonical_report = {
                "schema_version": "frontier-reconcile-v1",
                "run_id": "run-ws4",
                "disposition": "REVISED",
                "then_vs_now": "CHANGED_MIND",
                "draft_sha256": draft_sha,
                "lock_seal_sha256": "a" * 64,
                "audit_head": "b" * 64,
                "claim_dispositions": [
                    {
                        "claim_id": "C001",
                        "disposition": "HELD",
                        "recheck_status": "HELD",
                        "sentence": "Held claim.",
                        "new_source_sha256": "c" * 64,
                    },
                    {
                        "claim_id": "C002",
                        "disposition": "REVISED",
                        "recheck_status": "SIGN_FLIP",
                        "sentence": "Flipped claim.",
                        "new_source_sha256": "d" * 64,
                    },
                ],
                "falsifier_evaluation": {
                    "verdict": "FALSIFIER_MET",
                    "predicate_sha256": pred_sha,
                    "comparator": ">=",
                    "threshold": "100",
                    "observed_value": "350",
                    "margin": "250",
                    "delta_from_threshold": "250",
                    "unit": "bps",
                    "evaluated_at_utc": "2026-11-06T18:00:00Z",
                    "reason_codes": [],
                    "clause_results": [],
                },
            }
            canonical_report["reconcile_seal_sha256"] = compute_reconcile_seal(canonical_report)
            report_file = root / "reconcile_report.json"
            report_file.write_text(json.dumps(canonical_report), encoding="utf-8")

            # 1) Stale reconcile_report.json sitting beside packet on disk is NOT auto-discovered to override publish.
            (pkt_dir / "reconcile_report.json").write_text(json.dumps(canonical_report), encoding="utf-8")
            site_default = root / "site-default"
            res_default = publish_packets(root / "out", site_default, workspace_root=root)
            self.assertEqual(res_default["articles_published"], 1)
            art_default = (site_default / "articles" / "01-run-ws4.html").read_text(encoding="utf-8")
            self.assertNotIn("Claim Verification Ledger", art_default)

            # 2) Explicit caller-supplied reconcile_report renders full disposition, ledger, and exact FlipDistance.
            full_sc = SealedConcession(
                concession_id="c-pub-1",
                predicate_sha256=pred_sha,
                comparison_rules={"logic": "AND", "tie_policy": "inclusive_triggers", "clauses": []},
                text_falsified="Retracted.",
                text_survives="Held.",
                text_halt="Halted.",
            ).with_commitment().to_dict()
            site_dir = root / "site"
            res = publish_packets(
                root / "out",
                site_dir,
                reconcile_report=report_file,
                sealed_concession=full_sc,
                workspace_root=root,
            )
            self.assertEqual(res["articles_published"], 1)
            art = (site_dir / "articles" / "01-run-ws4.html").read_text(encoding="utf-8")
            self.assertIn("DISPOSITION: REVISED · CHANGED_MIND", art)
            self.assertIn("VERIFIED (1)", art)
            self.assertIn("FALSIFIED (1)", art)
            self.assertIn("Claim Verification Ledger (1 verified · 0 unverifiable · 1 falsified)", art)
            self.assertIn("FlipDistance: -250 bps (FALSIFIER_MET · dir: down)", art)
            self.assertIn(f"SealedConcession · sha256:{full_sc['commitment_sha256'][:12]}…", art)
            self.assertIn("MATCH", art)
            self.assertIn("CSP: script-src 'none'", art)

            # 3) Conflicting flip_distance suppresses SealedConcession through publish_packets identically to direct render.
            site_conflict = root / "site-conflict"
            publish_packets(
                root / "out",
                site_conflict,
                reconcile_report=report_file,
                flip_distance={"verdict": "FALSIFIER_MET", "predicate_sha256": "0" * 64},
                sealed_concession=full_sc,
                workspace_root=root,
            )
            art_conflict = (site_conflict / "articles" / "01-run-ws4.html").read_text(encoding="utf-8")
            self.assertNotIn("SealedConcession", art_conflict)

            # 4) Tampering disposition REVISED -> HELD without recomputing seal fails closed.
            tampered = dict(canonical_report, disposition="HELD")
            site_tampered = root / "site-tampered"
            publish_packets(root / "out", site_tampered, reconcile_report=tampered, workspace_root=root)
            art_tampered = (site_tampered / "articles" / "01-run-ws4.html").read_text(encoding="utf-8")
            self.assertNotIn("Claim Verification Ledger", art_tampered)

            # 5) Malformed sidecar field (e.g. unhashable comparator=[]) must NEVER crash or withdraw the valid article.
            malformed = dict(canonical_report)
            malformed["falsifier_evaluation"] = dict(canonical_report["falsifier_evaluation"], comparator=[])
            malformed["reconcile_seal_sha256"] = compute_reconcile_seal(malformed)
            site_malformed = root / "site-malformed"
            res_mal = publish_packets(root / "out", site_malformed, reconcile_report=malformed, workspace_root=root)
            self.assertEqual(res_mal["articles_published"], 1)
            self.assertEqual(res_mal["skipped_unverified"], [])

    def test_seal_binding_contradictions_decimal_dos_privacy_and_distinct_verdicts(self) -> None:
        # 1) Contradictory bindings must fail closed.
        self.assertFalse(
            _flip_distance_binds(
                {"verdict": "NO_NEW_EDITION_HELD", "draft_sha256": "b" * 64, "predicate_sha256": "c" * 64},
                "a" * 64,
                predicate_sha256="c" * 64,
            )
        )
        self.assertFalse(
            _sealed_concession_binds(
                {"commitment_sha256": "b" * 64, "draft_sha256": "a" * 64, "predicate_sha256": "d" * 64},
                "a" * 64,
                predicate_sha256="c" * 64,
            )
        )
        self.assertFalse(_reconcile_report_binds({"disposition": "HELD", "draft_sha256": "a" * 64}, "a" * 64))

        # 2) Huge exponent Decimal renders compactly in exact scientific notation (never 100k-char memory blowup).
        big_fmt = _format_safe_decimal_str("1e100000")
        self.assertIsNotNone(big_fmt)
        self.assertLessEqual(len(big_fmt), 32)
        tiny_fmt = _format_safe_decimal_str("1e-260")
        self.assertEqual(tiny_fmt, "1E-260")
        self.assertEqual(_format_safe_decimal_str("-1000.00"), "-1000")

        # 3) PRE_EMBARGO_PENDING and DATA_INVALID must NOT render HELD or VERIFIED (0).
        clean_pkt = _base_packet()
        clean_pkt["paragraphs"] = ["The editorial board welcomes a wider debate."]
        clean_pkt["quotes"] = []
        for verdict in ("PRE_EMBARGO_PENDING", "DATA_INVALID"):
            page = render_broadsheet_html(clean_pkt, flip_distance={"verdict": verdict})
            self.assertIn("DISPOSITION: UNDER_REVIEW", page)
            self.assertNotIn("DISPOSITION: HELD", page)
            self.assertNotIn("VERIFIED (0)", page)
            self.assertIn("UNVERIFIABLE — Not Re-Confirmed", page)

        # 4) Unsourced assertion must render UNDER_REVIEW / UNVERIFIABLE, never FALSIFIED.
        unsourced_pkt = _base_packet()
        unsourced_pkt["paragraphs"] = ["The board appropriated $120,000 on Tuesday."]
        unsourced_pkt["quotes"] = []
        unsourced_html = render_broadsheet_html(unsourced_pkt)
        self.assertIn("DISPOSITION: UNDER_REVIEW", unsourced_html)
        self.assertIn("UNVERIFIABLE — Not Re-Confirmed", unsourced_html)
        self.assertNotIn("FALSIFIED", unsourced_html)

        # 5) Footer must not claim CSP when content_security_policy=False.
        no_csp_html = render_broadsheet_html(clean_pkt, disposition="HELD", content_security_policy=False)
        self.assertNotIn("CSP: script-src 'none'", no_csp_html)
        self.assertIn("external_publishing = false", no_csp_html)

        # 6) Privacy screen applies to FlipDistance unit, claim_id, and source anchor.
        priv_pkt = _base_packet()
        priv_pkt["quotes"].append(
            {
                "quote_id": "Q099",
                "source_id": "S099",
                "line_start": 1,
                "source_tier": "subscription",
                "private_brief_only": True,
                "text": "SecretUnitToken",
            }
        )
        priv_html = render_broadsheet_html(
            priv_pkt,
            flip_distance={"verdict": "FALSIFIER_MET", "signed_margin_to_flip": "-5", "unit": "SecretUnitToken"},
            reconcile_report={
                "disposition": "REVISED",
                "then_vs_now": "CHANGED_MIND",
                "claims": [{"claim_id": "SecretUnitToken", "source_id": "SecretUnitToken", "status": "SIGN_FLIP", "sentence": "SecretUnitToken"}],
            },
        )
        self.assertNotIn("SecretUnitToken", priv_html)

    def test_real_run_reconcile_report_renders_canonical_claim_dispositions(self) -> None:
        with tempfile.TemporaryDirectory(prefix="eb-ws4-rec-") as tmp:
            root = Path(tmp).resolve()
            receipts_v1 = root / "v1"
            receipts_v2 = root / "v2"
            receipts_v1.mkdir()
            receipts_v2.mkdir()
            (receipts_v1 / "release.txt").write_text(
                "Published: 2026-10-02\nSeptember payrolls rose +29,000 jobs.\nAugust held at +186,000 jobs.\n",
                encoding="utf-8",
            )
            (receipts_v2 / "release.txt").write_text(
                "Published: 2026-11-06\nSeptember payrolls fell -29,000 jobs.\nAugust held at +186,000 jobs.\n",
                encoding="utf-8",
            )
            draft_path = root / "draft.md"
            draft_text = (
                "# Payroll Note\n\nDeck.\n\n"
                "September payrolls rose +29,000 jobs [S001:L2].\n\n"
                "August held at +186,000 jobs [S001:L3].\n"
            )
            draft_path.write_text(draft_text, encoding="utf-8")
            lock_path = root / "draft.claims.lock"
            run_redline(draft_path, receipts_dir=receipts_v1, lock_path=lock_path)
            report_out = root / "reconcile_report.json"
            decision = run_reconcile(
                lock_path,
                feed_dir=receipts_v2,
                state_dir=root / "state",
                as_of_utc="2026-10-02T18:00:00Z",
                now_utc="2026-11-06T18:00:00Z",
                out_path=report_out,
            )
            pkt = _base_packet()
            pkt["artifact_hashes"]["draft.md"] = hashlib.sha256(draft_text.encode("utf-8")).hexdigest()
            page = render_broadsheet_html(pkt, reconcile_report=decision)
            self.assertIn("DISPOSITION: REVISED · CHANGED_MIND", page)
            self.assertIn("VERIFIED (1)", page)
            self.assertIn("FALSIFIED (1)", page)
            self.assertIn("Claim Verification Ledger (1 verified · 0 unverifiable · 1 falsified)", page)

    def test_r2_hardening_full_concession_valid_claims_blocked_typed_and_same_record_line(self) -> None:
        pkt = _base_packet()
        draft_sha = pkt["artifact_hashes"]["draft.md"]
        pred_a = "1" * 64
        pred_b = "2" * 64

        # 1) Digest-only SealedConcession MUST be rejected; full payload without independent predicate has NO MATCH;
        #    contradictory FlipDistance predicate suppresses the concession.
        self.assertFalse(
            _sealed_concession_binds({"commitment_sha256": "3" * 64, "predicate_sha256": pred_a, "draft_sha256": draft_sha}, draft_sha)
        )
        full_sc = SealedConcession(
            concession_id="c-r2",
            predicate_sha256=pred_a,
            comparison_rules={"logic": "AND", "tie_policy": "inclusive_triggers", "clauses": []},
            text_falsified="Retracted.",
            text_survives="Held.",
            text_halt="Halted.",
        ).with_commitment().to_dict()
        full_sc["draft_sha256"] = draft_sha
        no_indep_html = render_broadsheet_html(pkt, sealed_concession=full_sc)
        self.assertIn("SealedConcession · sha256:", no_indep_html)
        self.assertNotIn("MATCH", no_indep_html)
        conflict_fd_html = render_broadsheet_html(
            pkt,
            flip_distance={"verdict": "NO_NEW_EDITION_HELD", "predicate_sha256": pred_b, "draft_sha256": draft_sha},
            sealed_concession=full_sc,
        )
        self.assertNotIn("SealedConcession", conflict_fd_html)

        # 2) Historical HELD review must NOT override a current PRE_EMBARGO_PENDING FlipDistance.
        hist_pkt = {**pkt, "prior_position_review": [{"run_id": "prior-01", "verdict": "HELD"}]}
        pending_html = render_broadsheet_html(hist_pkt, flip_distance={"verdict": "PRE_EMBARGO_PENDING"})
        self.assertIn("DISPOSITION: UNDER_REVIEW", pending_html)
        self.assertNotIn("DISPOSITION: HELD", pending_html)

        # 3) Reconcile report blocking C001 via warrant_blocking_claim_ids must NOT mark C001 VERIFIED;
        #    typed_affected_claim_ids on REVISED must mark C002 FALSIFIED; canonical falsifier_evaluation computes -10000 jobs.
        typed_report = {
            "schema_version": "frontier-reconcile-v1",
            "disposition": "REVISED",
            "then_vs_now": "CHANGED_MIND",
            "draft_sha256": draft_sha,
            "lock_seal_sha256": "a" * 64,
            "audit_head": "b" * 64,
            "typed_affected_claim_ids": ["C002"],
            "warrant_blocking_claim_ids": ["C001"],
            "claim_dispositions": [
                {"claim_id": "C001", "disposition": "HELD", "recheck_status": "HELD", "sentence": "Blocked claim."},
                {"claim_id": "C002", "disposition": "HELD", "recheck_status": "HELD", "sentence": "Typed-fired claim."},
            ],
            "falsifier_evaluation": {
                "verdict": "FALSIFIER_MET",
                "predicate_sha256": pred_a,
                "comparator": ">=",
                "threshold": "30000",
                "observed_value": "40000",
                "margin": "10000",
                "delta_from_threshold": "10000",
                "unit": "jobs",
                "evaluated_at_utc": "2026-11-06T18:00:00Z",
                "reason_codes": [],
                "clause_results": [],
            },
        }
        typed_report["reconcile_seal_sha256"] = compute_reconcile_seal(typed_report)
        typed_html = render_broadsheet_html(pkt, reconcile_report=typed_report)
        self.assertIn("Claim Verification Ledger (0 verified · 1 unverifiable · 1 falsified)", typed_html)
        self.assertIn("FlipDistance: -10000 jobs (FALSIFIER_MET · dir: down)", typed_html)

        # 4) valid_claim_ids check rejects sealed report naming unknown C999.
        bad_claim_report = {
            "schema_version": "frontier-reconcile-v1",
            "disposition": "HELD",
            "draft_sha256": draft_sha,
            "lock_seal_sha256": "a" * 64,
            "audit_head": "b" * 64,
            "claim_dispositions": [{"claim_id": "C999", "disposition": "HELD", "recheck_status": "HELD"}],
        }
        bad_claim_report["reconcile_seal_sha256"] = compute_reconcile_seal(bad_claim_report)
        self.assertFalse(
            _reconcile_report_binds(
                bad_claim_report,
                draft_sha,
                lock_seal_sha256="a" * 64,
                valid_claim_ids=frozenset({"C001"}),
            )
        )

        # 5) Revised filing with different new_source_sha256 must NOT borrow old locked line_start (L3).
        with tempfile.TemporaryDirectory(prefix="eb-ws4-lines-") as tmp:
            root = Path(tmp).resolve()
            r1 = root / "r1"
            r2 = root / "r2"
            r1.mkdir()
            r2.mkdir()
            (r1 / "a.txt").write_text(
                "Published: 2026-10-02\nBaseline note.\nSeptember payrolls rose +29,000 jobs.\n",
                encoding="utf-8",
            )
            (r2 / "a.txt").write_text(
                "Published: 2026-11-06\nInserted preface.\nBaseline note.\nSeptember payrolls rose +29,000 jobs.\n",
                encoding="utf-8",
            )
            draft_p = root / "draft.md"
            dtxt = "# Title\n\nDeck.\n\nSeptember payrolls rose +29,000 jobs.\n"
            draft_p.write_text(dtxt, encoding="utf-8")
            lpath = root / "draft.claims.lock"
            run_redline(draft_p, receipts_dir=r1, lock_path=lpath)
            lock_doc = json.loads(lpath.read_text(encoding="utf-8"))
            dec = run_reconcile(lpath, feed_dir=r2, state_dir=root / "st", out_path=root / "rep.json")
            r2_sha = hashlib.sha256((r2 / "a.txt").read_bytes()).hexdigest()
            p2 = {
                **pkt,
                "artifact_hashes": {"draft.md": hashlib.sha256(dtxt.encode("utf-8")).hexdigest()},
                "clean_source_records": [{"source_id": "S001", "sha256": lock_doc["sources"][0]["sha256"]}],
            }
            out_html = render_broadsheet_html(p2, claims_lock=lock_doc, reconcile_report=dec)
            self.assertIn(f"sha256:{r2_sha[:10]}", out_html)
            self.assertNotIn("S001:L3", out_html)

    def test_r3_hardening_sealed_precedence_empty_lock_pass_stage_and_concession_conflict(self) -> None:
        pkt = _base_packet()
        draft_sha = pkt["artifact_hashes"]["draft.md"]
        pred_a = "1" * 64
        pred_b = "2" * 64

        # 1) Sealed reconcile evaluation takes precedence; conflicting standalone flip_distance cannot override it.
        held_report = {
            "schema_version": "frontier-reconcile-v1",
            "disposition": "HELD",
            "draft_sha256": draft_sha,
            "lock_seal_sha256": "a" * 64,
            "audit_head": "b" * 64,
            "claim_dispositions": [],
            "falsifier_evaluation": {
                "verdict": "NO_NEW_EDITION_HELD",
                "predicate_sha256": pred_a,
                "comparator": ">=",
                "threshold": "30000",
                "observed_value": "20000",
                "margin": "-10000",
                "delta_from_threshold": "-10000",
                "evaluated_at_utc": "2026-10-03T00:00:00Z",
                "reason_codes": [],
                "clause_results": [],
            },
        }
        held_report["reconcile_seal_sha256"] = compute_reconcile_seal(held_report)
        conflicting_fd = {"verdict": "FALSIFIER_MET", "signed_margin_to_flip": "-10", "predicate_sha256": pred_a}
        self.assertFalse(_flip_distance_binds(conflicting_fd, draft_sha, predicate_sha256=pred_a, expected_verdict="NO_NEW_EDITION_HELD"))
        page = render_broadsheet_html(pkt, reconcile_report=held_report, flip_distance=conflicting_fd)
        self.assertIn("DISPOSITION: HELD", page)
        self.assertIn("FlipDistance: +10000 (NO_NEW_EDITION_HELD · dir: up)", page)
        self.assertNotIn("FALSIFIER_MET", page)

        # 2) PASS_STAGE_NOT_MET (margin=None) must NOT fabricate a numeric margin.
        pass_report = {
            "schema_version": "frontier-reconcile-v1",
            "disposition": "HELD",
            "draft_sha256": draft_sha,
            "lock_seal_sha256": "a" * 64,
            "audit_head": "b" * 64,
            "claim_dispositions": [],
            "falsifier_evaluation": {
                "verdict": "NO_NEW_EDITION_HELD",
                "predicate_sha256": pred_a,
                "comparator": ">=",
                "threshold": "30000",
                "observed_value": "40000",
                "margin": None,
                "delta_from_threshold": None,
                "evaluated_at_utc": "2026-10-03T00:00:00Z",
                "reason_codes": ["PASS_STAGE_NOT_MET"],
                "clause_results": [],
            },
        }
        pass_report["reconcile_seal_sha256"] = compute_reconcile_seal(pass_report)
        pass_html = render_broadsheet_html(pkt, reconcile_report=pass_report)
        self.assertIn("FlipDistance: NO_NEW_EDITION_HELD · dir: none", pass_html)
        self.assertNotIn("-10000", pass_html)

        # 3) Conflicting FlipDistance predicate (pred_b) suppresses SealedConcession even when reconcile matches pred_a.
        full_sc = SealedConcession(
            concession_id="c-r3",
            predicate_sha256=pred_a,
            comparison_rules={"logic": "AND", "tie_policy": "inclusive_triggers", "clauses": []},
            text_falsified="Retracted.",
            text_survives="Held.",
            text_halt="Halted.",
        ).with_commitment().to_dict()
        conflict_html = render_broadsheet_html(
            pkt,
            reconcile_report=held_report,
            flip_distance={"verdict": "NO_NEW_EDITION_HELD", "predicate_sha256": pred_b},
            sealed_concession=full_sc,
        )
        self.assertNotIn("SealedConcession", conflict_html)
        self.assertNotIn("MATCH", conflict_html)

        # 4) Empty verified claims lock rejects a report naming C999 AND rejects wrong lock_seal_sha256 in direct render.
        from frontier.redline import build_claims_lock

        empty_lock = build_claims_lock(
            draft_path=Path("draft.md"),
            draft_sha256=draft_sha,
            draft_norm_sha256=draft_sha,
            draft_shingles=[],
            sources=[],
            locked_claims=[],
            verified_quotes=[],
        )
        c999_report = {
            "schema_version": "frontier-reconcile-v1",
            "disposition": "HELD",
            "draft_sha256": draft_sha,
            "lock_seal_sha256": empty_lock["lock_seal_sha256"],
            "audit_head": "b" * 64,
            "claim_dispositions": [{"claim_id": "C999", "disposition": "HELD", "recheck_status": "HELD"}],
        }
        c999_report["reconcile_seal_sha256"] = compute_reconcile_seal(c999_report)
        empty_html = render_broadsheet_html(pkt, claims_lock=empty_lock, reconcile_report=c999_report)
        self.assertNotIn("Claim Verification Ledger", empty_html)
        self.assertNotIn("C999", empty_html)

        wrong_seal_report = {
            "schema_version": "frontier-reconcile-v1",
            "disposition": "REVISED",
            "then_vs_now": "CHANGED_MIND",
            "draft_sha256": draft_sha,
            "lock_seal_sha256": "9" * 64,
            "audit_head": "b" * 64,
            "claim_dispositions": [],
        }
        wrong_seal_report["reconcile_seal_sha256"] = compute_reconcile_seal(wrong_seal_report)
        wrong_seal_html = render_broadsheet_html(pkt, claims_lock=empty_lock, reconcile_report=wrong_seal_report)
        self.assertNotIn("DISPOSITION: REVISED", wrong_seal_html)

        # 5) Standalone flip_distance cannot inject a numeric distance onto a sealed PRE_EMBARGO_PENDING report.
        embargo_report = {
            "schema_version": "frontier-reconcile-v1",
            "disposition": "UNDER_REVIEW",
            "draft_sha256": draft_sha,
            "lock_seal_sha256": "a" * 64,
            "audit_head": "b" * 64,
            "claim_dispositions": [],
            "falsifier_evaluation": {
                "verdict": "PRE_EMBARGO_PENDING",
                "predicate_sha256": pred_a,
                "evaluated_at_utc": "2026-11-30T00:00:00Z",
                "reason_codes": ["PRE_EMBARGO"],
                "clause_results": [],
            },
        }
        embargo_report["reconcile_seal_sha256"] = compute_reconcile_seal(embargo_report)
        embargo_html = render_broadsheet_html(
            pkt,
            reconcile_report=embargo_report,
            flip_distance={"verdict": "PRE_EMBARGO_PENDING", "signed_margin_to_flip": "123", "unit": "jobs", "flip_direction": "up", "predicate_sha256": pred_a},
        )
        self.assertIn("FlipDistance: PRE_EMBARGO_PENDING", embargo_html)
        self.assertNotIn("+123", embargo_html)

        # 6) Composite falsifier_evaluation without embedded flip_distance never synthesizes a false mixed-unit scalar.
        composite_report = {
            "schema_version": "frontier-reconcile-v1",
            "disposition": "HELD",
            "draft_sha256": draft_sha,
            "lock_seal_sha256": "a" * 64,
            "audit_head": "b" * 64,
            "claim_dispositions": [],
            "falsifier_evaluation": {
                "verdict": "NO_NEW_EDITION_HELD",
                "predicate_sha256": pred_a,
                "logic": "OR",
                "evaluated_at_utc": "2026-11-30T00:00:00Z",
                "reason_codes": [],
                "clause_results": [
                    {"verdict": "NO_NEW_EDITION_HELD", "predicate_sha256": pred_a, "comparator": ">=", "threshold": "30000", "observed_value": "20000", "margin": "-10000", "delta_from_threshold": "-10000", "evaluated_at_utc": "2026-11-30T00:00:00Z", "reason_codes": [], "clause_results": []},
                    {"verdict": "NO_NEW_EDITION_HELD", "predicate_sha256": pred_a, "comparator": ">=", "threshold": "500", "observed_value": "200", "margin": "-300", "delta_from_threshold": "-300", "evaluated_at_utc": "2026-11-30T00:00:00Z", "reason_codes": [], "clause_results": []},
                ],
            },
        }
        composite_report["reconcile_seal_sha256"] = compute_reconcile_seal(composite_report)
        comp_html = render_broadsheet_html(pkt, reconcile_report=composite_report)
        self.assertIn("FlipDistance: NO_NEW_EDITION_HELD", comp_html)
        self.assertNotIn("+10000", comp_html)
        self.assertNotIn("+300", comp_html)

    def test_r5_hardening_positive_binding_malformed_warrant_and_evidence_span_anchor(self) -> None:
        # 1) Multi-packet publish_packets rejects unbound flip_distance, unbound concession, and draftless report.
        with tempfile.TemporaryDirectory(prefix="eb-ws4-r5-") as tmp:
            root = Path(tmp).resolve()
            for rid, body in (("run-a", "Alpha editorial prose."), ("run-b", "Beta editorial prose.")):
                pdir = root / "out" / rid
                pdir.mkdir(parents=True)
                dtxt = f"# Title {rid}\n\nDeck.\n\n{body}\n"
                ev = json.dumps({"verified_quotes": [], "counts": {"clean_sources": 0, "quarantined_sources": 0}}).encode("utf-8")
                (pdir / "draft.md").write_text(dtxt, encoding="utf-8")
                (pdir / "evidence_packet.json").write_bytes(ev)
                (pdir / "receipt.json").write_text(
                    json.dumps(
                        {
                            "run_id": rid,
                            "status": "COMPLETED",
                            "artifact_hashes": {
                                "draft.md": hashlib.sha256(dtxt.encode("utf-8")).hexdigest(),
                                "evidence_packet.json": hashlib.sha256(ev).hexdigest(),
                            },
                        }
                    ),
                    encoding="utf-8",
                )
            pred_a = "1" * 64
            unbound_sc = SealedConcession(
                concession_id="c-r5",
                predicate_sha256=pred_a,
                comparison_rules={"logic": "AND", "tie_policy": "inclusive_triggers", "clauses": []},
                text_falsified="Retracted.",
                text_survives="Held.",
                text_halt="Halted.",
            ).with_commitment().to_dict()
            draftless_report = {
                "schema_version": "frontier-reconcile-v1",
                "disposition": "REVISED",
                "then_vs_now": "CHANGED_MIND",
                "lock_seal_sha256": "a" * 64,
                "audit_head": "b" * 64,
                "claim_dispositions": [],
            }
            draftless_report["reconcile_seal_sha256"] = compute_reconcile_seal(draftless_report)
            site_out = root / "site"
            res = publish_packets(
                root / "out",
                site_out,
                reconcile_report=draftless_report,
                flip_distance={"verdict": "FALSIFIER_MET", "signed_margin_to_flip": "-5", "predicate_sha256": pred_a},
                sealed_concession=unbound_sc,
                workspace_root=root,
            )
            self.assertEqual(res["articles_published"], 2)
            for art_path in sorted((site_out / "articles").glob("*.html")):
                art = art_path.read_text(encoding="utf-8")
                self.assertNotIn("DISPOSITION: REVISED", art)
                self.assertNotIn("FALSIFIER_MET", art)
                self.assertNotIn("SealedConcession", art)

            # 2) Malformed warrant (int blocking_claim_ids) in sealed report must NOT crash or withdraw valid articles.
            a_sha = hashlib.sha256((root / "out" / "run-a" / "draft.md").read_bytes()).hexdigest()
            bad_warrant_report = {
                "schema_version": "frontier-reconcile-v1",
                "disposition": "UNDER_REVIEW",
                "draft_sha256": a_sha,
                "lock_seal_sha256": "a" * 64,
                "audit_head": "b" * 64,
                "claim_dispositions": [{"claim_id": "C001", "disposition": "HELD", "recheck_status": "HELD"}],
                "warrant": {"status": "OPEN", "blocking_claim_ids": 42},
            }
            bad_warrant_report["reconcile_seal_sha256"] = compute_reconcile_seal(bad_warrant_report)
            site_w = root / "site-warrant"
            res_w = publish_packets(root / "out", site_w, reconcile_report=bad_warrant_report, workspace_root=root)
            self.assertEqual(res_w["articles_published"], 2)
            self.assertEqual(res_w["skipped_unverified"], [])

        # 3) Two-quote packet cites the exact quote that backed the counted evidence span (S002:L7, not S001:L5).
        pkt = _base_packet()
        pkt["paragraphs"] = ["The regional index climbed by fourteen points during October."]
        pkt["quotes"] = [
            {
                "quote_id": "Q001",
                "source_id": "S001",
                "line_start": 5,
                "source_sha256": "1" * 64,
                "text": "Completely unrelated first quote text from another filing.",
            },
            {
                "quote_id": "Q002",
                "source_id": "S002",
                "line_start": 7,
                "source_sha256": "2" * 64,
                "text": "The regional index climbed by fourteen points during October.",
            },
        ]
        ev_html = render_broadsheet_html(pkt)
        self.assertIn("VERIFIED (1) · S002:L7 · sha256:2222222222", ev_html)
        self.assertNotIn("VERIFIED (1) · S001:L5", ev_html)

    def test_r6_hardening_unsealed_publish_rejected_missing_draft_sha_rejected_and_1e31_exact(self) -> None:
        # 1) publish_packets MUST reject an unsealed reconcile report even when draft_sha256 matches.
        with tempfile.TemporaryDirectory(prefix="eb-ws4-r6-") as tmp:
            root = Path(tmp).resolve()
            pdir = root / "out" / "run-1"
            pdir.mkdir(parents=True)
            dtxt = "# Title\n\nDeck.\n\nClean prose.\n"
            ev = json.dumps({"verified_quotes": [], "counts": {"clean_sources": 0, "quarantined_sources": 0}}).encode("utf-8")
            (pdir / "draft.md").write_text(dtxt, encoding="utf-8")
            (pdir / "evidence_packet.json").write_bytes(ev)
            dsha = hashlib.sha256(dtxt.encode("utf-8")).hexdigest()
            (pdir / "receipt.json").write_text(
                json.dumps(
                    {
                        "run_id": "run-1",
                        "status": "COMPLETED",
                        "artifact_hashes": {
                            "draft.md": dsha,
                            "evidence_packet.json": hashlib.sha256(ev).hexdigest(),
                        },
                    }
                ),
                encoding="utf-8",
            )
            unsealed = {
                "disposition": "REVISED",
                "then_vs_now": "ORIGINAL_ERROR",
                "draft_sha256": dsha,
                "claims": [{"claim_id": "C001", "status": "SIGN_FLIP", "sentence": "Spoofed."}],
            }
            site = root / "site"
            publish_packets(root / "out", site, reconcile_report=unsealed, workspace_root=root)
            art = (site / "articles" / "01-run-1.html").read_text(encoding="utf-8")
            self.assertNotIn("ORIGINAL_ERROR", art)
            self.assertNotIn("FALSIFIED", art)

        # 2) Direct render MUST reject a canonical sealed report when the packet lacks artifact_hashes["draft.md"].
        no_hash_pkt = {**_base_packet(), "artifact_hashes": {}}
        sealed = {
            "schema_version": "frontier-reconcile-v1",
            "disposition": "REVISED",
            "then_vs_now": "CHANGED_MIND",
            "draft_sha256": "a" * 64,
            "lock_seal_sha256": "b" * 64,
            "audit_head": "c" * 64,
            "claim_dispositions": [],
        }
        sealed["reconcile_seal_sha256"] = compute_reconcile_seal(sealed)
        no_hash_html = render_broadsheet_html(no_hash_pkt, reconcile_report=sealed)
        self.assertNotIn("DISPOSITION: REVISED", no_hash_html)

        # 3) Exact evaluator range (1e-31) renders cleanly while 1e100000 stays bounded in scientific notation.
        self.assertEqual(_format_safe_decimal_str("1e-31"), "0.0000000000000000000000000000001")
        self.assertLessEqual(len(_format_safe_decimal_str("1e100000") or ""), 32)
        pkt = _base_packet()
        tiny_report = {
            "schema_version": "frontier-reconcile-v1",
            "disposition": "REVISED",
            "then_vs_now": "CHANGED_MIND",
            "draft_sha256": pkt["artifact_hashes"]["draft.md"],
            "lock_seal_sha256": "a" * 64,
            "audit_head": "b" * 64,
            "claim_dispositions": [],
            "falsifier_evaluation": {
                "verdict": "FALSIFIER_MET",
                "predicate_sha256": "1" * 64,
                "comparator": ">=",
                "threshold": "0",
                "observed_value": "0.0000000000000000000000000000001",
                "margin": "0.0000000000000000000000000000001",
                "delta_from_threshold": "0.0000000000000000000000000000001",
                "evaluated_at_utc": "2026-11-30T00:00:00Z",
                "reason_codes": [],
                "clause_results": [],
            },
        }
        tiny_report["reconcile_seal_sha256"] = compute_reconcile_seal(tiny_report)
        tiny_html = render_broadsheet_html(pkt, reconcile_report=tiny_report)
        self.assertIn("FlipDistance: -0.0000000000000000000000000000001 (FALSIFIER_MET · dir: down)", tiny_html)

    def test_r7_hardening_standalone_fd_blocked_in_publish_1e49_exact_and_typed_evidence_anchor(self) -> None:
        # 1) publish_packets rejects standalone FlipDistance with only draft_sha256 (no sealed reconcile report).
        with tempfile.TemporaryDirectory(prefix="eb-ws4-r7-") as tmp:
            root = Path(tmp).resolve()
            pdir = root / "out" / "run-1"
            pdir.mkdir(parents=True)
            dtxt = "# Title\n\nDeck.\n\nClean prose.\n"
            ev = json.dumps({"verified_quotes": [], "counts": {"clean_sources": 0, "quarantined_sources": 0}}).encode("utf-8")
            (pdir / "draft.md").write_text(dtxt, encoding="utf-8")
            (pdir / "evidence_packet.json").write_bytes(ev)
            dsha = hashlib.sha256(dtxt.encode("utf-8")).hexdigest()
            (pdir / "receipt.json").write_text(
                json.dumps(
                    {
                        "run_id": "run-1",
                        "status": "COMPLETED",
                        "artifact_hashes": {
                            "draft.md": dsha,
                            "evidence_packet.json": hashlib.sha256(ev).hexdigest(),
                        },
                    }
                ),
                encoding="utf-8",
            )
            site = root / "site"
            publish_packets(
                root / "out",
                site,
                flip_distance={"verdict": "FALSIFIER_MET", "signed_margin_to_flip": "-5", "draft_sha256": dsha},
                workspace_root=root,
            )
            art = (site / "articles" / "01-run-1.html").read_text(encoding="utf-8")
            self.assertNotIn("DISPOSITION: REVISED", art)
            self.assertNotIn("FALSIFIED", art)

        # 2) Exact 1e-49 and 1e-260 margins render verbatim without memory blowup.
        m49 = "0." + "0" * 48 + "1"
        self.assertEqual(_format_safe_decimal_str("1e-49"), m49)
        self.assertEqual(_format_safe_decimal_str("1e-260"), "1E-260")
        pkt = _base_packet()
        draft_sha = pkt["artifact_hashes"]["draft.md"]
        base_sha = "1" * 64
        ev_sha = "9" * 64
        rep49 = {
            "schema_version": "frontier-reconcile-v1",
            "disposition": "REVISED",
            "then_vs_now": "CHANGED_MIND",
            "draft_sha256": draft_sha,
            "lock_seal_sha256": "a" * 64,
            "audit_head": "b" * 64,
            "typed_affected_claim_ids": ["C001"],
            "claim_dispositions": [
                {
                    "claim_id": "C001",
                    "disposition": "HELD",
                    "recheck_status": "HELD",
                    "new_source_sha256": base_sha,
                    "sentence": "Original baseline claim.",
                }
            ],
            "falsifier_evaluation": {
                "verdict": "FALSIFIER_MET",
                "predicate_sha256": "2" * 64,
                "sha256_evidence": ev_sha,
                "comparator": ">=",
                "threshold": "1",
                "observed_value": "1." + "0" * 48 + "1",
                "margin": m49,
                "delta_from_threshold": m49,
                "evaluated_at_utc": "2026-11-30T00:00:00Z",
                "reason_codes": [],
                "clause_results": [],
            },
        }
        rep49["reconcile_seal_sha256"] = compute_reconcile_seal(rep49)
        html49 = render_broadsheet_html(pkt, reconcile_report=rep49)
        self.assertIn(f"FlipDistance: -{m49} (FALSIFIER_MET · dir: down)", html49)
        # 3) Typed falsification omits per-claim filing anchor (never attributes baseline or another predicate's filing).
        self.assertNotIn(f"sha256:{base_sha[:10]}", html49)
        self.assertNotIn(f"sha256:{ev_sha[:10]}", html49)

        # 4) 1 + 1e-512 exact margin renders -1E-512; out-of-range 2e1000000 (decimal.Overflow) preserves valid article!
        sig31 = "1.234567890123456789012345678901E-200"
        self.assertEqual(_format_safe_decimal_str(sig31), sig31)
        obs512 = "1." + "0" * 511 + "1"
        rep512 = {
            "schema_version": "frontier-reconcile-v1",
            "disposition": "REVISED",
            "then_vs_now": "CHANGED_MIND",
            "draft_sha256": draft_sha,
            "lock_seal_sha256": "a" * 64,
            "audit_head": "b" * 64,
            "typed_affected_claim_ids": ["C001", "C002"],
            "claim_dispositions": [
                {"claim_id": "C001", "disposition": "HELD", "recheck_status": "HELD", "sentence": "Earlier typed flip."},
                {"claim_id": "C002", "disposition": "HELD", "recheck_status": "HELD", "sentence": "Later typed flip."},
            ],
            "falsifier_evaluation": {
                "verdict": "FALSIFIER_MET",
                "predicate_sha256": "2" * 64,
                "sha256_evidence": "7" * 64,
                "comparator": ">=",
                "threshold": "1",
                "observed_value": obs512,
                "margin": "1e-512",
                "delta_from_threshold": "1e-512",
                "evaluated_at_utc": "2026-11-30T00:00:00Z",
                "reason_codes": [],
                "clause_results": [],
            },
        }
        rep512["reconcile_seal_sha256"] = compute_reconcile_seal(rep512)
        html512 = render_broadsheet_html(pkt, reconcile_report=rep512)
        self.assertIn("FlipDistance: -1E-512 (FALSIFIER_MET · dir: down)", html512)
        self.assertNotIn("sha256:7777777777", html512)

        # 5) Out-of-range Decimal (decimal.Overflow) in optional report must NOT withdraw a valid article.
        with tempfile.TemporaryDirectory(prefix="eb-ws4-ovf-") as tmp:
            root = Path(tmp).resolve()
            pdir = root / "out" / "run-ovf"
            pdir.mkdir(parents=True)
            dtxt = "# Overflow Test\n\nDeck.\n\nClean body.\n"
            ev = json.dumps({"verified_quotes": [], "counts": {"clean_sources": 0, "quarantined_sources": 0}}).encode("utf-8")
            (pdir / "draft.md").write_text(dtxt, encoding="utf-8")
            (pdir / "evidence_packet.json").write_bytes(ev)
            dsha = hashlib.sha256(dtxt.encode("utf-8")).hexdigest()
            (pdir / "receipt.json").write_text(
                json.dumps(
                    {
                        "run_id": "run-ovf",
                        "status": "COMPLETED",
                        "artifact_hashes": {
                            "draft.md": dsha,
                            "evidence_packet.json": hashlib.sha256(ev).hexdigest(),
                        },
                    }
                ),
                encoding="utf-8",
            )
            ovf_rep = {
                "schema_version": "frontier-reconcile-v1",
                "disposition": "REVISED",
                "draft_sha256": dsha,
                "lock_seal_sha256": "a" * 64,
                "audit_head": "b" * 64,
                "claim_dispositions": [],
                "falsifier_evaluation": {
                    "verdict": "FALSIFIER_MET",
                    "comparator": ">=",
                    "threshold": "2e1000000",
                    "observed_value": "3e1000000",
                    "margin": "1e1000000",
                },
            }
            ovf_rep["reconcile_seal_sha256"] = compute_reconcile_seal(ovf_rep)
            site = root / "site"
            res = publish_packets(root / "out", site, reconcile_report=ovf_rep, workspace_root=root)
            self.assertEqual(res["articles_published"], 1)
            self.assertEqual(res["skipped_unverified"], [])

            # 6) Deeply nested comparison_rules in SealedConcession (RecursionError) must NOT withdraw valid article!
            deep_rules: dict = {"leaf": 1}
            for _ in range(1500):
                deep_rules = {"nested": deep_rules}
            deep_sc = {
                "concession_id": "deep",
                "predicate_sha256": "2" * 64,
                "commitment_sha256": "3" * 64,
                "comparison_rules": deep_rules,
                "text_falsified": "a",
                "text_survives": "b",
                "text_halt": "c",
                "draft_sha256": dsha,
            }
            res_deep = publish_packets(root / "out", site, sealed_concession=deep_sc, workspace_root=root)
            self.assertEqual(res_deep["articles_published"], 1)
            self.assertEqual(res_deep["skipped_unverified"], [])
            self.assertEqual(res_deep["archived_withdrawals"], [])

        # 7) 1 + 1e-2048 renders -1E-2048; historical REVERSED without changed_mind renders REVISED (not CHANGED_MIND).
        obs2048 = "1." + "0" * 2047 + "1"
        rep2048 = {
            "schema_version": "frontier-reconcile-v1",
            "disposition": "REVISED",
            "then_vs_now": "CHANGED_MIND",
            "draft_sha256": draft_sha,
            "lock_seal_sha256": "a" * 64,
            "audit_head": "b" * 64,
            "claim_dispositions": [],
            "falsifier_evaluation": {
                "verdict": "FALSIFIER_MET",
                "predicate_sha256": "2" * 64,
                "comparator": ">=",
                "threshold": "1",
                "observed_value": obs2048,
                "margin": "1e-2048",
                "delta_from_threshold": "1e-2048",
                "evaluated_at_utc": "2026-11-30T00:00:00Z",
                "reason_codes": [],
                "clause_results": [],
            },
        }
        rep2048["reconcile_seal_sha256"] = compute_reconcile_seal(rep2048)
        html2048 = render_broadsheet_html(pkt, reconcile_report=rep2048)
        self.assertIn("FlipDistance: -1E-2048 (FALSIFIER_MET · dir: down)", html2048)

        rev_pkt = {**pkt, "prior_position_review": [{"run_id": "prior-err", "verdict": "REVERSED"}]}
        rev_html = render_broadsheet_html(rev_pkt)
        self.assertIn("DISPOSITION: REVISED<", rev_html)
        self.assertNotIn("DISPOSITION: REVISED · CHANGED_MIND", rev_html)

    def test_legacy_csp_false_without_sidecars_omits_xray_v2_chrome(self) -> None:
        pkt = _base_packet()
        legacy = render_broadsheet_html(pkt, content_security_policy=False)
        self.assertNotIn("eb-status-strip", legacy)
        self.assertNotIn("eb-broadsheet-footer", legacy)

    def test_xray_v2_css_meets_wcag_aa_contrast(self) -> None:
        self.assertIn(".eb-status-strip", _XRAY_V2_CSS)
        pairs = [
            ("revised banner", "#7F1D1D", "#FEF2F2", 7.0),
            ("held banner", "#14532D", "#ECFDF5", 7.0),
            ("superseded banner", "#7F1D1D", "#FEE2E2", 7.0),
            ("under-review banner", "#78350F", "#FFFBEB", 7.0),
            ("spiked/halted banner", "#FFFDF8", "#991B1B", 7.0),
            ("verified pill", "#166534", "#E6F4EA", 6.0),
            ("unverifiable pill", "#7C4700", "#FEF3C7", 6.0),
            ("falsified pill", "#FFFDF8", "#B81D24", 5.5),
            ("flip distance pill", "#312E81", "#EEF2FF", 7.0),
            ("sealed concession pill", "#141413", "#F3EFE6", 12.0),
            ("footer ink", "#3F3C36", "#F7F4EC", 7.0),
        ]
        for label, fg, bg, min_ratio in pairs:
            ratio = _contrast_ratio(fg, bg)
            self.assertGreaterEqual(ratio, min_ratio, f"WCAG failure {label}: {ratio:.2f} < {min_ratio}")


if __name__ == "__main__":
    unittest.main()
