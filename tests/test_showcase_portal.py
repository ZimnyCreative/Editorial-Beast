"""Milestone 16 Slice 3: Zero-JS Newsroom Portal and judge-first README contracts ($0.00, offline).

Every mutation happens inside a temporary directory; the repository checkout is only read.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import html
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from html.parser import HTMLParser
from pathlib import Path
from unittest import mock
from urllib.parse import unquote, urlsplit

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from frontier._brand_assets import ZC_SEAL_DATA_URI, ZC_SEAL_SHA256  # noqa: E402
from frontier.safety.audit import has_secret_text  # noqa: E402

BUILDER_PATH = REPO_ROOT / "scripts" / "build_showcase_portal.py"
VERIFIER_PATH = REPO_ROOT / "scripts" / "verify_m16_s3.py"
PORTAL_PATH = REPO_ROOT / "examples" / "showcase" / "index.html"
README_PATH = REPO_ROOT / "README.md"
ED2_KEY = "06b-bls-dissent-self-learned"
SIBLINGS = ["07-usda-docket-reversal", "08-dec4-live-bls-bet"]
SIBLING_ARTIFACTS = {
    SIBLINGS[0]: ("site/index.html", "article.html", "draft.md", "MANIFEST.sha256", "VERIFY.json", "redline.html"),
    SIBLINGS[1]: ("PRE_REGISTERED_BET.md", "bet_falsifier.json", "verify_bet.py"),
}
_COPY_DIRS = ("config", "docs", "evals", "examples", "fixtures", "frontier", "prompts", "scripts", "tests")
# Runs the verifier under an audit hook, so a file that is created and then deleted is still recorded.
_WRITE_AUDIT = """
import json, os, runpy, sys

script, report = sys.argv[1], sys.argv[2]
root = os.path.dirname(os.path.dirname(script))
writes = {"inside": [], "outside": 0}
two_paths = ("os.rename", "os.link", "os.symlink")
one_path = ("os.mkdir", "os.remove", "os.rmdir", "os.truncate", "os.chmod", "os.utime")


def hook(event, args):
    if event == "open":
        flags = args[2]
        if not isinstance(flags, int) or not flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT):
            return
        paths = args[:1]
    elif event in two_paths:
        paths = args[:2]
    elif event in one_path:
        paths = args[:1]
    else:
        return
    for path in paths:
        if isinstance(path, int):
            continue
        full = os.path.abspath(os.fsdecode(path))
        if full == root or full.startswith(root + os.sep):
            writes["inside"].append(event + " " + full)
        else:
            writes["outside"] += 1


sys.addaudithook(hook)
sys.argv = [script, "--offline", "--json"]
try:
    runpy.run_path(script, run_name="__main__")
finally:
    payload = json.dumps(writes)
    with open(report, "w", encoding="utf-8") as handle:
        handle.write(payload)
"""

# A non-canonical bet predicate, paired below with the exact bytes it must be hashed as.
_RAW_PREDICATE = {
    "falsifier_id": "golden-bet",
    "logic": "AND",
    "clauses": [
        {
            "metric_id": "payrolls",
            "comparator": "<",
            "threshold": "1000.500",
            "window_utc": {"start_utc": "2026-12-04T13:30:00+00:00", "end_utc": "2026-12-04T23:59:59.250000+00:00"},
            "source_authority_domain": "www.bls.gov",
        },
        {
            "metric_id": "revision",
            "comparator": ">=",
            "threshold": "-0.00",
            "window_utc": {"start_utc": "2026-12-04T13:30:00Z", "end_utc": "2026-12-15T23:59:59Z"},
            "source_authority_domain": "bls.gov",
            "baseline_value": "1E+3",
            "unit": "jobs",
            "description": "révision",
            "required_pass": "first_revision_pass",
        },
    ],
}
_CANONICAL_PREDICATE = (
    '{"clauses":['
    '{"baseline_value":null,"comparator":"<","description":"","metric_id":"payrolls","required_pass":null,'
    '"source_authority_domain":"www.bls.gov","threshold":"1000.5","unit":"",'
    '"window_utc":{"end_utc":"2026-12-04T23:59:59.25Z","start_utc":"2026-12-04T13:30:00Z"}},'
    '{"baseline_value":"1000","comparator":">=","description":"révision","metric_id":"revision",'
    '"required_pass":"first_revision_pass","source_authority_domain":"bls.gov","threshold":"0","unit":"jobs",'
    '"window_utc":{"end_utc":"2026-12-15T23:59:59Z","start_utc":"2026-12-04T13:30:00Z"}}],'
    '"description":"","falsifier_id":"golden-bet","logic":"AND","prior_baseline_evidence_sha256":null}'
)


def _load_script(name: str, path: Path):
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


VERIFIER = _load_script("verify_m16_s3", VERIFIER_PATH)
BUILDER = VERIFIER.load_builder()


def _committed_page() -> str:
    return PORTAL_PATH.read_bytes().decode("utf-8")


def _run_script(script: Path, *args: str, cwd: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-I", str(script), *args],
        cwd=str(cwd),
        check=False,
        capture_output=True,
        text=True,
        timeout=180,
    )


def _copy_repo(destination: Path) -> None:
    """Copy the files the portal can read or link, leaving out dotfiles and bytecode."""
    for entry in REPO_ROOT.iterdir():
        if entry.name.startswith(".") or entry.is_symlink():
            continue
        if entry.is_file():
            shutil.copy2(entry, destination / entry.name)
        elif entry.name in _COPY_DIRS:
            shutil.copytree(
                entry, destination / entry.name, symlinks=True, ignore=shutil.ignore_patterns("__pycache__")
            )


def _tree_snapshot(root: Path) -> dict:
    """Record every path with its digest and mtime. A directory mtime also exposes transient files."""
    snapshot = {}
    for path in (root, *root.rglob("*")):
        digest = hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None
        snapshot[path.relative_to(root).as_posix()] = (digest, path.lstat().st_mtime_ns)
    return snapshot


class _HeadingParser(HTMLParser):
    """Collect the decoded text of every h3 element."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.headings: list[str] = []
        self._open = False

    def handle_starttag(self, tag, attrs):
        if tag == "h3":
            self._open = True
            self.headings.append("")

    def handle_endtag(self, tag):
        if tag == "h3":
            self._open = False

    def handle_data(self, data):
        if self._open:
            self.headings[-1] += data


class PortalDeterminismTests(unittest.TestCase):
    def test_fresh_builds_are_identical_and_match_the_committed_page(self):
        first, first_summary = BUILDER.build_portal_html(REPO_ROOT)
        second, second_summary = BUILDER.build_portal_html(REPO_ROOT)
        self.assertEqual(first, second)
        self.assertEqual(first_summary, second_summary)
        self.assertEqual(first.encode("utf-8"), PORTAL_PATH.read_bytes())
        self.assertEqual(first_summary["sha256"], hashlib.sha256(PORTAL_PATH.read_bytes()).hexdigest())
        self.assertNotIn(str(REPO_ROOT), first)

    def test_check_flag_passes_on_the_committed_page(self):
        proc = _run_script(BUILDER_PATH, "--check", "--json", cwd=REPO_ROOT)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["mode"], "check")

    def test_check_flag_fails_closed_on_modified_missing_or_symlinked_output(self):
        committed = PORTAL_PATH.read_bytes()
        with tempfile.TemporaryDirectory(prefix="eb-m16-check-") as tmp:
            root = Path(tmp).resolve()
            exact = root / "exact.html"
            exact.write_bytes(committed)
            modified = root / "modified.html"
            modified.write_bytes(committed + b"\n")
            link = root / "link.html"
            link.symlink_to(exact)

            good = _run_script(BUILDER_PATH, "--check", "--output", str(exact), cwd=root)
            self.assertEqual(good.returncode, 0, good.stdout + good.stderr)
            for target in (modified, root / "missing.html", link):
                with self.subTest(target=target.name):
                    proc = _run_script(BUILDER_PATH, "--check", "--json", "--output", str(target), cwd=root)
                    self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
                    self.assertFalse(json.loads(proc.stdout)["ok"])
            self.assertEqual(modified.read_bytes(), committed + b"\n", "--check must never write")
            self.assertFalse((root / "missing.html").exists(), "--check must never write")

    def test_symlinked_showcase_directory_never_writes_outside_the_repository(self):
        with tempfile.TemporaryDirectory(prefix="eb-m16-symlink-") as tmp:
            base = Path(tmp).resolve()
            root, outside = base / "repo", base / "outside"
            (root / "examples").mkdir(parents=True)
            outside.mkdir()
            (root / "examples" / "showcase").symlink_to(outside, target_is_directory=True)
            explicit = str(root / "examples" / "showcase" / "index.html")
            invocations = ((), ("--output", explicit), ("--check",))
            for sentinel in (None, b"outside sentinel\n"):
                if sentinel is not None:
                    (outside / "index.html").write_bytes(sentinel)
                for extra in invocations:
                    with self.subTest(sentinel=sentinel, extra=extra):
                        proc = _run_script(BUILDER_PATH, "--json", "--repo-root", str(root), *extra, cwd=base)
                        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
                        payload = json.loads(proc.stdout)
                        self.assertFalse(payload["ok"])
                        self.assertIn("symlink", payload["error"])
                        expected = [] if sentinel is None else ["index.html"]
                        self.assertEqual(sorted(path.name for path in outside.iterdir()), expected)
                        if sentinel is not None:
                            self.assertEqual((outside / "index.html").read_bytes(), sentinel)


class PortalZeroJavaScriptTests(unittest.TestCase):
    def setUp(self):
        self.page = _committed_page()
        self.parsed = VERIFIER.parse_page(self.page)

    def test_no_scripts_event_handlers_or_javascript_uris(self):
        self.assertNotIn("<script", self.page.lower())
        for tag, attrs in self.parsed.elements:
            self.assertNotIn(tag, ("script", "link", "iframe", "object", "embed", "base", "form"))
            for name, value in attrs.items():
                self.assertFalse(name.startswith("on"), f"event handler {name} on <{tag}>")
                compact = re.sub(r"[\x00-\x20]+", "", value).lower()
                self.assertFalse(compact.startswith("javascript:"), f"javascript: URI on <{tag}>")

    def test_content_security_policy_is_strict(self):
        policies = [
            attrs["content"]
            for tag, attrs in self.parsed.elements
            if tag == "meta" and attrs.get("http-equiv", "").lower() == "content-security-policy"
        ]
        self.assertEqual(len(policies), 1)
        for directive in ("default-src 'none'", "script-src 'none'", "base-uri 'none'", "form-action 'none'"):
            self.assertIn(directive, policies[0])
        self.assertNotIn("unsafe-eval", policies[0])

    def test_no_external_cdn_font_or_image_urls(self):
        for tag, attrs in self.parsed.elements:
            for name in ("href", "src", "srcset", "poster", "data", "action"):
                value = attrs.get(name, "").strip().lower()
                self.assertFalse(value.startswith(("http:", "https:", "//")), f"external URL on <{tag} {name}>")
        css = "".join(self.parsed.styles).lower()
        for token in ("@import", "@font-face", "url(", "http:", "https:"):
            self.assertNotIn(token, css)

    def test_zero_js_gate_rejects_injected_active_content(self):
        payloads = (
            "<script>1</script>",
            '<p onclick="x()">x</p>',
            '<a href="javascript:alert(1)">x</a>',
            '<img src="https://cdn.example.invalid/x.png" alt="x">',
        )
        for payload in payloads:
            with self.subTest(payload=payload):
                with self.assertRaises(AssertionError):
                    VERIFIER.assert_zero_js(self.page.replace("</body>", f"{payload}</body>"))


class PortalBrandTests(unittest.TestCase):
    def test_zc_logo_4_medallion_is_embedded_and_pinned(self):
        page = _committed_page()
        parsed = VERIFIER.parse_page(page)
        seals = [attrs for tag, attrs in parsed.elements if tag == "img" and attrs.get("class") == "zc-seal-img"]
        self.assertEqual(len(seals), 1)
        self.assertEqual(seals[0]["src"], ZC_SEAL_DATA_URI)
        self.assertTrue(seals[0]["alt"].strip())
        raw = base64.b64decode(seals[0]["src"].split(",", 1)[1], validate=True)
        self.assertTrue(raw.startswith(b"\x89PNG\r\n\x1a\n"))
        self.assertEqual(hashlib.sha256(raw).hexdigest(), ZC_SEAL_SHA256)
        self.assertIn(ZC_SEAL_SHA256, page)

    def test_obsidian_and_editorial_palette(self):
        page = _committed_page()
        self.assertRegex(page, r"\.zc-seal-wrap\{[^}]*background:#000000")
        for token in ("--paper-canvas:#FAF8F3", "--ink-primary:#111111", "--editorial-red:#8B1E1E"):
            self.assertIn(token, page)


class PortalLinkHygieneTests(unittest.TestCase):
    def test_every_anchor_resolves_to_a_local_file_inside_the_repository(self):
        parsed = VERIFIER.parse_page(_committed_page())
        ids = {attrs["id"] for _tag, attrs in parsed.elements if "id" in attrs}
        hrefs = [attrs.get("href", "") for tag, attrs in parsed.elements if tag == "a"]
        self.assertGreater(len(hrefs), 1)
        root = REPO_ROOT.resolve()
        for href in hrefs:
            with self.subTest(href=href):
                self.assertTrue(href)
                if href.startswith("#"):
                    self.assertIn(href[1:], ids)
                    continue
                parts = urlsplit(href)
                self.assertEqual((parts.scheme, parts.netloc), ("", ""))
                self.assertFalse(parts.path.startswith("/"))
                target = (PORTAL_PATH.parent / unquote(parts.path)).resolve()
                self.assertTrue(target.is_relative_to(root), "link escapes the repository")
                self.assertTrue(target.is_file(), "broken link")

    def test_no_temporary_paths_or_secrets(self):
        page = _committed_page()
        self.assertNotIn("/tmp/", page)
        self.assertFalse(has_secret_text(page))


class PortalHashStatusTests(unittest.TestCase):
    """Tamper with an isolated copy and require the reported status to fail closed."""

    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory(prefix="eb-m16-copy-")
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name).resolve()
        _copy_repo(cls.root)

    def _tamper(self, rel: str) -> None:
        path = self.root / rel
        original = path.read_bytes()
        self.addCleanup(path.write_bytes, original)
        path.write_bytes(original + b"\ntampered\n")

    def test_untouched_copy_reproduces_the_committed_page_with_verified_hashes(self):
        page, summary = BUILDER.build_portal_html(self.root)
        self.assertEqual(page, _committed_page())
        for key in VERIFIER.REQUIRED_EDITIONS:
            self.assertEqual(summary["edition_status"][key], "verified", key)
        self.assertGreaterEqual(summary["pins_total"], 42)
        self.assertEqual(summary["pins_verified"], summary["pins_total"])
        self.assertEqual(summary["required_failures"], [])
        self.assertNotIn("HASH MISMATCH", page)
        VERIFIER.assert_pin_integrity(summary)

    def _assert_hiding_fails_ed2_closed(self, rel: str, failure: str) -> None:
        path = self.root / rel
        original = path.read_bytes()
        self.addCleanup(path.write_bytes, original)
        path.unlink()
        page, summary = BUILDER.build_portal_html(self.root)
        self.assertEqual(summary["edition_status"][ED2_KEY], "mismatch")
        self.assertRegex(page, rf'data-edition="{ED2_KEY}"[^>]*data-sha-status="mismatch"')
        self.assertNotIn("PACKET HASHES VERIFIED", page)
        self.assertIn(failure, summary["required_failures"])
        with self.assertRaisesRegex(AssertionError, "required integrity pins failed"):
            VERIFIER.assert_pin_integrity(summary)

    def test_hidden_ed2_packet_receipt_fails_closed(self):
        rel = f"examples/showcase/{ED2_KEY}/packet/flagship-06b-bls-dissent-self-learned/receipt.json"
        self._assert_hiding_fails_ed2_closed(rel, f"missing_receipt: {rel}")

    def test_hidden_ed2_claims_lock_fails_closed(self):
        rel = f"examples/showcase/{ED2_KEY}/draft.claims.lock"
        self._assert_hiding_fails_ed2_closed(rel, f"missing_lockfile: {rel} (claims-lock seal)")

    def test_pin_gate_rejects_a_shrunken_or_partly_verified_pin_set(self):
        cases = (
            ({"pins_total": 41, "pins_verified": 41, "required_failures": []}, "pin floor not met"),
            ({"pins_total": 42, "pins_verified": 41, "required_failures": []}, "only 41/42"),
            ({"pins_total": 42, "pins_verified": 42, "required_failures": ["missing_receipt: x"]}, "required"),
        )
        for summary, message in cases:
            with self.subTest(message=message), self.assertRaisesRegex(AssertionError, message):
                VERIFIER.assert_pin_integrity(summary)

    def test_pausing_one_monitor_drops_the_rendered_active_count(self):
        self.assertEqual(VERIFIER.metric_values(_committed_page(), "armed-monitors"), {"2"})
        path = self.root / "examples" / "keenable_field_audit" / "monitors_receipt.json"
        original = path.read_bytes()
        self.addCleanup(path.write_bytes, original)
        receipt = json.loads(original)
        paused, active = (item["monitor"] for item in receipt["monitors"])
        paused["status"] = "paused"
        path.write_text(json.dumps(receipt), encoding="utf-8")

        page, _summary = BUILDER.build_portal_html(self.root)
        self.assertEqual(VERIFIER.metric_values(page, "armed-monitors"), {"1"})
        finding = page.split('data-metric="armed-monitors"', 1)[1].split("</li>", 1)[0]
        self.assertIn(active["id"], finding)
        self.assertNotIn(paused["id"], finding)

    def test_only_an_exact_active_status_counts_as_armed(self):
        path = self.root / "examples" / "keenable_field_audit" / "monitors_receipt.json"
        original = path.read_bytes()
        self.addCleanup(path.write_bytes, original)
        receipt = json.loads(original)
        shouting, active = (item["monitor"] for item in receipt["monitors"])
        shouting["status"] = "ACTIVE"
        path.write_text(json.dumps(receipt), encoding="utf-8")

        self.assertEqual(VERIFIER.armed_monitor_count(receipt), 1)
        page, _summary = BUILDER.build_portal_html(self.root)
        self.assertEqual(VERIFIER.metric_values(page, "armed-monitors"), {"1"})
        finding = page.split('data-metric="armed-monitors"', 1)[1].split("</li>", 1)[0]
        self.assertIn(active["id"], finding)
        self.assertNotIn(shouting["id"], finding)

    def test_tampered_pinned_file_flips_only_its_edition_to_mismatch(self):
        self._tamper("examples/showcase/flagship-01-mechanism-not-plea/draft.md")
        page, summary = BUILDER.build_portal_html(self.root)
        self.assertEqual(summary["edition_status"]["01"], "mismatch")
        self.assertEqual(summary["edition_status"]["02"], "verified")
        self.assertLess(summary["pins_verified"], summary["pins_total"])
        self.assertRegex(page, r'data-edition="01"[^>]*data-sha-status="mismatch"')
        self.assertIn("HASH MISMATCH", page)

        proc = _run_script(BUILDER_PATH, "--check", "--repo-root", str(self.root), cwd=self.root)
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)

    def test_missing_or_symlinked_pinned_file_is_a_mismatch(self):
        path = self.root / "examples" / "showcase" / "flagship-02-governance" / "draft.md"
        original = path.read_bytes()
        twin = self.root / "identical-bytes.md"
        twin.write_bytes(original)
        self.addCleanup(twin.unlink)

        def restore() -> None:
            path.unlink(missing_ok=True)
            path.write_bytes(original)

        self.addCleanup(restore)
        path.unlink()
        _page, summary = BUILDER.build_portal_html(self.root)
        self.assertEqual(summary["edition_status"]["02"], "mismatch")
        path.symlink_to(twin)
        _page, summary = BUILDER.build_portal_html(self.root)
        self.assertEqual(summary["edition_status"]["02"], "mismatch")

    def test_packet_integrity_badge_is_separate_from_editorial_review(self):
        editorial = "EDITORIAL REVIEW: UNREVIEWED GALLEY (Ed. 1: 4.5/10 standalone)"
        self._tamper("examples/showcase/06-bls-dissent-correction/draft.md")
        page, summary = BUILDER.build_portal_html(self.root)
        self.assertEqual(summary["edition_status"]["06"], "mismatch")
        self.assertIn('<span class="pill pill-bad">PACKET HASH MISMATCH</span>', page)
        self.assertNotIn("PACKET HASHES VERIFIED", page)
        self.assertIn(f'<span class="pill pill-warn">{editorial}</span>', page)


class PortalProgressionTests(unittest.TestCase):
    def test_edition_progression_metrics(self):
        page = _committed_page()
        expected = {
            "ed1-standalone": "4.5/10",
            "ed2-opus": "7.6/10",
            "ed2-sol": "7.2/10",
            "blind-wins": "4/4",
            "defect-progression": "5/5 → 0/5",
            "ed2-locked": "52",
        }
        for name, value in expected.items():
            with self.subTest(metric=name):
                self.assertEqual(VERIFIER.metric_values(page, name), {value})

    def test_both_editions_and_split_integrity_badges_are_shown(self):
        page = _committed_page()
        for key in ("06", ED2_KEY):
            self.assertRegex(page, rf'data-edition="{key}"[^>]*data-sha-status="verified"')
        self.assertIn('<span class="pill pill-ok">PACKET HASHES VERIFIED</span>', page)
        self.assertIn(
            '<span class="pill pill-warn">EDITORIAL REVIEW: UNREVIEWED GALLEY (Ed. 1: 4.5/10 standalone)</span>',
            page,
        )


class PortalTabsAndDrawerTests(unittest.TestCase):
    def test_three_pure_css_radio_tabs(self):
        page = _committed_page()
        parsed = VERIFIER.parse_page(page)
        radios = [attrs for tag, attrs in parsed.elements if tag == "input" and attrs.get("type") == "radio"]
        self.assertEqual([attrs["id"] for attrs in radios], list(VERIFIER.TAB_IDS))
        self.assertEqual({attrs["name"] for attrs in radios}, {"portal-tab"})
        self.assertEqual([attrs["id"] for attrs in radios if "checked" in attrs], ["tab-editions"])
        labels = {
            target: html.unescape(text)
            for target, text in re.findall(r'<label for="(tab-[a-z]+)">([^<]*)</label>', page)
        }
        self.assertEqual(
            labels,
            {
                "tab-editions": "Editions & Retraction Pairs",
                "tab-proofs": "Operational Proofs",
                "tab-keenable": "Keenable Field Report",
            },
        )
        ids = {attrs["id"] for _tag, attrs in parsed.elements if "id" in attrs}
        for tab in VERIFIER.TAB_IDS:
            panel = tab.replace("tab-", "panel-")
            self.assertIn(panel, ids)
            self.assertIn(f"#{tab}:checked ~ .tab-panels #{panel}", page)

    def test_details_drawers_each_have_a_summary(self):
        page = _committed_page()
        drawers = page.count("<details")
        self.assertGreaterEqual(drawers, 5)
        self.assertEqual(len(re.findall(r"<details(?: open)?><summary>[^<]+</summary>", page)), drawers)
        self.assertEqual(page.count("</details>"), drawers)


class PortalAutoDiscoveryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="eb-m16-siblings-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        VERIFIER.stage_sibling_tree(self.root)
        self.showcase = self.root / "examples" / "showcase"

    def test_sibling_editions_are_discovered_and_linked(self):
        page, summary = BUILDER.build_portal_html(self.root)
        self.assertEqual(summary["auto_discovered"], SIBLINGS)
        self.assertEqual(summary["missing_sibling_slots"], [])
        self.assertEqual(summary["edition_status"], {SIBLINGS[0]: "verified", SIBLINGS[1]: "verified"})
        self.assertEqual(summary["required_failures"], [])
        for text in (
            "Fixture Docket Reversal",
            "Fixture Pre-Registered Bet",
            "5/5 SHA-256 VERIFIED",
            "3/3 SHA-256 VERIFIED",
        ):
            self.assertIn(text, page)
        self.assertNotIn("Pending sibling exhibits", page)
        cards = VERIFIER.edition_cards(page)
        for edition, names in SIBLING_ARTIFACTS.items():
            status, hrefs = cards[edition]
            self.assertEqual(status, "verified", edition)
            for name in names:
                with self.subTest(edition=edition, name=name):
                    self.assertTrue((self.showcase / edition / name).is_file(), "fixture file missing")
                    self.assertIn(f"{edition}/{name}", hrefs)
        VERIFIER.assert_sibling_cards(page, self.root)
        VERIFIER.assert_zero_js(page)
        VERIFIER.assert_local_links(page, self.root)

    def test_tampered_sibling_artifact_flips_only_its_own_card(self):
        cases = (
            (0, "draft.md"),
            (0, "article.html"),
            (0, "site/index.html"),
        )
        for index, name in cases:
            with self.subTest(edition=SIBLINGS[index], name=name):
                path = self.showcase / SIBLINGS[index] / name
                original = path.read_bytes()
                path.write_bytes(original + b"tampered\n")
                _page, summary = BUILDER.build_portal_html(self.root)
                path.write_bytes(original)
                self.assertEqual(summary["edition_status"][SIBLINGS[index]], "mismatch")
                self.assertEqual(summary["edition_status"][SIBLINGS[1 - index]], "verified")

    def _bet_receipt(self) -> dict:
        return json.loads((self.showcase / SIBLINGS[1] / "bet_falsifier.json").read_text(encoding="utf-8"))

    def _build_with_bet_receipt(self, receipt: dict) -> dict:
        (self.showcase / SIBLINGS[1] / "bet_falsifier.json").write_text(json.dumps(receipt), encoding="utf-8")
        _page, summary = BUILDER.build_portal_html(self.root)
        return summary

    def test_real_bet_schema_is_verified_through_its_schedule_citation(self):
        receipt = self._bet_receipt()
        self.assertNotIn("artifacts", receipt)
        cited = self.root / receipt["schedule_citation"]["source_path"]
        digest = hashlib.sha256(cited.read_bytes()).hexdigest()
        self.assertEqual(receipt["schedule_citation"]["sha256"], digest)
        self.assertEqual(receipt["prior_baseline_evidence_sha256"], digest)

        _page, summary = BUILDER.build_portal_html(self.root)
        self.assertEqual(summary["edition_status"][SIBLINGS[1]], "verified")
        self.assertEqual(summary["edition_pins"][SIBLINGS[1]], {"total": 3, "verified": 3})

    def test_tampered_citation_or_baseline_digest_flips_only_the_bet_card(self):
        VERIFIER.assert_bet_tamper_fails_closed(self.root)
        cited = self.root / VERIFIER.BET_SOURCE_REL
        original = cited.read_bytes()
        cited.write_bytes(original + b"tampered\n")
        _page, summary = BUILDER.build_portal_html(self.root)
        self.assertEqual(summary["edition_status"], {SIBLINGS[0]: "verified", SIBLINGS[1]: "mismatch"})

        cited.write_bytes(original)
        summary = self._build_with_bet_receipt({**self._bet_receipt(), "prior_baseline_evidence_sha256": "0" * 64})
        self.assertEqual(summary["edition_status"], {SIBLINGS[0]: "verified", SIBLINGS[1]: "mismatch"})
        # The stale predicate digest no longer matches either, because the predicate covers the baseline.
        self.assertEqual(summary["edition_pins"][SIBLINGS[1]], {"total": 3, "verified": 1})

    def test_unsafe_or_malformed_schedule_citation_fails_closed(self):
        receipt = self._bet_receipt()
        citation = receipt["schedule_citation"]
        cited = self.root / citation["source_path"]
        cases = {
            "absolute path": {**citation, "source_path": str(cited)},
            "parent traversal": {**citation, "source_path": f"examples/../{citation['source_path']}"},
            "missing digest": {"source_path": citation["source_path"]},
            "not an object": citation["source_path"],
        }
        for label, value in cases.items():
            with self.subTest(label=label):
                summary = self._build_with_bet_receipt({**receipt, "schedule_citation": value})
                self.assertEqual(summary["edition_status"][SIBLINGS[1]], "mismatch")

        twin = cited.with_name("identical-bytes.txt")
        twin.write_bytes(cited.read_bytes())
        cited.unlink()
        cited.symlink_to(twin)
        summary = self._build_with_bet_receipt(receipt)
        self.assertEqual(summary["edition_status"][SIBLINGS[1]], "mismatch")

    def _assert_bet_fails_closed(self, summary: dict, verified: int) -> None:
        self.assertEqual(summary["edition_status"], {SIBLINGS[0]: "verified", SIBLINGS[1]: "mismatch"})
        self.assertEqual(summary["edition_pins"][SIBLINGS[1]], {"total": 3, "verified": verified})

    def test_predicate_canonicalization_matches_golden_bytes(self):
        expected = hashlib.sha256(_CANONICAL_PREDICATE.encode("utf-8")).hexdigest()
        self.assertEqual(BUILDER._compute_bet_predicate_sha256(_RAW_PREDICATE), expected)

    def test_malformed_predicate_digest_fails_closed(self):
        receipt = self._bet_receipt()
        for value in ("A" * 64, "0" * 63, "not-hex", 5, None):
            with self.subTest(value=value):
                summary = self._build_with_bet_receipt({**receipt, "predicate_sha256": value})
                self._assert_bet_fails_closed(summary, 2)
                self.assertTrue(
                    any(item.startswith("malformed_predicate_sha256: ") for item in summary["required_failures"])
                )

    def test_predicate_digest_is_recomputed_from_receipt_data_alone(self):
        self.assertFalse((self.root / "frontier").exists())
        receipt = self._bet_receipt()
        clause = receipt["clauses"][0]
        self._assert_bet_fails_closed(
            self._build_with_bet_receipt({**receipt, "clauses": [{**clause, "threshold": "1"}]}), 2
        )

        failure = f"predicate_unverifiable: examples/showcase/{SIBLINGS[1]}/bet_falsifier.json#predicate_sha256"
        window = {"start": "2026-12-04T13:30:00"}
        cases = {
            "no clauses": {"clauses": []},
            "clause not an object": {"clauses": ["x"]},
            "duplicate metric_id": {"clauses": [clause, clause]},
            "float threshold": {"clauses": [{**clause, "threshold": 0.5}]},
            "bool threshold": {"clauses": [{**clause, "threshold": True}]},
            "unparseable threshold": {"clauses": [{**clause, "threshold": "many"}]},
            "non-finite threshold": {"clauses": [{**clause, "threshold": "Infinity"}]},
            "naive timestamp": {"clauses": [{**clause, "window_utc": window}]},
            "bad logic": {"logic": "XOR"},
            "empty falsifier_id": {"falsifier_id": ""},
        }
        for label, change in cases.items():
            with self.subTest(label=label):
                summary = self._build_with_bet_receipt({**receipt, **change})
                self._assert_bet_fails_closed(summary, 2)
                self.assertIn(failure, summary["required_failures"])

    def test_omitting_any_required_bet_pin_fails_closed(self):
        receipt = self._bet_receipt()
        cases = (("schedule_citation", 1), ("prior_baseline_evidence_sha256", 2), ("predicate_sha256", 2))
        for key, verified in cases:
            with self.subTest(omitted=key):
                stripped = {name: value for name, value in receipt.items() if name != key}
                if key != "predicate_sha256":
                    # Re-seal the predicate, so the omission cannot be caught by a stale digest alone.
                    stripped["predicate_sha256"] = BUILDER._compute_bet_predicate_sha256(stripped)
                summary = self._build_with_bet_receipt(stripped)
                self._assert_bet_fails_closed(summary, verified)
                self.assertTrue(
                    any(item.startswith(f"missing_{key}: ") for item in summary["required_failures"]),
                    summary["required_failures"],
                )

    def test_bet_schema_version_requires_all_pins_under_any_receipt_name(self):
        bet = self.showcase / SIBLINGS[1]
        (bet / "bet_falsifier.json").unlink()
        (bet / "manifest.json").write_text(
            json.dumps({"schema_version": "m16s1.pre_registered_bet.v1"}), encoding="utf-8"
        )
        _page, summary = BUILDER.build_portal_html(self.root)
        self._assert_bet_fails_closed(summary, 0)

    def test_repo_root_python_is_never_executed(self):
        marker = self.root / "EXECUTED"
        sentinel = (
            "from pathlib import Path\n"
            f"Path({str(marker)!r}).write_text('executed')\n"
            "raise RuntimeError('repo-root code executed')\n"
        )
        package = self.root / "frontier"
        package.mkdir()
        for name in ("__init__.py", "falsifier.py"):
            (package / name).write_text(sentinel, encoding="utf-8")

        page, summary = BUILDER.build_portal_html(self.root)
        self.assertFalse(marker.exists(), "build_portal_html executed code from the repository root")
        self.assertEqual(summary["edition_status"][SIBLINGS[1]], "verified")
        self.assertEqual(summary["edition_pins"][SIBLINGS[1]], {"total": 3, "verified": 3})

        (self.showcase / "index.html").write_bytes(page.encode("utf-8"))
        proc = _run_script(BUILDER_PATH, "--check", "--json", "--repo-root", str(self.root), cwd=self.root)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertFalse(marker.exists(), "--check executed code from the repository root")
        self.assertEqual(sorted(path.name for path in package.iterdir()), ["__init__.py", "falsifier.py"])

    def test_high_precision_threshold_change_is_not_rounded_away(self):
        bet = self.showcase / SIBLINGS[1]
        receipt = json.loads((bet / "bet_falsifier.json").read_text(encoding="utf-8"))
        receipt["clauses"][0]["threshold"] = "-31000.000000000000000000000001"
        (bet / "bet_falsifier.json").write_text(json.dumps(receipt), encoding="utf-8")
        _page, summary = BUILDER.build_portal_html(self.root)
        self._assert_bet_fails_closed(summary, 2)

    def test_extra_timestamp_precision_and_huge_decimals_fail_closed(self):
        bet = self.showcase / SIBLINGS[1]
        for label, mutator in (
            ("sub-microsecond timestamp", lambda r: r["clauses"][0]["window_utc"].__setitem__("end_utc", "2026-12-04T23:59:59.0000001Z")),
            ("non-utc offset", lambda r: r["clauses"][0]["window_utc"].__setitem__("start_utc", "2026-12-04T08:30:00-05:00")),
            ("inverted window", lambda r: r["clauses"][0]["window_utc"].__setitem__("start_utc", "2026-12-05T00:00:00Z")),
            ("huge scientific decimal", lambda r: r["clauses"][0].__setitem__("threshold", "1e99999999")),
        ):
            with self.subTest(case=label):
                VERIFIER.pin_bet_fixture(bet)
                receipt = json.loads((bet / "bet_falsifier.json").read_text(encoding="utf-8"))
                mutator(receipt)
                (bet / "bet_falsifier.json").write_text(json.dumps(receipt), encoding="utf-8")
                _page, summary = BUILDER.build_portal_html(self.root)
                self._assert_bet_fails_closed(summary, 2)

    def test_non_canonical_authority_domain_fails_closed(self):
        bet = self.showcase / SIBLINGS[1]
        for bad_domain in ("BLS.GOV", "bls.gov.", "BLS.GOV.", "127.0.0.1", "localhost"):
            with self.subTest(domain=bad_domain):
                VERIFIER.pin_bet_fixture(bet)
                receipt = json.loads((bet / "bet_falsifier.json").read_text(encoding="utf-8"))
                receipt["clauses"][0]["source_authority_domain"] = bad_domain
                (bet / "bet_falsifier.json").write_text(json.dumps(receipt), encoding="utf-8")
                _page, summary = BUILDER.build_portal_html(self.root)
                self._assert_bet_fails_closed(summary, 2)

    def test_sibling_without_declared_pins_is_never_labeled_verified(self):
        bet = self.showcase / SIBLINGS[1]
        (bet / "bet_falsifier.json").write_text(json.dumps({"beat": "markets"}), encoding="utf-8")
        _page, summary = BUILDER.build_portal_html(self.root)
        self._assert_bet_fails_closed(summary, 0)
        (bet / "bet_falsifier.json").unlink()
        page, summary = BUILDER.build_portal_html(self.root)
        self.assertEqual(summary["edition_status"][SIBLINGS[1]], "unpinned")
        self.assertIn("SHA-256 COMPUTED · NO DECLARED PIN", page)
        with self.assertRaisesRegex(AssertionError, "card status is unpinned"):
            VERIFIER.assert_sibling_cards(page, self.root)

    def test_hostile_titles_are_rendered_as_inert_text(self):
        script_title = "<script>alert(1)</script>"
        attribute_title = '" onmouseover="x"'
        draft = f"# {script_title}\n\nSynthetic hostile fixture.\n".encode()
        usda = self.showcase / SIBLINGS[0]
        (usda / "draft.md").write_bytes(draft)
        VERIFIER.pin_usda_fixture(usda)
        bet = self.showcase / SIBLINGS[1]
        (bet / "PRE_REGISTERED_BET.md").write_text(f"# {attribute_title}\n", encoding="utf-8")
        VERIFIER.pin_bet_fixture(bet, beat=attribute_title)

        page, summary = BUILDER.build_portal_html(self.root)
        self.assertEqual(summary["auto_discovered"], SIBLINGS)
        self.assertNotIn("<script", page.lower())
        self.assertNotIn(attribute_title, page)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", page)
        self.assertIn("&quot; onmouseover=&quot;x&quot;", page)
        for tag, attrs in VERIFIER.parse_page(page).elements:
            self.assertNotEqual(tag, "script")
            self.assertFalse([name for name in attrs if name.startswith("on")], f"injected handler on <{tag}>")
        headings = _HeadingParser()
        headings.feed(page)
        headings.close()
        self.assertIn(script_title, headings.headings)
        self.assertIn(attribute_title, headings.headings)
        VERIFIER.assert_zero_js(page)


class ReadmeAndVerifierTests(unittest.TestCase):
    def setUp(self):
        self.readme = README_PATH.read_text(encoding="utf-8")

    def test_readme_relative_links_resolve(self):
        targets = VERIFIER.readme_local_targets(self.readme)
        self.assertIn("examples/showcase/index.html", targets)
        root = REPO_ROOT.resolve()
        for target in targets:
            with self.subTest(target=target):
                self.assertNotIn("tmp", Path(target).parts)
                resolved = (root / target).resolve()
                self.assertTrue(resolved.is_relative_to(root) and resolved.exists(), "broken README link")
        self.assertFalse(has_secret_text(self.readme))

    def test_markdown_link_scanner_is_linear_and_catches_links_after_inline_code(self):
        # Inline code with link-like text must never mask a subsequent real link.
        sample = "Use `[not](a_real_link` then see [broken](missing_target.md) and `[x](y)` [ok](LICENSE).\n"
        self.assertEqual(VERIFIER.readme_local_targets(sample), ["missing_target.md", "LICENSE"])
        # Unclosed outer angle-bracket link (with or without quoted titles) must never skip an inner real link.
        nested = "Use `[not](a_real_link` then [outer](< [broken](missing.md)>\n"
        self.assertEqual(VERIFIER.readme_local_targets(nested), ["missing.md"])
        nested_titled = '[outer](< [broken](missing.md "inner") > "outer" x\n'
        self.assertEqual(VERIFIER.readme_local_targets(nested_titled), ["missing.md"])
        # Unclosed `<` or `"` tokens (with or without a trailing closer) must stay linear and catch trailing links.
        adversarial = "](<" * 15000 + " " + '](a "' * 15000 + " [real](missing_after_noise.md)>\n"
        self.assertEqual(VERIFIER.readme_local_targets(adversarial), ["missing_after_noise.md"])

    def test_readme_top_fold_leads_with_the_retraction_and_portal(self):
        top_fold = self.readme.split("## 30-Second", 1)[0]
        quote = (
            "The October 2026 Employment Situation release, published November 6, broke my test on both counts, "
            "and I retract that thesis without qualification"
        )
        self.assertIn(f"{quote}.", top_fold)
        sealed = (REPO_ROOT / "examples" / "showcase" / ED2_KEY / "draft.md").read_text(encoding="utf-8")
        self.assertIn(quote, sealed)
        self.assertIn("](examples/showcase/index.html)", top_fold)
        self.assertIn("**`+1,000` jobs**", top_fold)
        self.assertIn("not a forward pre-registration", top_fold)
        top_twenty = "\n".join(self.readme.splitlines()[:20])
        for needle in ("](examples/showcase/index.html)", "1,000-job retraction", "`+1,000` jobs"):
            self.assertIn(needle, top_twenty)
        # The top fold states the product's role directly and makes no award-name claim at all.
        self.assertEqual(self.readme.count("telling you when they expired"), 1)
        self.assertIn("telling you when they expired", top_twenty)
        self.assertNotIn("pulitzer", self.readme.casefold())
        label_at = top_twenty.index("**Early synthetic prose sample**")
        self.assertLess(label_at, top_twenty.index("\n> "))
        label = top_twenty[label_at:].split("\n", 1)[0]
        for needle in ("Flagship #4", "`critic`", "`50/50` self-scored", "04_library_fine_amnesty_critic.md"):
            self.assertIn(needle, label)

    def test_every_fenced_bash_block_in_the_readme_passes_bash_n(self):
        bash = shutil.which("bash")
        self.assertIsNotNone(bash, "bash is required")
        blocks = re.findall(r"^```bash\n(.*?)^```$", self.readme, re.M | re.S)
        self.assertTrue(blocks)
        self.assertEqual(len(blocks), self.readme.count("```bash"))
        for number, body in enumerate(blocks, 1):
            with self.subTest(block=number):
                proc = subprocess.run(
                    [bash, "-n"], input=body, capture_output=True, text=True, encoding="utf-8", timeout=30, check=False
                )
                self.assertEqual((proc.returncode, proc.stderr), (0, ""))
                self.assertNotRegex(body, r"<[A-Za-z][A-Za-z0-9_-]*>")

    def test_verifier_rejects_broken_bash_blocks(self):
        cases = (
            ("```bash\npython3 -m frontier socratic --packet output/<run_id>\n```\n", "placeholder"),
            ("```bash\ntool --env-file <your_env_file> --json\n```\n", "placeholder"),
            ("```bash\nif true; then\n```\n", "bash -n rejected"),
            ("```bash\ncat <<EOF\n```\n", "bash -n rejected"),
            ("```bash\necho unterminated\n", "unterminated fenced code block"),
        )
        for text, message in cases:
            with self.subTest(text=text), self.assertRaisesRegex(AssertionError, message):
                VERIFIER.assert_bash_blocks(text)
        self.assertEqual(VERIFIER.assert_bash_blocks("```text\n<run_id>\n```\n```bash\necho ok\n```\n"), 1)

    def test_readme_check_fails_when_one_bash_block_is_broken(self):
        with tempfile.TemporaryDirectory(prefix="eb-m16-readme-") as tmp:
            broken = Path(tmp) / "README.md"
            broken.write_text(f"{self.readme}\n```bash\nif true; then\n```\n", encoding="utf-8")
            with mock.patch.object(VERIFIER, "README_PATH", broken):
                with self.assertRaisesRegex(AssertionError, "bash -n rejected"):
                    VERIFIER.check_readme_judge_polish_and_links()

    def test_readme_kill_switch_wording_claims_only_what_is_backed(self):
        row = next(line for line in self.readme.splitlines() if line.startswith("| Mid-flight socket"))
        for needle in (
            "`3.84ms` is the M14-D operator-reported reference trip-to-disconnect",
            "no committed receipt stores that figure",
            "`trip_to_disconnect_ms < 500`",
            "`exit 130`",
            "`0` published drafts",
            "`0` server bytes sent",
            "SHA-256 sealed `KILLED_RECEIPT.json`",
        ):
            self.assertIn(needle, row)
        self.assertNotIn("Expect about", self.readme)
        self.assertNotRegex(self.readme, r"3\s*[–-]\s*4\s*ms")

    def test_readme_quickstart_commands_and_no_hardcoded_test_count(self):
        quickstart = self.readme.split("## 30-Second", 1)[1].split("\n## ", 1)[0]
        for command in (
            "python3 -m unittest discover -s tests",
            "python3 -I scripts/verify_m14.py --offline --json",
            "python3 -I scripts/verify_m15a.py --offline --json",
            "python3 -I scripts/verify_m16_s3.py --offline --json",
            "python3 -I scripts/keenable_field_audit.py --verify-offline --json",
            "python3 -I scripts/run_m14_demo.py --prove-inflight-kill --json",
            "examples/showcase/index.html",
        ):
            self.assertIn(command, quickstart)
        self.assertNotRegex(self.readme, r"\b\d{2,}\+?`?\s+(?:[\w-]+\s+){0,2}tests\b")

    def test_offline_verifier_passes_end_to_end_from_another_directory(self):
        with tempfile.TemporaryDirectory(prefix="eb-m16-verify-cwd-") as tmp:
            proc = _run_script(VERIFIER_PATH, "--offline", "--json", cwd=Path(tmp))
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertIs(payload["ok"], True)
        self.assertEqual(payload["cost_usd"], 0.0)
        self.assertEqual(set(payload["checks"]), {name for name, _check in VERIFIER.CHECKS})
        for name, result in payload["checks"].items():
            self.assertTrue(result["ok"], f"{name}: {result.get('error')}")

    def test_offline_verifier_with_tmpdir_inside_the_repository_writes_nothing_there(self):
        with tempfile.TemporaryDirectory(prefix="eb-m16-tmpdir-") as tmp:
            base = Path(tmp).resolve()
            root, report = base / "repo", base / "writes.json"
            root.mkdir()
            _copy_repo(root)
            for target in VERIFIER.readme_local_targets(self.readme):
                if not (root / target).exists():  # _copy_repo skips linked dotfiles such as .env.example.
                    shutil.copy2(REPO_ROOT / target, root / target)
            before = _tree_snapshot(root)
            proc = subprocess.run(
                [sys.executable, "-I", "-c", _WRITE_AUDIT, str(root / "scripts" / VERIFIER_PATH.name), str(report)],
                cwd=str(base),
                env={**os.environ, "TMPDIR": str(root), "TEMP": str(root), "TMP": str(root)},
                check=False,
                capture_output=True,
                text=True,
                timeout=180,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIs(json.loads(proc.stdout)["ok"], True)
            writes = json.loads(report.read_text(encoding="utf-8"))
            self.assertEqual(writes["inside"], [])
            self.assertGreater(writes["outside"], 0, "the audit hook observed no temporary writes at all")
            self.assertEqual(_tree_snapshot(root), before)


class VerifierStrictnessTests(unittest.TestCase):
    def setUp(self):
        self.page = _committed_page()

    def _assert_check_rejects(self, check, page: str, message: str) -> None:
        with mock.patch.object(VERIFIER, "_portal_text", return_value=page):
            with self.assertRaisesRegex(AssertionError, message):
                check()

    def test_wrapped_tab_elements_fail_the_sibling_check(self):
        patterns = {
            "one radio": r'(<input type="radio"[^>]*id="tab-proofs">)',
            "all radios": r'((?:<input type="radio"[^>]*>\n){3})',
            "nav": r'(<nav class="tab-nav".*?</nav>)',
        }
        for label, pattern in patterns.items():
            with self.subTest(wrapped=label):
                page, count = re.subn(pattern, r"<div>\1</div>", self.page)
                self.assertEqual(count, 1)
                self._assert_check_rejects(VERIFIER.check_pure_css_tabs_and_drawers, page, "must be siblings")

    def test_duplicate_csp_meta_attributes_fail_the_csp_check(self):
        cases = {
            "content": ('content="default-src', 'content="script-src \'self\'" content="default-src'),
            "http-equiv": ('<meta http-equiv="Content-Security-Policy"',
                           '<meta http-equiv="refresh" http-equiv="Content-Security-Policy"'),
        }
        for name, (needle, replacement) in cases.items():
            with self.subTest(attribute=name):
                self.assertEqual(self.page.count(needle), 1)
                self._assert_check_rejects(
                    VERIFIER.check_zero_js_and_csp_strict,
                    self.page.replace(needle, replacement),
                    f"duplicate meta attribute {name}",
                )

    def test_phrasing_parent_of_the_tab_controls_fails_the_sibling_check(self):
        radios = '<input type="radio" name="portal-tab">' * 3
        controls = f'{radios}<nav class="tab-nav"></nav><div class="tab-panels"></div>'
        for tag in ("div", "section", "main", "article"):
            with self.subTest(allowed=tag):
                VERIFIER.assert_tab_siblings(f"<{tag}>{controls}</{tag}>")
        for tag in ("p", "span"):
            with self.subTest(rejected=tag):
                with self.assertRaisesRegex(AssertionError, f"flow container.*got <{tag}>"):
                    VERIFIER.assert_tab_siblings(f"<{tag}>{controls}</{tag}>")

    def test_external_tempdir_never_probes_the_checkout_when_no_candidate_is_usable(self):
        with tempfile.TemporaryDirectory(prefix="eb-m16-no-temp-") as tmp:
            root = Path(tmp).resolve()
            forbidden = AssertionError("attempted a temp probe or write")
            environment = {"TMPDIR": str(root), "TEMP": ".", "TMP": ""}
            with (
                contextlib.chdir(root),
                mock.patch.dict(os.environ, environment),
                mock.patch.object(VERIFIER.os, "access", return_value=False),
                mock.patch.object(VERIFIER.os, "open", side_effect=forbidden) as opened,
                mock.patch.object(VERIFIER.os, "mkdir", side_effect=forbidden) as made,
                mock.patch.object(VERIFIER.tempfile, "gettempdir", side_effect=forbidden) as probed,
            ):
                with self.assertRaisesRegex(RuntimeError, "No writable temp directory outside repository checkout"):
                    VERIFIER._external_tempdir(root)
            for spy in (opened, made, probed):
                spy.assert_not_called()
            self.assertEqual(list(root.iterdir()), [])

    def test_pin_temp_outside_never_falls_through_to_gettempdir(self):
        with tempfile.TemporaryDirectory(prefix="eb-m16-no-pin-") as tmp:
            root = Path(tmp).resolve()
            forbidden = AssertionError("attempted a temp probe or write")
            environment = {"TMPDIR": str(root), "TEMP": ".", "TMP": ""}
            for preset in (None, str(root)):
                with (
                    self.subTest(preset=preset),
                    contextlib.chdir(root),
                    mock.patch.dict(os.environ, environment),
                    mock.patch.object(VERIFIER.tempfile, "tempdir", preset),
                    mock.patch.object(VERIFIER.os, "access", return_value=False),
                    mock.patch.object(VERIFIER.os, "open", side_effect=forbidden) as opened,
                    mock.patch.object(VERIFIER.os, "mkdir", side_effect=forbidden) as made,
                    mock.patch.object(VERIFIER.tempfile, "gettempdir", side_effect=forbidden) as probed,
                ):
                    with self.assertRaisesRegex(RuntimeError, "No writable temp directory outside"):
                        VERIFIER._pin_temp_outside(root)
                    self.assertEqual(VERIFIER.tempfile.tempdir, preset)
                    for spy in (opened, made, probed):
                        spy.assert_not_called()
            self.assertEqual(list(root.iterdir()), [])

    def test_verifier_import_raises_before_any_check_without_an_external_temp_dir(self):
        spec = importlib.util.spec_from_file_location("verify_m16_s3_no_temp", VERIFIER_PATH)
        module = importlib.util.module_from_spec(spec)
        forbidden = AssertionError("fell through to gettempdir()")
        with (
            mock.patch.object(tempfile, "tempdir", None),
            mock.patch.object(os, "access", return_value=False),
            mock.patch.object(tempfile, "gettempdir", side_effect=forbidden) as probed,
        ):
            with self.assertRaisesRegex(RuntimeError, "No writable temp directory outside"):
                spec.loader.exec_module(module)
            probed.assert_not_called()
        self.assertFalse(hasattr(module, "CHECKS"))

    def test_pin_temp_outside_always_pins_an_external_directory(self):
        with tempfile.TemporaryDirectory(prefix="eb-m16-pin-") as tmp:
            base = Path(tmp).resolve()
            root, external = base / "repo", base / "external"
            root.mkdir()
            external.mkdir()
            environment = {"TMPDIR": str(root), "TEMP": str(external), "TMP": ""}
            for preset in (None, str(root)):
                with (
                    self.subTest(preset=preset),
                    mock.patch.dict(os.environ, environment),
                    mock.patch.object(VERIFIER.tempfile, "tempdir", preset),
                    mock.patch.object(VERIFIER.tempfile, "gettempdir", side_effect=AssertionError) as probed,
                ):
                    VERIFIER._pin_temp_outside(root)
                    self.assertEqual(VERIFIER.tempfile.tempdir, str(external))
                    probed.assert_not_called()
            self.assertEqual(list(root.iterdir()), [])

    def test_conflicting_script_src_directives_fail_the_csp_check(self):
        strict = "script-src 'none';"
        self.assertEqual(self.page.count(strict), 1)
        for policy in ("script-src 'self'; script-src 'none';", "script-src 'none'; script-src 'self';"):
            with self.subTest(policy=policy):
                self._assert_check_rejects(
                    VERIFIER.check_zero_js_and_csp_strict,
                    self.page.replace(strict, policy),
                    "duplicate CSP directive: script-src",
                )


if __name__ == "__main__":
    unittest.main()
