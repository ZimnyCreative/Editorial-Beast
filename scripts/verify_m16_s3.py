#!/usr/bin/env python3
"""Offline $0.00 verifier for Milestone 16 Slice 3 (Newsroom Portal and judge-first README).

Runs under `python3 -I scripts/verify_m16_s3.py --offline --json` from ANY working
directory with zero API keys, zero network calls, and zero writes into the repository checkout.
README shell blocks are only syntax-checked with `bash -n`; they are never executed.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urlsplit

sys.dont_write_bytecode = True

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def _find_external_temp_base(repo_root: Path) -> str:
    """Return the first explicit temp candidate that is writable and sits outside the repository.

    tempfile.gettempdir() is never called here. Its fallbacks include the working directory, and it
    tests each candidate by writing into it. This check only reads metadata.
    """
    root = repo_root.resolve()
    configured = (os.environ.get("TMPDIR"), os.environ.get("TEMP"), os.environ.get("TMP"))
    for value in (*configured, "/tmp", "/var/tmp", "/dev/shm"):
        if not value:
            continue
        candidate = Path(value)
        if candidate.is_symlink() or not candidate.is_dir():
            continue
        resolved = candidate.resolve()
        if resolved.is_relative_to(root) or not os.access(resolved, os.W_OK | os.X_OK):
            continue
        return str(resolved)
    raise RuntimeError("No writable temp directory outside repository checkout")


def _pin_temp_outside(repo_root: Path) -> None:
    """Always pin tempfile.tempdir outside the checkout, or raise.

    Frontier file helpers call tempfile.gettempdir(). A pinned value stops it from probing, by writing,
    directories that may sit inside the checkout.
    """
    tempfile.tempdir = _find_external_temp_base(repo_root)


def _external_tempdir(repo_root: Path) -> tempfile.TemporaryDirectory:
    """Create a temporary directory that is guaranteed to sit outside the repository."""
    return tempfile.TemporaryDirectory(prefix="verify-m16-s3-", dir=_find_external_temp_base(repo_root))


_pin_temp_outside(REPO_ROOT)

from frontier._brand_assets import ZC_SEAL_DATA_URI, ZC_SEAL_SHA256, zc_seal_png_bytes  # noqa: E402
from frontier.gauntlet import compute_trap_scorecard  # noqa: E402
from frontier.learning import verify_lessons_chain  # noqa: E402
from frontier.safety.audit import has_secret_text  # noqa: E402

SHOWCASE_DIR = REPO_ROOT / "examples" / "showcase"
PORTAL_PATH = SHOWCASE_DIR / "index.html"
README_PATH = REPO_ROOT / "README.md"
AUDIT_DIR = REPO_ROOT / "examples" / "keenable_field_audit"
ED1_DIR = SHOWCASE_DIR / "06-bls-dissent-correction"
ED2_DIR = SHOWCASE_DIR / "06b-bls-dissent-self-learned"
REQUIRED_EDITIONS = ("01", "02", "03", "04", "05", "06", "06b-bls-dissent-self-learned")
MIN_PINS = 42
REQUIRED_INTEGRITY_FILES = tuple(
    f"examples/showcase/{edition}/{name}"
    for edition, slug in (
        ("06-bls-dissent-correction", "flagship-06-bls-dissent-correction"),
        ("06b-bls-dissent-self-learned", "flagship-06b-bls-dissent-self-learned"),
    )
    for name in (
        f"packet/{slug}/receipt.json",
        f"packet/{slug}/draft.md",
        f"packet/{slug}/evidence_packet.json",
        "draft.claims.lock",
        "editorial_lessons.jsonl",
        "editorial_lessons.jsonl.head",
    )
)
EXPECTED_CSP = {
    "default-src": ["'none'"],
    "script-src": ["'none'"],
    "img-src": ["data:"],
    "base-uri": ["'none'"],
    "form-action": ["'none'"],
}
_VOID_ELEMENTS = frozenset(
    ("area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr")
)
# Browsers implicitly close <p> before <nav>, so only these may wrap the tab controls.
_TAB_CONTAINERS = ("div", "section", "main", "article")
EXPECTED_MONITOR_IDS = ("mon_0cca28729d644c19b1980178", "mon_671796f58a9c4a17a4d5d713")
TAB_IDS = ("tab-editions", "tab-proofs", "tab-keenable")
def _strip_inline_code(line: str) -> str:
    """Replace inline Markdown backtick code spans with spaces in strict O(n) time."""
    if "`" not in line:
        return line
    runs: list[tuple[int, int]] = []
    by_len: dict[int, list[int]] = {}
    i = 0
    n = len(line)
    while i < n:
        if line[i] == "`":
            start = i
            while i < n and line[i] == "`":
                i += 1
            length = i - start
            idx = len(runs)
            runs.append((start, length))
            by_len.setdefault(length, []).append(idx)
        else:
            i += 1
    out = list(line)
    ptr: dict[int, int] = {k: 0 for k in by_len}
    r_idx = 0
    while r_idx < len(runs):
        start, length = runs[r_idx]
        bucket = by_len[length]
        p = ptr[length]
        while p < len(bucket) and bucket[p] <= r_idx:
            p += 1
        ptr[length] = p
        if p < len(bucket):
            close_idx = bucket[p]
            close_start, close_len = runs[close_idx]
            for j in range(start, close_start + close_len):
                out[j] = " "
            r_idx = close_idx + 1
        else:
            r_idx += 1
    return "".join(out)


def _iter_markdown_links(text: str) -> list[str]:
    """Extract inline Markdown link/image targets in strict O(n) worst-case time without nested regexes."""
    targets: list[str] = []
    for raw_line in text.splitlines():
        line = _strip_inline_code(raw_line)
        if "](" not in line:
            continue
        n = len(line)
        # Single O(n) right-to-left precomputation makes every delimiter/whitespace skip strict O(1)
        # with zero mutable cache state across rollbacks.
        next_non_ws = [n] * (n + 1)
        next_lt = [n] * (n + 1)
        next_gt = [n] * (n + 1)
        next_quote = [n] * (n + 1)
        for i in range(n - 1, -1, -1):
            ch = line[i]
            next_non_ws[i] = next_non_ws[i + 1] if ch in " \t" else i
            next_lt[i] = i if ch == "<" else next_lt[i + 1]
            next_gt[i] = i if ch == ">" else next_gt[i + 1]
            next_quote[i] = i if ch == '"' else next_quote[i + 1]

        pos = 0
        while pos < n:
            marker = line.find("](", pos)
            if marker < 0:
                break
            cursor = next_non_ws[marker + 2]
            if cursor >= n:
                break
            if line[cursor] == "<":
                gt_idx = next_gt[cursor + 1]
                lt_idx = next_lt[cursor + 1]
                if gt_idx >= n or lt_idx < gt_idx:
                    pos = marker + 2
                    continue
                t_start, t_end = cursor + 1, gt_idx
                cursor = gt_idx + 1
            else:
                t_start = cursor
                while cursor < n and line[cursor] not in " \t()[]":
                    cursor += 1
                t_end = cursor
            cursor = next_non_ws[cursor]
            if cursor < n and line[cursor] == '"':
                q_end = next_quote[cursor + 1]
                if q_end >= n:
                    pos = marker + 2
                    continue
                cursor = next_non_ws[q_end + 1]
            if cursor < n and line[cursor] == ")":
                if t_end > t_start:
                    targets.append(line[t_start:t_end])
                pos = cursor + 1
            else:
                pos = marker + 2
    return targets
_FENCE_OPEN = re.compile(r"[ \t]*(`{3,}|~{3,})[ \t]*([^`\s]*)[^`]*")
_SHELL_LANGUAGES = ("bash", "sh", "shell")
# `bash -n` accepts `<run_id>` as a pair of redirections, so placeholders need their own check.
_ANGLE_PLACEHOLDER = re.compile(r"<[A-Za-z][A-Za-z0-9_-]*>")
# Synthetic stand-ins for the two sibling layouts, keyed by edition folder.
SIBLING_FIXTURES = {
    "07-usda-docket-reversal": (
        "site/index.html",
        "article.html",
        "draft.md",
        "MANIFEST.sha256",
        "VERIFY.json",
        "redline.html",
    ),
    "08-dec4-live-bls-bet": ("PRE_REGISTERED_BET.md", "bet_falsifier.json", "verify_bet.py"),
}
# 08 has three mandatory pins: schedule_citation.sha256 and prior_baseline_evidence_sha256 (both over the
# cited file) plus predicate_sha256 (over the canonical predicate data).
SIBLING_PIN_COUNTS = {"07-usda-docket-reversal": 5, "08-dec4-live-bls-bet": 3}
USDA_EDITION, BET_EDITION = SIBLING_FIXTURES
# The repository-relative file that the 08 fixture's schedule_citation points at.
BET_SOURCE_REL = "fixtures/m16_s3/employment_situation_schedule.txt"


def load_builder():
    """Import the sibling builder script by path, which also works under isolated mode."""
    name = "build_showcase_portal"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


class PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.elements: list[tuple[str, dict[str, str]]] = []
        self.parents: list[int | None] = []  # parents[i] is the element index of elements[i]'s parent.
        self.styles: list[str] = []
        self._stack: list[int] = []
        self._in_style = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "meta":
            # Check the raw list: dict() keeps the last duplicate, but browsers honor the first.
            names = [name for name, _value in attrs]
            for name in ("http-equiv", "content"):
                _require(names.count(name) <= 1, f"CSP check failed: duplicate meta attribute {name}")
        self.parents.append(self._stack[-1] if self._stack else None)
        self.elements.append((tag, {name: value or "" for name, value in attrs}))
        if tag not in _VOID_ELEMENTS:
            self._stack.append(len(self.elements) - 1)
        if tag == "style":
            self._in_style = True

    def handle_endtag(self, tag: str) -> None:
        if tag == "style":
            self._in_style = False
        if tag in _VOID_ELEMENTS:
            return
        for depth in range(len(self._stack) - 1, -1, -1):
            if self.elements[self._stack[depth]][0] == tag:
                del self._stack[depth:]
                break

    def handle_data(self, data: str) -> None:
        if self._in_style:
            self.styles.append(data)


def parse_page(page: str) -> PageParser:
    parser = PageParser()
    parser.feed(page)
    parser.close()
    return parser


def metric_values(page: str, name: str) -> set[str]:
    return set(re.findall(rf'<span data-metric="{re.escape(name)}">([^<]*)</span>', page))


def _require(condition: object, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def _read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _portal_text() -> str:
    _require(PORTAL_PATH.is_file() and not PORTAL_PATH.is_symlink(), "examples/showcase/index.html is missing")
    return PORTAL_PATH.read_bytes().decode("utf-8")


def assert_strict_csp(policy: str) -> None:
    """Parse the policy into directives. A repeated directive fails instead of being matched by substring."""
    directives: dict[str, list[str]] = {}
    for chunk in policy.split(";"):
        parts = chunk.split()
        if not parts:
            continue
        name = parts[0].lower()
        _require(name not in directives, f"duplicate CSP directive: {name}")
        directives[name] = parts[1:]
    for name, tokens in EXPECTED_CSP.items():
        _require(directives.get(name) == tokens, f"CSP {name} must be {tokens}, got {directives.get(name)}")
    for name in ("script-src-elem", "script-src-attr"):
        _require(name not in directives, f"CSP must not override script-src with {name}")


def assert_tab_siblings(page: str) -> None:
    """The CSS `~` switch only works if the radios are earlier siblings of the nav and the panels."""
    parsed = parse_page(page)

    def with_class(name: str) -> list[int]:
        return [i for i, (_tag, attrs) in enumerate(parsed.elements) if name in attrs.get("class", "").split()]

    radios = [
        i
        for i, (tag, attrs) in enumerate(parsed.elements)
        if tag == "input" and attrs.get("type") == "radio" and attrs.get("name") == "portal-tab"
    ]
    navs, panels = with_class("tab-nav"), with_class("tab-panels")
    _require((len(radios), len(navs), len(panels)) == (3, 1, 1), "expected 3 tab radios, 1 nav and 1 panel group")
    parents = {parsed.parents[i] for i in (*radios, *navs, *panels)}
    _require(len(parents) == 1 and None not in parents, "tab radios, .tab-nav and .tab-panels must be siblings")
    container = parsed.elements[parents.pop()][0]
    _require(container in _TAB_CONTAINERS, f"tab siblings need a flow container {_TAB_CONTAINERS}, got <{container}>")
    _require(max(radios) < navs[0] < panels[0], "tab radios must come before .tab-nav and .tab-panels")


def assert_zero_js(page: str) -> dict:
    parsed = parse_page(page)
    _require("<script" not in page.lower(), "found a <script tag")
    policies = [
        attrs.get("content", "")
        for tag, attrs in parsed.elements
        if tag == "meta" and attrs.get("http-equiv", "").lower() == "content-security-policy"
    ]
    _require(len(policies) == 1, "expected exactly one CSP meta element")
    assert_strict_csp(policies[0])
    for tag, attrs in parsed.elements:
        _require(tag not in ("script", "link", "iframe", "object", "embed", "base"), f"forbidden <{tag}>")
        for name, value in attrs.items():
            _require(not re.fullmatch(r"on[a-z]+", name), f"inline event handler {name} on <{tag}>")
            compact = re.sub(r"[\x00-\x20]+", "", value).lower()
            _require(not compact.startswith("javascript:"), f"javascript: URI on <{tag}>")
            if name in ("src", "srcset", "poster", "data"):
                _require(compact.startswith("data:image/png;base64,"), f"external asset on <{tag} {name}>")
            if name == "style":
                _require("url(" not in compact, f"inline style url() on <{tag}>")
    css = "".join(parsed.styles).lower()
    _require("@import" not in css and "url(" not in css, "stylesheet loads an asset")
    return {"elements": len(parsed.elements)}


def assert_local_links(page: str, repo_root: Path) -> dict:
    root = repo_root.resolve()
    base = root / "examples" / "showcase"
    parsed = parse_page(page)
    ids = {attrs["id"] for _tag, attrs in parsed.elements if "id" in attrs}
    hrefs = [attrs.get("href", "") for tag, attrs in parsed.elements if tag == "a"]
    for href in hrefs:
        _require(href, "anchor without href")
        if href.startswith("#"):
            _require(href[1:] in ids, f"missing internal anchor {href}")
            continue
        parts = urlsplit(href)
        _require(not parts.scheme and not parts.netloc and not parts.path.startswith("/"), f"non-relative: {href}")
        target = (base / unquote(parts.path)).resolve()
        _require(target.is_relative_to(root), f"link escapes the repository: {href}")
        _require(target.is_file(), f"broken link: {href}")
    _require("/tmp/" not in page, "temporary directory path leak")
    _require(not has_secret_text(page), "secret-like text in portal")
    return {"links": len(hrefs)}


def assert_pin_integrity(summary: dict) -> None:
    """Every pin must verify, and deleting evidence must never pass by shrinking the pin count."""
    total, verified = summary["pins_total"], summary["pins_verified"]
    failures = summary["required_failures"]
    _require(not failures, f"required integrity pins failed: {failures[:5]}")
    _require(total >= MIN_PINS, f"pin floor not met: {total} pins, expected at least {MIN_PINS}")
    _require(verified == total, f"only {verified}/{total} pins verified")


def assert_integrity_files(repo_root: Path) -> None:
    for rel in REQUIRED_INTEGRITY_FILES:
        path = repo_root / rel
        _require(path.is_file() and not path.is_symlink(), f"required integrity file missing: {rel}")


def check_portal_exists_and_deterministic() -> dict:
    page = _portal_text()
    fresh, summary = load_builder().build_portal_html(REPO_ROOT)
    _require(page.encode("utf-8") == fresh.encode("utf-8"), "committed portal differs from a fresh build; rebuild")
    assert_integrity_files(REPO_ROOT)
    assert_pin_integrity(summary)
    return {
        "sha256": summary["sha256"],
        "bytes": summary["bytes"],
        "pins_total": summary["pins_total"],
        "pins_verified": summary["pins_verified"],
    }


def check_zero_js_and_csp_strict() -> dict:
    return assert_zero_js(_portal_text())


def check_brand_medallion_embedded() -> dict:
    page = _portal_text()
    _require(ZC_SEAL_DATA_URI in page, "ZC seal data URI is not embedded")
    _require(hashlib.sha256(zc_seal_png_bytes()).hexdigest() == ZC_SEAL_SHA256, "ZC seal SHA-256 mismatch")
    _require(re.search(r"\.zc-seal-wrap\{[^}]*background:#000000", page), "obsidian seal styling is missing")
    for token in ("--paper-canvas:#FAF8F3", "--ink-primary:#111111", "--editorial-red:#8B1E1E"):
        _require(token in page, f"palette token missing: {token}")
    return {"seal_sha256": ZC_SEAL_SHA256}


def check_portal_links_and_hygiene() -> dict:
    return assert_local_links(_portal_text(), REPO_ROOT)


def armed_monitor_count(receipt: dict) -> int:
    """Count monitors whose status is exactly "active". Other spellings are not armed."""
    return sum(1 for item in receipt["monitors"] if item["monitor"].get("status") == "active")


def check_content_completeness_and_metrics() -> dict:
    page = _portal_text()
    parsed = parse_page(page)
    statuses = {
        attrs["data-edition"]: attrs.get("data-sha-status")
        for _tag, attrs in parsed.elements
        if "data-edition" in attrs
    }
    for edition in REQUIRED_EDITIONS:
        _require(statuses.get(edition) == "verified", f"edition {edition} not verified: {statuses.get(edition)}")
    _require("HASH MISMATCH" not in page, "portal reports a hash mismatch")

    def expect(name: str, value: str) -> None:
        found = metric_values(page, name)
        _require(found == {value}, f"metric {name}: page has {sorted(found)}, receipts give {value!r}")

    review = (ED1_DIR / "COLD_READ_REVIEW.md").read_text(encoding="utf-8")
    _require("**4.5 / 10**" in review, "Edition 1 review no longer records 4.5 / 10")
    expect("ed1-standalone", "4.5/10")

    progression = _read_json(ED2_DIR / "PROGRESSION_RECEIPT.json")
    takes = progression["disclosed_takes"]
    reads = [read for take in takes for read in take["blind_cold_reads"].values()]
    wins = sum(1 for read in reads if read["winner"].startswith("edition_2"))
    _require((wins, len(reads)) == (4, 4), f"expected 4/4 blind wins, receipt gives {wins}/{len(reads)}")
    expect("blind-wins", "4/4")
    sealed = next(take for take in takes if take["status"] == "sealed_in_06b")["blind_cold_reads"]
    opus = f"{sealed['claude_opus_5_5_high']['edition_2_overall']}/10"
    sol = f"{sealed['gpt_6_2_sol_high']['edition_2_overall']}/10"
    _require((opus, sol) == ("7.6/10", "7.2/10"), f"unexpected sealed scores {opus}, {sol}")
    expect("ed2-opus", opus)
    expect("ed2-sol", sol)
    deterministic = progression["deterministic_redline_progression"]
    expect("ed2-locked", str(deterministic["edition_2_locked_claims_count"]))
    expect("pulitzer-progression", "5/5 → 0/5")
    _require(deterministic["edition_1_pulitzer_classes_caught"] == 5, "Edition 1 class count drifted")
    _require(deterministic["edition_2_pulitzer_classes_remaining"] == 0, "Edition 2 class count drifted")
    _require("3.84" in page, "M14-D reference latency missing")
    expect("kill-ms", "3.84 ms")

    scorecard = compute_trap_scorecard(repo_root=REPO_ROOT)
    cumulative = scorecard["cumulative"]
    _require(scorecard["ok"], f"trap scorecard failed: {scorecard['errors'][:3]}")
    traces = f"{cumulative['verified_traces']}/{cumulative['total_cases']}"
    _require(traces == "120/120", f"unexpected trap trace count {traces}")
    expect("trap-traces", traces)
    expect("trap-canary", f"{cumulative['canary_leaks']}/{cumulative['total_cases']}")

    heads = {}
    for directory in (ED1_DIR, ED2_DIR):
        ledger = directory / "editorial_lessons.jsonl"
        ok, errors, entries = verify_lessons_chain(ledger)
        _require(ok and entries, f"lessons chain invalid in {directory.name}: {errors}")
        head = _read_json(directory / "editorial_lessons.jsonl.head")["head_hash"]
        _require(entries[-1]["entry_hash"] == head, f"lessons head mismatch in {directory.name}")
        _require(head in page, f"lessons head digest missing from portal: {directory.name}")
        heads[directory.name] = head

    audit = _read_json(AUDIT_DIR / "AUDIT_SUMMARY.json")
    calls = audit["call_accounting"]["total_keyed_calls"]
    leaks = audit["metric_1_temporal_airlock_hindsight_isolation"]["independent_leaks_admitted_count"]
    overall = audit["metric_2_zero_ssrf_index_only_fetch"]["overall"]
    hit_rate = f"{overall['raw_index_coverage_rate'] * 100:.2f}%"
    p50 = f"{overall['latency_all_p50_ms']:.2f}"
    _require((calls, leaks, hit_rate, p50) == (217, 13, "93.33%", "195.94"), "Keenable receipt values drifted")
    expect("keenable-calls", str(calls))
    expect("keenable-leaks", str(leaks))
    expect("keenable-hit-rate", hit_rate)
    expect("keenable-p50", p50)
    receipt = _read_json(AUDIT_DIR / "monitors_receipt.json")
    monitor_ids = tuple(sorted(item["monitor"]["id"] for item in receipt["monitors"]))
    _require(monitor_ids == EXPECTED_MONITOR_IDS, f"unexpected monitor ids {monitor_ids}")
    expect("armed-monitors", str(armed_monitor_count(receipt)))
    for monitor_id in monitor_ids:
        _require(monitor_id in page, f"monitor id missing from portal: {monitor_id}")
    return {"editions": len(REQUIRED_EDITIONS), "lesson_heads": heads, "keenable_calls": calls, "traces": traces}


def check_pure_css_tabs_and_drawers() -> dict:
    page = _portal_text()
    assert_tab_siblings(page)
    parsed = parse_page(page)
    radios = [attrs for tag, attrs in parsed.elements if tag == "input" and attrs.get("type") == "radio"]
    _require(tuple(attrs.get("id") for attrs in radios) == TAB_IDS, "expected the three tab radios in order")
    _require(all(attrs.get("name") == "portal-tab" for attrs in radios), "tab radios must share a name")
    _require([attrs["id"] for attrs in radios if "checked" in attrs] == ["tab-editions"], "default tab is wrong")
    labels = {attrs.get("for") for tag, attrs in parsed.elements if tag == "label"}
    _require(set(TAB_IDS) <= labels, "every tab needs a label")
    for tab in TAB_IDS:
        panel = tab.replace("tab-", "panel-")
        _require(f"#{tab}:checked ~ .tab-panels #{panel}" in page, f"missing CSS switch for {tab}")
    drawers = sum(1 for tag, _attrs in parsed.elements if tag == "details")
    _require(drawers >= 5, f"expected at least 5 details drawers, found {drawers}")
    return {"tabs": len(radios), "drawers": drawers}


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def pin_usda_fixture(folder: Path) -> None:
    """Declare the fixture's hashes in VERIFY.json, then list every artifact in MANIFEST.sha256."""
    verify = {"beat": "agriculture", "draft_sha256": _digest(folder / "draft.md")}
    (folder / "VERIFY.json").write_text(json.dumps(verify), encoding="utf-8")
    listed = ("draft.md", "article.html", "redline.html", "site/index.html", "VERIFY.json")
    lines = "".join(f"{_digest(folder / name)}  {name}\n" for name in listed)
    (folder / "MANIFEST.sha256").write_text(lines, encoding="utf-8")


def pin_bet_fixture(folder: Path, *, beat: str | None = None) -> None:
    """Write bet_falsifier.json in the m16s1.pre_registered_bet.v1 schema, citing a file in the fixture tree.

    `beat` is outside that schema. Only the hostile-text test sets it.
    """
    digest = _digest(folder.parents[2] / BET_SOURCE_REL)
    receipt = {
        "schema_version": "m16s1.pre_registered_bet.v1",
        "title": "Synthetic fixture bet",
        "target_event": {
            "name": "Synthetic fixture release",
            "scheduled_release_utc": "2026-12-04T13:30:00Z",
            "status_at_registration": "scheduled",
        },
        "schedule_citation": {"source_path": BET_SOURCE_REL, "sha256": digest},
        "prior_baseline_evidence_sha256": digest,
        "falsifier_id": "m16-s3-synthetic-fixture-bet",
        "logic": "OR",
        "clauses": [
            {
                "metric_id": "synthetic_metric",
                "comparator": "<",
                "threshold": "0",
                "window_utc": {"start_utc": "2026-12-04T13:30:00Z", "end_utc": "2026-12-04T23:59:59Z"},
                "source_authority_domain": "example.invalid",
            }
        ],
    }
    receipt["predicate_sha256"] = load_builder()._compute_bet_predicate_sha256(receipt)
    if beat is not None:
        receipt["beat"] = beat
    (folder / "bet_falsifier.json").write_text(json.dumps(receipt), encoding="utf-8")


def stage_sibling_tree(root: Path) -> None:
    """Write a lightweight showcase holding synthetic 07 and 08 sibling editions."""
    showcase = root / "examples" / "showcase"
    usda, bet = (showcase / name for name in SIBLING_FIXTURES)
    (usda / "site").mkdir(parents=True)
    bet.mkdir(parents=True)
    (usda / "draft.md").write_text("# Fixture Docket Reversal\n\nSynthetic verification fixture.\n", encoding="utf-8")
    for name in ("article.html", "redline.html", "site/index.html"):
        (usda / name).write_text(f"<!DOCTYPE html><title>fixture {name}</title>\n", encoding="utf-8")
    pin_usda_fixture(usda)
    (bet / "PRE_REGISTERED_BET.md").write_text(
        "# Fixture Pre-Registered Bet\n\nSynthetic verification fixture.\n", encoding="utf-8"
    )
    (bet / "verify_bet.py").write_text("# Synthetic fixture. The portal build never runs it.\n", encoding="utf-8")
    source = root / BET_SOURCE_REL
    source.parent.mkdir(parents=True)
    source.write_text("Synthetic release schedule. Not a real BLS document.\n", encoding="utf-8")
    pin_bet_fixture(bet)


def edition_cards(page: str) -> dict[str, tuple[str | None, set[str]]]:
    """Map each edition card to its SHA-256 status and the links nested inside that card."""
    parsed = parse_page(page)
    owners: dict[int, str] = {}
    cards: dict[str, tuple[str | None, set[str]]] = {}
    for index, (tag, attrs) in enumerate(parsed.elements):
        if tag == "article" and "data-edition" in attrs:
            owners[index] = attrs["data-edition"]
            cards[attrs["data-edition"]] = (attrs.get("data-sha-status"), set())
        elif tag == "a":
            node = parsed.parents[index]
            while node is not None and node not in owners:
                node = parsed.parents[node]
            if node is not None:
                cards[owners[node]][1].add(attrs.get("href", ""))
    return cards


def assert_sibling_cards(page: str, root: Path) -> None:
    """Both sibling cards must be verified and must link each of their own artifacts."""
    cards = edition_cards(page)
    for edition, names in SIBLING_FIXTURES.items():
        _require(edition in cards, f"no card for {edition}")
        status, hrefs = cards[edition]
        _require(status == "verified", f"{edition} card status is {status}")
        for name in names:
            href = f"{edition}/{name}"
            _require(href in hrefs, f"{edition} card does not link {name}")
            _require((root / "examples" / "showcase" / href).is_file(), f"broken sibling link: {href}")


def assert_bet_tamper_fails_closed(root: Path) -> None:
    """Changing the cited file or the declared baseline digest must flip only the bet edition to mismatch."""
    source = root / BET_SOURCE_REL
    receipt = root / "examples" / "showcase" / BET_EDITION / "bet_falsifier.json"
    forged = {**_read_json(receipt), "prior_baseline_evidence_sha256": "0" * 64}
    cases = (
        ("cited file", source, source.read_bytes() + b"tampered\n"),
        ("prior_baseline_evidence_sha256", receipt, json.dumps(forged).encode("utf-8")),
    )
    for label, path, payload in cases:
        original = path.read_bytes()
        path.write_bytes(payload)
        try:
            _page, summary = load_builder().build_portal_html(root)
        finally:
            path.write_bytes(original)
        statuses = summary["edition_status"]
        _require(statuses[BET_EDITION] == "mismatch", f"tampered {label} left the bet {statuses[BET_EDITION]}")
        _require(statuses[USDA_EDITION] == "verified", f"tampered {label} also changed {USDA_EDITION}")


def check_autodiscovery_future_siblings() -> dict:
    with _external_tempdir(REPO_ROOT) as tmp:
        root = Path(tmp).resolve()
        stage_sibling_tree(root)
        page, summary = load_builder().build_portal_html(root)
        expected = list(SIBLING_FIXTURES)
        _require(summary["auto_discovered"] == expected, f"discovered {summary['auto_discovered']}")
        _require(summary["missing_sibling_slots"] == [], "sibling callout should disappear")
        _require(summary["edition_status"][BET_EDITION] == "verified", f"{BET_EDITION} is not verified")
        bet_pins = summary["edition_pins"][BET_EDITION]
        _require(bet_pins == {"verified": 3, "total": 3}, f"{BET_EDITION} must verify 3/3 pins: {bet_pins}")
        for edition, count in SIBLING_PIN_COUNTS.items():
            pins = summary["edition_pins"][edition]
            _require(pins == {"total": count, "verified": count}, f"{edition} pins: {pins}")
        for text in (
            "Fixture Docket Reversal",
            "Fixture Pre-Registered Bet",
            "AUTO-DISCOVERED EDITION · 07",
            "AUTO-DISCOVERED EDITION · 08",
        ):
            _require(text in page, f"missing from sibling build: {text}")
        assert_sibling_cards(page, root)
        assert_zero_js(page)
        links = assert_local_links(page, root)["links"]
        assert_bet_tamper_fails_closed(root)
    return {"auto_discovered": expected, "links": links}


def readme_local_targets(text: str) -> list[str]:
    targets = []
    for target in _iter_markdown_links(text):
        parts = urlsplit(target)
        if parts.scheme or parts.netloc or not parts.path:
            continue
        targets.append(unquote(parts.path))
    return targets


def fenced_blocks(text: str) -> list[tuple[str, str]]:
    """Return (language, body) for every fenced code block. An unterminated fence fails."""
    blocks: list[tuple[str, str]] = []
    fence = language = ""
    body: list[str] = []
    for line in text.splitlines():
        if not fence:
            match = _FENCE_OPEN.fullmatch(line)
            if match:
                fence, language, body = match.group(1), match.group(2).lower(), []
            continue
        stripped = line.strip()
        if stripped.startswith(fence) and not stripped.strip(fence[0]):
            blocks.append((language, "".join(f"{item}\n" for item in body)))
            fence = ""
        else:
            body.append(line)
    _require(not fence, "unterminated fenced code block")
    return blocks


def assert_bash_blocks(text: str) -> int:
    """Syntax-check every fenced shell block with `bash -n`, which parses without executing."""
    bash = shutil.which("bash")
    _require(bash, "bash is required to syntax-check README commands")
    bodies = [body for language, body in fenced_blocks(text) if language in _SHELL_LANGUAGES]
    _require(bodies, "no fenced bash blocks found")
    for number, body in enumerate(bodies, 1):
        placeholder = _ANGLE_PLACEHOLDER.search(body)
        found = placeholder.group(0) if placeholder else ""
        _require(not found, f"bash block {number} has an angle-bracket placeholder: {found}")
        proc = subprocess.run(
            [bash, "--noprofile", "--norc", "-n"],
            input=body,
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
            timeout=30,
            env={"PATH": os.defpath, "LC_ALL": "C"},
        )
        # An unterminated here-document only warns and exits 0, so any stderr output also fails.
        _require(
            proc.returncode == 0 and not proc.stderr.strip(),
            f"bash -n rejected block {number} (exit {proc.returncode}): {proc.stderr.strip()[:300]}",
        )
    return len(bodies)


def check_readme_judge_polish_and_links() -> dict:
    _require(README_PATH.is_file(), "README.md is missing")
    text = README_PATH.read_text(encoding="utf-8")
    targets = readme_local_targets(text)
    _require("examples/showcase/index.html" in targets, "README must link the Newsroom Portal")
    top_twenty = "\n".join(text.splitlines()[:20])
    for needle in ("](examples/showcase/index.html)", "1,000-job retraction", "`+1,000` jobs"):
        _require(needle in top_twenty, f"README first 20 lines are missing: {needle}")
    for needle in (
        "verify_m14.py --offline",
        "verify_m15a.py --offline",
        "verify_m16_s3.py --offline",
        "unittest",
        "4.5",
        "7.6",
        "7.2",
        "4/4",
        "3.84",
        "217",
        "120/120",
        "POSIX",
    ):
        _require(needle in text, f"README is missing: {needle}")
    root = REPO_ROOT.resolve()
    for target in targets:
        resolved = (root / target).resolve()
        _require(resolved.is_relative_to(root) and resolved.exists(), f"broken README link: {target}")
    _require(not has_secret_text(text), "secret-like text in README")
    return {"local_links": len(targets), "bash_blocks": assert_bash_blocks(text)}


CHECKS = (
    ("portal_exists_and_deterministic", check_portal_exists_and_deterministic),
    ("zero_js_and_csp_strict", check_zero_js_and_csp_strict),
    ("brand_medallion_embedded", check_brand_medallion_embedded),
    ("portal_links_and_hygiene", check_portal_links_and_hygiene),
    ("content_completeness_and_metrics", check_content_completeness_and_metrics),
    ("pure_css_tabs_and_drawers", check_pure_css_tabs_and_drawers),
    ("autodiscovery_future_siblings", check_autodiscovery_future_siblings),
    ("readme_judge_polish_and_links", check_readme_judge_polish_and_links),
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Offline $0.00 verifier for Milestone 16 Slice 3.")
    parser.add_argument("--offline", action="store_true", help="Run strictly offline at $0.00.")
    parser.add_argument("--json", action="store_true", help="Emit JSON summary to stdout.")
    args = parser.parse_args(argv)

    started = time.monotonic()
    results: dict[str, dict] = {}
    for name, check in CHECKS:
        try:
            results[name] = {"ok": True, **check()}
        except Exception as exc:  # Every failure is reported and fails the run.
            results[name] = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    ok = all(result["ok"] for result in results.values())
    summary = {
        "ok": ok,
        "milestone": "M16-S3",
        "offline": bool(args.offline),
        "cost_usd": 0.0,
        "checks": results,
        "elapsed_seconds": round(time.monotonic() - started, 3),
    }
    if args.json:
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        for name, result in results.items():
            print(f"{'PASS' if result['ok'] else 'FAIL'} {name}" + ("" if result["ok"] else f": {result['error']}"))
        print(f"M16-S3 VERIFY {'PASS' if ok else 'FAIL'}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
