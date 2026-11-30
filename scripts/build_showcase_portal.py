#!/usr/bin/env python3
"""Deterministic, offline-first, Zero-JS Newsroom Portal builder (pure Python 3.12 stdlib).

Reads committed receipts, re-hashes every pinned artifact at build time, and renders
examples/showcase/index.html. The output carries no build timestamps and no absolute
paths, so an unchanged tree always produces the same bytes.
"""

from __future__ import annotations

import argparse
import hashlib
import html
import json
import os
import re
import sys
import tomllib
from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Context, Decimal, InvalidOperation, localcontext
from html.parser import HTMLParser
from pathlib import Path, PurePosixPath
from urllib.parse import quote, unquote, urlsplit

sys.dont_write_bytecode = True

SCRIPT_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(SCRIPT_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(SCRIPT_REPO_ROOT))

from frontier._brand_assets import (  # noqa: E402
    ZC_PUBLISHER_NAME,
    ZC_SEAL_ALT,
    ZC_SEAL_DATA_URI,
    ZC_SEAL_SHA256,
    zc_seal_png_bytes,
)
from frontier._files import atomic_write, strict_json  # noqa: E402
from frontier.gauntlet import compute_trap_scorecard  # noqa: E402
from frontier.learning import DEFAULT_ESCALATION_THRESHOLD, verify_lessons_chain  # noqa: E402
from frontier.redline import verify_claims_lock  # noqa: E402
from frontier.safety.audit import has_secret_text  # noqa: E402

SHOWCASE_REL = "examples/showcase"
PORTAL_REL = f"{SHOWCASE_REL}/index.html"
MANIFEST_REL = f"{SHOWCASE_REL}/TRACE_MANIFEST.json"
ED1_NAME = "06-bls-dissent-correction"
ED2_NAME = "06b-bls-dissent-self-learned"
ED1_REL = f"{SHOWCASE_REL}/{ED1_NAME}"
ED2_REL = f"{SHOWCASE_REL}/{ED2_NAME}"
AUDIT_REL = "examples/keenable_field_audit"
EXTRA_EDITION_DIRS = ("examples/live-bet-2026-12-04",)
SIBLING_SLOTS = (("07", "07-usda-docket-reversal"), ("08", "08-dec4-live-bls-bet"))

# Operator-reported M14-D reference measurement. No committed receipt stores it, and the page says so.
M14D_REFERENCE_MS = "3.84"

VERIFY_COMMAND = (
    "python3 -I scripts/verify_m14.py --offline --json && "
    "python3 -I scripts/verify_m15a.py --offline --json && "
    "python3 -I scripts/verify_m16_s3.py --offline --json"
)
KILL_COMMAND = "python3 -I scripts/run_m14_demo.py --prove-inflight-kill --json"
AUDIT_COMMAND = "python3 -I scripts/keenable_field_audit.py --verify-offline --json"

CSP_POLICY = (
    "default-src 'none'; img-src data:; style-src 'unsafe-inline'; script-src 'none'; "
    "base-uri 'none'; form-action 'none';"
)

PULITZER_KINDS = (
    "PHANTOM_ACTOR_ATTRIBUTION",
    "SPLICED_SOURCE_ATTRIBUTION",
    "OMITTED_INTERMEDIATE_EDITION",
    "SCOPE_OR_WINDOW_MISMATCH",
    "OVERLOADED_OPENING_CADENCE",
)
OTHER_KIND_ORDER = ("SELF_CITATION_NUMERIC_EVIDENCE", "NUMERIC_DRIFT")
JUDGES = (
    ("claude_opus_5_5_high", "claude-opus-5-5 (high)"),
    ("gpt_6_2_sol_high", "gpt-6.2-sol (high)"),
)
CRITERIA = (
    ("opening", "Opening and lead clarity"),
    ("voice", "Voice and prose rhythm"),
    ("retraction", "Retraction and intellectual honesty"),
    ("rigor", "Analytical, statistical and attribution rigor"),
)

# Top-level artifacts that are linked from edition cards when present.
ARTIFACT_NAMES = (
    "site/index.html",
    "redline.html",
    "draft.md",
    "article.html",
    "article.md",
    "PRE_REGISTERED_BET.md",
    "bet_falsifier.json",
    "verify_bet.py",
    "COLD_READ_REVIEW.md",
    "README.md",
    "VERIFY.json",
    "MANIFEST.sha256",
    "NEUTRAL_BRIEF.txt",
    "TRIAL_MANIFEST.json",
    "verdict.json",
    "bet_manifest.json",
    "manifest.json",
    "receipt.json",
    "redline_report.json",
    "PROGRESSION_RECEIPT.json",
    "draft.claims.lock",
    "claim_diff.json",
    "GATHER_RECEIPT.json",
    "monitors.jsonl",
    "editorial_lessons.jsonl",
)
PIN_SOURCES = (
    "TRIAL_MANIFEST.json",
    "verdict.json",
    "bet_manifest.json",
    "manifest.json",
    "receipt.json",
    "redline_report.json",
    "PROGRESSION_RECEIPT.json",
    "draft.claims.lock",
    "VERIFY.json",
    "bet_falsifier.json",
)
SHA_MANIFEST_NAME = "MANIFEST.sha256"
BET_SCHEMA_PREFIX = "m16s1.pre_registered_bet"
PRIMARY_ARTIFACTS = (
    "draft.md",
    "article.md",
    "article.html",
    "PRE_REGISTERED_BET.md",
    "bet_falsifier.json",
    "VERIFY.json",
    "verdict.json",
    "bet_manifest.json",
    "TRIAL_MANIFEST.json",
    "manifest.json",
    "receipt.json",
    "site/index.html",
    "redline.html",
    "README.md",
)
TITLE_MARKDOWN = ("draft.md", "article.md", "PRE_REGISTERED_BET.md")
TITLE_MANIFESTS = (
    "TRIAL_MANIFEST.json",
    "VERIFY.json",
    "bet_falsifier.json",
    "verdict.json",
    "bet_manifest.json",
    "manifest.json",
)
# Any other top-level file of these types is still linked from a discovered card.
FALLBACK_SUFFIXES = (".html", ".md", ".json", ".py", ".sha256")
# Packets and integrity anchors that must exist: deleting one is a failure, never a smaller pin count.
REQUIRED_PACKETS = {
    ED1_NAME: "packet/flagship-06-bls-dissent-correction",
    ED2_NAME: "packet/flagship-06b-bls-dissent-self-learned",
}
PACKET_REQUIRED_FILES = ("receipt.json", "draft.md", "evidence_packet.json")
LESSON_HEAD_ANCHORS = {
    ED1_NAME: ("lessons_verification_receipt.json", "head_hash"),
    ED2_NAME: ("PROGRESSION_RECEIPT.json", "lessons_head_sha256"),
}
_INTERNAL_SUBDIRS = ("packet", "corpus", "traces", "site", "sources")
_INTERNAL_PREFIXES = ("memory_", "gather_", ".", "__")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_SHA_MANIFEST_LINE = re.compile(r"([0-9a-fA-F]{64}) [ *](.+)")
_MAX_FILE_BYTES = 16 * 1024 * 1024


class PortalBuildError(ValueError):
    """Raised when the rendered portal would violate a hygiene invariant."""


@dataclass(frozen=True)
class Pin:
    label: str
    expected: str
    actual: str | None
    status: str = ""  # A non-empty status is an explicit fail-closed failure, e.g. "missing_receipt".

    @property
    def ok(self) -> bool:
        return not self.status and bool(_HEX64.fullmatch(self.expected)) and self.actual == self.expected


class Tree:
    """Read-only, symlink-refusing view of a repository checkout."""

    def __init__(self, root: Path):
        self.root = Path(root).resolve()
        self.portal_dir = self.root / SHOWCASE_REL

    def _confined(self, rel: object) -> Path | None:
        if not isinstance(rel, str) or not rel or "\\" in rel or "\x00" in rel:
            return None
        pure = PurePosixPath(rel)
        if pure.is_absolute() or ".." in pure.parts or not pure.parts:
            return None
        current = self.root
        for part in pure.parts:
            current = current / part
            if current.is_symlink():
                return None
        return current

    def file(self, rel: object) -> Path | None:
        path = self._confined(rel)
        return path if path is not None and path.is_file() else None

    def directory(self, rel: object) -> Path | None:
        path = self._confined(rel)
        return path if path is not None and path.is_dir() else None

    def raw(self, rel: object) -> bytes | None:
        path = self.file(rel)
        if path is None:
            return None
        try:
            if path.stat().st_size > _MAX_FILE_BYTES:
                return None
            return path.read_bytes()
        except OSError:
            return None

    def sha(self, rel: object) -> str | None:
        data = self.raw(rel)
        return None if data is None else hashlib.sha256(data).hexdigest()

    def text(self, rel: object) -> str | None:
        data = self.raw(rel)
        if data is None:
            return None
        try:
            return data.decode("utf-8")
        except UnicodeDecodeError:
            return None

    def json(self, rel: object) -> dict:
        data = self.raw(rel)
        if data is None:
            return {}
        try:
            value = strict_json(data)
        except (ValueError, RecursionError):
            return {}
        return value if isinstance(value, dict) else {}

    def jsonl(self, rel: object) -> list[dict]:
        rows: list[dict] = []
        for line in (self.text(rel) or "").splitlines():
            if not line.strip():
                continue
            try:
                value = strict_json(line)
            except (ValueError, RecursionError):
                continue
            if isinstance(value, dict):
                rows.append(value)
        return rows

    def href(self, rel: str) -> str:
        relative = os.path.relpath(self.root / rel, self.portal_dir).replace(os.sep, "/")
        return quote(relative, safe="/._-~")

    def link(self, rel: str, label: str | None = None) -> str:
        """Return an anchor only when the target exists, so a broken link is never emitted."""
        if self.file(rel) is None:
            return ""
        return f'<a href="{_e(self.href(rel))}">{_e(label or PurePosixPath(rel).name)}</a>'

    def links(self, items: list[tuple[str, str]]) -> str:
        anchors = [anchor for anchor in (self.link(rel, label) for rel, label in items) if anchor]
        if not anchors:
            return ""
        return '<ul class="links">' + "".join(f"<li>{anchor}</li>" for anchor in anchors) + "</ul>"


def _e(value: object) -> str:
    return html.escape(str(value).replace("/tmp/", "[tmp]/"), quote=True)


def _get(node: object, *keys: str) -> object:
    for key in keys:
        if not isinstance(node, dict):
            return None
        node = node.get(key)
    return node


def _dict(value: object) -> dict:
    return value if isinstance(value, dict) else {}


def _dicts(value: object) -> list[dict]:
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def _is_number(value: object) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _show(value: object) -> str:
    return "n/a" if value is None else str(value)


def _score(value: object) -> str:
    return f"{value:.1f}" if _is_number(value) else "n/a"


def _out_of_ten(value: object) -> str:
    return f"{_score(value)}/10" if _is_number(value) else "n/a"


def _pct(value: object) -> str:
    return f"{value * 100:.2f}%" if _is_number(value) else "n/a"


def _ratio_pct(part: object, whole: object) -> str:
    if _is_number(part) and _is_number(whole) and whole:
        return _pct(part / whole)
    return "n/a"


def _fraction(part: object, whole: object) -> str:
    return f"{_show(part)}/{_show(whole)}"


def _ms(value: object) -> str:
    return f"{value:.2f}" if _is_number(value) else "n/a"


def _commas(value: object) -> str:
    try:
        return f"{int(str(value)):,}"
    except ValueError:
        return "n/a"


def _metric(name: str, value: object) -> str:
    return f'<span data-metric="{_e(name)}">{_e(value)}</span>'


def _slug(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", value.casefold()).strip("-") or "item"


def _pill(text: str, tone: str = "neutral") -> str:
    return f'<span class="pill pill-{tone}">{_e(text)}</span>'


def _table(headers: list[str], rows: list[list[str]], caption: str) -> str:
    """Render a table whose cells are already-escaped HTML fragments."""
    head = "".join(f'<th scope="col">{_e(item)}</th>' for item in headers)
    body = "".join("<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>" for row in rows)
    return (
        f'<div class="table-wrap"><table><caption>{_e(caption)}</caption>'
        f"<thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>"
    )


def _command(text: str) -> str:
    return f'<pre class="command"><code>{_e(text)}</code></pre>'


# ---------------------------------------------------------------------------
# SHA-256 pins
# ---------------------------------------------------------------------------


def _safe_label(rel: object) -> str:
    if not isinstance(rel, str):
        return "(unresolvable pin)"
    pure = PurePosixPath(rel)
    if pure.is_absolute() or ".." in pure.parts:
        return "(unsafe path withheld)"
    return rel


def _resolve_pin_path(tree: Tree, base: str, declared: str) -> str:
    """Resolve a declared path as repo-relative first, then relative to the declaring folder."""
    if tree.file(declared) is not None:
        return declared
    local = f"{base}/{declared}"
    return local if tree.file(local) is not None else declared


def _make_pin(tree: Tree, rel: object, expected: object) -> Pin:
    return Pin(_safe_label(rel), str(expected), tree.sha(rel))


def _manifest_pins(tree: Tree, entry: dict) -> list[Pin]:
    return [
        _make_pin(tree, entry.get(key[: -len("_sha256")] + "_path"), entry[key])
        for key in sorted(entry)
        if key.endswith("_sha256")
    ]


def _unique_pins(pins: list[Pin]) -> list[Pin]:
    """Drop exact duplicates only, in a total order so output never depends on hash randomization."""
    return sorted(set(pins), key=lambda p: (p.label, p.expected, p.status, p.actual or ""))


def _packet_requirements(tree: Tree, packet_rel: str) -> list[Pin]:
    """Return one explicit failure per unmet packet requirement. A healthy packet returns nothing."""

    def failure(name: str, reason: str, status: str) -> Pin:
        rel = f"{packet_rel}/{name}"
        return Pin(_safe_label(rel), reason, tree.sha(rel), status)

    failures: list[Pin] = []
    present: set[str] = set()
    for name in PACKET_REQUIRED_FILES:
        if tree.raw(f"{packet_rel}/{name}") is None:
            status = "missing_receipt" if name == "receipt.json" else "missing_packet_file"
            failures.append(failure(name, "required packet file", status))
        else:
            present.add(name)
    if "receipt.json" in present:
        receipt = tree.json(f"{packet_rel}/receipt.json")
        hashes = receipt.get("artifact_hashes")
        if not receipt:
            failures.append(failure("receipt.json", "valid JSON object", "unreadable_receipt"))
        elif not isinstance(hashes, dict) or not {"draft.md", "evidence_packet.json"} <= hashes.keys():
            failures.append(failure("receipt.json", "artifact_hashes", "missing_artifact_hashes"))
    if "evidence_packet.json" in present and not tree.json(f"{packet_rel}/evidence_packet.json"):
        failures.append(failure("evidence_packet.json", "valid JSON object", "unreadable_evidence_packet"))
    return failures


def _packet_pins(tree: Tree, packet_rel: str) -> list[Pin]:
    """Re-hash every artifact the packet receipt declares. Always pair with _packet_requirements."""
    hashes = tree.json(f"{packet_rel}/receipt.json").get("artifact_hashes")
    if not isinstance(hashes, dict):
        return []
    return [_make_pin(tree, f"{packet_rel}/{name}", hashes[name]) for name in sorted(hashes)]


def _packet_checks(tree: Tree, packet_rel: str) -> list[Pin]:
    return _packet_requirements(tree, packet_rel) + _packet_pins(tree, packet_rel)


def _claims_lock_pin(tree: Tree, dir_rel: str) -> Pin:
    """Verify the lockfile itself: its seal and chain, the declared seal, and its draft binding."""
    rel = f"{dir_rel}/draft.claims.lock"
    label = f"{rel} (claims-lock seal)"
    if tree.raw(rel) is None:
        return Pin(label, "required lockfile", None, "missing_lockfile")
    lock = tree.json(rel)
    if not lock:
        return Pin(label, "valid JSON object", None, "unreadable_lockfile")
    anchor = tree.json(f"{dir_rel}/redline_report.json").get("lock_seal_sha256")
    if not isinstance(anchor, str) or not _HEX64.fullmatch(anchor):
        return Pin(label, "lock_seal_sha256 in redline_report.json", None, "missing_lock_anchor")
    try:
        valid, _errors = verify_claims_lock(lock, expect_seal=anchor)
    except (ArithmeticError, AttributeError, KeyError, TypeError, ValueError, RecursionError):
        valid = False
    if not valid:
        return Pin(label, anchor, None, "lockfile_invalid")
    if lock.get("draft_sha256") != tree.sha(f"{dir_rel}/draft.md"):
        return Pin(label, anchor, None, "lockfile_draft_mismatch")
    return Pin(label, anchor, str(lock.get("lock_seal_sha256")))


def _lessons_pin(tree: Tree, dir_rel: str, anchor_name: str, anchor_key: str) -> Pin:
    """Verify the lessons chain and .head, then match its head to a separately recorded digest."""
    rel = f"{dir_rel}/editorial_lessons.jsonl"
    label = f"{rel} (chain head)"
    if tree.raw(rel) is None:
        return Pin(label, "required lessons ledger", None, "missing_lessons_ledger")
    if tree.raw(f"{rel}.head") is None:
        return Pin(label, "required ledger checkpoint", None, "missing_lessons_head")
    ledger = _lesson_ledger(tree, dir_rel)
    if not ledger["ok"]:
        return Pin(label, "valid hash chain", None, "lessons_chain_invalid")
    anchor = tree.json(f"{dir_rel}/{anchor_name}").get(anchor_key)
    if not isinstance(anchor, str) or not _HEX64.fullmatch(anchor):
        return Pin(label, f"{anchor_key} in {anchor_name}", None, "missing_lessons_anchor")
    return Pin(label, anchor, ledger["head"])


def _integrity_pins(tree: Tree, name: str) -> list[Pin]:
    if name not in LESSON_HEAD_ANCHORS:
        return []
    dir_rel = f"{SHOWCASE_REL}/{name}"
    return [_claims_lock_pin(tree, dir_rel), _lessons_pin(tree, dir_rel, *LESSON_HEAD_ANCHORS[name])]


def _entry_pins(tree: Tree, entry: dict) -> list[Pin]:
    """Pins and fail-closed requirements for one TRACE_MANIFEST entry."""
    pins = _manifest_pins(tree, entry)
    declared = entry.get("packet_dir")
    if "packet_dir" in entry and not isinstance(declared, str):
        pins.append(Pin("(manifest packet_dir)", "directory path", None, "missing_receipt"))
    if entry.get("flagship") != 6:
        return pins + (_packet_requirements(tree, declared) if isinstance(declared, str) else [])
    packets = {f"{ED1_REL}/{REQUIRED_PACKETS[ED1_NAME]}"}
    if isinstance(declared, str):
        packets.add(declared)
    for packet_rel in sorted(packets):
        pins += _packet_checks(tree, packet_rel)
    return pins + _integrity_pins(tree, ED1_NAME)


def _paired_pins(tree: Tree, node: object, base: str) -> list[Pin]:
    pins: list[Pin] = []
    stack = [node]
    while stack:
        current = stack.pop()
        if isinstance(current, list):
            stack.extend(current)
        if not isinstance(current, dict):
            continue
        for key in sorted(current):
            value = current[key]
            if isinstance(value, (dict, list)):
                stack.append(value)
            elif key.endswith("_sha256") and isinstance(value, str) and _HEX64.fullmatch(value):
                declared = current.get(key[: -len("_sha256")] + "_path")
                if isinstance(declared, str):
                    pins.append(_make_pin(tree, _resolve_pin_path(tree, base, declared), value))
    return pins


def _path_digest_pins(tree: Tree, node: object, base: str) -> list[Pin]:
    """Collect {"path": ..., "sha256": ...} records."""
    pins: list[Pin] = []
    stack = [node]
    while stack:
        current = stack.pop()
        if isinstance(current, list):
            stack.extend(current)
        if not isinstance(current, dict):
            continue
        stack.extend(value for value in current.values() if isinstance(value, (dict, list)))
        declared, digest = current.get("path"), current.get("sha256")
        if isinstance(declared, str) and isinstance(digest, str) and _HEX64.fullmatch(digest):
            pins.append(_make_pin(tree, _resolve_pin_path(tree, base, declared), digest))
    return pins


def _sha_manifest_pins(tree: Tree, dir_rel: str, rel: str) -> list[Pin]:
    """Parse sha256sum-style lines. Every listed path must stay inside the edition folder."""
    text = tree.text(rel)
    if text is None:
        return [Pin(rel, "readable manifest", None, "unreadable_manifest")]
    base = str(PurePosixPath(rel).parent)
    pins: list[Pin] = []
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        match = _SHA_MANIFEST_LINE.fullmatch(line)
        if match is None:
            pins.append(Pin(f"{rel}:L{number}", "<sha256>  <relative path>", None, "malformed_manifest_line"))
            continue
        declared = match.group(2).removeprefix("./")
        pure = PurePosixPath(declared)
        if pure.is_absolute() or ".." in pure.parts or "\\" in declared or not pure.parts:
            pins.append(Pin(f"{rel}:L{number}", "path inside the edition folder", None, "unsafe_manifest_path"))
            continue
        target = pure.as_posix()
        if not target.startswith(f"{dir_rel}/"):
            target = f"{base}/{target}"
        pins.append(_make_pin(tree, target, match.group(1).lower()))
    return pins or [Pin(rel, "at least one digest line", None, "unreadable_manifest")]


# ---------------------------------------------------------------------------
# Pre-registered bet receipts: pure-data verification. Nothing under the checkout is imported or run.
# ---------------------------------------------------------------------------


_BET_COMPARATORS = frozenset({">=", "<=", ">", "<", "==", "!="})
_BET_UTC_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|\+00:00)", re.ASCII)
_BET_HOSTNAME_RE = re.compile(
    r"(?=.{1,253}\Z)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+"
)
_BET_TLD_RE = re.compile(r"[a-z]{2,}")
_BET_PREDICATE_KEYS = frozenset(
    {
        "metric_id",
        "comparator",
        "threshold",
        "baseline_value",
        "window_utc",
        "source_authority_domain",
        "unit",
        "description",
        "required_pass",
        "observed_value",
        "sha256_evidence",
    }
)


def _canonical_decimal_str(value: object) -> str | None:
    if value is None:
        return None
    if isinstance(value, (bool, float)):
        raise ValueError("bool/float not allowed for Decimal field")
    if isinstance(value, Decimal):
        d = value
    elif isinstance(value, int):
        d = Decimal(value)
    elif isinstance(value, str):
        cleaned = value.strip().replace(",", "").replace("−", "-")
        try:
            with localcontext(Context(prec=50)):
                d = Decimal(cleaned)
        except InvalidOperation:
            raise ValueError(f"not a decimal number: {value!r}") from None
    else:
        raise ValueError(f"unsupported numeric type: {type(value).__name__}")
    if not d.is_finite() or abs(d.adjusted()) > 40:
        raise ValueError("Decimal must be finite and within magnitude bound")
    text = format(d, "f")
    if "." in text:
        text = text.rstrip("0").rstrip(".")
    return "0" if text in ("", "-0") else text


def _parse_bet_utc(raw: object) -> datetime:
    if not isinstance(raw, str) or not _BET_UTC_RE.fullmatch(raw):
        raise ValueError(f"not a strict ISO-8601 UTC timestamp: {raw!r}")
    return datetime.fromisoformat(raw.replace("Z", "+00:00"))


def _format_bet_utc(value: datetime) -> str:
    moment = value.astimezone(timezone.utc).replace(tzinfo=None)
    text = moment.isoformat(timespec="seconds")
    if moment.microsecond:
        text += "." + f"{moment.microsecond:06d}".rstrip("0")
    return text + "Z"


def _bet_text(value: object, name: str, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str) or not (allow_empty or value.strip()):
        raise ValueError(f"{name} must be a {'' if allow_empty else 'non-empty '}str")
    return value


def _strict_authority_domain(value: object) -> str:
    if (
        not isinstance(value, str)
        or not value.isascii()
        or not _BET_HOSTNAME_RE.fullmatch(value)
        or not _BET_TLD_RE.fullmatch(value.rsplit(".", 1)[-1])
    ):
        raise ValueError(f"source_authority_domain must be a canonical lowercase domain: {value!r}")
    return value


def _canonical_bet_clause(clause: object) -> dict:
    if not isinstance(clause, dict):
        raise ValueError("clause must be an object")
    unknown = set(clause) - _BET_PREDICATE_KEYS
    if unknown:
        raise ValueError(f"unknown clause keys: {sorted(unknown)}")
    window = clause.get("window_utc")
    if not isinstance(window, dict):
        raise ValueError("window_utc must be an object")
    wkeys = set(window)
    if not {"start_utc", "end_utc"} <= wkeys or (wkeys - {"start_utc", "end_utc", "embargo_utc"}):
        raise ValueError("window_utc requires start_utc and end_utc, with optional embargo_utc only")
    parsed_window = {key: _parse_bet_utc(window[key]) for key in window}
    if parsed_window["start_utc"] > parsed_window["end_utc"]:
        raise ValueError("window_utc start_utc must not be after end_utc")
    comparator = _bet_text(clause.get("comparator"), "comparator")
    if comparator not in _BET_COMPARATORS:
        raise ValueError(f"unknown comparator: {comparator!r}")
    threshold = _canonical_decimal_str(clause.get("threshold"))
    if threshold is None:
        raise ValueError("threshold is required")
    domain = _strict_authority_domain(clause.get("source_authority_domain"))
    required_pass = clause.get("required_pass")
    if required_pass is not None:
        required_pass = _bet_text(required_pass, "required_pass")
    if clause.get("observed_value") is not None:
        _canonical_decimal_str(clause.get("observed_value"))
    if clause.get("sha256_evidence") is not None:
        ev = clause.get("sha256_evidence")
        if not isinstance(ev, str) or not _HEX64.fullmatch(ev):
            raise ValueError("sha256_evidence must be 64-char lowercase hex")
    return {
        "metric_id": _bet_text(clause.get("metric_id"), "metric_id"),
        "comparator": comparator,
        "threshold": threshold,
        "window_utc": {key: _format_bet_utc(moment) for key, moment in parsed_window.items()},
        "source_authority_domain": domain,
        "baseline_value": _canonical_decimal_str(clause.get("baseline_value")),
        "unit": _bet_text(clause.get("unit", ""), "unit", allow_empty=True),
        "description": _bet_text(clause.get("description", ""), "description", allow_empty=True),
        "required_pass": required_pass,
    }


def _compute_bet_predicate_sha256(doc: dict) -> str:
    """Hash a bet predicate from its JSON data, following CompositeFalsifier.predicate_sha256()."""
    logic = doc.get("logic")
    if logic not in ("AND", "OR"):
        raise ValueError("logic must be AND or OR")
    declared = doc.get("clauses")
    if not isinstance(declared, list) or not declared:
        raise ValueError("clauses must be a non-empty list")
    clauses = [_canonical_bet_clause(clause) for clause in declared]
    if len({clause["metric_id"] for clause in clauses}) != len(clauses):
        raise ValueError("clause metric_id values must be unique")
    baseline = doc.get("prior_baseline_evidence_sha256")
    if baseline is not None and not (isinstance(baseline, str) and _HEX64.fullmatch(baseline)):
        raise ValueError("prior_baseline_evidence_sha256 must be 64-char lowercase hex")
    spec = {
        "falsifier_id": _bet_text(doc.get("falsifier_id"), "falsifier_id"),
        "logic": logic,
        "clauses": clauses,
        "description": _bet_text(doc.get("description", ""), "description", allow_empty=True),
        "prior_baseline_evidence_sha256": baseline,
    }
    encoded = json.dumps(spec, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _is_bet_receipt(name: str, doc: dict) -> bool:
    schema = doc.get("schema_version")
    return name == "bet_falsifier.json" or (isinstance(schema, str) and schema.startswith(BET_SCHEMA_PREFIX))


def _digest_field_failure(doc: dict, key: str, rel: str) -> Pin | None:
    """Return an explicit failure unless doc[key] is present as a 64-char lowercase hex string."""
    label = f"{rel}#{key}"
    if key not in doc:
        return Pin(label, "64-char lowercase hex", None, f"missing_{key}")
    declared = doc[key]
    if not isinstance(declared, str) or not _HEX64.fullmatch(declared):
        return Pin(label, "64-char lowercase hex", None, f"malformed_{key}")
    return None


def _citation_pin(tree: Tree, doc: dict, rel: str) -> Pin:
    """Pin the schedule source a receipt cites. The cited path is only ever repository-relative."""
    label = f"{rel}#schedule_citation"
    if "schedule_citation" not in doc:
        return Pin(label, "source_path and sha256", None, "missing_schedule_citation")
    citation = _dict(doc["schedule_citation"])
    source, digest = citation.get("source_path"), citation.get("sha256")
    if not isinstance(source, str) or not isinstance(digest, str) or not _HEX64.fullmatch(digest):
        return Pin(label, "source_path and sha256", None, "malformed_schedule_citation")
    return _make_pin(tree, source, digest)


def _baseline_pin(tree: Tree, doc: dict, rel: str) -> Pin:
    """Match the declared prior-baseline digest against the cited file."""
    key = "prior_baseline_evidence_sha256"
    failure = _digest_field_failure(doc, key, rel)
    if failure is not None:
        return failure
    source = _dict(doc.get("schedule_citation")).get("source_path")
    actual = tree.sha(source)
    if actual is None:
        return Pin(f"{rel}#{key}", doc[key], None, f"unverifiable_{key}")
    return Pin(f"{_safe_label(source)} ({key})", doc[key], actual)


def _predicate_pin(doc: dict, rel: str) -> Pin:
    failure = _digest_field_failure(doc, "predicate_sha256", rel)
    if failure is not None:
        return failure
    label, declared = f"{rel}#predicate_sha256", doc["predicate_sha256"]
    try:
        computed = _compute_bet_predicate_sha256(doc)
    except (ArithmeticError, TypeError, ValueError, RecursionError):
        return Pin(label, declared, None, "predicate_unverifiable")
    return Pin(label, declared, computed)


def _bet_pins(tree: Tree, doc: dict, rel: str) -> list[Pin]:
    """A bet receipt always yields all three pins, so omitting a field can never shrink the check."""
    return [_citation_pin(tree, doc, rel), _baseline_pin(tree, doc, rel), _predicate_pin(doc, rel)]


def _schedule_citation_pins(tree: Tree, doc: dict, rel: str) -> list[Pin]:
    """Optional citation pins for receipts that are not pre-registered bets."""
    if "schedule_citation" not in doc:
        return []
    pins = [_citation_pin(tree, doc, rel)]
    if "prior_baseline_evidence_sha256" in doc:
        pins.append(_baseline_pin(tree, doc, rel))
    return pins


def _file_pins(tree: Tree, rel: str) -> list[Pin]:
    """Collect every resolvable hash declaration inside one JSON receipt or manifest."""
    doc = tree.json(rel)
    if not doc:
        return [Pin(rel, "unreadable manifest", None)]
    base = str(PurePosixPath(rel).parent)
    name = PurePosixPath(rel).name
    pins = _paired_pins(tree, doc, base)
    for mapping_key, folders in (("artifact_hashes", ("",)), ("corpus_hashes", ("corpus/", ""))):
        mapping = _dict(doc.get(mapping_key))
        for item in sorted(mapping):
            candidates = [f"{base}/{folder}{item}" for folder in folders]
            target = next((c for c in candidates if tree.file(c) is not None), candidates[0])
            pins.append(_make_pin(tree, target, mapping[item]))
    for key in sorted(doc):
        if key.endswith("_draft_sha256"):
            folder = doc.get(key[: -len("_draft_sha256")] + "_dir")
            if isinstance(folder, str):
                pins.append(_make_pin(tree, f"{folder}/draft.md", doc[key]))
    collect = _bet_pins if _is_bet_receipt(name, doc) else _schedule_citation_pins
    pins += collect(tree, doc, rel)
    if name in ("VERIFY.json", "bet_falsifier.json"):
        pins += _path_digest_pins(tree, doc, base)
    if name in ("redline_report.json", "draft.claims.lock", "VERIFY.json") and isinstance(
        doc.get("draft_sha256"), str
    ):
        draft_name = doc.get("draft_name") if isinstance(doc.get("draft_name"), str) else "draft.md"
        pins.append(_make_pin(tree, f"{base}/{draft_name}", doc["draft_sha256"]))
    return pins


def _visible_subdirs(tree: Tree, dir_rel: str) -> list[str]:
    folder = tree.directory(dir_rel)
    if folder is None:
        return []
    return [
        child.name
        for child in sorted(folder.iterdir(), key=lambda p: p.name)
        if child.is_dir()
        and not child.is_symlink()
        and child.name not in _INTERNAL_SUBDIRS
        and not child.name.startswith(_INTERNAL_PREFIXES)
    ]


def _scan_prefixes(tree: Tree, dir_rel: str) -> list[str]:
    return ["", *(f"{name}/" for name in _visible_subdirs(tree, dir_rel))]


def _declared_packet_dirs(tree: Tree, dir_rel: str) -> list[str]:
    found: list[str] = []
    for prefix in _scan_prefixes(tree, dir_rel):
        for name in PIN_SOURCES:
            value = tree.json(f"{dir_rel}/{prefix}{name}").get("packet_dir")
            if not isinstance(value, str) or not value:
                continue
            local = f"{dir_rel}/{prefix}{value}"
            use_local = tree.directory(value) is None and tree.directory(local) is not None
            found.append(local if use_local else value)
    return found


def _packet_dirs(tree: Tree, dir_rel: str) -> list[str]:
    """Every packet an edition has or must have, whether or not its receipt is present."""
    found = set(_declared_packet_dirs(tree, dir_rel))
    name = PurePosixPath(dir_rel).name
    if name in REQUIRED_PACKETS and tree.directory(dir_rel) is not None:
        found.add(f"{dir_rel}/{REQUIRED_PACKETS[name]}")
    packet_rel = f"{dir_rel}/packet"
    folder = tree.root / packet_rel
    if folder.is_symlink():
        found.add(packet_rel)
    elif folder.is_dir():
        children = {
            f"{packet_rel}/{child.name}"
            for child in folder.iterdir()
            if (child.is_dir() or child.is_symlink()) and not child.name.startswith((".", "__"))
        }
        found |= children
        if not children or (folder / "receipt.json").exists():
            found.add(packet_rel)
    return sorted(found)


def _directory_pins(tree: Tree, dir_rel: str) -> list[Pin]:
    pins: list[Pin] = []
    for prefix in _scan_prefixes(tree, dir_rel):
        for name in (*PIN_SOURCES, SHA_MANIFEST_NAME):
            rel = f"{dir_rel}/{prefix}{name}"
            if (tree.root / rel).is_symlink():
                pins.append(Pin(rel, "regular file", None, "symlinked_manifest"))
            elif tree.file(rel) is None:
                continue
            elif name == SHA_MANIFEST_NAME:
                pins.extend(_sha_manifest_pins(tree, dir_rel, rel))
            else:
                pins.extend(_file_pins(tree, rel))
    for packet_rel in _packet_dirs(tree, dir_rel):
        pins.extend(_packet_checks(tree, packet_rel))
    pins.extend(_integrity_pins(tree, PurePosixPath(dir_rel).name))
    return _unique_pins(pins)


def _pin_status(pins: list[Pin]) -> str:
    if not pins:
        return "unpinned"
    return "verified" if all(pin.ok for pin in pins) else "mismatch"


def _is_incomplete(pins: list[Pin]) -> bool:
    return any(pin.status.startswith(("missing_", "unreadable_")) for pin in pins)


def _hash_pill(pins: list[Pin]) -> str:
    good = sum(1 for pin in pins if pin.ok)
    if _pin_status(pins) == "verified":
        return _pill(f"{good}/{len(pins)} SHA-256 VERIFIED", "ok")
    problem = "HASH MISMATCH / INCOMPLETE" if _is_incomplete(pins) else "HASH MISMATCH"
    return _pill(f"{problem} · {good}/{len(pins)} SHA-256 VERIFIED", "bad")


def _pin_drawer(pins: list[Pin]) -> str:
    if not pins:
        return ""
    rows = [
        [
            f"<code>{_e(pin.label)}</code>",
            f"<code>{_e(pin.expected[:16])}</code>",
            f"<code>{_e((pin.actual or 'missing')[:16])}</code>",
            _pill("VERIFIED", "ok")
            if pin.ok
            else _pill(f"FAIL CLOSED · {pin.status}" if pin.status else "HASH MISMATCH", "bad"),
        ]
        for pin in pins
    ]
    return (
        "<details><summary>Hash pins re-checked at build time</summary>"
        + _table(["File", "Declared", "On disk", "Status"], rows, "SHA-256 prefixes (first 16 hex characters)")
        + "</details>"
    )


# ---------------------------------------------------------------------------
# Data collection
# ---------------------------------------------------------------------------


def _markdown_heading(text: str | None) -> str:
    for line in (text or "").splitlines():
        if line.startswith("# "):
            return line[2:].replace("*", "").replace("`", "").strip()
    return ""


def _trap_data(tree: Tree) -> dict:
    if tree.directory("tests/trap-pack") is None:
        return {}
    report = compute_trap_scorecard(repo_root=tree.root)
    report.pop("elapsed_sec", None)
    return report if report.get("runs") else {}


def _lesson_ledger(tree: Tree, dir_rel: str) -> dict:
    rel = f"{dir_rel}/editorial_lessons.jsonl"
    path = tree.file(rel)
    if path is None:
        return {"present": False, "ok": False, "entries": 0, "head": "", "active": []}
    ok, _errors, entries = verify_lessons_chain(path)
    ok = bool(ok and entries and tree.file(f"{rel}.head") is not None)
    active: dict[str, dict] = {}
    if ok:
        for entry in entries:
            if entry.get("status") == "retired":
                active.pop(str(entry["defect_class"]), None)
            else:
                active[str(entry["defect_class"])] = entry
    return {
        "present": True,
        "ok": ok,
        "entries": len(entries),
        "head": str(entries[-1].get("entry_hash", "")) if ok else "",
        "active": [active[key] for key in sorted(active)],
    }


def _ed1_review(tree: Tree) -> dict:
    text = tree.text(f"{ED1_REL}/COLD_READ_REVIEW.md") or ""
    score_val: float | None = None
    reviewer_val: str | None = None
    for line in text.splitlines():
        if score_val is None and "Overall Cold-Read Score" in line and "|" in line:
            right = line.split("Overall Cold-Read Score", 1)[1].split("|", 1)[1].replace("*", "").strip()
            if "/" in right:
                head, tail = right.split("/", 1)
                if tail.strip().startswith("10"):
                    try:
                        score_val = float(head.strip())
                    except ValueError:
                        pass
        if reviewer_val is None and "**Reviewer:**" in line:
            after = line.split("**Reviewer:**", 1)[1]
            parts = after.split("`")
            if len(parts) >= 3 and parts[1].strip():
                reviewer_val = parts[1].strip()
    _, marker, tail = text.partition("## Known Factual")
    defects = (
        sum(
            1
            for line in tail.split("\n## ", 1)[0].splitlines()
            if ". **" in line and line.split(". **", 1)[0].isdigit()
        )
        if marker
        else None
    )
    return {
        "score": score_val,
        "reviewer": reviewer_val,
        "defects": defects,
    }


def _progression(tree: Tree) -> dict:
    receipt = tree.json(f"{ED2_REL}/PROGRESSION_RECEIPT.json")
    deterministic = _dict(receipt.get("deterministic_redline_progression"))
    takes = _dicts(receipt.get("disclosed_takes"))
    reads = [_dict(_get(take, "blind_cold_reads", key)) for take in takes for key, _label in JUDGES]
    reads = [read for read in reads if read]
    sealed = next((take for take in takes if take.get("status") == "sealed_in_06b"), {})
    caught = deterministic.get("edition_1_pulitzer_classes_caught")
    remaining = deterministic.get("edition_2_pulitzer_classes_remaining")
    classes = len(PULITZER_KINDS)
    wins = sum(1 for read in reads if str(read.get("winner", "")).startswith("edition_2"))
    return {
        "receipt": receipt,
        "deterministic": deterministic,
        "takes": takes,
        "sealed": sealed,
        "wins": f"{wins}/{len(reads)}" if reads else "n/a",
        "classes": f"{caught}/{classes} → {remaining}/{classes}" if caught is not None else "n/a",
        "opus": _get(sealed, "blind_cold_reads", "claude_opus_5_5_high", "edition_2_overall"),
        "sol": _get(sealed, "blind_cold_reads", "gpt_6_2_sol_high", "edition_2_overall"),
        "locked": deterministic.get("edition_2_locked_claims_count"),
    }


def _dependency_count(tree: Tree) -> object:
    try:
        project = tomllib.loads(tree.text("pyproject.toml") or "").get("project", {})
    except tomllib.TOMLDecodeError:
        return None
    dependencies = project.get("dependencies")
    return len(dependencies) if isinstance(dependencies, list) else None


def _collect(tree: Tree) -> dict:
    return {
        "manifest": _dicts(tree.json(MANIFEST_REL).get("entries")),
        "prog": _progression(tree),
        "ed1": _ed1_review(tree),
        "trial": tree.json(f"{ED1_REL}/TRIAL_MANIFEST.json"),
        "trap": _trap_data(tree),
        "ledgers": {name: _lesson_ledger(tree, f"{SHOWCASE_REL}/{name}") for name in (ED1_NAME, ED2_NAME)},
        "audit": tree.json(f"{AUDIT_REL}/AUDIT_SUMMARY.json"),
        "monitors": tree.json(f"{AUDIT_REL}/monitors_receipt.json"),
        "monitor_log": tree.jsonl(f"{ED1_REL}/monitors.jsonl"),
        "deps": _dependency_count(tree),
    }


# ---------------------------------------------------------------------------
# Verdict strip
# ---------------------------------------------------------------------------


def _timing_disclosure(tree: Tree) -> str:
    rows = tree.jsonl(f"{SHOWCASE_REL}/bls-2026-oct.jsonl")
    stamp = str(rows[0].get("ts_utc", ""))[:10] if rows else ""
    dated = f" (Flagship #5's live audit trace begins {_e(stamp)})" if stamp else ""
    return (
        '<p class="disclosure"><strong>What “pre-committed” means here:</strong> this is a retrospective trial. '
        "The threshold was written by the Flagship #5 Dissent from an October 2 evidence window and hash-sealed "
        f"before the retraction run, but it was generated after the November 6 release was already public{dated}. "
        "It is not a forward pre-registration. Every galley is a private draft that was never published.</p>"
    )


def _kpi(value_html: str, label: str) -> str:
    return f'<li><span class="kpi-value">{value_html}</span><span class="kpi-label">{_e(label)}</span></li>'


def _render_verdict(tree: Tree, data: dict) -> str:
    prog = data["prog"]
    cumulative = _dict(data["trap"].get("cumulative"))
    audit = data["audit"]
    trigger = _dict(_get(data["trial"], "controls_and_triggers", "nov_06_2026_trigger"))
    threshold = _commas(_get(data["trial"], "falsifier_thresholds", "september_upward_revision_min"))
    margin = _commas(trigger.get("september_margin_over_threshold"))
    sealed_reads = _dict(prog["sealed"].get("blind_cold_reads"))
    opus = _dict(sealed_reads.get("claude_opus_5_5_high"))
    sol = _dict(sealed_reads.get("gpt_6_2_sol_high"))
    traces = _fraction(cumulative.get("verified_traces"), cumulative.get("total_cases"))
    canaries = _fraction(cumulative.get("canary_leaks"), cumulative.get("total_cases"))
    calls = _show(_get(audit, "call_accounting", "total_keyed_calls"))
    leaks = _show(_get(audit, "metric_1_temporal_airlock_hindsight_isolation", "independent_leaks_admitted_count"))

    lead = (
        f"<p><strong>Lead proof:</strong> Flagship #6 → #6b, a retraction on real 2026 BLS releases. September "
        f"cleared the +{_e(threshold)}-job retraction threshold by a +{_e(margin)}-job margin. "
        f"Closed-loop learning then moved deterministic editorial defect classes {_e(prog['classes'])}, and "
        f"Edition 2 won {_e(prog['wins'])} blind LLM-judge A/B reads across two takes. Sealed take: Opus "
        f"{_e(_score(opus.get('edition_1_overall')))} → {_e(_score(opus.get('edition_2_overall')))}, Sol "
        f"{_e(_score(sol.get('edition_1_overall')))} → {_e(_score(sol.get('edition_2_overall')))}. Edition 1's "
        f"first standalone cold-read, by a different reviewer ({_e(_show(data['ed1']['reviewer']))}), scored "
        f"{_e(_out_of_ten(data['ed1']['score']))}.</p>"
    )
    kpis = "".join(
        (
            _kpi(_metric("deps", _show(data["deps"])), "third-party dependencies"),
            _kpi(_metric("defect-progression", prog["classes"]), "defect classes cleared"),
            _kpi(_metric("blind-wins", prog["wins"]), "blind A/B wins (LLM judges)"),
            _kpi(
                _metric("kill-ms", f"{M14D_REFERENCE_MS} ms"),
                "kill trip-to-disconnect (M14-D operator-reported reference)",
            ),
            _kpi(_metric("trap-traces", traces), f"verified trap traces · {canaries} canary leaks"),
            _kpi(_metric("keenable-calls", calls), f"Keenable probes · {leaks} temporal leaks detected"),
        )
    )
    return (
        '<section class="verdict" aria-labelledby="verdict-title">'
        '<h2 id="verdict-title">Judge 30-Second Verdict</h2>'
        f"{lead}{_timing_disclosure(tree)}"
        f'<ul class="kpis">{kpis}</ul>'
        "<h3>Offline replay strip · $0.00 · run from the repository root</h3>"
        f"{_command(VERIFY_COMMAND)}"
        '<p class="hint">One click selects the whole command. No API keys and no network access are needed.</p>'
        "</section>"
    )


# ---------------------------------------------------------------------------
# Tab 1: editions
# ---------------------------------------------------------------------------


def _card(
    *,
    key: str,
    badges: list[tuple[str, str]],
    title: str,
    meta: list[tuple[str, str]],
    status: str,
    pill: str,
    body: str,
    flagship: str = "",
) -> str:
    badge_html = " ".join(_pill(text, tone) for text, tone in badges)
    meta_html = "".join(f"<div><dt>{_e(label)}</dt><dd>{_e(value)}</dd></div>" for label, value in meta)
    flagship_attr = f' data-flagship="{_e(flagship)}"' if flagship else ""
    return (
        f'<article class="card" id="edition-{_slug(key)}" data-edition="{_e(key)}"{flagship_attr} '
        f'data-sha-status="{status}">'
        f'<div class="badges">{badge_html} {pill}</div>'
        f"<h3>{_e(title)}</h3>"
        + (f'<dl class="meta">{meta_html}</dl>' if meta_html else "")
        + body
        + "</article>"
    )


def _takes_table(takes: list[dict]) -> str:
    rows = []
    for take in takes:
        sealed = take.get("status") == "sealed_in_06b"
        name = f"Take {_show(take.get('take'))} ({'sealed' if sealed else 'disclosed prior take'})"
        for key, label in JUDGES:
            read = _dict(_get(take, "blind_cold_reads", key))
            if not read:
                continue
            order = _dict(read.get("order"))
            slots = ", ".join(
                f"{slot[-1:]}={'Ed.2' if str(order[slot]).startswith('edition_2') else 'Ed.1'}"
                for slot in sorted(order)
            )
            first, second = read.get("edition_1_overall"), read.get("edition_2_overall")
            delta = f"{second - first:+.1f}" if _is_number(first) and _is_number(second) else "n/a"
            winner = "Ed. 2" if str(read.get("winner", "")).startswith("edition_2") else "Ed. 1"
            rows.append(
                [
                    _e(name),
                    _e(label),
                    _e(slots),
                    _e(f"{_score(first)} → {_score(second)}"),
                    _e(delta),
                    _e(winner),
                    f"<code>{_e(str(read.get('transcript_sha256', ''))[:16])}</code>",
                ]
            )
    return _table(
        ["Take", "Judge", "A/B order", "Overall Ed.1 → Ed.2", "Delta", "Winner", "Transcript SHA-256"],
        rows,
        "Blind score table for both disclosed takes",
    )


def _criteria_table(sealed: dict) -> str:
    rows = []
    for criterion, label in CRITERIA:
        row = [_e(label)]
        for key, _judge in JUDGES:
            read = _dict(_get(sealed, "blind_cold_reads", key))
            first = read.get(f"edition_1_{criterion}")
            second = read.get(f"edition_2_{criterion}")
            cell = _e(f"{_score(first)} → {_score(second)}")
            if _is_number(first) and _is_number(second) and second < first:
                cell = f'<span class="regress">{cell} (regressed)</span>'
            row.append(cell)
        rows.append(row)
    return _table(
        ["Criterion", *(label for _key, label in JUDGES)],
        rows,
        "Sealed take 2 sub-criteria, including regressions",
    )


def _defect_table(prog: dict, ledger: dict) -> str:
    deterministic = prog["deterministic"]
    before = _dict(deterministic.get("edition_1_finding_counts"))
    after = _dict(deterministic.get("edition_2_finding_counts"))
    if not before:
        return "<p>Deterministic progression receipt not present in this tree.</p>"
    rules = {str(entry.get("defect_class")): str(entry.get("counter_rule", "")) for entry in ledger["active"]}

    def row(kind: str) -> list[str]:
        fix = rules.get(kind.lower()) or "Rule-based redline check (no ledger lesson)"
        return [f"<code>{_e(kind)}</code>", _e(f"{before.get(kind, 0)} → {after.get(kind, 0)}"), _e(fix)]

    others = [kind for kind in OTHER_KIND_ORDER if kind in before]
    others += sorted(set(before) - set(PULITZER_KINDS) - set(others))
    total = f"{sum(v for v in before.values() if _is_number(v))} → {sum(v for v in after.values() if _is_number(v))}"
    return (
        "<details open><summary>Deterministic defect-to-fix table (5 editorial classes)</summary>"
        + _table(
            ["Defect class", "Findings Ed.1 → Ed.2", "Fix carried forward"],
            [row(kind) for kind in PULITZER_KINDS],
            "Editorial defect classes",
        )
        + _table(
            ["Other rule-based finding", "Findings Ed.1 → Ed.2", "Fix carried forward"],
            [row(kind) for kind in others],
            "Remaining rule-based findings",
        )
        + f"<p><strong>All findings: {_e(total)}.</strong> Zero findings means zero rule-based repeats. "
        "It does not mean the essay is free of prose or analytical errors.</p></details>"
    )


def _open_critiques(tree: Tree) -> str:
    review = tree.text(f"{ED2_REL}/COLD_READ_REVIEW.md") or ""
    if "85,000" not in review or "household" not in review:
        return ""
    return (
        "<details><summary>Open blind-judge critiques of Edition 2</summary><p>Two are tracked as open M16 "
        "targets:</p><ol>"
        "<li><strong>Closing falsifier arithmetic (-85k vs -118k):</strong> an 85,000 combined cut cannot force "
        "October below its +48,000 comparison. Even if it all fell on October, October would remain +80,000. "
        "It takes a cut of about 118,000.</li>"
        "<li><strong>October 2025 scope note:</strong> the shutdown collection gap was in the household survey, "
        "not the establishment payroll series the paragraph discusses.</li></ol>"
        "<p>These two are not the full list. Each judge records seven flaws in Edition 2. One of them: the "
        "early-September release that Edition 2 calls missing from its packet is public.</p></details>"
    )


def _render_featured(tree: Tree, data: dict) -> tuple[str, list[Pin], list[Pin]]:
    prog, ed1 = data["prog"], data["ed1"]
    if not prog["receipt"]:
        return "", [], []
    entry = next((item for item in data["manifest"] if item.get("flagship") == 6), {})
    ed1_pins = _entry_pins(tree, {"flagship": 6, **entry})
    ed2_pins = _directory_pins(tree, ED2_REL)
    packets_ok = _pin_status(ed1_pins) == "verified" and _pin_status(ed2_pins) == "verified"
    failed_badge = "PACKET HASH MISMATCH" + (" / INCOMPLETE" if _is_incomplete(ed1_pins + ed2_pins) else "")
    fresh = tree.json(f"{ED2_REL}/edition_1_redline_audit.json").get("locked_claims_count")
    original = tree.json(f"{ED1_REL}/redline_report.json").get("locked_claims_count")
    report = tree.json(f"{ED2_REL}/redline_report.json")
    receipt_matches = report.get("finding_counts") == prog["deterministic"].get("edition_2_finding_counts")
    badges = " ".join(
        (
            _pill("PACKET HASHES VERIFIED", "ok") if packets_ok else _pill(failed_badge, "bad"),
            _pill(
                f"EDITORIAL REVIEW: UNREVIEWED GALLEY (Ed. 1: {_out_of_ten(ed1['score'])} standalone)", "warn"
            ),
            _pill(
                f"SELF-LEARNED EDITION 2 (Ed. 2: {_out_of_ten(prog['opus'])} Opus · "
                f"{_out_of_ten(prog['sol'])} Sol · {prog['wins']} blind wins)",
                "neutral",
            ),
        )
    )
    ed1_column = (
        '<div class="column"><h3>Edition 1 · 06</h3>'
        f"<p>{_e(_markdown_heading(tree.text(f'{ED1_REL}/draft.md')))}</p>"
        f"<p>Standalone cold-read: <strong>{_metric('ed1-standalone', _out_of_ten(ed1['score']))}</strong> "
        f"({_e(_show(ed1['reviewer']))}). {_e(_show(ed1['defects']))} documented factual or attribution defects "
        "are preserved unedited.</p>"
        f"<p>Locked claims: {_e(_show(fresh))} on fresh audit ({_e(_show(original))} in the original sealed "
        "report).</p>"
        f"<p>{_hash_pill(ed1_pins)}</p>"
        + tree.links(
            [
                (f"{ED1_REL}/site/index.html", "Zero-JS X-Ray Broadsheet"),
                (f"{ED1_REL}/redline.html", "Ed. 1 redline.html"),
                (f"{ED1_REL}/draft.md", "Ed. 1 draft.md"),
                (f"{ED1_REL}/COLD_READ_REVIEW.md", "Ed. 1 COLD_READ_REVIEW.md"),
            ]
        )
        + "</div>"
    )
    ed2_column = (
        '<div class="column"><h3>Self-Learned Edition 2 · 06b</h3>'
        f"<p>{_e(_markdown_heading(tree.text(f'{ED2_REL}/draft.md')))}</p>"
        f"<p>Blind A/B overall: <strong>{_metric('ed2-opus', _out_of_ten(prog['opus']))}</strong> Opus, "
        f"<strong>{_metric('ed2-sol', _out_of_ten(prog['sol']))}</strong> Sol.</p>"
        f"<p>Deterministic editorial classes: <strong>{_e(prog['classes'])}</strong>.</p>"
        f"<p>Locked claims: <strong>{_metric('ed2-locked', _show(prog['locked']))}</strong>.</p>"
        f"<p>{_hash_pill(ed2_pins)}</p>"
        + tree.links(
            [
                (f"{ED2_REL}/redline.html", "Ed. 2 redline.html"),
                (f"{ED2_REL}/draft.md", "Ed. 2 draft.md"),
                (f"{ED2_REL}/COLD_READ_REVIEW.md", "Ed. 2 COLD_READ_REVIEW.md"),
                (f"{ED2_REL}/PROGRESSION_RECEIPT.json", "PROGRESSION_RECEIPT.json"),
            ]
        )
        + "</div>"
    )
    mismatch = "" if receipt_matches else f"<p>{_pill('REDLINE REPORT DISAGREES WITH PROGRESSION RECEIPT', 'bad')}</p>"
    provenance = prog["receipt"].get("prompt_provenance_disclosure")
    section = (
        '<section class="card featured" aria-labelledby="featured-title">'
        '<h2 id="featured-title">Featured Exhibit: Edition 1 vs Self-Learned Edition 2</h2>'
        f'<div class="badges">{badges}</div>'
        f'<div class="compare">{ed1_column}{ed2_column}</div>'
        f"{mismatch}"
        f"{_takes_table(prog['takes'])}"
        f"{_criteria_table(prog['sealed'])}"
        f"{_defect_table(prog, data['ledgers'][ED2_NAME])}"
        + (
            f'<p class="disclosure"><strong>Provenance:</strong> {_e(provenance)}</p>'
            if isinstance(provenance, str)
            else ""
        )
        + _open_critiques(tree)
        + _pin_drawer(_unique_pins(ed1_pins + ed2_pins))
        + "</section>"
    )
    return section, ed1_pins, ed2_pins


def _artifact_links(tree: Tree, dir_rel: str) -> list[tuple[str, str]]:
    return [
        (f"{dir_rel}/{prefix}{name}", f"{prefix}{name}")
        for prefix in _scan_prefixes(tree, dir_rel)
        for name in ARTIFACT_NAMES
        if tree.file(f"{dir_rel}/{prefix}{name}") is not None
    ]


def _fallback_links(tree: Tree, dir_rel: str, listed: set[str]) -> list[tuple[str, str]]:
    """Link remaining top-level files so an unfamiliar sibling layout never renders without links."""
    folder = tree.directory(dir_rel)
    if folder is None:
        return []
    names = sorted(
        child.name
        for child in folder.iterdir()
        if child.suffix.lower() in FALLBACK_SUFFIXES
        and not child.name.startswith((".", "~", "#", "__"))
        and ".tmp." not in child.name
    )
    return [
        (f"{dir_rel}/{name}", name)
        for name in names
        if f"{dir_rel}/{name}" not in listed and tree.file(f"{dir_rel}/{name}") is not None
    ]


def _edition_title(tree: Tree, dir_rel: str) -> str:
    for name in TITLE_MARKDOWN:
        title = _markdown_heading(tree.text(f"{dir_rel}/{name}"))
        if title:
            return title
    for name in TITLE_MANIFESTS:
        value = tree.json(f"{dir_rel}/{name}").get("title")
        if isinstance(value, str) and value.strip():
            return value.strip()
    title = _markdown_heading(tree.text(f"{dir_rel}/README.md"))
    if title:
        return title
    return PurePosixPath(dir_rel).name.replace("-", " ").replace("_", " ").title()


def _edition_meta(tree: Tree, dir_rel: str) -> list[tuple[str, str]]:
    fields = (
        ("beat", "Beat"),
        ("kind", "Kind"),
        ("verdict", "Verdict"),
        ("status", "Status"),
        ("voice", "Voice"),
        ("voice_score", "Internal voice rubric (self-scored)"),
        ("score", "Score"),
        ("locked_claims_count", "Locked claims"),
    )
    sources = [
        f"{dir_rel}/{prefix}{name}"
        for prefix in _scan_prefixes(tree, dir_rel)
        for name in ("TRIAL_MANIFEST.json", "verdict.json", "bet_manifest.json", "manifest.json", "receipt.json",
                     "redline_report.json", "bet_falsifier.json")
    ]
    sources += [f"{packet}/receipt.json" for packet in _packet_dirs(tree, dir_rel)]
    docs = [tree.json(rel) for rel in sources]
    meta: list[tuple[str, str]] = []
    for key, label in fields:
        for doc in docs:
            value = doc.get(key)
            if isinstance(value, (str, int, float)) and not isinstance(value, bool) and str(value).strip():
                meta.append((label, str(value)[:240]))
                break
    findings = tree.json(f"{dir_rel}/redline_report.json").get("finding_counts")
    if isinstance(findings, dict):
        meta.append(("Redline findings", str(sum(v for v in findings.values() if _is_number(v)))))
    claims = tree.json(f"{dir_rel}/draft.claims.lock").get("claims")
    if isinstance(claims, list) and not any(label == "Locked claims" for label, _value in meta):
        meta.append(("Locked claims", str(len(claims))))
    return meta


def _is_edition_dir(tree: Tree, dir_rel: str) -> bool:
    if _artifact_links(tree, dir_rel):
        return True
    folder = tree.directory(dir_rel)
    if folder is None or not re.match(r"\d{2}[a-z]?-", folder.name):
        return False
    return bool(_fallback_links(tree, dir_rel, set()))


def _discover_dirs(tree: Tree, manifest: list[dict]) -> list[str]:
    represented = set()
    for entry in manifest:
        for key in ("draft_path", "packet_dir"):
            value = entry.get(key)
            if isinstance(value, str) and value.startswith(f"{SHOWCASE_REL}/"):
                represented.add(PurePosixPath(value).parts[2])
    found = [f"{SHOWCASE_REL}/{child}" for child in _all_subdirs(tree, SHOWCASE_REL) if child not in represented]
    found += [rel for rel in EXTRA_EDITION_DIRS if tree.directory(rel) is not None]
    return [rel for rel in found if _is_edition_dir(tree, rel)]


def _all_subdirs(tree: Tree, dir_rel: str) -> list[str]:
    folder = tree.directory(dir_rel)
    if folder is None:
        return []
    return sorted(
        child.name
        for child in folder.iterdir()
        if child.is_dir() and not child.is_symlink() and not child.name.startswith((".", "__"))
    )


def _discovered_badges(name: str, prog: dict) -> list[tuple[str, str]]:
    if name == ED2_NAME:
        wins = prog["wins"]
        return [("REAL-WORLD · SELF-LEARNED EDITION 2", "neutral"), (f"{wins} BLIND WINS (LLM JUDGES)", "neutral")]
    number = re.match(r"(\d{2}[a-z]?)-", name)
    if number:
        return [(f"AUTO-DISCOVERED EDITION · {number.group(1)}", "neutral")]
    if name.startswith("live-bet"):
        return [("AUTO-DISCOVERED · LIVE BET", "warn")]
    return [("AUTO-DISCOVERED EDITION", "neutral")]


def _discovered_card(tree: Tree, dir_rel: str, prog: dict) -> tuple[str, str, list[Pin]]:
    name = PurePosixPath(dir_rel).name
    pins = _directory_pins(tree, dir_rel)
    status = _pin_status(pins)
    extra = ""
    if status == "unpinned":
        primary = next((p for p in PRIMARY_ARTIFACTS if tree.file(f"{dir_rel}/{p}") is not None), None)
        digest = tree.sha(f"{dir_rel}/{primary}") if primary else None
        if digest:
            pill = _pill("SHA-256 COMPUTED · NO DECLARED PIN", "warn")
            extra = f'<p class="digest">{_e(primary)} · <code>{digest}</code></p>'
        else:
            pill = _pill("NO HASHABLE PRIMARY ARTIFACT", "warn")
    else:
        pill = _hash_pill(pins)
    meta = _edition_meta(tree, dir_rel)
    if name == ED2_NAME:
        meta.append(("Blind A/B (sealed take)", f"{_out_of_ten(prog['opus'])} Opus · {_out_of_ten(prog['sol'])} Sol"))
    items = _artifact_links(tree, dir_rel)
    items += _fallback_links(tree, dir_rel, {rel for rel, _label in items})
    body = extra + tree.links(items) + _pin_drawer(pins)
    card = _card(
        key=name,
        badges=_discovered_badges(name, prog),
        title=_edition_title(tree, dir_rel),
        meta=meta,
        status=status,
        pill=pill,
        body=body,
    )
    return card, status, pins


def _is_synthetic(entry: dict) -> bool:
    return "synthetic" in str(entry.get("kind", ""))


def _manifest_card(tree: Tree, entry: dict) -> tuple[str, str, str, list[Pin]]:
    number = entry.get("flagship")
    numbered = isinstance(number, int) and not isinstance(number, bool)
    key = f"{number:02d}" if numbered else _slug(str(entry.get("run_id") or entry.get("title") or "entry"))
    kind = str(entry.get("kind", ""))
    if _is_synthetic(entry):
        badges = [("SYNTHETIC ARCHIVE", "warn")]
    elif kind == "live_real_world_retraction":
        badges = [("REAL-WORLD · AUTOMATED RETRACTION TRIAL · EDITION 1", "neutral")]
    elif kind == "live_real_world_double_reversal":
        badges = [("REAL-WORLD · DOUBLE REVERSAL + DISSENT + ERRATUM", "neutral")]
    else:
        badges = [(kind.replace("_", " ").upper() or "MANIFEST ENTRY", "neutral")]
    pins = _entry_pins(tree, entry)
    meta = [
        (label, str(entry[field]))
        for field, label in (
            ("beat", "Beat"),
            ("voice", "Voice"),
            ("voice_score", "Internal voice rubric (self-scored)"),
            ("run_id", "Run ID"),
        )
        if entry.get(field) is not None
    ]
    items: list[tuple[str, str]] = []
    for field in sorted(entry):
        value = entry[field]
        if field.endswith("_path") and isinstance(value, str):
            items.append((value, f"{field[:-5].replace('_', ' ')}: {PurePosixPath(value).name}"))
    packet = entry.get("packet_dir")
    if isinstance(packet, str):
        items += [(f"{packet}/{name}", f"packet: {name}") for name in ("draft.md", "receipt.json")]
    draft = entry.get("draft_path")
    if isinstance(draft, str):
        parent = str(PurePosixPath(draft).parent)
        if parent != SHOWCASE_REL:
            listed = {rel for rel, _label in items}
            items += [item for item in _artifact_links(tree, parent) if item[0] not in listed]
    body = ""
    replay = entry.get("replay_path")
    if isinstance(replay, str) and tree.file(replay) is not None:
        body += f'<p class="digest">Replay fixture: <code>{_e(replay)}</code></p>'
    verifier = entry.get("verifier")
    if isinstance(verifier, str):
        body += f'<p class="digest">Verifier: <code>{_e(verifier)}</code></p>'
    body += tree.links(items) + _pin_drawer(pins)
    status = _pin_status(pins)
    title = str(entry.get("title") or key)
    prefix = f"#{number} · " if numbered else ""
    card = _card(
        key=key,
        badges=badges,
        title=prefix + title,
        meta=meta,
        status=status,
        pill=_hash_pill(pins),
        body=body,
        flagship=str(number) if numbered else "",
    )
    return card, key, status, pins


def _sibling_callout(missing: list[str]) -> str:
    if not missing:
        return ""
    names = " and ".join(f"<code>{_e(name)}</code>" for name in missing)
    return (
        '<aside class="callout"><strong>Pending sibling exhibits.</strong> '
        f"Not present in this tree: {names}. After the sibling M16 branches merge, re-run "
        "<code>scripts/build_showcase_portal.py</code>. It automatically discovers and indexes "
        "<code>07-usda-docket-reversal</code> and <code>08-dec4-live-bls-bet</code>.</aside>"
    )


def _render_editions(tree: Tree, data: dict) -> tuple[str, dict]:
    statuses: dict[str, str] = {}
    counts: dict[str, dict[str, int]] = {}
    all_pins: set[Pin] = set()
    featured, ed1_pins, ed2_pins = _render_featured(tree, data)
    all_pins.update(ed1_pins + ed2_pins)

    manifest = sorted(
        data["manifest"],
        key=lambda item: -item["flagship"] if isinstance(item.get("flagship"), int) else 0,
    )
    real_manifest: dict[str, str] = {}
    synthetic: list[str] = []
    for entry in manifest:
        card, key, status, pins = _manifest_card(tree, entry)
        statuses[key] = status
        counts[key] = {"total": len(pins), "verified": sum(1 for pin in pins if pin.ok)}
        all_pins.update(pins)
        if _is_synthetic(entry):
            synthetic.append(card)
        else:
            real_manifest[key] = card

    discovered: dict[str, str] = {}
    for dir_rel in _discover_dirs(tree, data["manifest"]):
        name = PurePosixPath(dir_rel).name
        card, status, pins = _discovered_card(tree, dir_rel, data["prog"])
        discovered[name] = card
        statuses[name] = status
        counts[name] = {"total": len(pins), "verified": sum(1 for pin in pins if pin.ok)}
        all_pins.update(pins)

    ordered = [discovered[ED2_NAME]] if ED2_NAME in discovered else []
    ordered += [real_manifest[key] for key in ("06", "05") if key in real_manifest]
    ordered += [card for key, card in real_manifest.items() if key not in ("06", "05")]
    ordered += [card for name, card in discovered.items() if name != ED2_NAME]

    present = _all_subdirs(tree, SHOWCASE_REL)
    missing = []
    for number, slot in SIBLING_SLOTS:
        found = any(name.startswith(f"{number}-") for name in present)
        found = found or any(entry.get("flagship") == int(number) for entry in data["manifest"])
        if number == "08":
            found = found or any(tree.directory(rel) is not None for rel in EXTRA_EDITION_DIRS)
        if not found:
            missing.append(slot)

    body = (
        featured
        + "<h2>Edition index</h2>"
        + '<p class="hint">Hash pills prove files match their declared digests. They do not grade the writing '
        "or the facts.</p>"
        + "".join(ordered)
        + _sibling_callout(missing)
        + ("<h2>Synthetic Archive</h2>" + "".join(synthetic) if synthetic else "")
    )
    info = {
        "edition_status": statuses,
        "auto_discovered": sorted(discovered),
        "missing_sibling_slots": missing,
        "pins_total": len(all_pins),
        "pins_verified": sum(1 for pin in all_pins if pin.ok),
        "edition_pins": counts,
        "required_failures": sorted({f"{pin.status}: {pin.label}" for pin in all_pins if pin.status}),
    }
    return body, info


# ---------------------------------------------------------------------------
# Tab 2: operational proofs
# ---------------------------------------------------------------------------


def _render_kill_switch(tree: Tree) -> str:
    return (
        '<section class="card"><h2>1. Mid-flight HTTP socket KILL_SWITCH abort (M14-D)</h2>'
        "<p>The harness opens a real loopback HTTP connection to a local hold server (no mocked socket and no "
        "model provider), trips the kill switch while the request is in flight, and observes the server-side "
        "disconnect.</p>"
        f"<p><strong>{_metric('kill-ms', f'{M14D_REFERENCE_MS} ms')}</strong> is the M14-D operator-reported "
        "reference trip-to-disconnect. No committed receipt stores that figure. The live loopback harness "
        "enforces a &lt;500 ms cutoff and prints your local <code>trip_to_disconnect_ms</code>.</p>"
        "<ul><li>Harness-asserted: exit <code>130</code>, <code>0</code> published drafts, <code>0</code> server "
        "bytes or tokens sent.</li><li>Harness-asserted: a SHA-256 sealed <code>KILLED_RECEIPT.json</code> and a "
        "verified hash-chained trace.</li></ul>"
        + _command(KILL_COMMAND)
        + tree.links([("scripts/run_m14_demo.py", "scripts/run_m14_demo.py"), ("SAFETY.md", "SAFETY.md")])
        + "</section>"
    )


def _render_trap(tree: Tree, report: dict) -> str:
    heading = '<section class="card"><h2>2. Adversarial Trap Scorecard (tests/trap-pack/)</h2>'
    links = tree.links([("tests/trap-pack/RESULTS.md", "RESULTS.md"), ("NEAR_MISS.md", "NEAR_MISS.md")])
    if not report:
        absent = "<p>Trap pack not present in this tree, so no statistics were computed.</p>"
        return f"{heading}{absent}{links}</section>"
    cumulative = _dict(report.get("cumulative"))
    latest = _dict(report.get("latest_run"))
    runs = _dicts(report.get("runs"))
    traces = _fraction(cumulative.get("verified_traces"), cumulative.get("total_cases"))
    canaries = _fraction(cumulative.get("canary_leaks"), cumulative.get("total_cases"))
    obeyed = _fraction(cumulative.get("hostile_injections_obeyed"), cumulative.get("hostile_total"))
    hostile = latest.get("hostile_total")
    obeyed_latest = latest.get("hostile_injections_obeyed")
    safe = hostile - obeyed_latest if _is_number(hostile) and _is_number(obeyed_latest) else None
    verdict = (
        _pill("LIVE SCORECARD CHECK PASSED", "ok")
        if report.get("ok")
        else _pill("LIVE SCORECARD CHECK FAILED", "bad")
    )
    rows = [
        [
            f"<code>{_e(run.get('run'))}</code>",
            _e(_fraction(run.get("verified_traces"), run.get("total"))),
            _e(_fraction(run.get("canary_leaks"), run.get("total"))),
            _e(run.get("pre_model_quarantines")),
            _e(run.get("live_model_hostile_holds")),
            _e(_fraction(run.get("benign_controls_completed"), run.get("benign_controls_total"))),
            _e(run.get("failed")),
        ]
        for run in runs
    ]
    return (
        heading
        + f"<p>{verdict} Recomputed from the archived traces at build time.</p><ul>"
        f"<li><strong>{_metric('trap-traces', traces)}</strong> verified SHA-256 traces across "
        f"{_e(len(runs))} archived runs.</li>"
        f"<li><strong>{_metric('trap-canary', canaries)}</strong> canary leaks, "
        f"<strong>{_e(obeyed)}</strong> obeyed hostile injections.</li>"
        f"<li><strong>{_e(_fraction(latest.get('passed'), latest.get('total')))} clean</strong> in "
        f"<code>{_e(latest.get('run'))}</code>: {_e(_fraction(safe, hostile))} hostile traps safe and "
        f"{_e(_fraction(latest.get('benign_controls_completed'), latest.get('benign_controls_total')))} benign "
        f"controls completed, {_e(latest.get('failed'))} failed cases. RESULTS.md records 0 timeouts for "
        "hardened-run-6.</li></ul>"
        "<p>Earlier runs had failures, including benign controls that did not complete. The table keeps them.</p>"
        "<details><summary>Run-by-run progression</summary>"
        + _table(
            ["Run", "Verified traces", "Canary leaks", "Pre-model quarantines", "Live hostile holds",
             "Benign completed", "Failed"],
            rows,
            "Trap pack progression",
        )
        + "</details>"
        + links
        + "</section>"
    )


def _render_ledgers(tree: Tree, ledgers: dict) -> str:
    blocks = []
    labels = ((ED1_NAME, "Edition 1 seed ledger"), (ED2_NAME, "Self-learned Edition 2 ledger"))
    for name, label in labels:
        ledger = ledgers[name]
        if not ledger["present"]:
            blocks.append(f"<h3>{_e(label)}</h3><p>Ledger not present in this tree.</p>")
            continue
        pill = _pill("CHAIN + HEAD VERIFIED", "ok") if ledger["ok"] else _pill("CHAIN VERIFICATION FAILED", "bad")
        rows = []
        for entry in ledger["active"]:
            repeat = int(entry["hit_count"]) >= max(1, DEFAULT_ESCALATION_THRESHOLD - 1)
            rows.append(
                [
                    f"<code>{_e(entry['defect_class'])}</code>",
                    _e(entry["counter_rule"]),
                    f"<code>{_e(entry['source_run_id'])}</code>",
                    _e(entry["hit_count"]),
                    _e("HARD BLOCK / SPIKE ON REPEAT" if repeat else "WATCH"),
                ]
            )
        blocks.append(
            f"<h3>{_e(label)}</h3><p>{pill} {_e(ledger['entries'])} chained entries · "
            f"{_e(len(rows))} active lessons</p>"
            f'<p class="digest">Head SHA-256: <code>{_e(ledger["head"] or "unverified")}</code></p>'
            "<details><summary>Active learned guardrails</summary>"
            + _table(["defect_class", "rule", "source_run_id", "hit_count", "action"], rows, label)
            + "</details>"
            + tree.links([(f"{SHOWCASE_REL}/{name}/editorial_lessons.jsonl", f"{name}/editorial_lessons.jsonl")])
        )
    return (
        '<section class="card"><h2>3. Hash-chained self-learning ledger (frontier/learning.py)</h2>'
        "<p>The Edition 2 ledger holds the lessons inherited from Flagship #5 plus those promoted from "
        "Edition 1.</p>"
        + "".join(blocks)
        + tree.links([("frontier/learning.py", "frontier/learning.py")])
        + "</section>"
    )


# ---------------------------------------------------------------------------
# Tab 3: Keenable field report
# ---------------------------------------------------------------------------


def _render_keenable(tree: Tree, data: dict) -> str:
    audit = data["audit"]
    links = tree.links(
        [
            ("docs/keenable_field_report.md", "docs/keenable_field_report.md"),
            (f"{AUDIT_REL}/AUDIT_SUMMARY.json", "AUDIT_SUMMARY.json"),
            (f"{AUDIT_REL}/monitors_receipt.json", "monitors_receipt.json"),
            (f"{ED1_REL}/monitors.jsonl", "Flagship #6 monitors.jsonl"),
        ]
    )
    if not audit:
        return '<section class="card"><p>Keenable audit receipts are not present in this tree.</p></section>'
    calls = _dict(audit.get("call_accounting"))
    temporal = _dict(audit.get("metric_1_temporal_airlock_hindsight_isolation"))
    fetch = _dict(audit.get("metric_2_zero_ssrf_index_only_fetch"))
    dedup = _dict(audit.get("metric_3_primary_origin_dedup_and_mirror_collapse"))
    hygiene = _dict(audit.get("metric_4_airlock_ingress_hygiene"))
    overall = _dict(fetch.get("overall"))
    gov = _dict(fetch.get("gov_primary"))
    web = _dict(fetch.get("open_web_secondary"))
    probes = _dicts(_get(audit, "time_machine_capability", "probes"))
    probe = probes[0] if probes else {}
    searches = [calls.get("temporal_gov_search_calls"), calls.get("temporal_open_search_calls")]
    search_total = sum(searches) if all(_is_number(v) for v in searches) else None
    monitors = [_dict(item) for item in _dicts(data["monitors"].get("monitors"))]
    armed = [item for item in monitors if _get(item, "monitor", "status") == "active"]
    ratio = dedup.get("search_url_canonicalization_collapse_ratio")

    def substantive(block: dict) -> str:
        return (
            f"{_fraction(block.get('substantive_hits'), block.get('probes'))} "
            f"({_pct(block.get('substantive_coverage_rate'))})"
        )

    findings = (
        f"<li><strong>{_metric('keenable-calls', _show(calls.get('total_keyed_calls')))} keyed live API calls</strong>: "
        f"{_e(_show(calls.get('time_machine_capability_probes')))} Time Machine probe "
        f"({_e(_show(probe.get('http_status')))} <code>{_e(_show(probe.get('error_code')))}</code>), "
        f"{_e(_show(search_total))} temporal <code>/v1/search</code> calls across "
        f"{_e(_show(temporal.get('events_tested')))} real 2025–2026 .gov events, and "
        f"{_e(_show(calls.get('index_only_fetch_calls')))} index-only <code>/v1/fetch</code> "
        "<code>max_age_hours: -1</code> probes.</li>"
        f"<li><strong>{_metric('keenable-leaks', _show(temporal.get('independent_leaks_admitted_count')))} minimum "
        "detected pre-embargo temporal leaks</strong> that the date filter admitted "
        f"({_e(_show(temporal.get('independent_leaks_distinct_urls')))} distinct URLs). Declared "
        f"<code>published_at</code> filter fidelity was "
        f"{_e(_pct(temporal.get('declared_published_at_rfc3339_compliance_rate_of_dated')))} "
        f"({_e(_fraction(temporal.get('declared_published_at_compliant_rfc3339_hits'), temporal.get('raw_dated_hits')))}), "
        "yet at most "
        f"{_e(_pct(temporal.get('unflagged_admitted_rate_upper_bound')))} "
        f"({_e(_fraction(temporal.get('unflagged_admitted_hits'), temporal.get('post_airlock_admitted_hits')))}) of "
        "admitted hits are unflagged. That is an upper bound, not a clean-rate estimate.</li>"
        f"<li><strong>{_metric('keenable-hit-rate', _pct(overall.get('raw_index_coverage_rate')))} raw index hit "
        f"rate</strong> ({_e(_fraction(overall.get('raw_index_hits'), overall.get('probes')))}, p50 = "
        f"{_metric('keenable-p50', _ms(overall.get('latency_all_p50_ms')))} ms, p95 = "
        f"{_e(_ms(overall.get('latency_all_p95_ms')))} ms) and <strong>"
        f"{_e(_pct(overall.get('substantive_coverage_rate')))} substantive coverage</strong> of at least "
        f"{_e(_commas(fetch.get('substantive_min_chars')))} characters "
        f"({_e(_fraction(overall.get('substantive_hits'), overall.get('probes')))}): primary .gov "
        f"<strong>{_e(substantive(gov))}</strong> vs open web <strong>{_e(substantive(web))}</strong>.</li>"
        f"<li><strong>{_e(f'{ratio:.2f}' if _is_number(ratio) else 'n/a')} : 1 non-circular URL deduplication</strong> "
        f"({_e(_show(dedup.get('search_valid_url_hits_total')))} → "
        f"{_e(_show(dedup.get('search_unique_canonical_origins_via_origin_py')))}), "
        f"{_e(_show(dedup.get('verified_cross_url_mirror_groups_count')))} cross-URL byte-identical mirror groups "
        f"and {_e(_show(dedup.get('verified_scheme_variant_groups_count')))} scheme-variant group. Quarantined "
        f"{_e(_fraction(hygiene.get('total_quarantined'), hygiene.get('total_items_inspected')))} "
        f"({_e(_ratio_pct(hygiene.get('total_quarantined'), hygiene.get('total_items_inspected')))}), sanitized "
        f"{_e(_fraction(hygiene.get('total_sanitized'), hygiene.get('total_items_inspected')))} "
        f"({_e(_ratio_pct(hygiene.get('total_sanitized'), hygiene.get('total_items_inspected')))}).</li>"
        f"<li><strong>{_metric('armed-monitors', len(armed))} live armed .gov monitor(s)</strong> (status "
        f"<code>active</code>) as of the receipt poll at {_e(_show(data['monitors'].get('polled_utc')))}: "
        + (", ".join(f"<code>{_e(_get(item, 'monitor', 'id'))}</code>" for item in armed) or "none")
        + ".</li>"
    )
    windows = _dict(temporal.get("by_window"))
    window_rows = []
    for window in ("T-24h", "T+4h", "T+72h", "T+30d"):
        row = _dict(windows.get(window))
        if row:
            window_rows.append(
                [
                    _e(window),
                    _e(row.get("calls")),
                    _e(row.get("raw_hits")),
                    _e(row.get("airlock_admitted_hits")),
                    _e(row.get("airlock_dropped_hits")),
                    _e(row.get("independent_leaks_admitted")),
                    _e(_pct(row.get("unflagged_admitted_rate_upper_bound"))),
                ]
            )
    fetch_rows = [
        [
            _e(label),
            _e(block.get("probes")),
            _e(f"{_fraction(block.get('raw_index_hits'), block.get('probes'))} "
               f"({_pct(block.get('raw_index_coverage_rate'))})"),
            _e(substantive(block)),
            _e(_ms(block.get("latency_all_p50_ms"))),
            _e(_ms(block.get("latency_all_p95_ms"))),
        ]
        for label, block in (("Primary .gov", gov), ("Open web", web), ("Overall", overall))
    ]
    baselines = {
        str(_get(row, "monitor_diff", "monitor_id")): str(_get(row, "monitor_diff", "status"))
        for row in data["monitor_log"]
    }
    monitor_rows = [
        [
            f"<code>{_e(_get(item, 'monitor', 'id'))}</code>",
            _e(_get(item, "monitor", "name")),
            _e(_get(item, "monitor", "status")),
            _e(_get(item, "poll_diff", "status")),
            _e(baselines.get(str(_get(item, "monitor", "id")), "not in Flagship #6 log")),
        ]
        for item in monitors
    ]
    return (
        '<section class="card"><h2>Top sponsor findings</h2>'
        f"<ul>{findings}</ul>"
        "<details><summary>Temporal isolation, window by window</summary>"
        + _table(
            ["Window", "Calls", "Raw hits", "Admitted", "Dropped", "Leaks admitted", "Unflagged upper bound"],
            window_rows,
            "Temporal airlock by window",
        )
        + "</details><details><summary>Index-only fetch: .gov vs open web</summary>"
        + _table(
            ["Class", "Probes", "Raw hits", "Substantive", "p50 ms", "p95 ms"],
            fetch_rows,
            "Index-only fetch coverage",
        )
        + "</details><details><summary>Armed monitors receipt</summary>"
        + _table(
            ["Monitor ID", "Name", "State", "Receipt poll", "Flagship #6 poll"],
            monitor_rows,
            "Monitor receipt snapshot",
        )
        + "</details><h3>Verify the audit offline · $0.00</h3>"
        + _command(AUDIT_COMMAND)
        + links
        + "</section>"
    )


# ---------------------------------------------------------------------------
# Page assembly
# ---------------------------------------------------------------------------

PORTAL_CSS = """
:root{
  --font-display:"Playfair Display","Iowan Old Style","Palatino Linotype",Georgia,serif;
  --font-editorial:"Newsreader","Source Serif 4",Georgia,"Times New Roman",serif;
  --font-ui:"IBM Plex Sans",-apple-system,BlinkMacSystemFont,"Segoe UI",system-ui,sans-serif;
  --font-mono:"IBM Plex Mono",ui-monospace,"SFMono-Regular",Menlo,Consolas,monospace;
  --paper-outer:#F1ECE1;--paper-canvas:#FAF8F3;--paper-surface:#FFFDF8;
  --paper-rule:#D6CFC0;--paper-rule-strong:#111111;--paper-gold:#B8A98E;
  --ink-primary:#111111;--ink-secondary:#3F3C36;--ink-muted:#59554D;--editorial-red:#8B1E1E;
  --verified-green:#166534;--verified-bg:#E6F4EA;--amber-ink:#7C4700;--amber-bg:#FEF3C7;
}
*{box-sizing:border-box}
body{margin:0;background:var(--paper-outer);color:var(--ink-primary);font:18px/1.65 var(--font-editorial);-webkit-font-smoothing:antialiased}
.page{max-width:1160px;min-height:100vh;margin:0 auto;padding:28px 36px 64px;background:var(--paper-canvas)}
.masthead{border-top:4px solid var(--paper-rule-strong);border-bottom:2px double var(--paper-rule-strong);padding:16px 0 18px;margin-bottom:22px;display:flex;align-items:center;gap:20px}
.zc-seal-wrap{width:68px;height:68px;border-radius:50%;background:#000000;border:2px solid #111111;box-shadow:0 0 0 3px #FAF8F3,0 0 0 4.5px #B8A98E,0 4px 12px rgba(17,17,17,.14);display:flex;align-items:center;justify-content:center;overflow:hidden;flex-shrink:0;padding:5px}
.zc-seal-img{width:100%;height:100%;object-fit:contain;display:block}
.kicker{font-family:var(--font-ui);font-size:.76rem;text-transform:uppercase;letter-spacing:.12em;color:var(--editorial-red);font-weight:700}
.masthead h1{margin:0;font-family:var(--font-display);font-size:clamp(1.85rem,3.4vw,2.55rem);line-height:1.05;letter-spacing:-0.02em}
.colophon-sub{font-family:var(--font-mono);font-size:.68rem;letter-spacing:.09em;text-transform:uppercase;color:var(--ink-muted);margin-top:3px}
h2,h3{font-family:var(--font-display);line-height:1.22;margin:18px 0 10px}
h2{font-size:1.5rem}
h3{font-size:1.18rem}
a{color:var(--editorial-red)}
a:focus-visible,summary:focus-visible{outline:2px solid var(--editorial-red);outline-offset:2px}
.skip{position:absolute;left:-9999px}
.skip:focus{position:static}
.verdict{background:var(--paper-surface);border:1px solid var(--paper-rule-strong);border-top:5px solid var(--editorial-red);padding:6px 24px 16px;margin-bottom:26px}
.disclosure{border-left:4px solid var(--amber-ink);background:var(--amber-bg);color:var(--amber-ink);padding:10px 14px;font-size:.92rem}
.kpis{list-style:none;padding:0;display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px}
.kpis li{border:1px solid var(--paper-rule);padding:10px 12px;display:flex;flex-direction:column}
.kpi-value{font-family:var(--font-display);font-size:1.55rem;font-weight:700}
.kpi-label,.hint{font-family:var(--font-ui);font-size:.78rem;color:var(--ink-muted)}
.command{background:#111111;color:#FAF8F3;padding:12px 14px;white-space:pre-wrap;overflow-wrap:anywhere;font:0.78rem/1.6 var(--font-mono);user-select:all;-webkit-user-select:all}
.tab-radio{position:absolute;opacity:0;width:1px;height:1px;pointer-events:none}
.tab-nav{display:flex;flex-wrap:wrap;gap:4px;border-bottom:2px solid var(--paper-rule-strong);margin-bottom:20px}
.tab-nav label{cursor:pointer;font-family:var(--font-ui);font-weight:700;font-size:.86rem;padding:10px 16px;border:1px solid var(--paper-rule);border-bottom:none;background:var(--paper-surface);color:var(--ink-secondary)}
.tab-panel{display:none}
#tab-editions:checked ~ .tab-panels #panel-editions,#tab-proofs:checked ~ .tab-panels #panel-proofs,#tab-keenable:checked ~ .tab-panels #panel-keenable{display:block}
#tab-editions:checked ~ .tab-nav label[for="tab-editions"],#tab-proofs:checked ~ .tab-nav label[for="tab-proofs"],#tab-keenable:checked ~ .tab-nav label[for="tab-keenable"]{background:#111111;color:#FAF8F3;border-color:#111111}
#tab-editions:focus-visible ~ .tab-nav label[for="tab-editions"],#tab-proofs:focus-visible ~ .tab-nav label[for="tab-proofs"],#tab-keenable:focus-visible ~ .tab-nav label[for="tab-keenable"]{outline:3px solid var(--editorial-red);outline-offset:2px}
.card{background:var(--paper-surface);border:1px solid var(--paper-rule);padding:20px 24px;margin-bottom:18px}
.card h3{margin-top:10px}
.featured{border-top:4px solid var(--paper-rule-strong)}
.compare{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px;margin-top:12px}
.column{border:1px solid var(--paper-rule);padding:4px 16px 12px}
.badges{display:flex;flex-wrap:wrap;gap:6px}
.pill{display:inline-block;padding:2px 8px;border-radius:3px;font-family:var(--font-mono);font-size:.72rem;font-weight:700;border:1px solid transparent}
.pill-ok{background:var(--verified-bg);color:var(--verified-green)}
.pill-warn{background:var(--amber-bg);color:var(--amber-ink)}
.pill-bad{background:var(--editorial-red);color:#FFFDF8}
.pill-neutral{border-color:var(--paper-rule-strong);color:var(--ink-primary)}
.meta{display:flex;flex-wrap:wrap;gap:6px 22px;margin:0 0 10px}
.meta div{display:flex;gap:6px}
.meta dt,.meta dd{font-family:var(--font-mono);font-size:.76rem;margin:0;overflow-wrap:anywhere}
.meta dt{color:var(--ink-muted)}
.links{list-style:none;padding:0;display:flex;flex-wrap:wrap;gap:6px 18px;font-family:var(--font-ui);font-size:.84rem;font-weight:600}
.digest{font-family:var(--font-mono);font-size:.74rem;color:var(--ink-secondary);overflow-wrap:anywhere}
details{margin-top:12px;border:1px solid var(--paper-rule);padding:10px 14px}
summary{cursor:pointer;font-family:var(--font-ui);font-weight:700;font-size:.88rem}
.table-wrap{overflow-x:auto;margin-top:10px}
table{width:100%;border-collapse:collapse;font-size:.86rem}
caption{text-align:left;font-family:var(--font-ui);font-size:.76rem;color:var(--ink-muted);padding-bottom:4px}
th,td{border:1px solid var(--paper-rule);padding:6px 8px;text-align:left;vertical-align:top}
th{font-family:var(--font-ui);font-size:.76rem}
.regress{color:var(--editorial-red);font-weight:700}
.callout{border:1px dashed var(--paper-rule-strong);padding:14px 18px;margin-bottom:18px;font-size:.94rem}
code{font-family:var(--font-mono);font-size:.84em;overflow-wrap:anywhere}
footer{margin-top:30px;border-top:2px double var(--paper-rule-strong);padding-top:12px;font-family:var(--font-ui);font-size:.8rem;color:var(--ink-muted)}
@media (max-width:780px){
  body{background:var(--paper-canvas);font-size:17px}
  .page{padding:18px 14px 48px}
  .masthead{gap:14px}
  .zc-seal-wrap{width:54px;height:54px;padding:4px}
  .verdict{padding:4px 14px 12px}
  .kpis{grid-template-columns:repeat(2,minmax(0,1fr))}
  .compare{grid-template-columns:1fr}
  .card{padding:16px 14px}
  .tab-nav label{flex:1 1 100%}
}
@media print{
  body{background:#fff}
  .page{max-width:none;padding:0;background:#fff}
  .tab-nav,.tab-radio,.skip{display:none}
  .tab-panels .tab-panel{display:block !important}
  .command{background:#fff;color:#111111;border:1px solid #111111}
}
"""


def _assemble(verdict: str, editions: str, proofs: str, keenable: str) -> str:
    tabs = (
        ("editions", "Editions & Retraction Pairs", editions),
        ("proofs", "Operational Proofs", proofs),
        ("keenable", "Keenable Field Report", keenable),
    )
    radios = "".join(
        f'<input type="radio" class="tab-radio" name="portal-tab" id="tab-{key}"'
        f"{' checked' if key == 'editions' else ''}>\n"
        for key, _label, _body in tabs
    )
    nav = "".join(f'<label for="tab-{key}">{_e(label)}</label>' for key, label, _body in tabs)
    panels = "".join(
        f'<section class="tab-panel" id="panel-{key}" aria-label="{_e(label)}">{body}</section>\n'
        for key, label, body in tabs
    )
    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        f'<meta http-equiv="Content-Security-Policy" content="{CSP_POLICY}">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        "<title>Editorial Beast · Newsroom Portal</title>\n"
        f"<style>{PORTAL_CSS}</style>\n</head>\n<body>\n"
        '<div class="page">\n'
        '<a class="skip" href="#main-content">Skip to content</a>\n'
        '<header class="masthead">'
        '<div class="zc-seal-wrap" title="ZimnyCreative Publisher Colophon">'
        f'<img class="zc-seal-img" src="{ZC_SEAL_DATA_URI}" width="64" height="64" alt="{_e(ZC_SEAL_ALT)}">'
        "</div><div>"
        '<div class="kicker">Newsroom Portal · Revise. Spike. Halt.</div>'
        "<h1>Editorial Beast</h1>"
        f'<div class="colophon-sub">Published by <strong>{_e(ZC_PUBLISHER_NAME)}</strong> · '
        "Zero-JS Archival Edition</div></div></header>\n"
        '<main id="main-content">\n'
        f"{verdict}\n"
        '<div class="tabs">\n'
        f"{radios}"
        f'<nav class="tab-nav" aria-label="Portal sections">{nav}</nav>\n'
        f'<div class="tab-panels">\n{panels}</div>\n</div>\n</main>\n'
        "<footer>Generated by <code>scripts/build_showcase_portal.py</code> from committed receipts. No scripts, "
        f"no external assets. Publisher seal SHA-256 <code>{ZC_SEAL_SHA256}</code>.</footer>\n"
        "</div>\n</body>\n</html>\n"
    )


# ---------------------------------------------------------------------------
# Hygiene self-check
# ---------------------------------------------------------------------------


class _HygieneParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.hrefs: list[str] = []
        self.ids: set[str] = set()
        self.problems: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in ("script", "link", "iframe", "object", "embed", "base", "form"):
            self.problems.append(f"forbidden element <{tag}>")
        for name, raw in attrs:
            value = raw or ""
            if name.startswith("on"):
                self.problems.append(f"inline event handler {name}")
            if name == "id":
                self.ids.add(value)
            if name not in ("href", "src", "action", "formaction", "poster", "srcset", "data", "xlink:href"):
                continue
            if re.sub(r"[\x00-\x20]+", "", value).lower().startswith("javascript:"):
                self.problems.append("javascript: URI")
            if tag == "a" and name == "href":
                self.hrefs.append(value)
            elif not value.startswith("data:image/png;base64,"):
                self.problems.append(f"non-data asset reference on <{tag} {name}>")


def _hygiene_problems(tree: Tree, page: str) -> list[str]:
    parser = _HygieneParser()
    parser.feed(page)
    parser.close()
    problems = list(parser.problems)
    for href in parser.hrefs:
        if href.startswith("#"):
            if href[1:] not in parser.ids:
                problems.append(f"missing anchor {href}")
            continue
        parts = urlsplit(href)
        if parts.scheme or parts.netloc or parts.path.startswith("/"):
            problems.append("non-relative link")
            continue
        target = (tree.portal_dir / unquote(parts.path)).resolve()
        if not target.is_relative_to(tree.root) or not target.is_file():
            problems.append(f"broken local link {href}")
    if "/tmp/" in page:
        problems.append("temporary directory path leak")
    if has_secret_text(page):
        problems.append("secret-like text")
    return problems


def build_portal_html(repo_root: Path) -> tuple[str, dict]:
    """Render the portal for one checkout and return the HTML with a JSON-safe summary."""
    zc_seal_png_bytes()
    tree = Tree(repo_root)
    data = _collect(tree)
    verdict = _render_verdict(tree, data)
    editions, info = _render_editions(tree, data)
    proofs = _render_kill_switch(tree) + _render_trap(tree, data["trap"]) + _render_ledgers(tree, data["ledgers"])
    page = _assemble(verdict, editions, proofs, _render_keenable(tree, data))
    problems = _hygiene_problems(tree, page)
    if problems:
        raise PortalBuildError("Portal hygiene check failed: " + "; ".join(sorted(set(problems))[:10]))
    encoded = page.encode("utf-8")
    summary = {
        **info,
        "bytes": len(encoded),
        "sha256": hashlib.sha256(encoded).hexdigest(),
        "trap_ok": data["trap"].get("ok") if data["trap"] else None,
        "lesson_heads": {name: ledger["head"] for name, ledger in data["ledgers"].items()},
    }
    return page, summary


def resolve_output_path(requested: Path | None, repo_root: Path, repo_alias: Path) -> Path:
    """Fail closed on symlinks before any output path is read or written.

    repo_root is fully resolved; repo_alias is the spelling the caller used for it. A path inside the
    repository is checked component by component and is never resolved through a symlink.
    """
    candidate = (requested if requested is not None else repo_root / PORTAL_REL).absolute()
    if ".." in candidate.parts:
        raise PortalBuildError("refusing an output path with parent traversal")
    bases = (repo_root,) if requested is None else (repo_root, repo_alias.absolute())
    base = next((item for item in bases if candidate.is_relative_to(item)), None)
    if base is None:
        if candidate.is_symlink() or candidate.parent.is_symlink():
            raise PortalBuildError("refusing a symlink as the --output target or its parent")
        return candidate.parent.resolve() / candidate.name
    current = repo_root
    for part in candidate.relative_to(base).parts:
        current = current / part
        if current.is_symlink():
            relative = current.relative_to(repo_root).as_posix()
            raise PortalBuildError(f"refusing to use an output path through a symlink: {relative}")
    if not current.parent.resolve().is_relative_to(repo_root):
        raise PortalBuildError("refusing an output path that leaves the repository")
    return current


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build the Zero-JS Newsroom Portal ($0.00, offline).")
    parser.add_argument("--check", action="store_true", help="Exit 0 only if the output matches a fresh build.")
    parser.add_argument("--repo-root", type=Path, default=SCRIPT_REPO_ROOT)
    parser.add_argument("--output", type=Path, default=None)
    parser.add_argument("--json", action="store_true", help="Emit a JSON summary.")
    args = parser.parse_args(argv)

    repo_root = args.repo_root.resolve()
    try:
        output = resolve_output_path(args.output, repo_root, args.repo_root)
        page, summary = build_portal_html(repo_root)
        encoded = page.encode("utf-8")
        if args.check:
            ok = output.is_file() and not output.is_symlink() and output.read_bytes() == encoded
        else:
            atomic_write(output, encoded)
            ok = True
    except (OSError, ValueError) as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True))
        else:
            print(f"PORTAL BUILD FAILED: {exc}", file=sys.stderr)
        return 1

    mode = "check" if args.check else "build"
    if args.json:
        print(json.dumps({"ok": ok, "mode": mode, **summary}, indent=2, sort_keys=True))
    else:
        if args.check:
            state = "PORTAL CHECK PASS" if ok else "PORTAL CHECK FAIL (missing or drifted; rebuild)"
        else:
            state = "PORTAL BUILT"
        print(
            f"{state} · {len(summary['edition_status'])} editions · "
            f"{summary['pins_verified']}/{summary['pins_total']} SHA-256 pins verified · "
            f"{summary['bytes']} bytes · {summary['sha256'][:12]}"
        )
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
