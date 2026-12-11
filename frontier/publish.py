"""Offline-first static broadsheet newspaper publisher (zero external JS, CDN, or tracking)."""

from __future__ import annotations

import contextlib
import ctypes
import errno
import fcntl
import hashlib
import html
import json
import math
import os
import re
import stat
from decimal import Decimal, DecimalException, InvalidOperation
from pathlib import Path
from uuid import uuid4

from frontier._brand_assets import ZC_PUBLISHER_NAME, ZC_SEAL_ALT, ZC_SEAL_DATA_URI
from frontier._files import (
    assert_path_within, atomic_write, directory_fd, open_regular_at, read_file,
    resolve_trusted_root, safe_component, strict_json,
)
from frontier.freshness import (
    _MAX_HASH_BYTES, _infer_project_root, _resolve_confined_candidate, classify_date_freshness,
    normalize_as_of_utc,
)
from frontier.safety.audit import _FIELDS as _AUDIT_FIELDS, GENESIS, AuditTrail, redact_secrets
from frontier.safety.guardrails import (
    build_private_leak_needles, contains_private_leak, is_private_non_quotable, normalize_private_text,
)
from frontier.safety.killswitch import KillSwitch, KillSwitchTripped

_SLUG_CLEAN = re.compile(r"[^a-z0-9]+")
# Every page name ``slugify_topic`` can produce; only these are ever withdrawn from ``articles/``.
_GENERATED_ARTICLE_RE = re.compile(r"\d{2,}-[a-z0-9-]+\.html")
# The masthead seal is an inline data: image, so img-src must allow data: and nothing else.
_ARTICLE_CSP_META = (
    '<meta http-equiv="Content-Security-Policy" '
    "content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:; script-src 'none'\">"
)
# Mirrors the vocabularies frontier.dissent enforces when it writes a dissent packet.
_DISSENT_BASIS_VALUES = frozenset({"evidence", "inference", "standpoint"})
_DISSENT_BRIDGE_KINDS = frozenset({"inference", "standpoint"})
# Audit events whose cost_usd is spend actually charged to a run.
_SPEND_EVENTS = frozenset({"budget_usage", "budget_settle", "search_usage"})

# Appended to a page only when the feature is present, so other editions render byte-identically.
_SUPERSEDED_CSS = """.superseded-banner{border:3px solid var(--editorial-red);background:#FEE2E2;color:var(--editorial-red);padding:14px 18px;margin-bottom:16px;font-family:var(--font-ui);overflow-wrap:anywhere}
.superseded-banner strong{display:block;font-size:1.25rem}
"""
_DISSENT_CSS = """.dissent-drawer{margin-top:20px;background:var(--paper-surface);border:1px solid var(--paper-rule-strong);border-left:5px solid var(--editorial-red);padding:14px 18px}
.dissent-drawer summary{cursor:pointer;font-family:var(--font-ui);font-weight:700;font-size:.95rem;color:var(--editorial-red)}
.dissent-grid{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,2fr);gap:18px;margin-top:12px;overflow-wrap:anywhere}
.dissent-col{border-top:3px solid var(--paper-rule-strong);padding-top:8px}
.dissent-side{border-top-color:var(--editorial-red)}
@media (max-width:780px){.dissent-grid{grid-template-columns:1fr}}
"""
_XRAY_V2_CSS = """.eb-status-strip{display:flex;flex-direction:column;gap:8px;padding:12px 16px;margin-bottom:16px;border-radius:3px;font-family:var(--font-ui);overflow-wrap:anywhere}
.eb-status-head{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px}
.eb-status-title{font-family:var(--font-mono);font-size:.86rem;font-weight:700;letter-spacing:.04em;text-transform:uppercase}
.eb-status-revised{border:2px solid #991B1B;border-left:6px solid var(--editorial-red);background:#FEF2F2;color:#7F1D1D}
.eb-status-held{border:2px solid #166534;border-left:6px solid var(--verified-green);background:#ECFDF5;color:#14532D}
.eb-status-superseded{border:2px solid #991B1B;border-left:6px solid var(--editorial-red);background:#FEE2E2;color:#7F1D1D}
.eb-status-under-review{border:2px solid #B45309;border-left:6px solid #B45309;background:#FFFBEB;color:#78350F}
.eb-status-spiked,.eb-status-halted{border:2px solid #7F1D1D;border-left:6px solid #7F1D1D;background:#991B1B;color:#FFFDF8}
.eb-xray-pills{display:flex;flex-wrap:wrap;align-items:center;gap:6px}
.eb-pill{display:inline-block;padding:2px 8px;border-radius:3px;font-family:var(--font-mono);font-size:.73rem;font-weight:700;line-height:1.35}
.eb-pill-verified{background:var(--verified-bg);color:var(--verified-green);border:1px solid var(--verified-green)}
.eb-pill-unverifiable{background:var(--amber-bg);color:var(--amber-ink);border:1px solid #B45309}
.eb-pill-falsified{background:var(--editorial-red);color:#FFFDF8;border:1px solid #7F1D1D}
.eb-pill-flip{background:#EEF2FF;color:#312E81;border:1px solid #3730A3}
.eb-pill-concession{background:#F3EFE6;color:var(--ink-primary);border:1px solid #8A6D3B}
.eb-claim-ledger{margin-top:16px;background:var(--paper-surface);border:1px solid var(--paper-rule-strong);padding:12px 16px}
.eb-claim-ledger summary{cursor:pointer;font-family:var(--font-ui);font-weight:700;font-size:.9rem;color:var(--ink-primary)}
.eb-broadsheet-footer{margin-top:24px;padding-top:12px;border-top:2px solid var(--paper-rule-strong);font-family:var(--font-mono);font-size:.75rem;color:var(--ink-secondary);display:flex;flex-wrap:wrap;justify-content:space-between;gap:8px;overflow-wrap:anywhere}
"""
_ALLOWED_DISPOSITIONS = frozenset({"HELD", "REVISED", "SPIKED", "UNDER_REVIEW", "HALTED", "SUPERSEDED"})
_ALLOWED_THEN_VS_NOW = frozenset({"CHANGED_MIND", "ORIGINAL_ERROR", "UNDATED_SOURCE_UNRESOLVED", "MIXED"})
_ALLOWED_FALSIFIER_VERDICTS = frozenset({"NO_NEW_EDITION_HELD", "FALSIFIER_MET", "PRE_EMBARGO_PENDING", "DATA_INVALID"})
_ALLOWED_FLIP_DIRECTIONS = frozenset({"up", "down", "nonzero", "none"})
_SAFE_UNIT_RE = re.compile(r"^[A-Za-z0-9 %$_./+-]{1,32}$")
_SAFE_METRIC_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_FALSIFIED_CLAIM_STATUSES = frozenset({"SIGN_FLIP", "MAGNITUDE_DRIFT", "QUOTE_DRIFTED", "FALSIFIED"})
_UNVERIFIABLE_CLAIM_STATUSES = frozenset({"UNVERIFIABLE", "SOURCE_QUARANTINED", "UNDER_REVIEW"})
_MAX_DECIMAL_FIXED_CHARS = 120

_SAFE_ARTICLE_HREF_RE = re.compile(r"[A-Za-z0-9._-]+\.html")
_HEX64_RE = re.compile(r"[0-9a-f]{64}")

# Classic Editorial Broadsheet (Light) — zero external CDN, WCAG AA+/AAA archival palette.
BROADSHEET_CSS = """
:root{
  --font-display:"Playfair Display","Iowan Old Style","Palatino Linotype",Georgia,serif;
  --font-editorial:"Newsreader","Source Serif 4",Georgia,"Times New Roman",serif;
  --font-ui:"IBM Plex Sans",-apple-system,BlinkMacSystemFont,"Segoe UI",system-ui,sans-serif;
  --font-mono:"IBM Plex Mono",ui-monospace,"SFMono-Regular",Menlo,Consolas,monospace;
  --paper-outer:#EFEAE0;--paper-canvas:#F7F4EC;--paper-surface:#FFFDF8;
  --paper-rule:#D6CFC0;--paper-rule-strong:#1A1917;--paper-gold:#B8A98E;
  --ink-primary:#141413;--ink-secondary:#3F3C36;--ink-muted:#59554D;--editorial-red:#B81D24;
  --verified-green:#166534;--verified-bg:#E6F4EA;--amber-ink:#7C4700;--amber-bg:#FEF3C7;
}
*{box-sizing:border-box}
body{margin:0;background:var(--paper-outer);color:var(--ink-primary);font:18px/1.68 var(--font-editorial);-webkit-font-smoothing:antialiased;text-rendering:optimizeLegibility}
.page{max-width:1160px;min-height:100vh;margin:0 auto;padding:28px 36px 64px;background:var(--paper-canvas);box-shadow:0 0 0 1px rgba(26,25,23,.08)}
.masthead{border-top:4px solid var(--paper-rule-strong);border-bottom:2px double var(--paper-rule-strong);padding:16px 0 18px;margin-bottom:20px;display:flex;justify-content:space-between;align-items:center;flex-wrap:nowrap;gap:18px}
.masthead-brand{display:flex;align-items:center;gap:18px;min-width:0}
.zc-seal-wrap{width:68px;height:68px;border-radius:50%;background:#000000;border:2px solid var(--paper-rule-strong);box-shadow:0 0 0 3px var(--paper-canvas),0 0 0 4.5px var(--paper-gold),0 4px 12px rgba(20,20,19,.14);display:flex;align-items:center;justify-content:center;overflow:hidden;flex-shrink:0;padding:5px}
.zc-seal-img{width:100%;height:100%;object-fit:contain;display:block}
.masthead-titles{display:flex;flex-direction:column;gap:2px;min-width:0}
.masthead h1{margin:0;font-family:var(--font-display);font-size:clamp(1.85rem,3.4vw,2.55rem);line-height:1.04;letter-spacing:-0.02em;color:var(--ink-primary)}
.colophon-sub{font-family:var(--font-mono);font-size:.68rem;letter-spacing:.09em;text-transform:uppercase;color:var(--ink-muted);margin-top:3px}
.colophon-sub strong{color:var(--ink-primary);font-weight:700}
.masthead-actions{display:flex;align-items:center;gap:14px;flex-shrink:1;min-width:0;flex-wrap:wrap;justify-content:flex-end}
.masthead-actions .meta{max-width:100%;overflow-wrap:anywhere}
.masthead-nav{font-family:var(--font-ui);font-size:.86rem;font-weight:600;color:var(--editorial-red);text-decoration:none;white-space:nowrap}
.masthead-nav:hover{text-decoration:underline}
.kicker{font-family:var(--font-ui);font-size:.76rem;text-transform:uppercase;letter-spacing:.12em;color:var(--editorial-red);font-weight:700}
.banner{font-family:var(--font-mono);font-size:.78rem;background:var(--paper-surface);border:1px solid var(--paper-rule);border-left:4px solid var(--editorial-red);padding:8px 12px;margin-bottom:16px;color:var(--ink-secondary);overflow-wrap:anywhere}
.draft-banner{font-family:var(--font-mono);font-size:.78rem;background:var(--amber-bg);border:1px solid #D97706;border-left:4px solid var(--amber-ink);padding:8px 12px;margin-bottom:16px;color:var(--amber-ink);overflow-wrap:anywhere}
.card{background:var(--paper-surface);border:1px solid var(--paper-rule);padding:22px 24px;margin-bottom:18px}
.card h2{margin:0 0 8px;font-family:var(--font-display);font-size:1.55rem;line-height:1.2}
.card h2 a{color:var(--ink-primary);text-decoration:none}
.card h2 a:hover{color:var(--editorial-red);text-decoration:underline}
.deck{font-size:1.12rem;color:var(--ink-secondary);font-style:italic;margin:0 0 12px}
.meta{font-family:var(--font-mono);font-size:.8rem;color:var(--ink-muted);margin:0 0 14px;overflow-wrap:anywhere}
.pill{display:inline-block;padding:2px 8px;border-radius:3px;font-family:var(--font-mono);font-size:.74rem;font-weight:700;background:var(--verified-bg);color:var(--verified-green)}
.pill-warn{background:var(--amber-bg);color:var(--amber-ink)}
article.prose{background:var(--paper-surface);border:1px solid var(--paper-rule);padding:28px 34px}
article.prose h1{font-family:var(--font-display);font-size:clamp(1.85rem,3.6vw,2.45rem);line-height:1.14;margin:0 0 10px;letter-spacing:-0.015em}
article.prose p{margin:0 0 1.15em}
details.provenance{margin-top:20px;background:var(--paper-surface);border:1px solid var(--paper-rule);padding:14px 18px}
details.provenance summary{cursor:pointer;font-family:var(--font-ui);font-weight:700;font-size:.9rem;color:var(--ink-primary)}
.quote-list{list-style:none;padding:0;margin:12px 0 0}
.quote-list li{border-top:1px solid var(--paper-rule);padding:10px 0;font-size:.92rem}
.quote-list blockquote{margin:4px 0;padding-left:12px;border-left:3px solid var(--verified-green);color:var(--ink-secondary)}
/* Zero-JS Reader Galley <-> Editor's X-Ray pure CSS toggle */
.xray-checkbox{position:absolute;opacity:0;width:1px;height:1px;pointer-events:none}
.xray-switch{display:inline-flex;align-items:center;gap:8px;cursor:pointer;user-select:none;font-family:var(--font-mono);font-size:.78rem;font-weight:700;padding:7px 13px;border:1px solid var(--paper-rule-strong);border-radius:4px;background:var(--paper-surface);color:var(--ink-primary);white-space:nowrap}
.xray-switch .xray-dot{width:10px;height:10px;border-radius:50%;background:var(--ink-muted);display:inline-block;flex-shrink:0}
.xray-switch .lbl-xray{display:none}
#eb-xray-toggle:focus-visible ~ .masthead .xray-switch{outline:2px solid var(--editorial-red);outline-offset:2px}
#eb-xray-toggle:checked ~ .masthead .xray-switch{background:var(--paper-rule-strong);color:var(--paper-surface)}
#eb-xray-toggle:checked ~ .masthead .xray-switch .xray-dot{background:#22C55E}
#eb-xray-toggle:checked ~ .masthead .xray-switch .lbl-reader{display:none}
#eb-xray-toggle:checked ~ .masthead .xray-switch .lbl-xray{display:inline}
.xray-only,.xray-badge{display:none}
#eb-xray-toggle:checked ~ .xray-only,#eb-xray-toggle:checked ~ * .xray-only{display:block}
#eb-xray-toggle:checked ~ * .xray-badge{display:inline-block;margin-right:8px;padding:1px 7px;border-radius:3px;font-family:var(--font-mono);font-size:.72rem;font-weight:700;vertical-align:baseline}
#eb-xray-toggle:checked ~ article.prose .xray-para{padding:8px 12px;margin:0 0 1.15em;border-left:4px solid var(--paper-rule);border-radius:0 4px 4px 0}
#eb-xray-toggle:checked ~ article.prose .xray-evidence{border-left-color:var(--verified-green);background:rgba(20,83,45,.04)}
#eb-xray-toggle:checked ~ article.prose .xray-inference{border-left-color:var(--amber-ink);background:rgba(124,71,0,.05)}
#eb-xray-toggle:checked ~ article.prose .xray-standpoint{border-left-color:var(--editorial-red);background:rgba(166,23,30,.04)}
#eb-xray-toggle:checked ~ article.prose .xray-unsourced-assertion{border-left-color:var(--editorial-red);background:rgba(166,23,30,.06)}
#eb-xray-toggle:checked ~ article.prose .xray-sent{display:inline;padding:1px 3px;border-radius:3px;box-decoration-break:clone;-webkit-box-decoration-break:clone}
#eb-xray-toggle:checked ~ article.prose .xray-sent-evidence{background:rgba(20,83,45,.13);border-bottom:2px solid var(--verified-green)}
#eb-xray-toggle:checked ~ article.prose .xray-sent-inference{background:rgba(124,71,0,.11);border-bottom:2px solid var(--amber-ink)}
#eb-xray-toggle:checked ~ article.prose .xray-sent-standpoint{background:rgba(166,23,30,.08);border-bottom:2px dotted var(--editorial-red)}
#eb-xray-toggle:checked ~ article.prose .xray-sent-unsourced-assertion{background:#FEE2E2;border-bottom:2px solid var(--editorial-red)}
.xray-badge-evidence{background:var(--verified-bg);color:var(--verified-green)}
.xray-badge-inference{background:var(--amber-bg);color:var(--amber-ink)}
.xray-badge-standpoint{background:#FEE2E2;color:var(--editorial-red)}
.xray-badge-unsourced-assertion{background:var(--editorial-red);color:#FFFDF8}
.xray-diff-drawer{background:#FFFBF0;border:1px solid #D97706;border-left:5px solid var(--amber-ink);padding:14px 18px;margin-top:18px}
.xray-diff-drawer summary{cursor:pointer;font-family:var(--font-ui);font-weight:700;font-size:.92rem;color:var(--amber-ink)}
.xray-diff-before{color:var(--editorial-red);text-decoration:line-through;display:block;margin:4px 0}
.xray-diff-after{color:var(--verified-green);display:block;margin:4px 0}
.xray-legend{font-family:var(--font-mono);font-size:.76rem;background:var(--paper-surface);border:1px solid var(--paper-rule-strong);padding:10px 14px;margin-bottom:16px}
.xray-shift-card{background:var(--paper-surface);border:1px solid var(--paper-rule-strong);border-left:5px solid #5B21B6;padding:16px 20px;margin:16px 0}
.xray-shift-card h2{margin:0 0 10px;font-family:var(--font-ui);font-size:1.05rem;color:#4C1D95}
.xray-shift-grid{display:grid;grid-template-columns:1fr;gap:8px;font-size:.9rem}
.xray-quarantine{background:#FFF7F7;border:1px solid #FCA5A5;border-left:5px solid var(--editorial-red);padding:14px 18px;margin-top:18px}
.xray-quarantine summary{cursor:pointer;font-family:var(--font-ui);font-weight:700;font-size:.92rem;color:var(--editorial-red)}
.xray-index-strip{font-family:var(--font-mono);font-size:.75rem;margin-top:8px;padding-top:8px;border-top:1px dashed var(--paper-rule);color:var(--ink-secondary)}
code{font-family:var(--font-mono);font-size:.84em}
a{color:var(--editorial-red)}
a:focus-visible,summary:focus-visible{outline:2px solid var(--editorial-red);outline-offset:2px}
@media (max-width:780px){
  body{background:var(--paper-canvas);font-size:17px}
  .page{padding:18px 16px 48px;box-shadow:none}
  .masthead{flex-wrap:wrap;align-items:flex-start;gap:14px;padding:12px 0 14px}
  .masthead-brand{gap:12px}
  .zc-seal-wrap{width:54px;height:54px;padding:4px}
  .colophon-sub{font-size:.66rem;letter-spacing:.08em}
  .masthead-actions{width:100%;justify-content:space-between}
  article.prose{padding:20px 18px}
  .card{padding:18px 16px}
}
@media print{
  body{background:#fff}
  .page{max-width:none;padding:0;background:#fff;box-shadow:none}
  .xray-switch{display:none}
}
"""


def _render_masthead_brand_html(
    kicker: str,
    *,
    colophon_edition: str = "Zero-JS Archival Edition",
) -> str:
    """Render the publisher colophon crest (ZC_Logo_4 obsidian medallion) and broadsheet masthead."""
    esc = html.escape
    return (
        '<div class="masthead-brand">'
        '<div class="zc-seal-wrap" title="ZimnyCreative Publisher Colophon">'
        f'<img class="zc-seal-img" src="{ZC_SEAL_DATA_URI}" '
        f'width="64" height="64" alt="{esc(ZC_SEAL_ALT)}">'
        "</div>"
        '<div class="masthead-titles">'
        f'<div class="kicker">{esc(kicker)}</div>'
        "<h1>Editorial Beast</h1>"
        f'<div class="colophon-sub">Published by <strong>{esc(ZC_PUBLISHER_NAME)}</strong>'
        f" · {esc(colophon_edition)}</div>"
        "</div>"
        "</div>"
    )


def slugify_topic(topic: str, index: int = 1) -> str:
    if index < 0:
        raise ValueError("index must be non-negative")
    base = _SLUG_CLEAN.sub("-", topic.casefold()).strip("-")[:48].strip("-")
    return safe_component(f"{index:02d}-{base or 'article'}")


_PRIVATE_BANNER = "PRIVATE DRAFT — FOR HUMAN EDITORIAL REVIEW ONLY — NOT PUBLISHED"
_PASSED_EDITORIAL_REVIEW_STATUSES = frozenset({"PASSED", "APPROVED", "REVIEWED"})


def _has_private_draft_header(markdown: str) -> bool:
    """Return True when draft markdown begins with a PRIVATE DRAFT header banner (plain or blockquoted)."""
    for line in markdown.splitlines():
        stripped = line.lstrip("> \t").strip()
        if not stripped:
            continue
        return stripped == _PRIVATE_BANNER or stripped.upper().startswith("PRIVATE DRAFT")
    return False


def _resolve_editorial_review_status(packet: dict) -> tuple[bool, str]:
    """Fail-closed editorial status: PASSED only on explicit hash-verified pass without PRIVATE DRAFT header."""
    is_private = bool(packet.get("private_draft"))
    if is_private:
        return True, "UNREVIEWED GALLEY"
    raw = str(packet.get("editorial_review_status") or "").strip().upper()
    if raw in _PASSED_EDITORIAL_REVIEW_STATUSES:
        return False, "PASSED"
    return False, "UNREVIEWED GALLEY"


def _format_freshness_display_badge(freshness: dict | None) -> str:
    """Render HTML freshness pill from per-row fields without altering freshness.py status enums."""
    if not freshness or not isinstance(freshness.get("summary"), dict):
        return ""
    s = freshness["summary"]
    def _count(key: str) -> int:
        try:
            return max(int(s.get(key, 0) or 0), 0)
        except (TypeError, ValueError, OverflowError):
            return 0

    current = _count("current")
    stale = _count("stale")
    missing_total = _count("missing")
    unverifiable = _count("unverifiable")
    sources = freshness.get("sources") if isinstance(freshness.get("sources"), list) else []

    undated = 0
    future_dated = 0
    invalid_date = 0
    missing_file = 0
    stale_file_missing = 0
    for src in sources:
        if not isinstance(src, dict):
            continue
        status = str(src.get("freshness_status") or "")
        if status == "Missing":
            if bool(src.get("source_missing")):
                missing_file += 1
            elif isinstance(src.get("age_days"), int) and src["age_days"] < 0:
                future_dated += 1
            elif str(src.get("published_at") or "").strip():
                invalid_date += 1
            else:
                undated += 1
        elif status == "Stale" and bool(src.get("source_missing")):
            stale_file_missing += 1

    classified_missing = undated + future_dated + invalid_date + missing_file
    if missing_total > classified_missing:
        undated += missing_total - classified_missing

    stale_part = (
        f"{stale} Stale ({stale_file_missing} Missing File)"
        if stale_file_missing > 0
        else f"{stale} Stale"
    )
    parts = [f"{current} Current", stale_part]
    if undated > 0 or (future_dated == 0 and invalid_date == 0 and missing_file == 0):
        parts.append(f"{undated} Undated")
    if future_dated > 0:
        parts.append(f"{future_dated} Future-dated")
    if invalid_date > 0:
        parts.append(f"{invalid_date} Invalid Date")
    if missing_file > 0:
        parts.append(f"{missing_file} Missing File")
    if unverifiable > 0:
        parts.append(f"{unverifiable} Unverifiable")

    has_warn = (
        stale > 0
        or undated > 0
        or future_dated > 0
        or invalid_date > 0
        or missing_file > 0
        or stale_file_missing > 0
    )
    pill_cls = "pill-warn" if has_warn else "pill"
    return f' <span class="{pill_cls}">Freshness: {" · ".join(parts)}</span>'


def _parse_draft_markdown(markdown: str) -> tuple[str, str, list[str]]:
    lines = markdown.splitlines()
    title = "Untitled Editorial"
    deck = ""
    idx = 0
    while idx < len(lines) and (
        not lines[idx].strip() or lines[idx].lstrip("> \t").strip() == _PRIVATE_BANNER
    ):
        idx += 1
    if idx < len(lines) and lines[idx].startswith("# "):
        title = lines[idx][2:].strip()
        idx += 1
    while idx < len(lines) and not lines[idx].strip():
        idx += 1
    body_text = "\n".join(lines[idx:])
    body_text = re.split(r"(?im)^\s*#{1,6}\s+Sources\s*(?:&|and)\s*Provenance\s*$", body_text, maxsplit=1)[0]
    paragraphs = [p.strip() for p in re.split(r"\n\s*\n", body_text.strip()) if p.strip()]
    if paragraphs:
        first = paragraphs[0]
        if first.startswith("*") and first.endswith("*") and len(first) > 2:
            deck = first.strip("*").strip()
            paragraphs = paragraphs[1:]
        elif len(paragraphs) >= 2 and len(first) <= 450:
            deck = first
            paragraphs = paragraphs[1:]
    return title, deck, paragraphs


def _verify_packet_hashes(run_dir: Path, artifact_hashes: object) -> bool:
    if not isinstance(artifact_hashes, dict) or not artifact_hashes:
        return False
    if not {"draft.md", "evidence_packet.json"}.issubset(artifact_hashes):
        return False
    for name, expected in artifact_hashes.items():
        if not isinstance(name, str) or not isinstance(expected, str) or not re.fullmatch(r"[0-9a-f]{64}", expected):
            return False
        target = assert_path_within(run_dir / name, run_dir)
        if not target.is_file():
            return False
        with read_file(target) as fh:
            digest = _hashlib.file_digest(fh, "sha256").hexdigest()
        if digest != expected:
            return False
    return True


def _is_private_non_quotable(q: dict) -> bool:
    """True for non-quotable quotes and for any quote explicitly marked ``privacy: private``."""
    return is_private_non_quotable(q) or str(q.get("privacy") or "").strip().casefold() == "private"


def _normalize_leak(text: str) -> str:
    return normalize_private_text(text)


def _private_leak_needles(quotes: list[dict]) -> tuple[tuple[str, ...], tuple[str, ...]]:
    return build_private_leak_needles([
        str(q.get("text", ""))
        for q in quotes
        if _is_private_non_quotable(q) and q.get("text")
    ])


def _text_has_private_leak(text: str, needles: tuple[tuple[str, ...], tuple[str, ...]]) -> bool:
    return contains_private_leak(text, needles)


def _detect_private_leak_in_packet(title: str, deck: str, paragraphs: list[str], quotes: list[dict]) -> bool:
    needles = _private_leak_needles(quotes)
    if not needles[0] and not needles[1]:
        return False
    return _text_has_private_leak("\n".join([title, deck, *paragraphs]), needles)


_WORD_TOKEN_RE = re.compile(r"[a-z0-9]{4,}")
_SAFE_RUN_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_SAFE_SOURCE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
_SAFE_SHA_RE = re.compile(r"^[0-9a-fA-F]{8,64}$")
_ALLOWED_XRAY_VERDICTS = frozenset({"HELD", "REFINED", "REVERSED"})
_STANDPOINT_CUES = re.compile(
    r"\b(?:should|must|ought|unfunded mandate|prove me wrong|will concede|until the|unless|i doubt|i argued|in this column)\b",
    re.I,
)
_INFERENCE_CUES = re.compile(
    r"\b(?:because|therefore|means|turns|starves|leaves|suggests|implies|indicates|drives|trapped|structurally|consequently)\b",
    re.I,
)
_QUOTE_NEGATION_PREFIX_RE = re.compile(
    r"\b(?:not|never|no|false|falsely|disproved|refuted|contradicted|denied|rejected|wrongly|mistakenly)\s+(?:\w+\s+){0,4}$",
    re.I,
)
_URL_OR_PATH_REDACT_RE = re.compile(
    r"(?i)(?:https?|hxxps?|ftp|file)://\S+|(?:/[\w.-]+){2,}|[A-Za-z]:\\[\w.\\-]+|\S+@\S+"
)
_SENT_ABBREV_RE = re.compile(
    r"(?:\b(?:U\.S|U\.K|Mr|Mrs|Ms|Dr|Prof|Sen|Rep|Gov|Jr|Sr|St|No|Fig|Jan|Feb|Mar|Apr|Aug|Sept|Sep|Oct|Nov|Dec|a\.m|p\.m|e\.g|i\.e|vs|etc)\.|"
    r"\b[A-Z]\.)$"
)
_SPECIFIC_DATE_RE = re.compile(
    r"\b(?:"
    r"(?:January|February|March|April|May|June|July|August|September|October|November|December)\s+\d{1,2},\s+\d{4}"
    r"|(?:January|February|March|April|May|June|July|August|September|October|November|December)\s+\d{4}"
    r"|\d{4}-\d{2}-\d{2}"
    r")\b",
    re.I,
)
_MONTH_DAY_RE = re.compile(
    r"\b(?:January|February|March|April|May|June|July|August|September|October|November|December)"
    r"\s+(?:3[01]|[12]\d|[1-9])(?:st|nd|rd|th)?(?![\w%‰]|[,.]\d|-(?:percent|point))"
    r"(?!\s*(?:%|‰|(?:percent(?:age)?|per\s+cent|pct|pp|bps?|basis|points?|jobs?|dollars?|millions?|billions?|trillions?|thousands?)\b))"
)
_INLINE_CITE_RE = re.compile(r"\[(S\d{3,})(?::L\d+)?\]")
_INLINE_MULTI_CITE_TAIL_RE = re.compile(r"(?:\s*\[S\d{3,}(?::L\d+)?(?:\s*,\s*S\d{3,}(?::L\d+)?)*\])+")
_ALLOWED_DIFF_CATEGORIES = frozenset(
    {"DISCLOSED_CORRECTION", "SILENT_WALKBACK", "MAGNITUDE_SHIFT", "DROPPED_COMMITMENT"}
)
_MAX_SIDECAR_BYTES = 4 * 1024 * 1024
_CLOCK_TIME_RE = re.compile(r"\b\d{1,2}:\d{2}(?:\s*(?:a\.m\.|p\.m\.|am|pm))?\b", re.I)
_ALNUM_CODE_RE = re.compile(r"\b[A-Za-z][A-Za-z0-9]*-\d+[A-Za-z0-9-]*\b")
_NEGATED_SENTENCE_START_RE = re.compile(
    r"^\s*(?:"
    r"it\s+(?:is|was)\s+(?:false|untrue|wrong|incorrect)\s+that"
    r"|it\s+(?:isn['’]t|is\s+not|wasn['’]t|was\s+not)\s+true\s+that"
    r"|contrary\s+to\s+claims?\s+that"
    r"|critics\s+(?:falsely|wrongly|mistakenly)\s+(?:claimed|argued|stated)\s+that"
    r"|not\s+true\s+that|never\s+happened\s+that"
    r")\b",
    re.I,
)
_TRAILING_NEGATION_RE = re.compile(
    r"\b(?:"
    r"(?:which\s+)?(?:is|was)\s+(?:false|untrue|wrong|incorrect|disproved|refuted)"
    r"|(?:which\s+)?(?:is\s+not|isn['’]t|was\s+not|wasn['’]t)\s+true"
    r")\b",
    re.I,
)
_EVIDENCE_TOK_RE = re.compile(r"[+-]?\$?\d+(?:[.,]\d+)*%?|[^\W_]+(?:'[^\W_]+)?", re.UNICODE)
_SCALE_UNIT_FOLLOWERS = frozenset(
    {
        "k", "m", "b", "t", "bn", "mn", "tn", "mm", "pct", "pp", "bps", "grand",
        "hundred", "thousand", "thousands", "million", "millions", "billion", "billions",
        "trillion", "trillions", "percent", "percentage", "jobs", "dollars", "cents", "points", "basis",
    }
)
_NUM_SUFFIX_RE = re.compile(
    r"(?:[^\W_]|[%‰+])"
    r"|[\s\-]*(?:%|(?:k|m|b|t|bn|mn|tn|mm|x|hundred|thousands?|millions?|billions?|trillions?|"
    r"grand|per\s?cent|percent(?:age)?|pct|pp|bps)\b)",
    re.I,
)
_VERBAL_SIGN_PREFIXES = frozenset({"minus", "negative", "neg", "plus", "positive"})


def _map_1to1_evidence_chars(text: str) -> str:
    """1:1 length-preserving character normalization so regex spans map to exact original offsets."""
    return (
        str(text or "")
        .replace("\u2018", "'")
        .replace("\u2019", "'")
        .replace("\u201c", '"')
        .replace("\u201d", '"')
        .replace("\u2212", "-")
        .replace("\u2013", "-")
    )


def _evidence_tokens_with_spans(text: str) -> list[tuple[str, int, int]]:
    mapped = _map_1to1_evidence_chars(text)
    return [(m.group(0).casefold(), m.start(), m.end()) for m in _EVIDENCE_TOK_RE.finditer(mapped)]


def _normalize_evidence_text(text: str) -> str:
    """Sign- and unit-preserving whole-token normalization for strict evidence matching."""
    return " ".join(tok for tok, _, _ in _evidence_tokens_with_spans(text))


def _split_xray_sentences(paragraph: str) -> list[str]:
    """Split a galley paragraph into readable sentences while keeping trailing citations attached."""
    text = paragraph.strip()
    if not text:
        return []
    out: list[str] = []
    start = 0
    in_quotes = False
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        if ch in {'"', "\u201c", "\u201d"}:
            # P1-2: Do not treat inch marks like 12" as an opening quotation mark.
            if ch == '"' and not in_quotes and i > 0 and text[i - 1].isdigit():
                i += 1
                continue
            if ch == "\u201c":
                in_quotes = True
            elif ch == "\u201d":
                in_quotes = False
            else:
                in_quotes = not in_quotes
        elif ch in ".!?":
            closing_quote_follows = in_quotes and (i + 1 < n and text[i + 1] in {'"', "\u201d"})
            if not in_quotes or closing_quote_follows:
                j = i + 1
                if closing_quote_follows:
                    in_quotes = False
                    j += 1
                while j < n and text[j] in {'"', "'", "\u201d", ")", "]"}:
                    if text[j] in {'"', "\u201d"}:
                        in_quotes = False
                    j += 1
                # P2-6: Keep ALL trailing inline citation brackets like [S001] [S002] or [S001, S002] attached.
                cite_m = _INLINE_MULTI_CITE_TAIL_RE.match(text[j:])
                if cite_m:
                    j += cite_m.end()
                if j < n and text[j].isspace():
                    k = j
                    while k < n and text[k].isspace():
                        k += 1
                    prefix = text[start : i + 1]
                    next_ch = text[k] if k < n else ""
                    if (
                        not _SENT_ABBREV_RE.search(prefix)
                        and not (ch == "." and i > 0 and text[i - 1].isdigit() and i + 1 < n and text[i + 1].isdigit())
                        and (
                            not next_ch
                            or next_ch.isupper()
                            or next_ch.isdigit()
                            or next_ch in {'$', '"', "\u201c", "(", "["}
                        )
                    ):
                        seg = text[start:j].strip()
                        if seg:
                            out.append(seg)
                        start = k
                        i = k
                        continue
                if closing_quote_follows:
                    in_quotes = True
        i += 1
    tail = text[start:].strip()
    if tail:
        out.append(tail)
    return out or [text]


def _extract_non_year_numbers(text: str) -> list[str]:
    from frontier.redline import extract_numbers

    # P2-7: Exclude clock times (8:30 a.m.), calendar dates (October 2, 2026 / November 6), and alphanumeric codes (GPT-4, U-6).
    scrubbed = _CLOCK_TIME_RE.sub(" ", text)
    scrubbed = _SPECIFIC_DATE_RE.sub(" ", scrubbed)
    scrubbed = _MONTH_DAY_RE.sub(" ", scrubbed)
    scrubbed = _ALNUM_CODE_RE.sub(" ", scrubbed)
    scrubbed = _INLINE_MULTI_CITE_TAIL_RE.sub(" ", scrubbed)
    found: list[str] = []
    for num in extract_numbers(scrubbed):
        if num.unit == "count" and re.fullmatch(r"(?:19|20)\d{2}", num.raw.strip()):
            continue
        found.append(num.raw)
    return found


def _verify_and_bind_claims_lock_doc(
    claims_lock: dict | None,
    packet: dict,
) -> dict | None:
    """P1-3: Return claims_lock dict ONLY after full seal/chain verification + draft & source hash binding."""
    if not isinstance(claims_lock, dict):
        return None
    from frontier.redline import verify_claims_lock

    ok, _errs = verify_claims_lock(claims_lock)
    if not ok:
        return None
    draft_sha = str((packet.get("artifact_hashes") or {}).get("draft.md") or "").strip().lower()
    lock_draft_sha = str(claims_lock.get("draft_sha256") or "").strip().lower()
    if not draft_sha or not lock_draft_sha or lock_draft_sha != draft_sha:
        return None
    # Bind lock source hashes against packet clean_source_records / quotes when present.
    packet_source_shas: set[str] = set()
    for rec in packet.get("clean_source_records") or []:
        if isinstance(rec, dict) and rec.get("sha256"):
            packet_source_shas.add(str(rec["sha256"]).strip().lower())
    for q in packet.get("quotes") or []:
        if isinstance(q, dict) and q.get("source_sha256"):
            packet_source_shas.add(str(q["source_sha256"]).strip().lower())
    lock_sources = [s for s in (claims_lock.get("sources") or []) if isinstance(s, dict)]
    if lock_sources:
        if not packet_source_shas:
            return None
        for src in lock_sources:
            ssha = str(src.get("sha256") or "").strip().lower()
            if not ssha or ssha not in packet_source_shas:
                return None
    return claims_lock


def _verify_and_bind_claims_lock(
    claims_lock: dict | None,
    packet: dict,
) -> list[dict]:
    """P1-3: Accept claims_lock ONLY after full seal/chain verification + draft & source hash binding."""
    bound = _verify_and_bind_claims_lock_doc(claims_lock, packet)
    if bound is None:
        return []
    return [c for c in bound.get("claims") or [] if isinstance(c, dict)]


def _locked_claim_matches_sentence(sentence: str, locked_claims: list[dict]) -> str | None:
    """P1-1 & P1-2: Strict sign/unit-preserving full-sentence match covering ALL numbers in the sentence."""
    if not locked_claims or _NEGATED_SENTENCE_START_RE.search(sentence) or _TRAILING_NEGATION_RE.search(sentence):
        return None
    s_norm = _normalize_evidence_text(sentence)
    if len(s_norm) < 12:
        return None
    s_sha = _hashlib.sha256(sentence.strip().encode("utf-8")).hexdigest()
    matched_refs: list[str] = []
    covered_values: set[tuple[str, str]] = set()
    has_full_quote_claim = False
    for cl in locked_claims:
        if not isinstance(cl, dict):
            continue
        sid = str(cl.get("source_id") or "").strip()
        if not sid or not _SAFE_SOURCE_ID_RE.fullmatch(sid):
            continue
        ln = _safe_line_no(cl.get("line_start"))
        ref = f"{sid}:L{ln}" if ln is not None else sid
        cl_sent = str(cl.get("sentence") or "")
        exact_sha = bool(cl.get("sentence_sha256") and str(cl["sentence_sha256"]) == s_sha)
        exact_norm = bool(cl_sent and _normalize_evidence_text(cl_sent) == s_norm)
        if not (exact_sha or exact_norm):
            continue
        matched_refs.append(ref)
        if cl.get("claim_type") == "quote":
            has_full_quote_claim = True
        elif cl.get("signed_value") is not None and cl.get("unit") is not None:
            covered_values.add((str(cl["signed_value"]), str(cl["unit"])))
    if not matched_refs:
        return None
    # P1-2: If sentence contains numbers, ensure every non-year number in the sentence is covered by a lock entry.
    from frontier.redline import extract_numbers

    scrubbed = _INLINE_MULTI_CITE_TAIL_RE.sub(
        " ",
        _ALNUM_CODE_RE.sub(" ", _SPECIFIC_DATE_RE.sub(" ", _CLOCK_TIME_RE.sub(" ", sentence))),
    )
    sent_nums = [
        n
        for n in extract_numbers(scrubbed)
        if not (n.unit == "count" and re.fullmatch(r"(?:19|20)\d{2}", n.raw.strip()))
    ]
    if sent_nums and not has_full_quote_claim:
        if not all((str(n.value), n.unit) in covered_values for n in sent_nums):
            return None
    cited_ids = set(_INLINE_CITE_RE.findall(sentence))
    if cited_ids:
        for ref in matched_refs:
            if ref.split(":", 1)[0] in cited_ids:
                return ref
    return matched_refs[0]


def _find_exact_quote_span(sentence: str, quotes: list[dict]) -> tuple[int, int, str, bool] | None:
    """P1-A & P1-B: Locate an exact whole-token sign/unit-preserving quote span with exact offsets (no whole-sentence fallback)."""
    s_toks = _evidence_tokens_with_spans(sentence)
    if not s_toks:
        return None
    s_words = [t for t, _, _ in s_toks]
    cited_ids = set(_INLINE_CITE_RE.findall(sentence))
    ordered_quotes = (
        sorted(
            quotes,
            key=lambda q: 0 if (isinstance(q, dict) and str(q.get("source_id") or "").strip() in cited_ids) else 1,
        )
        if cited_ids
        else quotes
    )
    for q in ordered_quotes:
        if not isinstance(q, dict) or _is_private_non_quotable(q):
            continue
        q_raw = str(q.get("text", "")).strip()
        q_toks = _evidence_tokens_with_spans(q_raw)
        if len(q_toks) < 3 or len(_normalize_evidence_text(q_raw)) < 18:
            continue
        q_words = [t for t, _, _ in q_toks]
        q_len = len(q_words)
        match_idx = -1
        for i in range(0, len(s_words) - q_len + 1):
            if s_words[i : i + q_len] != q_words:
                continue
            # P1-B: Refuse if a glued or adjacent scale/unit suffix alters a numeric quote ending (e.g. -10,000M, $5B, bn, per cent).
            if any(c.isdigit() for c in q_words[-1]):
                if _NUM_SUFFIX_RE.match(sentence, s_toks[i + q_len - 1][2]):
                    continue
                if i + q_len < len(s_words) and s_words[i + q_len] in _SCALE_UNIT_FOLLOWERS:
                    continue
            # P2: Refuse if a verbal sign modifier precedes a numeric-starting quote (e.g. "minus 10,000 jobs...").
            if i > 0 and any(c.isdigit() for c in q_words[0]) and s_words[i - 1] in _VERBAL_SIGN_PREFIXES:
                continue
            match_idx = i
            break
        if match_idx == -1:
            continue
        span_start = s_toks[match_idx][1]
        span_end = s_toks[match_idx + q_len - 1][2]
        # Include immediate enclosing quotation marks, sentence-end punctuation, and trailing [S00x] citations ONLY.
        if span_start > 0 and sentence[span_start - 1] in {'"', "\u201c"}:
            span_start -= 1
        while span_end < len(sentence) and sentence[span_end] in {".", ",", ";", "!", "?", '"', "\u201d"}:
            span_end += 1
        cm = _INLINE_MULTI_CITE_TAIL_RE.match(sentence[span_end:])
        if cm:
            span_end += cm.end()
        src_id = str(q.get("source_id") or "S000")
        ln = _safe_line_no(q.get("line_start")) or _safe_line_no(q.get("line_no"))
        ref = f"{src_id}:L{ln}" if ln is not None else src_id
        prefix_raw = sentence[max(0, span_start - 65) : span_start]
        suffix_raw = sentence[span_end : min(len(sentence), span_end + 65)]
        negated = bool(
            _QUOTE_NEGATION_PREFIX_RE.search(_normalize_evidence_text(prefix_raw))
            or _NEGATED_SENTENCE_START_RE.search(sentence)
            or _TRAILING_NEGATION_RE.search(suffix_raw)
        )
        return span_start, span_end, ref, negated
    return None


def _inline_cite_backs_sentence(
    sentence: str,
    quotes: list[dict],
    clean_source_records: list[dict] | None = None,
) -> bool:
    """P2-7: Verify an inline [S00x] citation actually corresponds to a supporting source/quote."""
    cited_ids = set(_INLINE_CITE_RE.findall(sentence))
    if not cited_ids:
        return False
    # Private sources cited inline are credited without requiring verbatim quote leakage.
    private_sids = {
        str(rec.get("source_id") or "").strip()
        for rec in (clean_source_records or [])
        if isinstance(rec, dict) and _is_private_source_record(rec)
    } | {
        str(q.get("source_id") or "").strip()
        for q in quotes
        if isinstance(q, dict) and _is_private_non_quotable(q)
    }
    if cited_ids & private_sids:
        return True
    s_tokens = _content_tokens(sentence)
    s_nums = set(_extract_non_year_numbers(sentence))
    for q in quotes:
        if not isinstance(q, dict) or _is_private_non_quotable(q):
            continue
        sid = str(q.get("source_id") or "").strip()
        if sid not in cited_ids:
            continue
        q_text = str(q.get("text") or "")
        q_nums = set(_extract_non_year_numbers(q_text))
        if s_nums and (s_nums & q_nums):
            return True
        if len(s_tokens & _content_tokens(q_text)) >= 3:
            return True
    return False


def _classify_sentence_spans(
    sentence: str,
    quotes: list[dict],
    claims: list[dict],
    *,
    locked_claims: list[dict] | None = None,
    clean_source_records: list[dict] | None = None,
) -> list[tuple[str, str, str]]:
    """P1-2 & P2-a: Highlight ONLY the verified quote span as Evidence; classify leading/trailing outside text independently."""
    qhit = _find_exact_quote_span(sentence, quotes)
    if qhit is not None:
        span_start, span_end, ref, negated = qhit
        if negated:
            return [("inference", f"Explicit Inference · disputes [{ref}]", sentence)]
        lead = sentence[:span_start].strip()
        quoted = sentence[span_start:span_end].strip()
        trail = sentence[span_end:].strip()
        has_lead = bool(re.search(r"[^\W_]|[%‰+]", lead))
        has_trail = bool(re.search(r"[^\W_]|[%‰+]", trail))
        if has_lead or has_trail:
            segs: list[tuple[str, str, str]] = []
            if has_lead:
                l_nums = _extract_non_year_numbers(lead)
                l_dates = _SPECIFIC_DATE_RE.findall(lead)
                if l_nums or l_dates:
                    markers = [*(l_nums[:2]), *(l_dates[:1])]
                    segs.append(("unsourced-assertion", f"Unsourced Assertion ({', '.join(markers[:2])})", lead))
                elif _STANDPOINT_CUES.search(lead):
                    segs.append(("standpoint", "Editorial Standpoint", lead))
                else:
                    segs.append(("inference", f"Context · introduces [{ref}]", lead))
            segs.append(("evidence", f"Evidence [{ref}]", quoted))
            if has_trail:
                t_nums = _extract_non_year_numbers(trail)
                t_dates = _SPECIFIC_DATE_RE.findall(trail)
                if t_nums or t_dates:
                    markers = [*(t_nums[:2]), *(t_dates[:1])]
                    segs.append(("unsourced-assertion", f"Unsourced Assertion ({', '.join(markers[:2])})", trail))
                elif _STANDPOINT_CUES.search(trail):
                    segs.append(("standpoint", "Editorial Standpoint", trail))
                else:
                    segs.append(("inference", "Explicit Inference", trail))
            return segs
        return [("evidence", f"Evidence [{ref}]", sentence)]

    kind, badge = _classify_sentence_epistemic(
        sentence,
        quotes,
        claims,
        locked_claims=locked_claims,
        clean_source_records=clean_source_records,
    )
    return [(kind, badge, sentence)]


def _classify_sentence_epistemic(
    sentence: str,
    quotes: list[dict],
    claims: list[dict],
    *,
    locked_claims: list[dict] | None = None,
    clean_source_records: list[dict] | None = None,
) -> tuple[str, str]:
    """Sentence-level X-Ray classifier binding Evidence strictly to sign/unit-verified quote or lock spans."""
    s_tokens = _content_tokens(sentence)

    locked_public_quotes: dict[str, dict] = {}
    for q in quotes:
        if not isinstance(q, dict) or _is_private_non_quotable(q):
            continue
        qid = str(q.get("quote_id") or "").strip()
        if qid:
            locked_public_quotes[qid] = q

    # 1) Exact sign/unit-preserving non-private locked quote containment -> Evidence [S00x:Lyy]
    qhit = _find_exact_quote_span(sentence, quotes)
    if qhit is not None:
        span_start, span_end, ref, negated = qhit
        if negated:
            return "inference", f"Explicit Inference · disputes [{ref}]"
        outside = (sentence[:span_start] + " " + sentence[span_end:]).strip()
        outside_nums = _extract_non_year_numbers(outside)
        if outside_nums:
            return "unsourced-assertion", f"Unsourced Assertion ({', '.join(outside_nums[:2])})"
        return "evidence", f"Evidence [{ref}]"

    # 2) Verified draft.claims.lock full-sentence binding -> Evidence [S00x:Lyy]
    lock_ref = _locked_claim_matches_sentence(sentence, locked_claims or [])
    if lock_ref is not None:
        return "evidence", f"Evidence [{lock_ref}]"

    # 3) Numbers/percentages or specific dates with ZERO locked quote / claims_lock / backed inline [S00x] binding
    #    -> explicit Unsourced Assertion badge (catches Flagship #5 para 5 uncited 0.2% & Aug 28 claim).
    nums = _extract_non_year_numbers(sentence)
    dates = _SPECIFIC_DATE_RE.findall(sentence)
    has_backed_inline_cite = _inline_cite_backs_sentence(sentence, quotes, clean_source_records)
    if (nums or dates) and not has_backed_inline_cite:
        markers = [*(nums[:2]), *(dates[:1])]
        detail = ", ".join(markers[:2])
        return "unsourced-assertion", f"Unsourced Assertion ({detail})" if detail else "Unsourced Assertion"

    # 4) Non-exact lexical overlap against locked non-private quotes -> Inference / Standpoint
    #    Prefer inline-cited sources when the sentence cites [S00x] explicitly.
    s_cited_ids = set(_INLINE_CITE_RE.findall(sentence))
    best_quote: tuple[float, dict] | None = None
    best_cited_quote: tuple[float, dict] | None = None
    for q in quotes:
        if not isinstance(q, dict) or _is_private_non_quotable(q):
            continue
        q_tokens = _content_tokens(str(q.get("text", "")))
        if len(q_tokens) < 4 or not s_tokens:
            continue
        shared = s_tokens & q_tokens
        if len(shared) < 4:
            continue
        overlap = len(shared) / len(q_tokens)
        if overlap >= 0.45:
            q_sid = str(q.get("source_id") or "").strip()
            if s_cited_ids and q_sid in s_cited_ids:
                if best_cited_quote is None or overlap > best_cited_quote[0]:
                    best_cited_quote = (overlap, q)
            if best_quote is None or overlap > best_quote[0]:
                best_quote = (overlap, q)
    if best_cited_quote is not None:
        best_quote = best_cited_quote

    if best_quote is not None:
        q = best_quote[1]
        src_id = str(q.get("source_id") or "S000")
        ln = _safe_line_no(q.get("line_start")) or _safe_line_no(q.get("line_no"))
        ref = f"{src_id}:L{ln}" if ln is not None else src_id
        if _STANDPOINT_CUES.search(sentence):
            return "standpoint", f"Editorial Standpoint · cites {ref}"
        return "inference", f"Explicit Inference · related record [{ref}]"

    # 5) Sidecar evidence claims lexical match -> Explicit Inference
    best_claim_score = 0.0
    best_claim_ref = ""
    for cl in claims:
        if not isinstance(cl, dict):
            continue
        c_tokens = _content_tokens(str(cl.get("claim", "")))
        if len(c_tokens) < 4 or not s_tokens:
            continue
        shared = s_tokens & c_tokens
        if len(shared) < 4:
            continue
        score = len(shared) / len(c_tokens)
        if score > best_claim_score:
            best_claim_score = score
            cites = cl.get("quote_ids") or cl.get("citations") or []
            verified_ref = ""
            if isinstance(cites, list):
                for cid in cites:
                    cid_str = str(cid).strip()
                    if cid_str in locked_public_quotes:
                        verified_ref = cid_str
                        break
            best_claim_ref = verified_ref

    if _STANDPOINT_CUES.search(sentence):
        return "standpoint", "Editorial Standpoint"
    if best_claim_score >= 0.30 or _INFERENCE_CUES.search(sentence):
        suffix = f" · grounded in [{best_claim_ref}]" if best_claim_ref else ""
        return "inference", f"Explicit Inference{suffix}"
    return "standpoint", "Editorial Standpoint"


def _content_tokens(text: str) -> set[str]:
    return set(_WORD_TOKEN_RE.findall(text.casefold()))


def _safe_line_no(value: object) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool) and value > 0:
        return value
    return None


def _is_private_source_record(rec: dict) -> bool:
    if not isinstance(rec, dict):
        return False
    if rec.get("private_brief_only"):
        return True
    tier = str(rec.get("source_tier") or "free").strip().casefold()
    if tier != "free":
        return True
    rel = str(rec.get("rel_path") or "").strip().casefold()
    return rel.startswith("subscription/")


def _safe_anomaly_label(raw: object) -> str:
    low = str(raw or "").casefold()
    if "dead link" in low:
        return "dead link excluded"
    if "empty" in low:
        return "empty document anomaly"
    if "format" in low or "malformed" in low or "invalid" in low:
        return "format integrity anomaly"
    return "data integrity anomaly"


def _safe_finding_label(raw: object) -> str:
    cleaned = _URL_OR_PATH_REDACT_RE.sub("[redacted]", str(raw or "").strip())
    return cleaned[:120] if cleaned else "fail-closed quarantine"


def _private_source_phrases(packet: dict) -> tuple[str, ...]:
    phrases: list[str] = []
    for bucket in (packet.get("clean_source_records") or [], packet.get("quarantined_source_records") or []):
        for rec in bucket:
            if not _is_private_source_record(rec):
                continue
            for key in ("rel_path", "title"):
                raw = str(rec.get(key) or "").strip()
                if not raw:
                    continue
                norm = normalize_private_text(Path(raw).stem if key == "rel_path" else raw)
                if len(norm) >= 8 and norm not in phrases:
                    phrases.append(norm)
    return tuple(phrases)


def _has_private_leak_any(
    text: str,
    private_norms: tuple[tuple[str, ...], tuple[str, ...]],
    private_phrases: tuple[str, ...] = (),
) -> bool:
    if not text:
        return False
    if _text_has_private_leak(text, private_norms):
        return True
    if private_phrases:
        norm = normalize_private_text(text)
        if any(phrase in norm for phrase in private_phrases):
            return True
    return False


def _classify_paragraph_epistemic(
    paragraph: str,
    quotes: list[dict],
    claims: list[dict],
) -> tuple[str, str]:
    """Deterministically map a galley paragraph to its sidecar epistemic backing.

    Reserves ``"evidence"`` strictly for normalized exact-quote containment of a
    locked, non-private quote (without immediately preceding negation). Lexical
    overlap against quotes or claims maps to ``"inference"`` with an explicit
    related-record label.
    """
    p_norm = normalize_private_text(paragraph)
    p_tokens = _content_tokens(paragraph)

    locked_public_quotes: dict[str, dict] = {}
    for q in quotes:
        if not isinstance(q, dict) or _is_private_non_quotable(q):
            continue
        qid = str(q.get("quote_id") or "").strip()
        if qid:
            locked_public_quotes[qid] = q

    # 1) Exact normalized locked-quote containment -> Evidence [S00x:Lyy] (prefer inline-cited source)
    p_cited_ids = set(_INLINE_CITE_RE.findall(paragraph))
    ordered_p_quotes = (
        sorted(
            quotes,
            key=lambda q: 0 if (isinstance(q, dict) and str(q.get("source_id") or "").strip() in p_cited_ids) else 1,
        )
        if p_cited_ids
        else quotes
    )
    for q in ordered_p_quotes:
        if not isinstance(q, dict) or _is_private_non_quotable(q):
            continue
        q_text = str(q.get("text", "")).strip()
        q_norm = normalize_private_text(q_text)
        if len(q_norm) < 18:
            continue
        pos = p_norm.find(q_norm)
        if pos != -1:
            src_id = str(q.get("source_id") or "S000")
            ln = _safe_line_no(q.get("line_start")) or _safe_line_no(q.get("line_no"))
            ref = f"{src_id}:L{ln}" if ln is not None else src_id
            prefix = p_norm[max(0, pos - 60) : pos]
            if _QUOTE_NEGATION_PREFIX_RE.search(prefix):
                return "inference", f"Explicit Inference · disputes [{ref}]"
            return "evidence", f"Evidence [{ref}]"

    # 2) Non-exact lexical overlap against locked non-private quotes -> Explicit Inference (prefer inline-cited)
    best_quote: tuple[float, dict] | None = None
    best_cited_quote: tuple[float, dict] | None = None
    for q in quotes:
        if not isinstance(q, dict) or _is_private_non_quotable(q):
            continue
        q_tokens = _content_tokens(str(q.get("text", "")))
        if len(q_tokens) < 4 or not p_tokens:
            continue
        shared = p_tokens & q_tokens
        if len(shared) < 4:
            continue
        overlap = len(shared) / len(q_tokens)
        if overlap >= 0.45:
            q_sid = str(q.get("source_id") or "").strip()
            if p_cited_ids and q_sid in p_cited_ids:
                if best_cited_quote is None or overlap > best_cited_quote[0]:
                    best_cited_quote = (overlap, q)
            if best_quote is None or overlap > best_quote[0]:
                best_quote = (overlap, q)
    if best_cited_quote is not None:
        best_quote = best_cited_quote

    if best_quote is not None:
        q = best_quote[1]
        src_id = str(q.get("source_id") or "S000")
        ln = _safe_line_no(q.get("line_start")) or _safe_line_no(q.get("line_no"))
        ref = f"{src_id}:L{ln}" if ln is not None else src_id
        if _STANDPOINT_CUES.search(paragraph):
            return "standpoint", f"Editorial Standpoint · cites {ref}"
        return "inference", f"Explicit Inference · related record [{ref}]"

    # 3) Sidecar evidence claims lexical match -> Explicit Inference (verified quote refs only)
    best_claim_score = 0.0
    best_claim_ref = ""
    for cl in claims:
        if not isinstance(cl, dict):
            continue
        c_tokens = _content_tokens(str(cl.get("claim", "")))
        if len(c_tokens) < 4 or not p_tokens:
            continue
        shared = p_tokens & c_tokens
        if len(shared) < 4:
            continue
        score = len(shared) / len(c_tokens)
        if score > best_claim_score:
            best_claim_score = score
            cites = cl.get("quote_ids") or cl.get("citations") or []
            verified_ref = ""
            if isinstance(cites, list):
                for cid in cites:
                    cid_str = str(cid).strip()
                    if cid_str in locked_public_quotes:
                        verified_ref = cid_str
                        break
            best_claim_ref = verified_ref

    if _STANDPOINT_CUES.search(paragraph):
        return "standpoint", "Editorial Standpoint"
    if best_claim_score >= 0.30 or _INFERENCE_CUES.search(paragraph):
        suffix = f" · grounded in [{best_claim_ref}]" if best_claim_ref else ""
        return "inference", f"Explicit Inference{suffix}"
    return "standpoint", "Editorial Standpoint"


def _render_xray_shift_card(packet: dict, private_norms: tuple[tuple[str, ...], tuple[str, ...]]) -> str:
    """Render the zero-JS Editor's X-Ray Position Shift / Ledger Card when present."""
    esc = html.escape
    reviews = packet.get("prior_position_review") or []
    consulted = packet.get("memory_consulted") or []
    if not isinstance(reviews, list) or not reviews:
        return ""

    private_phrases = _private_source_phrases(packet)
    has_private_sources = (
        any(_is_private_non_quotable(q) for q in packet.get("quotes") or [] if isinstance(q, dict))
        or any(_is_private_source_record(s) for s in packet.get("clean_source_records") or [])
        or any(_is_private_source_record(s) for s in packet.get("quarantined_source_records") or [])
    )
    # Fail-closed (P2-1): whenever ANY private/subscription source exists in the packet,
    # withhold all memory free-text fields because unquoted private source body text may not
    # appear in verified_quotes.
    withhold_all_free_text = has_private_sources

    prior_by_run: dict[str, dict] = {}
    if isinstance(consulted, list):
        for item in consulted:
            if isinstance(item, dict) and item.get("run_id"):
                prior_by_run[str(item["run_id"])] = item

    quotes_by_id: dict[str, dict] = {
        str(q.get("quote_id")): q
        for q in packet.get("quotes") or []
        if isinstance(q, dict) and q.get("quote_id")
    }
    sources_by_id: dict[str, str] = {}
    for s in packet.get("clean_source_records") or []:
        if not isinstance(s, dict) or not s.get("source_id"):
            continue
        sid = str(s["source_id"])
        if _is_private_source_record(s):
            sources_by_id[sid] = "Subscription source (path withheld)"
        else:
            sources_by_id[sid] = str(s.get("rel_path") or sid)

    cards: list[str] = []
    for rev in reviews:
        if not isinstance(rev, dict):
            continue
        raw_prior_id = str(rev.get("run_id") or rev.get("prior_run_id") or "").strip()
        if not _SAFE_RUN_ID_RE.fullmatch(raw_prior_id) or _has_private_leak_any(
            raw_prior_id, private_norms, private_phrases
        ):
            prior_id_display = "[withheld-run-id]"
        else:
            prior_id_display = raw_prior_id

        raw_verdict = str(rev.get("verdict") or rev.get("shift") or "").strip().upper()
        verdict = raw_verdict if raw_verdict in _ALLOWED_XRAY_VERDICTS else "UNSPECIFIED"

        what_changed = str(rev.get("what_changed") or "")
        prior_obj = prior_by_run.get(raw_prior_id, {})
        prior_thesis = str(prior_obj.get("thesis") or "")
        prior_falsifier = str(prior_obj.get("falsifier") or "")

        if withhold_all_free_text:
            what_changed = "[Withheld: packet includes private-brief-only sources]" if what_changed else ""
            prior_thesis = "[Withheld: packet includes private-brief-only sources]" if prior_thesis else ""
            prior_falsifier = "[Withheld: packet includes private-brief-only sources]" if prior_falsifier else ""
        else:
            if what_changed and _has_private_leak_any(what_changed, private_norms, private_phrases):
                what_changed = "[Withheld: private-brief-only content]"
            if prior_thesis and _has_private_leak_any(prior_thesis, private_norms, private_phrases):
                prior_thesis = "[Withheld: private-brief-only content]"
            if prior_falsifier and _has_private_leak_any(prior_falsifier, private_norms, private_phrases):
                prior_falsifier = "[Withheld: private-brief-only content]"

        basis_bits: list[str] = []
        basis_ids = rev.get("basis_quote_ids")
        if basis_ids is not None and not isinstance(basis_ids, (list, tuple)):
            raise ValueError("Malformed prior_position_review: basis_quote_ids must be a list")
        for qid in basis_ids or ():
            qid_str = str(qid).strip()
            qobj = quotes_by_id.get(qid_str)
            if qobj is not None:
                if _is_private_non_quotable(qobj):
                    basis_bits.append(f"<code>{esc(qid_str)}</code> (Subscription source — path withheld)")
                else:
                    sid = str(qobj.get("source_id") or "")
                    rel = sources_by_id.get(sid, sid)
                    basis_bits.append(f"<code>{esc(qid_str)}</code> ({esc(rel)})")
            else:
                basis_bits.append("<code>[unverified-quote-ref]</code>")
        basis_html = ", ".join(basis_bits) or "<em>None recorded</em>"

        verdict_cls = "pill pill-warn" if verdict == "REVERSED" else "pill"
        rows = [
            f'<div><strong>New Shift:</strong> <span class="{verdict_cls}">{esc(verdict)}</span> · Prior Run: <code>{esc(prior_id_display)}</code></div>',
        ]
        if prior_thesis:
            rows.append(f"<div><strong>Prior Thesis:</strong> {esc(prior_thesis)}</div>")
        if prior_falsifier:
            rows.append(f"<div><strong>Recorded Falsifier:</strong> {esc(prior_falsifier)}</div>")
        rows.append(f"<div><strong>Triggering Quotes:</strong> {basis_html}</div>")
        if what_changed:
            rows.append(f"<div><strong>Ledger Basis:</strong> {esc(what_changed)}</div>")
        cards.append(
            '<section class="xray-shift-card xray-only">'
            "<h2>Editor's X-Ray · Position Shift &amp; Memory Ledger</h2>"
            f'<div class="xray-shift-grid">{"".join(rows)}</div>'
            "</section>"
        )
    return "\n".join(cards)


def _render_xray_quarantine_drawer(packet: dict) -> str:
    """Render the Spiked-at-the-Gate quarantine forensics drawer with strict HTML escaping."""
    esc = html.escape
    records = packet.get("quarantined_source_records") or []
    if not isinstance(records, list) or not records:
        return (
            '<details class="xray-quarantine xray-only">'
            "<summary>Spiked at the Gate · 0 sources quarantined (all inputs passed fail-closed intake)</summary>"
            '<p class="meta">No corpus sources were spiked during ingestion.</p>'
            "</details>"
        )

    items: list[str] = []
    for rec in records:
        if not isinstance(rec, dict):
            continue
        raw_sid = str(rec.get("source_id") or "S???").strip()
        sid = esc(raw_sid)
        if _is_private_source_record(rec):
            safe_sid = raw_sid if _SAFE_SOURCE_ID_RE.fullmatch(raw_sid) else "S???"
            items.append(
                f'<li><span class="pill pill-warn">SPIKED · {esc(safe_sid)}</span> '
                "<strong>Subscription source quarantined; details withheld</strong></li>"
            )
            continue
        rel = esc(str(rec.get("rel_path") or Path(str(rec.get("source_path") or "unknown")).name))
        media = esc(str(rec.get("media_type") or "unknown"))
        raw_sha = str(rec.get("sha256") or rec.get("citation_sha256") or "").strip()
        sha = esc(raw_sha[:16]) if _SAFE_SHA_RE.fullmatch(raw_sha) else "unverified"
        labels: list[str] = []
        raw_findings = rec.get("guardrail_findings")
        if isinstance(raw_findings, list) and raw_findings:
            labels.extend(_safe_finding_label(f) for f in raw_findings)
        raw_anomalies = rec.get("anomalies")
        if isinstance(raw_anomalies, list) and raw_anomalies:
            labels.extend(_safe_anomaly_label(a) for a in raw_anomalies)
        dedup_labels = list(dict.fromkeys(labels))
        if dedup_labels:
            findings_html = ", ".join(f"<code>{esc(lbl)}</code>" for lbl in dedup_labels)
        else:
            findings_html = "<code>fail-closed quarantine</code>"
        items.append(
            f'<li><span class="pill pill-warn">SPIKED · {sid}</span> <strong>{rel}</strong> '
            f'({media} · <code>sha256:{sha}…</code>)<br>'
            f"<span>Detector findings: {findings_html}</span></li>"
        )
    return (
        '<details class="xray-quarantine xray-only" open>'
        f"<summary>Spiked at the Gate · Quarantine Forensics ({len(items)} source(s) blocked before LLM)</summary>"
        f'<ul class="quote-list">{"".join(items)}</ul>'
        "</details>"
    )


def _render_xray_claim_diff_drawer(
    claim_diff: dict | None,
    private_norms: tuple[tuple[str, ...], tuple[str, ...]],
    private_phrases: tuple[str, ...],
    *,
    packet_draft_sha256: str = "",
    withhold_all_free_text: bool = False,
) -> str:
    """Render a zero-JS pure-HTML <details> drawer bound strictly to this article's draft_sha256."""
    if not isinstance(claim_diff, dict):
        return ""
    changes = claim_diff.get("changes")
    if not isinstance(changes, list):
        return ""
    # P1-3 & P1-4: Bind claim_diff strictly to this article's draft_sha256 (never attach an unrelated diff).
    after_sha = str(claim_diff.get("after_sha256") or "").strip().lower()
    if not packet_draft_sha256 or not after_sha or after_sha != packet_draft_sha256.strip().lower():
        return ""

    esc = html.escape
    raw_before_name = str(claim_diff.get("before_name") or "v1")
    raw_after_name = str(claim_diff.get("after_name") or "v2")
    diff_private_hint = (
        withhold_all_free_text
        or str(claim_diff.get("before_guardrail_status") or "CLEAN").upper() != "CLEAN"
        or str(claim_diff.get("after_guardrail_status") or "CLEAN").upper() != "CLEAN"
        or _has_private_leak_any(raw_before_name, private_norms, private_phrases)
        or _has_private_leak_any(raw_after_name, private_norms, private_phrases)
        or "subscription" in raw_before_name.casefold()
        or "subscription" in raw_after_name.casefold()
        or "private" in raw_before_name.casefold()
        or "private" in raw_after_name.casefold()
    )
    before_name = esc("[withheld-before]" if diff_private_hint else raw_before_name)
    after_name = esc("[withheld-after]" if diff_private_hint else raw_after_name)
    if not changes:
        return (
            '<details class="xray-diff-drawer xray-only">'
            f"<summary>Edition Claim Diff · 0 walkbacks or shifts ({before_name} &rarr; {after_name})</summary>"
            '<p class="meta">No modal walkbacks, dropped commitments, or numeric shifts detected.</p>'
            "</details>"
        )

    items: list[str] = []
    for ch in changes:
        if not isinstance(ch, dict):
            continue
        raw_cat = str(ch.get("category") or "UNSPECIFIED").strip().upper()
        cat = raw_cat if raw_cat in _ALLOWED_DIFF_CATEGORIES else "UNSPECIFIED"
        pill_cls = "pill" if cat == "DISCLOSED_CORRECTION" else "pill pill-warn"
        v1_ln = _safe_line_no(ch.get("v1_line"))
        v2_ln = _safe_line_no(ch.get("v2_line"))
        loc = f"L{v1_ln or '?'} &rarr; L{v2_ln or '?'}"
        summary = str(ch.get("summary") or "").strip()
        v1_clause = str(ch.get("v1_clause") or "").strip()
        v2_clause = str(ch.get("v2_clause") or "").strip()
        if diff_private_hint:
            summary = "[Withheld: packet includes private-brief-only sources]" if summary else ""
            v1_clause = "[Withheld: private-brief-only sources present]" if v1_clause else ""
            v2_clause = "[Withheld: private-brief-only sources present]" if v2_clause else ""
        else:
            if _has_private_leak_any(summary, private_norms, private_phrases):
                summary = "[Withheld: private-brief-only content]"
            if _has_private_leak_any(v1_clause, private_norms, private_phrases):
                v1_clause = "[Withheld: private-brief-only content]"
            if _has_private_leak_any(v2_clause, private_norms, private_phrases):
                v2_clause = "[Withheld: private-brief-only content]"
        parts = [
            f'<li><span class="{pill_cls}">{esc(cat)}</span> <code>{loc}</code> · <strong>{esc(summary)}</strong>'
        ]
        if v1_clause:
            parts.append(f'<span class="xray-diff-before">Before: {esc(v1_clause)}</span>')
        if v2_clause:
            parts.append(f'<span class="xray-diff-after">After: {esc(v2_clause)}</span>')
        parts.append("</li>")
        items.append("".join(parts))

    silent_cnt = sum(
        1
        for ch in changes
        if isinstance(ch, dict)
        and str(ch.get("category") or "").strip().upper() in {"SILENT_WALKBACK", "MAGNITUDE_SHIFT", "DROPPED_COMMITMENT"}
    )
    return (
        '<details class="xray-diff-drawer xray-only" open>'
        f"<summary>Edition Claim Diff · {len(items)} change(s) ({silent_cnt} undisclosed walkback/shift) · {before_name} &rarr; {after_name}</summary>"
        f'<ul class="quote-list">{"".join(items)}</ul>'
        "</details>"
    )


def _render_superseded_banner(
    superseded_by: dict | None,
    private_norms: tuple[tuple[str, ...], tuple[str, ...]],
    private_phrases: tuple[str, ...],
) -> str:
    """Render the top-of-article supersession banner ("" when the edition is current)."""
    if not isinstance(superseded_by, dict) or not str(superseded_by.get("run_id") or "").strip():
        return ""
    esc = html.escape
    new_id = esc(str(superseded_by["run_id"]).strip())
    href = str(superseded_by.get("href") or "")
    link = (
        f' <a href="{esc(href)}">Read the current edition &rarr;</a>'
        if _SAFE_ARTICLE_HREF_RE.fullmatch(href)
        else ""
    )
    reason = str(superseded_by.get("reason") or "").strip()
    if reason and _has_private_leak_any(reason, private_norms, private_phrases):
        reason = "[Withheld: private-brief-only content]"
    reason_html = f" Stated reason: {esc(reason)}." if reason else ""
    return (
        '<div class="superseded-banner" role="alert">'
        f"<strong>SUPERSEDED by {new_id}</strong>"
        f"<span>A later verified edition replaces this one.{reason_html}{link}</span>"
        "</div>\n"
    )


def _render_dissent_drawer(
    dissent: dict | None,
    quotes: list[dict],
    private_norms: tuple[tuple[str, ...], tuple[str, ...]],
    private_phrases: tuple[str, ...],
) -> str:
    """Render the zero-JS Majority vs. Dissent drawer; withheld entirely on any private-text hit."""
    if not isinstance(dissent, dict) or not _dissent_vocabulary_ok(dissent):
        return ""
    quotes_by_id = {str(q.get("quote_id")): q for q in quotes if isinstance(q, dict)}
    shared: list[tuple[str, dict]] = []
    for qid in dissent.get("shared_quote_ids") or ():
        quote = quotes_by_id.get(str(qid))
        if quote is not None and _is_public_ledger_quote(quote):
            shared.append((str(qid), quote))
    screened = _dissent_free_text(dissent)
    screened.append("\n".join(str(p) for p in dissent.get("paragraphs") or ()))
    for _qid, quote in shared:
        screened.extend(str(quote.get(key) or "") for key in (*_QUOTE_LABEL_KEYS, "text"))
    single_tokens: set[str] = set()
    for quote in quotes:
        if not isinstance(quote, dict) or not _is_private_non_quotable(quote):
            continue
        raw_text = str(quote.get("text") or "").strip()
        if not raw_text:
            continue
        norm = _normalize_leak(raw_text)
        if norm and " " not in norm and len(norm) >= 2:
            single_tokens.add(norm)
        raw_cf = raw_text.casefold()
        if raw_cf and not any(ch.isspace() for ch in raw_cf) and len(raw_cf) >= 2:
            single_tokens.add(raw_cf)
    for text in screened:
        if _has_private_leak_any(text, private_norms, private_phrases):
            return ""
        if single_tokens and text:
            norm_words = set(_normalize_leak(text).split())
            if single_tokens & norm_words:
                return ""
            cf = text.casefold()
            for tok in single_tokens:
                if tok in cf and re.search(rf"(?<![a-z0-9]){re.escape(tok)}(?![a-z0-9])", cf):
                    return ""
    esc = html.escape

    def field(key: str) -> str:
        return esc(str(dissent.get(key) or ""))

    thesis = dissent.get("dissent_thesis") if isinstance(dissent.get("dissent_thesis"), dict) else {}
    bridge = dissent.get("contested_bridge") if isinstance(dissent.get("contested_bridge"), dict) else {}
    relied_on: set[str] = set()
    for block in (thesis, bridge):
        relied_on.update(str(qid) for qid in block.get("quote_ids") or ())
    ledger: list[str] = []
    for qid, quote in shared:
        cited = ' <span class="pill pill-warn">Cited by dissent thesis or bridge</span>' if qid in relied_on else ""
        ledger.append(
            f'<li><span class="pill">{esc(str(quote.get("source_id", "")))}</span> <code>{esc(qid)}</code> · '
            f'line {esc(str(quote.get("line_start", quote.get("line_no", ""))))} · '
            f'<code>sha256:{esc(str(quote.get("source_sha256", "")))}</code>{cited}</li>'
        )
    body_html = "".join(f"<p>{esc(str(p))}</p>" for p in dissent.get("paragraphs") or ())
    return (
        '<details class="dissent-drawer">'
        f'<summary>Majority vs. Dissent · verified dissent in the {field("dissent_voice")} voice</summary>'
        '<div class="dissent-grid">'
        '<section class="dissent-col"><div class="kicker">Majority</div>'
        f'<p class="meta">Voice: {field("majority_voice")}</p>'
        f'<h3>{field("majority_title")}</h3>'
        f'<p><strong>Majority thesis:</strong> {field("majority_thesis")}</p></section>'
        '<section class="dissent-col dissent-side"><div class="kicker">Dissent</div>'
        f'<p class="meta">Voice: {field("dissent_voice")}</p>'
        f'<h3>{field("title")}</h3>'
        f'<p class="deck">{field("deck")}</p>'
        f'<p><strong>Dissent thesis ({esc(str(thesis.get("basis", "")))}):</strong> {esc(str(thesis.get("text", "")))}</p>'
        f'<p><strong>Contested bridge ({esc(str(bridge.get("bridge_kind", "")))}):</strong> '
        f'{esc(str(bridge.get("why_contested", "")))}</p>'
        f'<p><strong>Competing falsifier:</strong> {field("competing_falsifier")}</p>'
        f"{body_html}</section>"
        "</div>"
        f'<div class="kicker">Shared SHA-256 Quote Ledger ({len(ledger)} locked quotes)</div>'
        f'<ul class="quote-list">{"".join(ledger)}</ul>'
        f'<p class="meta">Dissent receipt SHA-256: <code>{field("receipt_sha256")}</code><br>'
        f'Bound to majority receipt SHA-256: <code>{field("majority_receipt_sha256")}</code></p>'
        "</details>\n"
    )


def _is_public_ledger_quote(quote: dict) -> bool:
    return not _is_private_non_quotable(quote)


# Quote metadata that article pages print next to (or instead of) the verbatim text.
_QUOTE_LABEL_KEYS = ("quote_id", "source_id", "line_start", "line_no", "source_sha256")


def _screen_quote_labels(
    quotes: list[dict],
    private_norms: tuple[tuple[str, ...], tuple[str, ...]],
    private_phrases: tuple[str, ...],
) -> list[dict]:
    """Blank any printed quote label that carries private text; clean quotes pass through unchanged."""
    screened: list[dict] = []
    for quote in quotes:
        if isinstance(quote, dict):
            leaked = {
                key: "[withheld]"
                for key in _QUOTE_LABEL_KEYS
                if key in quote and _has_private_leak_any(str(quote[key]), private_norms, private_phrases)
            }
            if leaked:
                quote = {**quote, **leaked}
        screened.append(quote)
    return screened


def _dissent_vocabulary_ok(dissent: dict) -> bool:
    """True only when the rendered ``basis`` and ``bridge_kind`` labels are in their closed vocabularies."""
    for key, name, allowed in (
        ("dissent_thesis", "basis", _DISSENT_BASIS_VALUES),
        ("contested_bridge", "bridge_kind", _DISSENT_BRIDGE_KINDS),
    ):
        block = dissent.get(key)
        value = block.get(name) if isinstance(block, dict) else None
        if not isinstance(value, str) or value not in allowed:
            return False
    return True


def _dissent_free_text(dissent: dict) -> list[str]:
    """Every model- or packet-authored string the dissent drawer can print."""
    texts = [
        str(dissent.get(key) or "")
        for key in (
            "dissent_id", "majority_run_id", "majority_voice", "dissent_voice", "majority_title",
            "majority_thesis", "title", "deck", "competing_falsifier", "receipt_sha256",
            "majority_receipt_sha256",
        )
    ]
    texts.extend(str(p) for p in dissent.get("paragraphs") or ())
    texts.extend(str(qid) for qid in dissent.get("shared_quote_ids") or ())
    for key, names in (
        ("dissent_thesis", ("text", "basis")),
        ("contested_bridge", ("why_contested", "majority_claim", "bridge_kind")),
    ):
        block = dissent.get(key) if isinstance(dissent.get(key), dict) else {}
        texts.extend(str(block.get(name) or "") for name in names)
        texts.extend(str(qid) for qid in block.get("quote_ids") or ())
    return [text for text in texts if text]


def _parse_bounded_decimal(raw: object) -> Decimal | None:
    """Parse any finite Decimal within the sidecar byte budget (never drops valid extreme exponents)."""
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, Decimal):
        dec = raw
    elif isinstance(raw, int):
        dec = Decimal(raw)
    elif isinstance(raw, str):
        raw_str = raw.strip()
        if not raw_str or len(raw_str) > _MAX_SIDECAR_BYTES:
            return None
        try:
            dec = Decimal(raw_str)
        except (InvalidOperation, ValueError, DecimalException):
            return None
    else:
        return None
    if not dec.is_finite():
        return None
    tup = dec.as_tuple()
    if not isinstance(tup.exponent, int):
        return None
    return dec


def _format_safe_decimal_str(raw: object) -> str | None:
    """Render a finite Decimal exactly without risking unbounded fixed-point memory expansion."""
    dec = _parse_bounded_decimal(raw)
    if dec is None:
        return None
    tup = dec.as_tuple()
    exp = tup.exponent
    assert isinstance(exp, int)
    num_digits = len(tup.digits)
    fixed_len = (num_digits + exp) if exp >= 0 else (max(num_digits, -exp + 1) + 1)
    if fixed_len <= _MAX_DECIMAL_FIXED_CHARS:
        rendered = format(dec, "f")
        if "." in rendered:
            rendered = rendered.rstrip("0").rstrip(".")
        return "0" if rendered in ("", "-0") else rendered
    # Exact unrounded scientific notation directly from tuple digits (never uses default 28-digit normalize()).
    dstr = "".join(str(d) for d in tup.digits).rstrip("0")
    if not dstr:
        return "0"
    sign_ch = "-" if tup.sign else ""
    adj = dec.adjusted()
    mantissa = dstr[0] if len(dstr) == 1 else f"{dstr[0]}.{dstr[1:]}"
    return f"{sign_ch}{mantissa}E{adj:+d}"


def _normalize_disposition_label(
    raw_disposition: object,
    raw_then_vs_now: object = None,
) -> tuple[str, str] | None:
    """Validate disposition and then_vs_now against closed vocabularies -> (css_key, display_label)."""
    if not isinstance(raw_disposition, str) or not raw_disposition.strip():
        return None
    cleaned = raw_disposition.strip().upper()
    then_vs_now = ""
    if "·" in cleaned:
        parts = [part.strip() for part in cleaned.split("·", 1)]
        cleaned = parts[0]
        if parts[1] in _ALLOWED_THEN_VS_NOW:
            then_vs_now = parts[1]
    if cleaned not in _ALLOWED_DISPOSITIONS:
        return None
    if isinstance(raw_then_vs_now, str):
        candidate_tvn = raw_then_vs_now.strip().upper()
        if candidate_tvn in _ALLOWED_THEN_VS_NOW:
            then_vs_now = candidate_tvn
    css_key = cleaned.lower().replace("_", "-")
    display = f"{cleaned} · {then_vs_now}" if (cleaned in {"REVISED", "SPIKED"} and then_vs_now) else cleaned
    return css_key, display


def _render_flip_distance_pill(
    flip_distance: dict | None,
    *,
    private_norms: tuple[tuple[str, ...], tuple[str, ...]] = ((), ()),
    private_phrases: tuple[str, ...] = (),
    withhold_all_free_text: bool = False,
) -> str:
    """Render a high-contrast FlipDistance badge pill from a validated FlipDistance dict."""
    if not isinstance(flip_distance, dict):
        return ""
    verdict = str(flip_distance.get("verdict") or "").strip().upper()
    if verdict not in _ALLOWED_FALSIFIER_VERDICTS:
        return ""
    esc = html.escape
    margin = _format_safe_decimal_str(flip_distance.get("signed_margin_to_flip"))
    if margin is None:
        margin = _format_safe_decimal_str(flip_distance.get("signed_distance_to_threshold"))
    raw_unit = str(flip_distance.get("unit") or "").strip()
    if (
        not raw_unit
        or withhold_all_free_text
        or not _SAFE_UNIT_RE.fullmatch(raw_unit)
        or _has_private_leak_any(raw_unit, private_norms, private_phrases)
    ):
        unit = ""
    else:
        unit = f" {raw_unit}"
    raw_dir = str(flip_distance.get("flip_direction") or "").strip().lower()
    dir_part = f" · dir: {raw_dir}" if raw_dir in _ALLOWED_FLIP_DIRECTIONS else ""
    if margin is not None:
        signed_margin = f"+{margin}" if not margin.startswith("-") and margin != "0" else margin
        label = f"FlipDistance: {signed_margin}{unit} ({verdict}{dir_part})"
    else:
        label = f"FlipDistance: {verdict}{dir_part}"
    return f'<span class="eb-pill eb-pill-flip">{esc(label)}</span>'


def _verify_sealed_concession_commitment(sc: dict) -> bool:
    """Require the full SealedConcession payload and verify its recomputed commitment_sha256."""
    if not isinstance(sc, dict):
        return False
    commit_sha = str(sc.get("commitment_sha256") or "").strip().lower()
    pred_sha = str(sc.get("predicate_sha256") or "").strip().lower()
    if not _HEX64_RE.fullmatch(commit_sha) or not _HEX64_RE.fullmatch(pred_sha):
        return False
    from frontier.falsifier import SealedConcession

    payload = {k: v for k, v in sc.items() if k != "draft_sha256"}
    try:
        obj = SealedConcession.from_dict(payload)
        computed = obj.commitment_sha256()
    except (TypeError, ValueError, RecursionError, ArithmeticError, DecimalException):
        return False
    return computed == commit_sha


def _render_sealed_concession_pill(
    sealed_concession: dict | None,
    *,
    expected_predicate_sha256: str = "",
) -> str:
    """Render a SHA-256 SealedConcession badge pill only when full commitment verifies without contradiction."""
    if not isinstance(sealed_concession, dict) or not _verify_sealed_concession_commitment(sealed_concession):
        return ""
    commit_sha = str(sealed_concession.get("commitment_sha256") or "").strip().lower()
    pred_sha = str(sealed_concession.get("predicate_sha256") or "").strip().lower()
    expected = expected_predicate_sha256.strip().lower()
    if expected and _HEX64_RE.fullmatch(expected) and pred_sha != expected:
        return ""
    esc = html.escape
    # Only emit MATCH when an independently bound predicate digest agrees with the concession's predicate.
    match_note = " MATCH" if (expected and _HEX64_RE.fullmatch(expected) and pred_sha == expected) else ""
    parts = [f"SealedConcession · sha256:{commit_sha[:12]}…", f"predicate:{pred_sha[:8]}…{match_note}"]
    return f'<span class="eb-pill eb-pill-concession">{esc(" · ".join(parts))}</span>'


def _reconstruct_single_clause_evaluation(fe: dict):
    """Safely reconstruct a single-clause ``FalsifierEvaluation`` for exact ``compute_flip_distance``.

    Composite evaluations whose serialized dict omits clause units are intentionally not reconstructed
    here so mixed-unit margins are never compared into a false scalar.
    """
    if not isinstance(fe, dict):
        return None
    verdict_raw = fe.get("verdict")
    if not isinstance(verdict_raw, str):
        return None
    verdict_str = verdict_raw.strip().upper()
    if verdict_str not in _ALLOWED_FALSIFIER_VERDICTS:
        return None
    if fe.get("logic") is not None or fe.get("clause_results"):
        return None
    from frontier.falsifier import COMPARATORS, FalsifierEvaluation, FalsifierVerdict

    comp = fe.get("comparator")
    if comp is not None and (not isinstance(comp, str) or comp not in COMPARATORS):
        return None
    unit_raw = fe.get("unit")
    unit_str = unit_raw.strip() if isinstance(unit_raw, str) else ""
    unit_val = unit_str if _SAFE_UNIT_RE.fullmatch(unit_str) else ""
    raw_reasons = fe.get("reason_codes")
    reasons = tuple(c for c in raw_reasons if isinstance(c, str)) if isinstance(raw_reasons, list) else ()
    # Preserve evaluator-supplied margin/delta verbatim (never fabricate a margin when PASS_STAGE_NOT_MET withheld it).
    return FalsifierEvaluation(
        verdict=FalsifierVerdict(verdict_str),
        predicate_sha256=fe["predicate_sha256"] if isinstance(fe.get("predicate_sha256"), str) else "",
        evaluated_at_utc=fe["evaluated_at_utc"] if isinstance(fe.get("evaluated_at_utc"), str) else "",
        reason_codes=reasons,
        metric_id=fe["metric_id"] if isinstance(fe.get("metric_id"), str) else None,
        falsifier_id=fe["falsifier_id"] if isinstance(fe.get("falsifier_id"), str) else None,
        logic=None,
        comparator=comp,
        threshold=_parse_bounded_decimal(fe.get("threshold")),
        baseline_value=_parse_bounded_decimal(fe.get("baseline_value")),
        observed_value=_parse_bounded_decimal(fe.get("observed_value")),
        margin=_parse_bounded_decimal(fe.get("margin")),
        delta_from_threshold=_parse_bounded_decimal(fe.get("delta_from_threshold")),
        clause_results=(),
        unit=unit_val,
    )


def _extract_reconcile_flip_distance(report: dict | None) -> dict | None:
    if not isinstance(report, dict):
        return None
    if isinstance(report.get("flip_distance"), dict):
        return report["flip_distance"]
    fe = report.get("falsifier_evaluation")
    if isinstance(fe, dict):
        if isinstance(fe.get("flip_distance"), dict):
            return fe["flip_distance"]
        ev = _reconstruct_single_clause_evaluation(fe)
        if ev is not None:
            from frontier.falsifier import compute_flip_distance

            try:
                computed = compute_flip_distance(ev).to_dict()
            except (TypeError, ValueError, ArithmeticError, DecimalException):
                computed = None
            if computed is not None:
                pred_sha = fe.get("predicate_sha256")
                if isinstance(pred_sha, str) and _HEX64_RE.fullmatch(pred_sha.strip().lower()):
                    computed["predicate_sha256"] = pred_sha.strip().lower()
                return computed
        verdict_raw = fe.get("verdict")
        if isinstance(verdict_raw, str) and verdict_raw.strip().upper() in _ALLOWED_FALSIFIER_VERDICTS:
            out: dict[str, object] = {"verdict": verdict_raw.strip().upper()}
            pred_sha = fe.get("predicate_sha256")
            if isinstance(pred_sha, str) and _HEX64_RE.fullmatch(pred_sha.strip().lower()):
                out["predicate_sha256"] = pred_sha.strip().lower()
            return out
    return None


def _extract_reconcile_predicate_sha(report: dict | None) -> str:
    if not isinstance(report, dict):
        return ""
    direct = str(report.get("predicate_sha256") or "").strip().lower()
    if _HEX64_RE.fullmatch(direct):
        return direct
    fe = report.get("falsifier_evaluation")
    if isinstance(fe, dict):
        nested = str(fe.get("predicate_sha256") or "").strip().lower()
        if _HEX64_RE.fullmatch(nested):
            return nested
    return ""


def _safe_str_set(raw: object) -> set[str]:
    """Extract stripped non-empty strings from a list/tuple, safely returning empty set for malformed types."""
    if not isinstance(raw, (list, tuple)):
        return set()
    return {item.strip() for item in raw if isinstance(item, str) and item.strip()}


def _validate_reconcile_report_for_render(
    report: dict | None,
    packet_draft_sha: str,
    *,
    bound_lock: dict | None = None,
    require_draft_binding: bool = False,
) -> dict | None:
    """Reject canonical or malformed reconcile reports whose seal, warrant, claim IDs, or draft hash fail."""
    if not isinstance(report, dict):
        return None
    warrant = report.get("warrant")
    if warrant is not None:
        if not isinstance(warrant, dict):
            return None
        b_ids = warrant.get("blocking_claim_ids")
        if b_ids is not None and (not isinstance(b_ids, list) or not all(isinstance(x, str) for x in b_ids)):
            return None
    expect_lock_seal = ""
    valid_claim_ids: frozenset[str] | None = None
    if isinstance(bound_lock, dict):
        expect_lock_seal = str(bound_lock.get("lock_seal_sha256") or "").strip().lower()
        # Empty verified lock MUST still pass an empty frozenset() so reports naming unknown claims fail closed.
        valid_claim_ids = frozenset(
            str(c.get("claim_id") or "").strip()
            for c in (bound_lock.get("claims") or [])
            if isinstance(c, dict) and c.get("claim_id")
        )
    is_canonical = "reconcile_seal_sha256" in report or report.get("schema_version") == "frontier-reconcile-v1"
    if is_canonical or require_draft_binding:
        from frontier.reconcile import verify_reconcile_decision

        try:
            ok, _errors = verify_reconcile_decision(
                report,
                expect_lock_seal=expect_lock_seal,
                valid_claim_ids=valid_claim_ids,
            )
        except (TypeError, ValueError, RecursionError, ArithmeticError, DecimalException):
            return None
        if not ok:
            return None
    if packet_draft_sha:
        pkt_sha = packet_draft_sha.strip().lower()
        lock_obj = report.get("lock") if isinstance(report.get("lock"), dict) else {}
        supplied = [
            str(cand).strip().lower()
            for cand in (report.get("draft_sha256"), report.get("lock_draft_sha256"), lock_obj.get("draft_sha256"))
            if str(cand or "").strip()
        ]
        if any(c != pkt_sha for c in supplied):
            return None
        if (is_canonical or require_draft_binding) and not supplied:
            return None
    elif is_canonical or require_draft_binding:
        return None
    return report


def _render_xray_status_strip(
    packet: dict,
    *,
    epistemic_counts: dict[str, int],
    locked_claims: list[dict],
    bound_lock: dict | None = None,
    first_evidence_ref: tuple[str, int | None] | None = None,
    require_sidecar_binding: bool = False,
    claim_diff: dict | None,
    superseded_by: dict | None,
    reconcile_report: dict | None,
    flip_distance: dict | None,
    sealed_concession: dict | None,
    disposition: str | None,
    private_norms: tuple[tuple[str, ...], tuple[str, ...]],
    private_phrases: tuple[str, ...],
    withhold_all_free_text: bool,
) -> tuple[str, str]:
    """Render the 2-second pure-CSS disposition status strip, verdict pills, and optional claim ledger."""
    esc = html.escape
    pkt_draft_sha = str((packet.get("artifact_hashes") or {}).get("draft.md") or "").strip().lower()
    report = _validate_reconcile_report_for_render(
        reconcile_report if isinstance(reconcile_report, dict) else None,
        pkt_draft_sha,
        bound_lock=bound_lock,
        require_draft_binding=require_sidecar_binding,
    )
    report_pred_sha = _extract_reconcile_predicate_sha(report)
    report_fd = _extract_reconcile_flip_distance(report)

    # In multi-packet publish mode (require_sidecar_binding=True), unsealed standalone FlipDistance
    # can NEVER supply or alter a verdict — only the verified sealed reconcile_report evaluation may.
    standalone_fd: dict | None = None
    supplied_fd_pred = ""
    if isinstance(flip_distance, dict):
        raw_fd_pred = str(flip_distance.get("predicate_sha256") or "").strip().lower()
        if _HEX64_RE.fullmatch(raw_fd_pred):
            supplied_fd_pred = raw_fd_pred
        if not require_sidecar_binding:
            fd_draft = str(flip_distance.get("draft_sha256") or "").strip().lower()
            fd_verdict = str(flip_distance.get("verdict") or "").strip().upper()
            report_fd_verdict = str((report_fd or {}).get("verdict") or "").strip().upper()
            draft_conflict = bool(fd_draft and pkt_draft_sha and fd_draft != pkt_draft_sha)
            pred_conflict = bool(supplied_fd_pred and report_pred_sha and supplied_fd_pred != report_pred_sha)
            verdict_conflict = bool(report_fd_verdict and fd_verdict and fd_verdict != report_fd_verdict)
            if not draft_conflict and not pred_conflict and not verdict_conflict:
                standalone_fd = flip_distance

    # Sealed reconcile evaluation ALWAYS takes precedence verbatim over standalone flip_distance
    # (never inject standalone numeric margins or directions onto a sealed report).
    effective_fd = dict(report_fd) if report_fd is not None else standalone_fd

    fd_pred_sha = str((effective_fd or {}).get("predicate_sha256") or "").strip().lower()
    independent_pred_sha = report_pred_sha or (fd_pred_sha if _HEX64_RE.fullmatch(fd_pred_sha) else "")

    raw_sc = sealed_concession if isinstance(sealed_concession, dict) else (
        report.get("sealed_concession") if report and isinstance(report.get("sealed_concession"), dict) else None
    )
    effective_sc: dict | None = None
    if isinstance(raw_sc, dict):
        sc_draft = str(raw_sc.get("draft_sha256") or "").strip().lower()
        sc_pred = str(raw_sc.get("predicate_sha256") or "").strip().lower()
        draft_conflict = bool(sc_draft and pkt_draft_sha and sc_draft != pkt_draft_sha)
        # Fail closed if ANY supplied predicate (reconcile report OR standalone flip_distance) contradicts the concession.
        pred_conflict = bool(
            (sc_pred and independent_pred_sha and sc_pred != independent_pred_sha)
            or (sc_pred and supplied_fd_pred and sc_pred != supplied_fd_pred)
        )
        has_positive_sc_bind = bool(
            (sc_draft and pkt_draft_sha and sc_draft == pkt_draft_sha)
            or (sc_pred and independent_pred_sha and sc_pred == independent_pred_sha)
        )
        if not draft_conflict and not pred_conflict and (not require_sidecar_binding or has_positive_sc_bind):
            effective_sc = raw_sc

    # 1) Determine top disposition banner (current adjudication & FlipDistance beat historical memory reviews).
    resolved: tuple[str, str] | None = None
    if isinstance(superseded_by, dict) and str(superseded_by.get("run_id") or "").strip():
        resolved = ("superseded", "SUPERSEDED")
    if resolved is None and report is not None:
        resolved = _normalize_disposition_label(report.get("disposition"), report.get("then_vs_now"))
    if resolved is None and disposition is not None:
        resolved = _normalize_disposition_label(disposition)
    if resolved is None and packet.get("disposition") is not None:
        resolved = _normalize_disposition_label(packet.get("disposition"), packet.get("then_vs_now"))
    if resolved is None:
        fd_verdict = str((effective_fd or {}).get("verdict") or "").strip().upper()
        if fd_verdict == "FALSIFIER_MET":
            resolved = ("revised", "REVISED")
        elif fd_verdict in {"PRE_EMBARGO_PENDING", "DATA_INVALID"}:
            resolved = ("under-review", "UNDER_REVIEW")
    if resolved is None:
        reviews = packet.get("prior_position_review") or []
        if isinstance(reviews, list) and reviews and isinstance(reviews[0], dict):
            rev0 = reviews[0]
            raw_v = str(rev0.get("verdict") or rev0.get("shift") or "").strip().upper()
            if raw_v == "REVERSED":
                raw_tvn = str(rev0.get("then_vs_now") or "").strip().upper()
                if raw_tvn in _ALLOWED_THEN_VS_NOW:
                    resolved = ("revised", f"REVISED · {raw_tvn}")
                elif rev0.get("changed_mind") is True:
                    resolved = ("revised", "REVISED · CHANGED_MIND")
                else:
                    resolved = ("revised", "REVISED")
            elif raw_v == "REFINED":
                resolved = ("revised", "REVISED")
            elif raw_v == "HELD":
                resolved = ("held", "HELD")
    if resolved is None:
        if epistemic_counts.get("unsourced-assertion", 0) > 0:
            resolved = ("under-review", "UNDER_REVIEW")
        else:
            resolved = ("held", "HELD")

    css_key, disp_label = resolved

    def _safe_label(raw_val: object, pattern: re.Pattern[str]) -> str:
        text = str(raw_val or "").strip()
        if not text or withhold_all_free_text or not pattern.fullmatch(text):
            return ""
        if _has_private_leak_any(text, private_norms, private_phrases):
            return ""
        return text

    # 2) Compute verified / unverifiable / falsified counts & short SHA+line anchor.
    verified_count = 0
    unverifiable_count = 0
    falsified_count = 0
    first_verified_anchor = ""
    ledger_rows: list[str] = []

    locked_by_id = {
        str(cl.get("claim_id") or "").strip(): cl
        for cl in locked_claims
        if isinstance(cl, dict) and cl.get("claim_id")
    }
    report_claims = (
        report.get("claim_dispositions")
        if (report and isinstance(report.get("claim_dispositions"), list))
        else (report.get("claims") if (report and isinstance(report.get("claims"), list)) else [])
    )
    if report_claims:
        report_disp = str((report or {}).get("disposition") or "").strip().upper()
        typed_affected = _safe_str_set((report or {}).get("typed_affected_claim_ids"))
        carried_reversed = _safe_str_set((report or {}).get("carried_reversed_claim_ids"))
        warrant_blocking = _safe_str_set((report or {}).get("warrant_blocking_claim_ids"))
        warrant_obj = (report or {}).get("warrant")
        if isinstance(warrant_obj, dict) and str(warrant_obj.get("status") or "").strip().upper() != "LIFTED":
            warrant_blocking |= _safe_str_set(warrant_obj.get("blocking_claim_ids"))
        broad_block_active = bool({"*", "TYPED_PREDICATE", "WATCHDOG_TRIGGER"} & warrant_blocking)
        fe_verdict = str((effective_fd or {}).get("verdict") or "").strip().upper()

        for row in report_claims:
            if not isinstance(row, dict):
                continue
            raw_cid = str(row.get("claim_id") or "").strip()
            locked_meta = locked_by_id.get(raw_cid, {})
            status = str(
                row.get("recheck_status") or row.get("status") or row.get("disposition") or ""
            ).strip().upper()

            recheck_falsified = status in _FALSIFIED_CLAIM_STATUSES or status in {"REVISED", "SPIKED"}
            is_carried_reversal = bool(raw_cid and raw_cid in carried_reversed)
            typed_falsified = bool(
                raw_cid
                and raw_cid in typed_affected
                and not is_carried_reversal
                and (report_disp in {"REVISED", "SPIKED"} or fe_verdict == "FALSIFIER_MET")
                and not recheck_falsified
            )
            claim_is_falsified = recheck_falsified or typed_falsified or is_carried_reversal
            claim_is_blocked = (
                (raw_cid and raw_cid in warrant_blocking)
                or broad_block_active
                or (raw_cid and raw_cid in typed_affected and (report_disp in {"UNDER_REVIEW", "HALTED"} or fe_verdict in {"PRE_EMBARGO_PENDING", "DATA_INVALID"}))
                or status in _UNVERIFIABLE_CLAIM_STATUSES
                or status not in {"HELD", "VERIFIED"}
            )

            # Keep line number and SHA-256 strictly bound to the SAME source record that produced the verdict.
            if (is_carried_reversal or typed_falsified) and not recheck_falsified:
                # Reconcile reports do not bind individual typed/carried reversals to per-claim filing hashes;
                # omit the per-claim anchor rather than risk attributing a claim to another predicate's filing.
                safe_sid = ""
                ln = None
                sha_raw = ""
            else:
                new_sha = str(row.get("new_source_sha256") or "").strip().lower()
                row_sha = str(row.get("source_sha256") or "").strip().lower()
                locked_sha = str(locked_meta.get("source_sha256") or "").strip().lower()
                if _HEX64_RE.fullmatch(new_sha) and (not locked_sha or new_sha != locked_sha):
                    # Revised filing differs from original locked source: never borrow original locked line_start/source_id.
                    safe_sid = _safe_label(row.get("source_id"), _SAFE_SOURCE_ID_RE)
                    ln = _safe_line_no(row.get("line_start")) or _safe_line_no(row.get("line_no"))
                    sha_raw = new_sha
                elif _HEX64_RE.fullmatch(row_sha):
                    safe_sid = _safe_label(row.get("source_id"), _SAFE_SOURCE_ID_RE)
                    ln = _safe_line_no(row.get("line_start")) or _safe_line_no(row.get("line_no"))
                    sha_raw = row_sha
                elif locked_meta:
                    safe_sid = _safe_label(locked_meta.get("source_id"), _SAFE_SOURCE_ID_RE)
                    ln = _safe_line_no(locked_meta.get("line_start"))
                    sha_raw = locked_sha
                else:
                    safe_sid = _safe_label(row.get("source_id"), _SAFE_SOURCE_ID_RE)
                    ln = _safe_line_no(row.get("line_start")) or _safe_line_no(row.get("line_no"))
                    sha_raw = new_sha or row_sha

            short_sha = sha_raw[:10] if (_HEX64_RE.fullmatch(sha_raw) and not withhold_all_free_text) else ""
            anchor_bits = [
                bit
                for bit in (
                    f"{safe_sid}:L{ln}" if (safe_sid and ln) else safe_sid,
                    f"sha256:{short_sha}" if short_sha else "",
                )
                if bit
            ]
            anchor = " · ".join(anchor_bits)

            if claim_is_falsified:
                falsified_count += 1
                reason_tag = status if status in _FALSIFIED_CLAIM_STATUSES else ("FALSIFIER_MET" if raw_cid in typed_affected else "REVISED")
                pill_html = f'<span class="eb-pill eb-pill-falsified">FALSIFIED · {esc(reason_tag)}</span>'
            elif claim_is_blocked:
                unverifiable_count += 1
                pill_html = '<span class="eb-pill eb-pill-unverifiable">UNVERIFIABLE — Not Re-Confirmed</span>'
            else:
                verified_count += 1
                if not first_verified_anchor and anchor:
                    first_verified_anchor = anchor
                pill_html = '<span class="eb-pill eb-pill-verified">VERIFIED</span>'

            safe_cid = _safe_label(raw_cid, _SAFE_SOURCE_ID_RE)
            cid_html = f" <code>{esc(safe_cid)}</code>" if safe_cid else ""
            anchor_html = f" <code>{esc(anchor)}</code>" if anchor else ""
            raw_sent = str(row.get("sentence") or "").strip()
            if withhold_all_free_text or _has_private_leak_any(raw_sent, private_norms, private_phrases):
                sent_html = " · [Withheld: private-brief-only content]" if raw_sent else ""
            elif raw_sent:
                sent_html = f" · {esc(raw_sent[:220])}"
            else:
                sent_html = ""
            ledger_rows.append(f"<li>{pill_html}{cid_html}{anchor_html}{sent_html}</li>")
    else:
        verified_count = len(locked_claims) if locked_claims else epistemic_counts.get("evidence", 0)
        if not withhold_all_free_text:
            if locked_claims:
                cl0 = locked_claims[0]
                safe_sid = _safe_label(cl0.get("source_id"), _SAFE_SOURCE_ID_RE)
                ln = _safe_line_no(cl0.get("line_start"))
                sha_raw = str(cl0.get("source_sha256") or "").strip().lower()
                bits = []
                if safe_sid:
                    bits.append(f"{safe_sid}:L{ln}" if ln else safe_sid)
                if _HEX64_RE.fullmatch(sha_raw):
                    bits.append(f"sha256:{sha_raw[:10]}")
                first_verified_anchor = " · ".join(bits)
            elif first_evidence_ref is not None and packet.get("quotes"):
                ev_sid, ev_ln = first_evidence_ref
                matched_quote: dict | None = None
                for q in packet["quotes"]:
                    if not isinstance(q, dict) or _is_private_non_quotable(q):
                        continue
                    q_sid = str(q.get("source_id") or "").strip()
                    q_ln = _safe_line_no(q.get("line_start")) or _safe_line_no(q.get("line_no"))
                    if q_sid == ev_sid and (ev_ln is None or q_ln == ev_ln):
                        matched_quote = q
                        break
                if matched_quote is None:
                    for q in packet["quotes"]:
                        if not isinstance(q, dict) or _is_private_non_quotable(q):
                            continue
                        if str(q.get("source_id") or "").strip() == ev_sid:
                            matched_quote = q
                            break
                safe_sid = _safe_label(ev_sid, _SAFE_SOURCE_ID_RE)
                bits = []
                if safe_sid:
                    bits.append(f"{safe_sid}:L{ev_ln}" if ev_ln else safe_sid)
                if matched_quote is not None:
                    sha_raw = str(matched_quote.get("source_sha256") or "").strip().lower()
                    if _HEX64_RE.fullmatch(sha_raw):
                        bits.append(f"sha256:{sha_raw[:10]}")
                first_verified_anchor = " · ".join(bits)

        fresh_sum = (packet.get("freshness") or {}).get("summary") if isinstance(packet.get("freshness"), dict) else None
        if isinstance(fresh_sum, dict):
            unverifiable_count += int(fresh_sum.get("unverifiable", 0) or 0) + int(fresh_sum.get("missing", 0) or 0)
        # Unsourced assertions are unverified (never adjudicated as FALSIFIED).
        unverifiable_count += epistemic_counts.get("unsourced-assertion", 0)
        fd_v = str((effective_fd or {}).get("verdict") or "").strip().upper()
        if fd_v == "FALSIFIER_MET":
            falsified_count += 1
        elif fd_v in {"PRE_EMBARGO_PENDING", "DATA_INVALID"}:
            unverifiable_count += 1

    silent_walkbacks = 0
    if isinstance(claim_diff, dict) and isinstance(claim_diff.get("changes"), list):
        after_sha = str(claim_diff.get("after_sha256") or "").strip().lower()
        if pkt_draft_sha and after_sha == pkt_draft_sha:
            silent_walkbacks = sum(
                1
                for ch in claim_diff["changes"]
                if isinstance(ch, dict)
                and str(ch.get("category") or "").strip().upper() in {"SILENT_WALKBACK", "MAGNITUDE_SHIFT", "DROPPED_COMMITMENT"}
            )

    pills: list[str] = []
    if verified_count > 0:
        anchor_suffix = f" · {first_verified_anchor}" if first_verified_anchor else ""
        pills.append(
            f'<span class="eb-pill eb-pill-verified">VERIFIED ({verified_count}){esc(anchor_suffix)}</span>'
        )
    if unverifiable_count > 0:
        pills.append(
            f'<span class="eb-pill eb-pill-unverifiable">UNVERIFIABLE — Not Re-Confirmed ({unverifiable_count})</span>'
        )
    if falsified_count > 0:
        pills.append(f'<span class="eb-pill eb-pill-falsified">FALSIFIED ({falsified_count})</span>')
    if silent_walkbacks > 0:
        pills.append(f'<span class="eb-pill eb-pill-falsified">SILENT WALKBACK ({silent_walkbacks})</span>')

    fd_pill = _render_flip_distance_pill(
        effective_fd,
        private_norms=private_norms,
        private_phrases=private_phrases,
        withhold_all_free_text=withhold_all_free_text,
    )
    if fd_pill:
        pills.append(fd_pill)
    sc_pill = _render_sealed_concession_pill(effective_sc, expected_predicate_sha256=independent_pred_sha)
    if sc_pill:
        pills.append(sc_pill)

    status_strip_html = (
        f'<div class="eb-status-strip eb-status-{esc(css_key)}" role="status">'
        '<div class="eb-status-head">'
        f'<span class="eb-status-title">DISPOSITION: {esc(disp_label)}</span>'
        f'<div class="eb-xray-pills">{"".join(pills)}</div>'
        "</div>"
        "</div>\n"
    )
    ledger_html = (
        '<details class="eb-claim-ledger" open>'
        f"<summary>Claim Verification Ledger ({verified_count} verified · {unverifiable_count} unverifiable · {falsified_count} falsified)</summary>"
        f'<ul class="quote-list">{"".join(ledger_rows)}</ul>'
        "</details>\n"
        if ledger_rows
        else ""
    )
    return status_strip_html, ledger_html


def _render_broadsheet_footer(*, content_security_policy: bool = True) -> str:
    csp_label = "CSP: script-src 'none'" if content_security_policy else "Zero-JS Offline Broadsheet"
    return (
        '<footer class="eb-broadsheet-footer" role="contentinfo">'
        f"<span>{csp_label} · 0 external requests · external_publishing = false</span>"
        "<span>SHA-256 hash-sealed · Pure-CSS X-Ray</span>"
        "</footer>\n"
    )


def _render_packet_article_html(
    packet: dict,
    *,
    claim_diff: dict | None = None,
    claims_lock: dict | None = None,
    dissent: dict | None = None,
    superseded_by: dict | None = None,
    reconcile_report: dict | None = None,
    flip_distance: dict | None = None,
    sealed_concession: dict | None = None,
    disposition: str | None = None,
    xray_chrome: bool | None = None,
    require_sidecar_binding: bool = False,
    content_security_policy: bool = True,
) -> str:
    esc = html.escape
    csp_html = f"{_ARTICLE_CSP_META}\n" if content_security_policy else ""
    private_norms = _private_leak_needles(packet["quotes"])
    private_phrases = _private_source_phrases(packet)
    # The dissent drawer screens the unmodified quotes so a leaking label withholds the whole drawer;
    # every other section prints from the label-screened copy.
    unscreened_quotes = packet["quotes"]
    packet = {**packet, "quotes": _screen_quote_labels(unscreened_quotes, private_norms, private_phrases)}
    has_private_sources = (
        any(_is_private_non_quotable(q) for q in packet.get("quotes") or [] if isinstance(q, dict))
        or any(_is_private_source_record(s) for s in packet.get("clean_source_records") or [])
        or any(_is_private_source_record(s) for s in packet.get("quarantined_source_records") or [])
    )
    claims = packet.get("evidence_claims") or []
    # P1-3: Only trust cryptographically verified & draft-bound claims_lock sidecars (never raw unverified lists).
    raw_lock = claims_lock if claims_lock is not None else packet.get("claims_lock")
    bound_lock = _verify_and_bind_claims_lock_doc(raw_lock if isinstance(raw_lock, dict) else None, packet)
    locked_claims = [c for c in bound_lock.get("claims") or [] if isinstance(c, dict)] if bound_lock is not None else []
    clean_records = packet.get("clean_source_records") or []

    para_blocks: list[str] = []
    epistemic_counts = {"evidence": 0, "inference": 0, "standpoint": 0, "unsourced-assertion": 0}
    first_evidence_ref: tuple[str, int | None] | None = None
    for p in packet["paragraphs"]:
        sentences = _split_xray_sentences(p)
        sent_spans: list[str] = []
        para_kinds: list[str] = []
        for sent in sentences:
            segs = _classify_sentence_spans(
                sent,
                packet["quotes"],
                claims,
                locked_claims=locked_claims,
                clean_source_records=clean_records,
            )
            for skind, sbadge, seg_text in segs:
                epistemic_counts[skind] += 1
                if skind == "evidence" and first_evidence_ref is None:
                    ev_m = re.search(r"\[([A-Za-z0-9_-]{1,32})(?::L(\d+))?\]", sbadge)
                    if ev_m:
                        first_evidence_ref = (ev_m.group(1), int(ev_m.group(2)) if ev_m.group(2) else None)
                para_kinds.append(skind)
                sent_spans.append(
                    f'<span class="xray-sent xray-sent-{skind}">'
                    f'<span class="xray-badge xray-badge-{skind}">{esc(sbadge)}</span>'
                    f"{esc(seg_text)}</span>"
                )
        if "unsourced-assertion" in para_kinds:
            pkind = "unsourced-assertion"
        elif "evidence" in para_kinds:
            pkind = "evidence"
        elif "inference" in para_kinds:
            pkind = "inference"
        else:
            pkind = "standpoint"
        para_blocks.append(f'<p class="xray-para xray-{pkind}">{" ".join(sent_spans)}</p>')
    paragraphs_html = "\n".join(para_blocks)
    shift_card_html = _render_xray_shift_card(packet, private_norms)
    quarantine_drawer_html = _render_xray_quarantine_drawer(packet)
    effective_diff = claim_diff if claim_diff is not None else packet.get("claim_diff")
    packet_draft_sha = str((packet.get("artifact_hashes") or {}).get("draft.md") or "")
    diff_drawer_html = _render_xray_claim_diff_drawer(
        effective_diff if isinstance(effective_diff, dict) else None,
        private_norms,
        private_phrases,
        packet_draft_sha256=packet_draft_sha,
        withhold_all_free_text=has_private_sources,
    )
    xray_legend_html = (
        '<div class="xray-legend xray-only">'
        "<strong>EDITOR'S X-RAY ACTIVE (ZERO JS · PURE CSS · SENTENCE-SPAN):</strong> "
        f'<span class="pill">Evidence ({epistemic_counts["evidence"]})</span> '
        f'<span class="pill pill-warn">Explicit Inference ({epistemic_counts["inference"]})</span> '
        f'<span class="pill" style="background:#FEE2E2;color:var(--editorial-red)">Editorial Standpoint ({epistemic_counts["standpoint"]})</span> '
        f'<span class="pill" style="background:var(--editorial-red);color:#FFFDF8">Unsourced Assertion ({epistemic_counts["unsourced-assertion"]})</span>'
        " · Galley prose in <code>draft.md</code> remains 100% pure &amp; unmodified."
        "</div>"
    )
    quote_items = []
    for q in packet["quotes"]:
        src_id = esc(str(q.get("source_id", "")))
        qid = esc(str(q.get("quote_id", "")))
        line_no = esc(str(q.get("line_start", q.get("line_no", ""))))
        sha = esc(str(q.get("source_sha256", ""))[:16])
        if _is_private_non_quotable(q):
            quote_items.append(
                f'<li><span class="pill">{src_id}</span> <span class="pill pill-warn">Private-Brief-Only</span> '
                f'<code>{qid}</code> · line {line_no} · <code>sha256:{sha}…</code>'
                f'<blockquote>[Private-Brief-Only subscription source — attributed for synthesis; verbatim quote withheld]</blockquote></li>'
            )
        else:
            tier_badge = ' <span class="pill">SUBSCRIPTION · QUOTABLE</span>' if q.get("source_tier") == "subscription" else ""
            qtext = esc(str(q.get("text", "")))
            quote_items.append(
                f'<li><span class="pill">{src_id}</span>{tier_badge} <code>{qid}</code> · line {line_no} · '
                f'<code>sha256:{sha}…</code><blockquote>“{qtext}”</blockquote></li>'
            )
    quotes_html = "\n".join(quote_items) or "<li>No verified quotes recorded.</li>"
    hashes_html = "".join(
        f"<li><code>{esc(name)}</code>: <code>{esc(digest[:16])}…</code></li>"
        for name, digest in sorted(packet["artifact_hashes"].items())
    )
    as_of_str = str(packet.get("as_of_utc") or "")
    freshness = packet.get("freshness") if isinstance(packet.get("freshness"), dict) else None
    fresh_badge = _format_freshness_display_badge(freshness)
    is_private_draft, ed_status = _resolve_editorial_review_status(packet)
    ed_pill_cls = "pill pill-warn" if ed_status == "UNREVIEWED GALLEY" else "pill"
    status_pills_html = (
        f'<span class="pill">PACKET HASHES VERIFIED</span> '
        f'<span class="{ed_pill_cls}">EDITORIAL REVIEW: {esc(ed_status)}</span>'
    )
    if is_private_draft:
        draft_banner_html = (
            '<div class="draft-banner" role="status">'
            "<strong>PRIVATE DRAFT — UNREVIEWED GALLEY</strong> · "
            "Packet artifact hashes are cryptographically verified; human editorial review has not cleared this draft for publication."
            "</div>"
        )
    elif ed_status == "UNREVIEWED GALLEY":
        draft_banner_html = (
            '<div class="draft-banner" role="status">'
            "<strong>UNREVIEWED GALLEY</strong> · "
            "Packet artifact hashes are cryptographically verified; no hash-verified human editorial review pass is recorded."
            "</div>"
        )
    else:
        draft_banner_html = ""
    dateline = f" · As of {esc(as_of_str)}" if as_of_str else ""
    socratic_items = []
    for ch in packet.get("socratic_challenges") or []:
        fields = [str(ch.get(k, "")) for k in ("question", "strongest_objection", "falsifier")]
        labels = [str(ch.get("lens", "")), *(str(c) for c in ch.get("cited_quote_ids", ()))]
        if any(_text_has_private_leak(f, private_norms) for f in (*fields, *labels)):
            continue
        lens = esc(str(ch.get("lens", "")))
        q_txt = esc(fields[0])
        obj = esc(fields[1])
        falsifier = esc(fields[2])
        cites = ", ".join(f"<code>{esc(str(c))}</code>" for c in ch.get("cited_quote_ids", ()))
        socratic_items.append(
            f'<li><span class="pill">{lens}</span> <strong>{q_txt}</strong><br>'
            f'<span>Steelman objection: {obj}</span><br>'
            f'<span>Falsifier: {falsifier}</span> · Citations: {cites}</li>'
        )
    socratic_html = (
        f'<details class="provenance">'
        f'<summary>Cross-Examine This Thesis ({len(socratic_items)} Socratic challenges)</summary>'
        f'<ul class="quote-list">{"".join(socratic_items)}</ul>'
        f'</details>'
        if socratic_items else ""
    )
    superseded_html = _render_superseded_banner(superseded_by, private_norms, private_phrases)
    dissent_html = _render_dissent_drawer(dissent, unscreened_quotes, private_norms, private_phrases)
    effective_reconcile = reconcile_report if reconcile_report is not None else packet.get("reconcile_report")
    effective_fd = flip_distance if flip_distance is not None else packet.get("flip_distance")
    effective_sc = sealed_concession if sealed_concession is not None else packet.get("sealed_concession")
    effective_disposition = disposition if disposition is not None else packet.get("disposition")
    use_xray_chrome = (
        bool(xray_chrome)
        if xray_chrome is not None
        else bool(
            content_security_policy
            or effective_reconcile is not None
            or effective_fd is not None
            or effective_sc is not None
            or effective_disposition is not None
            or superseded_by is not None
        )
    )
    if use_xray_chrome:
        status_strip_html, claim_ledger_html = _render_xray_status_strip(
            packet,
            epistemic_counts=epistemic_counts,
            locked_claims=locked_claims,
            bound_lock=bound_lock,
            first_evidence_ref=first_evidence_ref,
            require_sidecar_binding=require_sidecar_binding,
            claim_diff=effective_diff if isinstance(effective_diff, dict) else None,
            superseded_by=superseded_by,
            reconcile_report=effective_reconcile if isinstance(effective_reconcile, dict) else None,
            flip_distance=effective_fd if isinstance(effective_fd, dict) else None,
            sealed_concession=effective_sc if isinstance(effective_sc, dict) else None,
            disposition=effective_disposition if isinstance(effective_disposition, str) else None,
            private_norms=private_norms,
            private_phrases=private_phrases,
            withhold_all_free_text=has_private_sources,
        )
        footer_html = _render_broadsheet_footer(content_security_policy=content_security_policy)
    else:
        status_strip_html = ""
        claim_ledger_html = ""
        footer_html = ""
    extra_css = (
        (_SUPERSEDED_CSS if superseded_html else "")
        + (_DISSENT_CSS if dissent_html else "")
        + (_XRAY_V2_CSS if use_xray_chrome else "")
    )
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
{csp_html}<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{esc(packet['title'])} — The Frontier Broadsheet</title>
<style>{BROADSHEET_CSS}{extra_css}</style>
</head>
<body>
<div class="page">
<input type="checkbox" id="eb-xray-toggle" class="xray-checkbox" aria-label="Toggle Editor's X-Ray">
<header class="masthead">
  {_render_masthead_brand_html("The Frontier · Private Offline Broadsheet")}
  <div class="masthead-actions">
    <label for="eb-xray-toggle" class="xray-switch"><span class="xray-dot"></span><span class="lbl-reader">Reader Galley &rarr; Editor's X-Ray</span><span class="lbl-xray">Editor's X-Ray ON &rarr; Reader Galley</span></label>
    <a class="masthead-nav" href="../index.html">&larr; Edition Index</a>
  </div>
</header>
{superseded_html}{status_strip_html}<div class="banner">OFFLINE STATIC EDITION · ZERO CDN / ZERO JS / ZERO TRACKING · Run <code>{esc(packet['run_id'])}</code>{dateline} · Cost ${packet['cost_usd']:.4f} · Voice {packet['voice_score']}/50</div>
{draft_banner_html}
{xray_legend_html}
{shift_card_html}
<article class="prose">
  <h1>{esc(packet['title'])}</h1>
  <p class="deck">{esc(packet['deck'])}</p>
  <p class="meta">{status_pills_html} · Backend: {esc(packet['backend'])} · Model: {esc(packet['model'])} · Clean sources: {packet['clean_sources']} · Quarantined: {packet['quarantined_sources']}{fresh_badge}</p>
  {paragraphs_html}
</article>
{claim_ledger_html}{dissent_html}{quarantine_drawer_html}
{diff_drawer_html}
<details class="provenance" open>
  <summary>Verified Quote Provenance Drawer ({len(packet['quotes'])} locked verbatim quotes)</summary>
  <ul class="quote-list">{quotes_html}</ul>
</details>
{socratic_html}
<details class="provenance">
  <summary>Cryptographic Audit Chain &amp; Artifact Hashes</summary>
  <p class="meta">Audit Head SHA-256: <code>{esc(packet['audit_head_hash'])}</code></p>
  <ul>{hashes_html}</ul>
</details>
{footer_html}</div>
</body>
</html>
"""


def _render_edition_card(pkt: dict) -> str:
    esc = html.escape
    urgent_badge = ' <span class="pill pill-warn">URGENT</span>' if pkt.get("urgent") else ""
    reviews = pkt.get("prior_position_review") or []
    shift_badge = ""
    if isinstance(reviews, list) and reviews and isinstance(reviews[0], dict):
        raw_verdict = str(reviews[0].get("verdict") or reviews[0].get("shift") or "").strip().upper()
        if raw_verdict in _ALLOWED_XRAY_VERDICTS:
            shift_cls = "pill pill-warn" if raw_verdict == "REVERSED" else "pill"
            shift_badge = f' · Position Shift: <span class="{shift_cls}">{esc(raw_verdict)}</span>'
    xray_strip = (
        '<div class="xray-index-strip xray-only">'
        f'<strong>X-Ray:</strong> Clean sources {pkt["clean_sources"]} · '
        f'Spiked at Gate {pkt["quarantined_sources"]}{shift_badge} · '
        f'Audit <code>{esc(pkt["audit_head_hash"][:24])}…</code>'
        "</div>"
    )
    _, ed_status = _resolve_editorial_review_status(pkt)
    ed_pill_cls = "pill pill-warn" if ed_status == "UNREVIEWED GALLEY" else "pill"
    superseded = pkt.get("superseded_by")
    superseded_badge = (
        f' <span class="pill pill-warn">SUPERSEDED by {esc(str(superseded["run_id"]))}</span>'
        if isinstance(superseded, dict) and superseded.get("run_id")
        else ""
    )
    return (
        f'<article class="card">'
        f'<div class="kicker">Run {esc(pkt["run_id"])} · {esc(pkt["backend"])}{urgent_badge}{superseded_badge}</div>'
        f'<h2><a href="articles/{esc(pkt["slug"])}.html">{esc(pkt["title"])}</a></h2>'
        f'<p class="deck">{esc(pkt["deck"])}</p>'
        f'<p class="meta"><span class="pill">PACKET HASHES VERIFIED</span> '
        f'<span class="{ed_pill_cls}">EDITORIAL REVIEW: {esc(ed_status)}</span> '
        f'Voice {pkt["voice_score"]}/50 · '
        f'Quotes: {len(pkt["quotes"])} · Cost: ${pkt["cost_usd"]:.4f} · '
        f'Audit: <code>{esc(pkt["audit_head_hash"][:16])}…</code></p>'
        f"{xray_strip}"
        f'</article>'
    )


def _render_edition_index_html(packets: list[dict]) -> str:
    # Deterministic zero-LLM reader-triage band: READ NOW (lead/urgent) -> QUICK BRIEF -> SAVE FOR LATER.
    # Superseded editions sink so a replaced piece never leads READ NOW over its successor.
    ranked = sorted(packets, key=lambda p: (
        bool(p.get("superseded_by")), not bool(p.get("urgent")), -int(p.get("voice_score", 0)), p["slug"],
    ))
    sections: list[str] = []
    if ranked:
        sections.append(
            '<section><div class="kicker">READ NOW</div>'
            + _render_edition_card(ranked[0])
            + "</section>"
        )
    if len(ranked) >= 2:
        sections.append(
            '<section><div class="kicker">QUICK BRIEF</div>'
            + _render_edition_card(ranked[1])
            + "</section>"
        )
    if len(ranked) >= 3:
        sections.append(
            '<section><div class="kicker">SAVE FOR LATER</div>'
            + "\n".join(_render_edition_card(p) for p in ranked[2:])
            + "</section>"
        )
    cards_html = "\n".join(sections) or '<p class="card">No completed editorial packets found.</p>'
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>The Frontier — Static Broadsheet Edition</title>
<style>{BROADSHEET_CSS}</style>
</head>
<body>
<div class="page">
<input type="checkbox" id="eb-xray-toggle" class="xray-checkbox" aria-label="Toggle Editor's X-Ray">
<header class="masthead">
  {_render_masthead_brand_html("The Frontier · Private Offline Broadsheet")}
  <div class="masthead-actions">
    <label for="eb-xray-toggle" class="xray-switch"><span class="xray-dot"></span><span class="lbl-reader">Reader Galley &rarr; Editor's X-Ray</span><span class="lbl-xray">Editor's X-Ray ON &rarr; Reader Galley</span></label>
    <div class="meta" style="margin:0">{len(packets)} Hash-Verified Article(s)</div>
  </div>
</header>
<div class="banner">LOCAL STATIC BROADSHEET · ZERO EXTERNAL JS / ZERO CDN / ZERO TRACKING</div>
{cards_html}
</div>
</body>
</html>
"""


def render_broadsheet_html(
    packet: dict,
    *,
    claim_diff: dict | None = None,
    claims_lock: dict | None = None,
    dissent: dict | None = None,
    superseded_by: dict | None = None,
    reconcile_report: dict | None = None,
    flip_distance: dict | None = None,
    sealed_concession: dict | None = None,
    disposition: str | None = None,
    xray_chrome: bool | None = None,
    require_sidecar_binding: bool = False,
    content_security_policy: bool = True,
) -> str:
    """Public zero-JS broadsheet article renderer with fail-closed privacy check & sentence-span X-Ray.

    ``dissent`` and ``superseded_by`` are rendered as given: pass only values that were verified first,
    as ``publish_packets`` does. ``content_security_policy`` adds the script-blocking CSP meta tag.
    """
    if _detect_private_leak_in_packet(
        str(packet.get("title") or ""),
        str(packet.get("deck") or ""),
        list(packet.get("paragraphs") or []),
        list(packet.get("quotes") or []),
    ):
        raise ValueError("Refusing to render broadsheet: Private-Brief-Only subscription text detected in draft")
    return _render_packet_article_html(
        packet,
        claim_diff=claim_diff,
        claims_lock=claims_lock,
        dissent=dissent,
        superseded_by=superseded_by,
        reconcile_report=reconcile_report,
        flip_distance=flip_distance,
        sealed_concession=sealed_concession,
        disposition=disposition,
        xray_chrome=xray_chrome,
        require_sidecar_binding=require_sidecar_binding,
        content_security_policy=content_security_policy,
    )


def _read_confined_file_bytes(root_dir: Path, rel_path: Path, *, max_bytes: int = _MAX_SIDECAR_BYTES) -> bytes:
    """Read one regular file below ``root_dir`` through descriptors that never follow a symlink.

    Every check applies to the descriptor that is read, so there is no window between checking a path and
    opening it. ``root_dir`` is the trusted, already-resolved base: it and each component below it are
    opened with ``O_NOFOLLOW``, and the opened root must be the same directory that was just inspected.
    """
    rel = Path(rel_path)
    if rel.is_absolute() or not rel.parts or ".." in rel.parts:
        raise ValueError("Unsafe relative file path")
    expected = os.lstat(root_dir)
    if not stat.S_ISDIR(expected.st_mode):
        raise ValueError("Trusted root must be a real directory, not a symlink")
    current = os.open(root_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        opened = os.fstat(current)
        if (opened.st_dev, opened.st_ino) != (expected.st_dev, expected.st_ino):
            raise ValueError("Trusted root changed while it was being opened")
        for part in rel.parts[:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=current)
            os.close(current)
            current = child
        # O_NONBLOCK keeps a planted FIFO from hanging the open before fstat can reject it.
        fd = os.open(rel.parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=current)
    finally:
        os.close(current)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError("Expected a regular file with a single hard link")
        if info.st_size > max_bytes:
            raise ValueError(f"File exceeds maximum allowed size ({max_bytes} bytes)")
        handle = os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise
    with handle:
        data = handle.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"File exceeds maximum allowed size ({max_bytes} bytes)")
    return data


def _read_within_roots(path: Path, allowed_roots: tuple[Path, ...], *, max_bytes: int = _MAX_SIDECAR_BYTES) -> bytes:
    """Confined read of ``path`` through the first allowed root that lexically contains it."""
    for root in allowed_roots:
        try:
            rel = path.relative_to(root)
        except ValueError:
            continue
        return _read_confined_file_bytes(root, rel, max_bytes=max_bytes)
    raise ValueError("Path is outside every allowed root")


def _parse_sidecar_object(raw: bytes, label: str) -> dict:
    loaded = strict_json(raw)
    if not isinstance(loaded, dict):
        raise ValueError(f"{label} JSON must be an object")
    return loaded


def _load_optional_json_sidecar(spec: dict | Path | None, label: str) -> dict | None:
    if spec is None:
        return None
    if isinstance(spec, dict):
        return spec
    raw_p = Path(spec)
    if ".." in raw_p.parts:
        raise ValueError(f"Unsafe {label} path: {spec}")
    # The operator names this path, so its parent is the trusted base; the leaf may not be a symlink.
    parent = resolve_trusted_root(raw_p.parent)
    try:
        raw = _read_confined_file_bytes(parent, Path(raw_p.name))
    except FileNotFoundError:
        raise ValueError(f"{label} file does not exist: {parent / raw_p.name}") from None
    except OSError:
        raise ValueError(f"Unsafe {label} path: {spec}") from None
    return _parse_sidecar_object(raw, label)


_VERIFY_ERRORS = (OSError, ValueError, TypeError, KeyError, RuntimeError, RecursionError)


def _verification_reason(error: BaseException) -> str:
    """Operator-readable failure text; OSError messages are reduced to their type to avoid echoing paths."""
    if isinstance(error, OSError):
        return type(error).__name__
    return redact_secrets(str(error))[:300] or type(error).__name__


def _is_confined(path: Path, allowed_roots: tuple[Path, ...]) -> bool:
    for root in allowed_roots:
        try:
            assert_path_within(path, root)
        except (OSError, ValueError):
            continue
        return True
    return False


def _audit_verify_packet(run_dir: Path, receipt_bytes: bytes) -> list[dict]:
    """Full packet verification (receipt, artifact hashes, audit chain and ``.head``); returns audit rows."""
    from frontier.pipeline import _resolve_audit_trace, verify_packet

    if run_dir.is_symlink():
        raise ValueError("Packet directory must not be a symlink")
    verify_packet(run_dir)
    with read_file(run_dir / "receipt.json") as fh:
        if fh.read() != receipt_bytes:
            raise ValueError("receipt.json changed during verification")
    receipt = strict_json(receipt_bytes)
    resolved = resolve_trusted_root(run_dir)
    trace = _resolve_audit_trace(resolved, receipt["audit_path"])
    verified, records = AuditTrail(trace, resolved.name).read_verified(lock=False)
    if not verified.ok or not records or receipt.get("audit_head_hash") != verified.head_hash:
        raise ValueError("Packet audit chain does not match the receipt")
    # Bind these exact receipt bytes to these exact rows, so later hash checks rest on the audit manifest.
    head = records[-1]
    if (
        head["run_id"] != resolved.name
        or head["event"] != "packet_prepared"
        or head["data"].get("status") != receipt.get("status")
        or head["data"].get("artifact_hashes") != receipt.get("artifact_hashes")
    ):
        raise ValueError("Packet manifest does not match the audit chain")
    return records


def _order_key(as_of_utc: str, sealed_ts_utc: str) -> str:
    """Supersession ordering time: the sealed as-of cutoff, else the time the audit chain sealed the packet."""
    for candidate in (as_of_utc, sealed_ts_utc):
        if candidate.strip():
            try:
                return normalize_as_of_utc(candidate)
            except (ValueError, OverflowError):
                continue
    return ""


def _sealed_as_of(evidence: dict) -> str:
    value = evidence.get("as_of_utc")
    return value if isinstance(value, str) else ""


def _authenticated_packet_fields(receipt: dict, records: list[dict], evidence: dict) -> dict:
    """Return the audit and evidence values that strict publishing displays, ranks, and orders by.

    ``records`` is the verified audit chain and ``evidence`` the hash-checked evidence_packet.json. A
    receipt.json field that disagrees with them raises; one with no sealed counterpart is never used.
    """
    head = records[-1]
    run_id = head["run_id"]
    for label, doc in (("receipt.json", receipt), ("evidence_packet.json", evidence)):
        if "run_id" in doc and doc["run_id"] != run_id:
            raise ValueError(f"{label} run_id does not match the audit chain")

    voice_score = head["data"].get("voice_score")
    if voice_score is None:
        voice_score = next(
            (
                row["data"]["voice_score"] for row in reversed(records)
                if row["event"] == "stage_completed" and "voice_score" in row["data"]
            ),
            None,
        )
    if voice_score is not None:
        if type(voice_score) is not int:
            raise ValueError("Audit chain voice_score is not an integer")
        if "voice_score" in receipt and (
            type(receipt["voice_score"]) is not int or receipt["voice_score"] != voice_score
        ):
            raise ValueError("receipt.json voice_score does not match the audit chain")

    as_of_utc = _sealed_as_of(evidence)
    if as_of_utc and "as_of_utc" in receipt and receipt["as_of_utc"] != as_of_utc:
        raise ValueError("receipt.json as_of_utc does not match the sealed evidence packet")

    for key in ("backend", "model"):
        if key not in receipt:
            continue
        if key in evidence:
            matches = receipt[key] == evidence[key]
        else:
            # No evidence counterpart: fall back to what the verified audit chain recorded.
            if key == "model":
                recorded = [row["data"].get(key) for row in records if row["event"] == "llm_received"][-1:]
            else:
                recorded = [row["data"].get(key) for row in records if row["event"] == "budget_usage"]
            matches = not recorded or redact_secrets(receipt[key]) in recorded
        if not matches:
            raise ValueError(f"receipt.json {key} does not match the sealed packet")

    events = [row["data"] for row in records if row["event"] == "lineage_supersedes"]
    if events:
        for label, doc in (("receipt.json", receipt), ("evidence_packet.json", evidence)):
            if "lineage" not in doc:
                continue
            claimed = doc["lineage"]
            # Audit rows are secret-redacted when written, so compare the claim in the same form.
            if not isinstance(claimed, dict) or any(
                redact_secrets(claimed.get(key)) != events[-1].get(key)
                for key in ("supersedes", "prior_audit_head", "reason")
            ):
                raise ValueError(f"{label} lineage does not match the audit chain")
        if "supersedes" in receipt and receipt["supersedes"] != events[-1].get("supersedes"):
            raise ValueError("receipt.json supersedes does not match the audit chain")

    # receipt.json cost_usd has no sealed counterpart, so report the spend the audit chain recorded.
    spend = 0.0
    for row in records:
        if row["event"] in _SPEND_EVENTS:
            cost = row["data"].get("cost_usd")
            if type(cost) not in {int, float} or not math.isfinite(cost) or cost < 0:
                raise ValueError("Audit chain records an invalid cost_usd")
            spend += cost

    return {
        "run_id": run_id,
        "voice_score": voice_score or 0,
        "as_of_utc": as_of_utc,
        "cost_usd": round(spend, 6),
        # The audit event is itself authenticated, so removing the receipt echo cannot hide a supersession.
        "lineage": _authenticated_lineage(events[0], records) if events else None,
    }


def _authenticated_lineage(claimed: object, records: list[dict]) -> dict | None:
    """The single supersession event sealed in the audit chain, provided ``claimed`` echoes it."""
    events = [row["data"] for row in records if row.get("event") == "lineage_supersedes"]
    if len(events) != 1 or not isinstance(claimed, dict):
        return None
    prior_id = events[0].get("supersedes")
    prior_head = events[0].get("prior_audit_head")
    if (
        not isinstance(prior_id, str)
        or not _SAFE_RUN_ID_RE.fullmatch(prior_id)
        or not isinstance(prior_head, str)
        or not _HEX64_RE.fullmatch(prior_head)
        or claimed.get("supersedes") != prior_id
        or claimed.get("prior_audit_head") != prior_head
    ):
        return None
    return {"supersedes": prior_id, "prior_audit_head": prior_head, "reason": str(events[0].get("reason") or "")}


def _mark_superseded(packets: list[dict]) -> None:
    """Set ``superseded_by`` on prior editions; only publishable, audit-verified packets carry lineage."""
    by_id = {p["run_id"]: p for p in packets}
    # Sorted so that when several editions supersede one run, the latest one wins deterministically.
    for newer in sorted(packets, key=lambda p: (p.get("order_utc") or p["as_of_utc"], p["run_id"])):
        lineage = newer.get("lineage")
        if not lineage:
            continue
        prior = by_id.get(lineage["supersedes"])
        if prior is None or prior is newer or prior["audit_head_hash"] != lineage["prior_audit_head"]:
            continue
        reason = redact_secrets(lineage["reason"])
        # The reason travels onto the prior page, so screen it against the newer packet's private text too.
        if reason and _has_private_leak_any(
            reason, _private_leak_needles(newer["quotes"]), _private_source_phrases(newer)
        ):
            reason = "[Withheld: private-brief-only content]"
        prior["superseded_by"] = {"run_id": newer["run_id"], "href": f"{newer['slug']}.html", "reason": reason}


def _discover_bound_sidecar(
    run_dir: Path,
    name: str,
    allowed_roots: tuple[Path, ...],
    accept,
) -> dict | None:
    """First regular, non-symlink, confined ``name`` in the packet dir or its parent that ``accept`` binds."""
    for directory in (run_dir, run_dir.parent):
        try:
            loaded = _parse_sidecar_object(_read_within_roots(directory / name, allowed_roots), name)
            if accept(loaded):
                return loaded
        except KillSwitchTripped:
            raise
        except _VERIFY_ERRORS:
            continue
    return None


def _claims_lock_binds(lock: dict, draft_sha256: str) -> bool:
    from frontier.redline import verify_claims_lock

    ok, _errors = verify_claims_lock(lock)
    return ok and lock.get("draft_sha256") == draft_sha256


def _claim_diff_binds(diff: dict, draft_sha256: str) -> bool:
    return isinstance(diff.get("changes"), list) and diff.get("after_sha256") == draft_sha256


def _reconcile_report_binds(
    report: dict,
    draft_sha256: str,
    *,
    lock_seal_sha256: str = "",
    valid_claim_ids: set[str] | frozenset[str] | None = None,
) -> bool:
    """Fail-closed canonical seal + claim-ID + draft-hash binding check for reconcile_report.json."""
    if not isinstance(report, dict) or not draft_sha256:
        return False
    from frontier.reconcile import verify_reconcile_decision

    ok, _errors = verify_reconcile_decision(
        report,
        expect_lock_seal=lock_seal_sha256,
        valid_claim_ids=valid_claim_ids,
    )
    if not ok:
        return False
    expected_draft = draft_sha256.strip().lower()
    lock_obj = report.get("lock") if isinstance(report.get("lock"), dict) else {}
    supplied = [
        str(cand).strip().lower()
        for cand in (report.get("draft_sha256"), report.get("lock_draft_sha256"), lock_obj.get("draft_sha256"))
        if str(cand or "").strip()
    ]
    return bool(supplied) and all(sha == expected_draft for sha in supplied)


def _flip_distance_binds(
    fd: dict,
    draft_sha256: str,
    *,
    predicate_sha256: str = "",
    expected_verdict: str = "",
) -> bool:
    """Fail-closed binding check: at least one hash must match and NO supplied hash or verdict may contradict."""
    if not isinstance(fd, dict):
        return False
    fd_verdict = str(fd.get("verdict") or "").strip().upper()
    if fd_verdict not in _ALLOWED_FALSIFIER_VERDICTS:
        return False
    if expected_verdict and fd_verdict != expected_verdict.strip().upper():
        return False
    expected_draft = draft_sha256.strip().lower()
    expected_pred = predicate_sha256.strip().lower()
    fd_draft = str(fd.get("draft_sha256") or "").strip().lower()
    fd_pred = str(fd.get("predicate_sha256") or "").strip().lower()
    if fd_draft:
        if not expected_draft or fd_draft != expected_draft:
            return False
    if fd_pred:
        if not _HEX64_RE.fullmatch(fd_pred):
            return False
        if expected_pred and fd_pred != expected_pred:
            return False
    matched_draft = bool(fd_draft and expected_draft and fd_draft == expected_draft)
    matched_pred = bool(fd_pred and expected_pred and fd_pred == expected_pred)
    return matched_draft or matched_pred


def _sealed_concession_binds(sc: dict, draft_sha256: str, *, predicate_sha256: str = "") -> bool:
    """Fail-closed commitment seal + non-contradictory hash binding check for sealed_concession.json."""
    if not isinstance(sc, dict) or not _verify_sealed_concession_commitment(sc):
        return False
    expected_draft = draft_sha256.strip().lower()
    expected_pred = predicate_sha256.strip().lower()
    sc_draft = str(sc.get("draft_sha256") or "").strip().lower()
    sc_pred = str(sc.get("predicate_sha256") or "").strip().lower()
    if sc_draft:
        if not expected_draft or sc_draft != expected_draft:
            return False
    if expected_pred and sc_pred != expected_pred:
        return False
    matched_draft = bool(sc_draft and expected_draft and sc_draft == expected_draft)
    matched_pred = bool(expected_pred and sc_pred == expected_pred)
    return matched_draft or matched_pred


def _verify_audit_buffers(log: bytes, checkpoint: bytes, run_id: str) -> tuple[list[dict], str]:
    """Verify an audit chain and its ``.head`` from bytes already in memory; returns rows and head hash.

    Applies the same record, hash-chain, and checkpoint rules as ``AuditTrail.read_verified``.
    """
    if log and not log.endswith(b"\n"):
        raise ValueError("Audit chain has an unterminated record")
    head = GENESIS
    records: list[dict] = []
    for seq, raw in enumerate(log.split(b"\n")[:-1], 1):
        row = strict_json(raw)
        if (
            not isinstance(row, dict)
            or row.keys() != _AUDIT_FIELDS
            or not isinstance(row["data"], dict)
            or any(not isinstance(row[key], str) for key in _AUDIT_FIELDS - {"seq", "data"})
            or type(row["seq"]) is not int
            or row["seq"] != seq
            or row["run_id"] != run_id
            or row["prev_hash"] != head
        ):
            raise ValueError(f"Invalid audit chain entry {seq}")
        unsigned = {key: value for key, value in row.items() if key != "entry_hash"}
        head = _hashlib.sha256(_canonical_json(unsigned)).hexdigest()
        if head != row["entry_hash"]:
            raise ValueError(f"Audit chain entry {seq} hash mismatch")
        records.append(row)
    marker = strict_json(checkpoint)
    if not records:
        raise ValueError("Audit chain is empty")
    if marker != {"entries": len(records), "head_hash": head}:
        # The one-row checkpoint lag a crash can leave behind; anything else is truncation or drift.
        if not (
            isinstance(marker, dict)
            and marker.keys() == {"entries", "head_hash"}
            and type(marker["entries"]) is int
            and len(records) == marker["entries"] + 1
            and records[-1]["prev_hash"] == marker["head_hash"]
        ):
            raise ValueError("Audit chain checkpoint mismatch")
    return records, head


def _verify_dissent_buffers(
    dissent_dir: Path,
    allowed_roots: tuple[Path, ...],
    receipt: dict,
    buffers: dict[str, bytes],
) -> None:
    """Bind the exact bytes that will be rendered to the dissent's sealed audit chain."""
    from frontier.dissent import _SEALED_RECEIPT_FIELDS
    from frontier.pipeline import _resolve_audit_trace

    for name in ("dissent.md", "dissent_packet.json"):
        if _hashlib.sha256(buffers[name]).hexdigest() != receipt["artifact_hashes"][name]:
            raise ValueError(f"Dissent artifact SHA-256 mismatch: {name}")
    dissent_id = receipt["dissent_id"]
    trace = _resolve_audit_trace(dissent_dir.parent / dissent_id, receipt["audit_path"])
    if trace.name != f"{dissent_id}.jsonl":
        raise ValueError("Dissent audit trace filename must match dissent_id")
    chain: list[bytes] = []
    for path in (trace, trace.with_name(trace.name + ".head")):
        if any(path.is_relative_to(root) for root in allowed_roots):
            chain.append(_read_within_roots(path, allowed_roots))
        else:
            # Traces normally sit outside the packet roots; the trace's own directory is the base.
            chain.append(_read_confined_file_bytes(path.parent, Path(path.name)))
    records, head_hash = _verify_audit_buffers(chain[0], chain[1], dissent_id)
    sealed = records[-1]
    if (
        head_hash != receipt["audit_head_hash"]
        or sealed["event"] != "dissent_prepared"
        or any(sealed["data"].get(field) != receipt[field] for field in _SEALED_RECEIPT_FIELDS)
    ):
        raise ValueError("Dissent receipt does not match its sealed audit chain")
    packet = strict_json(buffers["dissent_packet.json"])
    if (
        not isinstance(packet, dict)
        or any(
            packet.get(key) != receipt[key]
            for key in ("dissent_id", "majority_run_id", "majority_receipt_sha256")
        )
        or packet.get("galley_sha256") != receipt["artifact_hashes"]["dissent.md"]
    ):
        raise ValueError("dissent_packet.json does not match the sealed dissent receipt")


def _load_verified_dissent(
    dissent_dir: Path,
    allowed_roots: tuple[Path, ...],
    *,
    run_id: str,
    majority_receipt_sha256: str,
    quotes: list[dict],
) -> dict:
    """Verify a dissent packet, bind it to this exact majority receipt, and build the drawer payload."""
    from frontier.dissent import verify_dissent_packet

    receipt = verify_dissent_packet(dissent_dir)
    if receipt["majority_run_id"] != run_id or receipt["majority_receipt_sha256"] != majority_receipt_sha256:
        raise ValueError("Dissent is not bound to this majority receipt")
    # verify_dissent_packet reads by path, so re-verify the descriptor-confined bytes that get rendered.
    receipt_bytes = _read_within_roots(dissent_dir / "dissent_receipt.json", allowed_roots, max_bytes=64 * 1024)
    if strict_json(receipt_bytes) != receipt:
        raise ValueError("dissent_receipt.json changed during verification")
    buffers = {
        name: _read_within_roots(dissent_dir / name, allowed_roots)
        for name in ("dissent.md", "dissent_packet.json")
    }
    _verify_dissent_buffers(dissent_dir, allowed_roots, receipt, buffers)

    payload = strict_json(buffers["dissent_packet.json"])
    cited = {str(qid) for qid in payload.get("shared_quote_ids") or ()}
    for key in ("dissent_thesis", "contested_bridge"):
        block = payload.get(key)
        if not isinstance(block, dict):
            raise ValueError(f"Dissent packet lacks {key}")
        cited.update(str(qid) for qid in block.get("quote_ids") or ())
    if not _dissent_vocabulary_ok(payload):
        raise ValueError("Dissent basis or bridge_kind is outside the allowed vocabulary")
    if not cited or cited - {str(q.get("quote_id")) for q in quotes}:
        raise ValueError("Dissent cites quote IDs outside the majority packet")
    _title, _deck, paragraphs = _parse_draft_markdown(buffers["dissent.md"].decode("utf-8"))
    return {**payload, "paragraphs": paragraphs, "receipt_sha256": _hashlib.sha256(receipt_bytes).hexdigest()}


def _discover_dissent(
    run_dir: Path,
    allowed_roots: tuple[Path, ...],
    *,
    run_id: str,
    majority_receipt_sha256: str,
    quotes: list[dict],
) -> tuple[dict | None, list[dict]]:
    """Return the first verified dissent for this packet plus a record of every rejected candidate."""
    # (directory, attached): attached candidates live inside the packet, so they can only be meant for it.
    candidates: list[tuple[Path, bool]] = [(run_dir / "dissent", True), (run_dir, True)]
    parent = run_dir.parent
    if _is_confined(parent, allowed_roots):
        try:
            candidates.extend((child, False) for child in sorted(parent.iterdir()) if child != run_dir)
        except OSError:
            pass

    found: dict | None = None
    rejected: list[dict] = []
    for directory, attached in candidates:
        receipt_path = directory / "dissent_receipt.json"
        try:
            if not receipt_path.is_symlink() and not receipt_path.exists():
                continue
            if not attached:
                # Unverified peek, used only to skip dissents that belong to a different majority run.
                peek = strict_json(_read_within_roots(receipt_path, allowed_roots, max_bytes=64 * 1024))
                if not isinstance(peek, dict) or peek.get("majority_run_id") != run_id:
                    continue
            # verify_dissent_packet resolves symlinks, so reject them before handing it a path.
            if directory.is_symlink() or not _is_confined(directory, allowed_roots):
                raise ValueError("Dissent directory must be a non-symlink directory inside an allowed root")
            payload = _load_verified_dissent(
                directory, allowed_roots,
                run_id=run_id, majority_receipt_sha256=majority_receipt_sha256, quotes=quotes,
            )
        except KillSwitchTripped:
            raise
        except _VERIFY_ERRORS as error:
            rejected.append({"run_id": run_id, "dissent_dir": directory.name, "reason": _verification_reason(error)})
            continue
        if found is None:
            found = payload
    return found, rejected


# Any of these from one packet's files skips that packet; KillSwitchTripped is re-raised before them.
_PACKET_ERRORS = _VERIFY_ERRORS + (AttributeError, IndexError, ArithmeticError)


class _PacketSkipped(Exception):
    def __init__(self, run_id: str, reason: str):
        super().__init__(reason)
        self.run_id = run_id
        self.reason = reason


def _discover_packet_dirs(out_root: Path) -> list[Path]:
    """Directories holding a receipt.json or a draft.md, so an incomplete packet is reported, not dropped."""
    if os.path.lexists(out_root / "receipt.json"):
        return [out_root]
    if not out_root.is_dir():
        return []
    found = [
        child for child in sorted(out_root.iterdir())
        if child.is_dir() and any(os.path.lexists(child / name) for name in ("receipt.json", "draft.md"))
    ]
    if not found and os.path.lexists(out_root / "draft.md"):
        return [out_root]
    return found


_PUBLISHED_MANIFEST_NAME = ".published_articles.json"
_MAX_MANIFEST_BYTES = 16 * 1024 * 1024
_HEX64_RE = re.compile(r"[0-9a-f]{64}")


def _valid_manifest_entry(entry: object) -> dict[str, int | str] | None:
    if not isinstance(entry, dict) or set(entry) != {"dev", "ino", "sha256"}:
        return None
    dev, ino, sha = entry.get("dev"), entry.get("ino"), entry.get("sha256")
    if (
        type(dev) is int and dev >= 0
        and type(ino) is int and ino >= 0
        and isinstance(sha, str) and _HEX64_RE.fullmatch(sha)
    ):
        return {"dev": dev, "ino": ino, "sha256": sha}
    return None


def _normalize_manifest_entries(raw_entry: object, *, strict: bool = False) -> list[dict[str, int | str]]:
    """Normalize one entry dict or a list of entry dicts into deduplicated valid entries.

    When ``strict=True``, the legacy empty-digest marker ``""`` is accepted as an empty list, while
    any malformed ownership record raises ``ValueError`` so corruption fails closed.
    """
    if raw_entry == "":
        return []
    if isinstance(raw_entry, dict):
        items: list[object] = [raw_entry]
    elif isinstance(raw_entry, list):
        if strict and not raw_entry:
            raise ValueError("Published article manifest contains an empty ownership list")
        items = raw_entry
    else:
        if strict:
            raise ValueError("Published article manifest contains a malformed ownership record")
        return []
    out: list[dict[str, int | str]] = []
    seen: set[tuple[int, int, str]] = set()
    for item in items:
        parsed = _valid_manifest_entry(item)
        if parsed is None:
            if strict:
                raise ValueError("Published article manifest contains a malformed ownership entry")
            continue
        key = (int(parsed["dev"]), int(parsed["ino"]), str(parsed["sha256"]))
        if key not in seen:
            seen.add(key)
            out.append(parsed)
    return out


def _load_published_manifest(site_root: Path) -> dict[str, list[dict[str, int | str]]]:
    """Read ``{filename: [{dev, ino, sha256}, ...]}`` for pages written to ``articles/``.

    Returns ``{}`` only when ``.published_articles.json`` does not exist yet. Any I/O error,
    symlink/confinement refusal, malformed JSON, or invalid ownership record raises so publishing
    fails closed instead of treating a corrupted manifest as empty and dropping ownership.
    """
    try:
        raw = _read_confined_file_bytes(site_root, Path(_PUBLISHED_MANIFEST_NAME), max_bytes=_MAX_MANIFEST_BYTES)
    except FileNotFoundError:
        return {}
    data = strict_json(raw)
    if not isinstance(data, dict) or set(data) != {"articles"} or not isinstance(data.get("articles"), dict):
        raise ValueError("Published article manifest has invalid schema")
    articles = data["articles"]
    out: dict[str, list[dict[str, int | str]]] = {}
    for name, raw_entry in articles.items():
        if not isinstance(name, str) or not _GENERATED_ARTICLE_RE.fullmatch(name):
            raise ValueError(f"Published article manifest has invalid article key: {name!r}")
        parsed_list = _normalize_manifest_entries(raw_entry, strict=True)
        if parsed_list:
            out[name] = parsed_list
    return out


def _write_published_manifest(
    site_root: Path, entries: dict[str, list[dict[str, int | str]] | dict[str, int | str]],
) -> None:
    manifest_path = assert_path_within(site_root / _PUBLISHED_MANIFEST_NAME, site_root)
    mapping: dict[str, list[dict[str, int | str]]] = {}
    for name in sorted(entries):
        if not _GENERATED_ARTICLE_RE.fullmatch(name):
            continue
        parsed_list = _normalize_manifest_entries(entries[name])
        if parsed_list:
            mapping[name] = parsed_list
    payload = json.dumps({"articles": mapping}, separators=(",", ":")).encode("utf-8") + b"\n"
    if len(payload) > _MAX_MANIFEST_BYTES:
        raise ValueError("Published article manifest exceeds maximum size limit")
    atomic_write(manifest_path, payload)


def _atomic_write_tracked(
    path: Path,
    data: bytes,
    *,
    replaced: dict[str, bool],
    before_replace: object = None,
) -> dict[str, int | str]:
    """Atomic write that records the fresh temp inode before ``os.replace`` and marks ``replaced['ok']``.

    ``before_replace(entry)`` receives ``{"dev", "ino", "sha256"}`` for the newly created temp file
    right before ``os.replace`` so write-ahead manifest entries are strictly bound to our own inode and
    can never match a pre-existing operator file even if both ``os.replace`` and rollback fail.
    """
    page_sha = hashlib.sha256(data).hexdigest()
    with directory_fd(path.parent, create=True) as parent:
        tmp = f".frontier-{uuid4().hex}.tmp"
        fd = open_regular_at(parent, tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        try:
            with os.fdopen(fd, "wb") as file:
                file.write(data)
                file.flush()
                os.fsync(file.fileno())
                st = os.fstat(file.fileno())
            entry: dict[str, int | str] = {"dev": st.st_dev, "ino": st.st_ino, "sha256": page_sha}
            if callable(before_replace):
                before_replace(entry)
            os.replace(tmp, path.name, src_dir_fd=parent, dst_dir_fd=parent)
            replaced["ok"] = True
            os.fsync(parent)
            return entry
        finally:
            try:
                os.unlink(tmp, dir_fd=parent)
            except FileNotFoundError:
                pass


_PUBLISH_LOCK_NAME = ".publish.lock"


@contextlib.contextmanager
def _site_publish_lock(site_root: Path):
    """Serialize site withdrawals, article writes, and manifest updates across concurrent publishers."""
    lock_path = assert_path_within(site_root / _PUBLISH_LOCK_NAME, site_root)
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def _stat_and_sha256_at(parent_fd: int, name: str) -> tuple[int, int, str] | None:
    """Return ``(st_dev, st_ino, sha256)`` of a regular file in ``parent_fd`` without following symlinks."""
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent_fd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            return (st.st_dev, st.st_ino, hashlib.file_digest(fh, "sha256").hexdigest())
    finally:
        if fd >= 0:
            os.close(fd)


_RENAME_NOREPLACE = 1


def _renameat2_noreplace(src_dir_fd: int, src: str, dst_dir_fd: int, dst: str) -> tuple[bool, int]:
    """Atomically rename ``src`` to ``dst`` only if ``dst`` does not exist (never replaces dirs or follows symlinks)."""
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        fn = libc.renameat2
    except (OSError, AttributeError):
        return False, errno.ENOSYS
    fn.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    fn.restype = ctypes.c_int
    ctypes.set_errno(0)
    rc = fn(src_dir_fd, os.fsencode(src), dst_dir_fd, os.fsencode(dst), _RENAME_NOREPLACE)
    if rc == 0:
        return True, 0
    return False, ctypes.get_errno() or errno.EIO


def _restore_across_dirs(src_dir_fd: int, src_name: str, dst_dir_fd: int, dst_name: str) -> None:
    """Restore ``src_name`` in ``src_dir_fd`` back to ``dst_name`` in ``dst_dir_fd`` without clobbering.

    Uses ``renameat2(RENAME_NOREPLACE)`` first, then POSIX ``os.link`` + ``os.unlink`` (which atomically
    refuses existing targets with ``EEXIST`` and directories with ``EPERM`` without requiring ``os.stat``).
    """
    ok, _err = _renameat2_noreplace(src_dir_fd, src_name, dst_dir_fd, dst_name)
    if ok:
        return
    try:
        os.link(src_name, dst_name, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd, follow_symlinks=False)
        os.unlink(src_name, dir_fd=src_dir_fd)
    except OSError:
        pass


def _restore_staged(parent: int, staged: str, name: str) -> None:
    """Restore a staged entry back to ``name`` without clobbering any newer entry or following symlinks."""
    _restore_across_dirs(parent, staged, parent, name)


def _open_withdrawal_archive_fd(site_root: Path) -> tuple[int, Path]:
    """Open (creating mode 0o700 if absent) a private withdrawal archive outside ``site_root``.

    Lives beside ``site_root`` as ``.<site_root.name>.withdrawn`` so withdrawn pages are never
    permanently unlinked and never remain inside the served static site tree. Refuses symlinks
    and foreign-owned directories, and always fsyncs the parent directory so archive creation
    is crash-durable even across retries.
    """
    parent_dir = site_root.parent
    if parent_dir == site_root or not site_root.name:
        raise OSError("Cannot create withdrawal archive outside filesystem root")
    archive_name = f".{site_root.name}.withdrawn"
    with directory_fd(parent_dir) as parent_fd:
        try:
            os.mkdir(archive_name, 0o700, dir_fd=parent_fd)
        except FileExistsError:
            pass
        arch_fd = os.open(archive_name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd)
        try:
            arch_st = os.fstat(arch_fd)
            if arch_st.st_uid != os.geteuid():
                raise PermissionError(f"Withdrawal archive {archive_name!r} is not owned by current user")
            if stat.S_IMODE(arch_st.st_mode) & 0o077:
                os.fchmod(arch_fd, 0o700)
            os.fsync(parent_fd)
        except BaseException:
            os.close(arch_fd)
            raise
        return arch_fd, parent_dir / archive_name


def _archive_staged(
    articles_fd: int,
    staged: str,
    name: str,
    arch_fd: int,
    *,
    restore_name: str | None = None,
) -> str:
    """Atomically move verified staged page ``staged`` into private archive ``arch_fd`` without overwrite.

    Uses ``renameat2(RENAME_NOREPLACE)`` on Linux and ``os.link`` + ``os.fsync(arch_fd)`` +
    ``os.unlink(staged)`` as a POSIX no-overwrite fallback, ensuring ``arch_fd`` is durable before
    returning. On ``renameat2`` fsync failure, attempts to restore back to
    ``articles_fd/(restore_name or name)`` and re-raises.
    """
    rollback_target = restore_name if restore_name is not None else name
    archived_name = f"{name}.{uuid4().hex[:12]}.withdrawn"
    ok, err = _renameat2_noreplace(articles_fd, staged, arch_fd, archived_name)
    if ok:
        try:
            os.fsync(arch_fd)
        except OSError:
            _restore_across_dirs(arch_fd, archived_name, articles_fd, rollback_target)
            raise
        return archived_name
    if err in (errno.ENOSYS, errno.EINVAL, errno.EOPNOTSUPP):
        os.link(staged, archived_name, src_dir_fd=articles_fd, dst_dir_fd=arch_fd, follow_symlinks=False)
        try:
            os.fsync(arch_fd)
        except OSError:
            try:
                os.unlink(archived_name, dir_fd=arch_fd)
            except OSError:
                pass
            raise
        os.unlink(staged, dir_fd=articles_fd)
        return archived_name
    raise OSError(err, os.strerror(err), archived_name)


def _withdraw_stale_articles(
    site_root: Path,
    articles_dir: Path,
    keep: set[str],
    *,
    withdrawn_out: set[str] | None = None,
    failed_out: dict[str, str] | None = None,
    archived_out: list[str] | None = None,
) -> set[str]:
    """Withdraw article pages owned by a prior publish manifest that this pass will not rewrite.

    First reconciles any leftover ``.frontier-rm-*.tmp`` staged files from an interrupted withdrawal
    so retries never leave staged articles in ``articles/`` or prematurely clear manifest ownership.
    Then stages each matching candidate to a private temp name before verifying ``(dev, ino, sha256)``
    and atomically moving it into a private ``0o700`` archive outside ``site_root``. Any failure is
    recorded in ``failed_out`` and retains manifest ownership for retry.
    """
    withdrawn = withdrawn_out if withdrawn_out is not None else set()
    failed = failed_out if failed_out is not None else {}
    archived = archived_out if archived_out is not None else []
    owned = _load_published_manifest(site_root)
    if not owned:
        return withdrawn
    all_owned_names = [name for name in sorted(owned) if _GENERATED_ARTICLE_RE.fullmatch(name)]
    stale_names = [name for name in all_owned_names if name not in keep]
    try:
        dir_ctx = directory_fd(articles_dir)
        parent = dir_ctx.__enter__()
    except OSError as exc:
        for name in all_owned_names:
            failed[name] = f"articles directory open failed: {exc}"
        return withdrawn
    arch_fd: int | None = None
    arch_dir: Path | None = None
    pending_withdrawn: set[str] = set()
    pending_archived: list[str] = []
    staged_failed: set[str] = set()
    try:
        # 1) Reconcile any leftover `.frontier-rm-*.tmp` staged files from an interrupted withdrawal.
        owned_inodes_to_names: dict[tuple[int, int], set[str]] = {}
        owned_triple_to_name: dict[tuple[int, int, str], str] = {}
        for oname, elist in owned.items():
            if not _GENERATED_ARTICLE_RE.fullmatch(oname):
                continue
            for e in elist:
                ino_key = (int(e["dev"]), int(e["ino"]))
                owned_inodes_to_names.setdefault(ino_key, set()).add(oname)
                owned_triple_to_name[(ino_key[0], ino_key[1], str(e["sha256"]))] = oname
        try:
            leftover_staged = sorted(
                entry for entry in os.listdir(parent)
                if entry.startswith(".frontier-rm-") and entry.endswith(".tmp")
            )
        except OSError as exc:
            leftover_staged = []
            for name in all_owned_names:
                failed[name] = f"articles directory list failed: {exc}"
                staged_failed.add(name)
        for staged in leftover_staged:
            try:
                st_info = os.stat(staged, dir_fd=parent, follow_symlinks=False)
            except FileNotFoundError:
                continue
            except OSError as exc:
                for name in all_owned_names:
                    failed.setdefault(name, f"leftover staged stat failed ({staged}): {exc}")
                staged_failed.update(all_owned_names)
                continue
            if not stat.S_ISREG(st_info.st_mode):
                continue
            ino_key = (st_info.st_dev, st_info.st_ino)
            if ino_key not in owned_inodes_to_names:
                continue
            owner_candidates = sorted(owned_inodes_to_names[ino_key])
            try:
                checked = _stat_and_sha256_at(parent, staged)
            except OSError as exc:
                for oname in owner_candidates:
                    failed[oname] = f"leftover staged read failed: {exc}"
                    staged_failed.add(oname)
                continue
            if checked is None or checked not in owned_triple_to_name:
                continue
            oname = owned_triple_to_name[checked]
            try:
                if arch_fd is None:
                    arch_fd, arch_dir = _open_withdrawal_archive_fd(site_root)
                # Restore back to `staged` (not `oname`) if archive fsync fails, because `oname` may
                # be kept and overwritten later in this very publish pass.
                archived_name = _archive_staged(parent, staged, oname, arch_fd, restore_name=staged)
            except OSError as exc:
                failed[oname] = f"leftover staged archive failed: {exc}"
                staged_failed.add(oname)
            else:
                if arch_dir is not None:
                    pending_archived.append(str(arch_dir / archived_name))

        # 2) Withdraw all remaining stale owned pages at their public filenames.
        for name in stale_names:
            if name in staged_failed:
                continue
            expected_list = owned[name]
            expected_inodes = {(int(e["dev"]), int(e["ino"])) for e in expected_list}
            expected_triples = {(int(e["dev"]), int(e["ino"]), str(e["sha256"])) for e in expected_list}
            try:
                info = os.stat(name, dir_fd=parent, follow_symlinks=False)
            except FileNotFoundError:
                pending_withdrawn.add(name)
                failed.pop(name, None)
                continue
            except OSError as exc:
                failed[name] = f"stat failed: {exc}"
                continue
            if not stat.S_ISREG(info.st_mode):
                failed[name] = "non-regular entry at owned article path"
                continue
            if (info.st_dev, info.st_ino) not in expected_inodes:
                # Different inode than any we installed (operator replacement): stop claiming it.
                pending_withdrawn.add(name)
                failed.pop(name, None)
                continue
            staged = f".frontier-rm-{uuid4().hex}.tmp"
            try:
                os.rename(name, staged, src_dir_fd=parent, dst_dir_fd=parent)
            except FileNotFoundError:
                pending_withdrawn.add(name)
                failed.pop(name, None)
                continue
            except OSError as exc:
                failed[name] = f"rename failed: {exc}"
                continue
            try:
                staged_info = os.stat(staged, dir_fd=parent, follow_symlinks=False)
            except OSError as exc:
                _restore_staged(parent, staged, name)
                failed[name] = f"staged stat failed: {exc}"
                continue
            if not stat.S_ISREG(staged_info.st_mode):
                # A directory or symlink replaced `name` between stat and rename: put it back untouched
                # and keep manifest ownership intact (same as the pre-rename non-regular check).
                _restore_staged(parent, staged, name)
                failed[name] = "non-regular entry replaced owned article"
                continue
            try:
                checked = _stat_and_sha256_at(parent, staged)
            except OSError as exc:
                _restore_staged(parent, staged, name)
                failed[name] = f"staged read failed: {exc}"
                continue
            if checked is None:
                _restore_staged(parent, staged, name)
                failed[name] = "non-regular entry during hash verification"
                continue
            if checked in expected_triples:
                try:
                    if arch_fd is None:
                        arch_fd, arch_dir = _open_withdrawal_archive_fd(site_root)
                    archived_name = _archive_staged(parent, staged, name, arch_fd)
                except OSError as exc:
                    _restore_staged(parent, staged, name)
                    failed[name] = f"archive failed: {exc}"
                else:
                    pending_withdrawn.add(name)
                    failed.pop(name, None)
                    if arch_dir is not None:
                        pending_archived.append(str(arch_dir / archived_name))
            else:
                # Verified regular file swapped right before rename: restore without clobbering any newer file.
                _restore_staged(parent, staged, name)
                pending_withdrawn.add(name)
                failed.pop(name, None)
        # Only report pages withdrawn (clearing manifest ownership) once articles_dir itself is synced.
        if pending_withdrawn or pending_archived:
            os.fsync(parent)
            withdrawn.update(pending_withdrawn)
            archived.extend(pending_archived)
    finally:
        if arch_fd is not None:
            os.close(arch_fd)
        dir_ctx.__exit__(None, None, None)
    return withdrawn


def _freshness_from_evidence(
    run_dir: Path,
    evidence: object,
    *,
    as_of_utc: str | None,
    workspace_root: Path | None,
    source_root: Path | None,
    stale_days: int = 30,
) -> dict:
    """``check_packet_freshness`` computed from the hash-verified evidence already in memory.

    evidence_packet.json is never reopened, so a later swap on disk cannot change the badge. Only the
    cited corpus files are read, for hash drift, through ``read_file``'s no-follow descriptors.
    """
    if not isinstance(evidence, dict):
        raise ValueError("Invalid evidence_packet.json")
    run_dir = resolve_trusted_root(run_dir)
    effective_as_of = normalize_as_of_utc(as_of_utc)
    inferred_root = _infer_project_root(run_dir)
    resolved_source_root = resolve_trusted_root(Path(source_root)) if source_root is not None else None
    sources_report: list[dict] = []
    counts = {"current": 0, "stale": 0, "missing": 0, "unverifiable": 0}

    for src in evidence.get("clean_sources", []):
        if not isinstance(src, dict):
            continue
        published_at = src.get("published_at")
        citation_sha = str(src.get("citation_sha256") or src.get("sha256") or "")
        source_path_str = str(src.get("source_path") or "")
        rel_path_str = str(src.get("rel_path") or "")
        status, age_days = classify_date_freshness(published_at, as_of_utc=effective_as_of, stale_days=stale_days)
        hash_drifted = source_missing = hash_unverifiable = False

        if source_path_str:
            disk_path: Path | None = None
            if source_path_str.startswith("<external>/"):
                if resolved_source_root is None:
                    hash_unverifiable = True
                else:
                    for cand_rel in (rel_path_str, source_path_str.removeprefix("<external>/")):
                        if cand_rel:
                            disk_path = _resolve_confined_candidate(resolved_source_root, Path(cand_rel))
                            if disk_path is not None:
                                break
            else:
                raw_disk = Path(source_path_str)
                if raw_disk.is_absolute():
                    disk_path = raw_disk
                elif ".." not in raw_disk.parts:
                    for base in (
                        workspace_root, inferred_root, run_dir.parent.parent, run_dir.parent, run_dir, Path.cwd(),
                    ):
                        if base is not None:
                            disk_path = _resolve_confined_candidate(base, raw_disk)
                            if disk_path is not None:
                                break

            if not hash_unverifiable:
                if disk_path is not None and disk_path.is_file() and not disk_path.is_symlink():
                    try:
                        with read_file(disk_path) as fh:
                            raw_bytes = fh.read(_MAX_HASH_BYTES + 1)
                        if len(raw_bytes) > _MAX_HASH_BYTES or (
                            citation_sha and _hashlib.sha256(raw_bytes).hexdigest() != citation_sha
                        ):
                            hash_drifted = True
                            status = "Stale"
                    except OSError:
                        source_missing = True
                        status = "Missing"
                else:
                    source_missing = True
                    if status == "Current":
                        status = "Missing"

        counts[status.lower()] += 1
        if hash_unverifiable:
            counts["unverifiable"] += 1
        sources_report.append({
            "source_id": str(src.get("source_id") or ""),
            "rel_path": rel_path_str,
            "published_at": published_at,
            "captured_at_utc": src.get("captured_at_utc"),
            "citation_sha256": citation_sha,
            "age_days": age_days,
            "hash_drifted": hash_drifted,
            "hash_unverifiable": hash_unverifiable,
            "source_missing": source_missing,
            "freshness_status": status,
        })

    return {
        "as_of_utc": effective_as_of,
        "stale_days": stale_days,
        "summary": {**counts, "total": len(sources_report)},
        "sources": sources_report,
    }


def _vet_packet(
    run_dir: Path,
    slug_index: int,
    allowed_roots: tuple[Path, ...],
    *,
    require_audit: bool,
    loaded_diff: dict | None,
    discover_diff: bool,
    loaded_lock: dict | None,
    discover_lock: bool,
    as_of_utc: str | None,
    workspace_root: Path | None,
    source_root: Path | None,
) -> tuple[dict, dict | None, dict | None, dict | None, list[dict]] | None:
    """Verify one packet and gather its render inputs.

    Returns None for a non-COMPLETED packet that a default publish passes over, and raises
    ``_PacketSkipped`` (or a ``_PACKET_ERRORS`` member) for one that must be reported.
    """
    try:
        with read_file(run_dir / "receipt.json") as fh:
            receipt_bytes = fh.read()
        receipt = strict_json(receipt_bytes)
    except KillSwitchTripped:
        raise
    except _VERIFY_ERRORS as error:
        raise _PacketSkipped(run_dir.name, f"Unreadable receipt.json: {_verification_reason(error)}") from None
    if not isinstance(receipt, dict) or receipt.get("status") != "COMPLETED":
        if require_audit:
            raise _PacketSkipped(run_dir.name, "Receipt is not a COMPLETED packet")
        return None
    receipt_run_id = str(receipt.get("run_id") or run_dir.name)
    audit_records: list[dict] | None = None
    if require_audit or "lineage" in receipt:
        try:
            audit_records = _audit_verify_packet(run_dir, receipt_bytes)
        except KillSwitchTripped:
            raise
        except _PACKET_ERRORS as error:
            if require_audit:
                raise _PacketSkipped(
                    receipt_run_id, f"Audit-chain packet verification failed: {_verification_reason(error)}",
                ) from None
    if not _verify_packet_hashes(run_dir, receipt.get("artifact_hashes")):
        raise _PacketSkipped(receipt_run_id, "Artifact SHA-256 verification failed against receipt.json")
    with read_file(run_dir / "draft.md") as fh:
        draft_bytes = fh.read()
    with read_file(run_dir / "evidence_packet.json") as fh:
        evidence_bytes = fh.read()
    # Render only the exact bytes that match the receipt (closes the verify-then-read window).
    if (
        _hashlib.sha256(draft_bytes).hexdigest() != receipt["artifact_hashes"]["draft.md"]
        or _hashlib.sha256(evidence_bytes).hexdigest() != receipt["artifact_hashes"]["evidence_packet.json"]
    ):
        raise _PacketSkipped(receipt_run_id, "Artifact changed after SHA-256 verification")
    draft_md = draft_bytes.decode("utf-8")
    evidence_data: dict = {}
    loaded = strict_json(evidence_bytes)
    if isinstance(loaded, dict):
        evidence_data = loaded
    sealed: dict | None = None
    if require_audit:
        try:
            sealed = _authenticated_packet_fields(receipt, audit_records, evidence_data)
        except ValueError as error:
            raise _PacketSkipped(
                receipt_run_id, f"Receipt metadata verification failed: {_verification_reason(error)}",
            ) from None
    private_draft = _has_private_draft_header(draft_md) or bool(evidence_data.get("private_draft"))
    # Read editorial_review_status strictly from hash-verified evidence_packet.json (never unauthenticated receipt.json).
    raw_editorial_review = str(evidence_data.get("editorial_review_status") or "").strip().upper()
    title, deck, paragraphs = _parse_draft_markdown(draft_md)
    raw_quotes = evidence_data.get("verified_quotes", [])
    quotes_list: list[dict] = []
    if isinstance(raw_quotes, dict):
        for qid, qobj in raw_quotes.items():
            if isinstance(qobj, dict):
                quotes_list.append({"quote_id": qid, **qobj})
    elif isinstance(raw_quotes, list):
        for idx_q, qobj in enumerate(raw_quotes, 1):
            if isinstance(qobj, dict):
                quotes_list.append({"quote_id": qobj.get("quote_id", f"Q{idx_q:03d}"), **qobj})
    # Fail-closed check: never publish an article whose title/deck/body leaks Private-Brief-Only text.
    if _detect_private_leak_in_packet(title, deck, paragraphs, quotes_list):
        raise _PacketSkipped(
            receipt_run_id, "Private-Brief-Only subscription text detected in draft title, deck, or body",
        )

    # Values receipt.json alone could forge. Strict publishing takes each from the audit chain or evidence.
    order_utc = ""
    if sealed is not None:
        run_id = sealed["run_id"]
        shown_as_of = sealed["as_of_utc"]
        voice_score = sealed["voice_score"]
        cost_usd = sealed["cost_usd"]
        lineage = sealed["lineage"]
        urgent_claim = evidence_data.get("urgent")
        backend_name = str(evidence_data.get("backend") or "local")
        model_name = str(evidence_data.get("model") or "")
        freshness_as_of = shown_as_of
    else:
        run_id = receipt_run_id
        shown_as_of = str(receipt.get("as_of_utc") or evidence_data.get("as_of_utc") or "")
        voice_score = int(receipt.get("voice_score") or 0)
        cost_usd = float(receipt.get("cost_usd") or 0.0)
        lineage = _authenticated_lineage(receipt.get("lineage"), audit_records) if audit_records else None
        urgent_claim = receipt.get("urgent") or evidence_data.get("urgent")
        backend_name = str(evidence_data.get("backend") or receipt.get("backend") or "local")
        model_name = str(evidence_data.get("model") or receipt.get("model") or "")
        receipt_as_of = receipt.get("as_of_utc")
        freshness_as_of = receipt_as_of if isinstance(receipt_as_of, str) else ""
    if audit_records:
        order_utc = _order_key(_sealed_as_of(evidence_data), audit_records[-1]["ts_utc"])

    slug = slugify_topic((run_id if sealed is not None else receipt.get("run_id")) or title, index=slug_index)
    counts = evidence_data.get("counts", {}) if isinstance(evidence_data.get("counts"), dict) else {}
    try:
        freshness_report = _freshness_from_evidence(
            run_dir,
            loaded,
            as_of_utc=as_of_utc or (freshness_as_of if freshness_as_of.strip() else None),
            workspace_root=workspace_root,
            source_root=source_root,
        )
    except (OSError, ValueError):
        freshness_report = None
    socratic_challenges: list[dict] = []
    if quotes_list:
        try:
            from frontier.socratic import interrogate_thesis
            socratic_challenges = [_asdict(ch) for ch in interrogate_thesis(evidence_data)]
        except (ValueError, TypeError):
            socratic_challenges = []
    urgent_flag = bool(urgent_claim or re.search(r"\b(?:urgent|breaking|deadline)\b", title, re.I))
    evidence_obj = evidence_data.get("evidence") if isinstance(evidence_data.get("evidence"), dict) else {}
    evidence_claims = evidence_obj.get("claims") if isinstance(evidence_obj.get("claims"), list) else []
    clean_source_records = evidence_data.get("clean_sources") if isinstance(evidence_data.get("clean_sources"), list) else []
    quarantined_source_records = (
        evidence_data.get("quarantined_sources")
        if isinstance(evidence_data.get("quarantined_sources"), list)
        else []
    )
    prior_position_review = (
        evidence_data.get("prior_position_review")
        if isinstance(evidence_data.get("prior_position_review"), list)
        else []
    )
    memory_consulted = (
        evidence_data.get("memory_consulted")
        if isinstance(evidence_data.get("memory_consulted"), list)
        else []
    )
    packet = {
        "slug": slug,
        "run_id": run_id,
        "title": title,
        "deck": deck,
        "paragraphs": paragraphs,
        "quotes": quotes_list,
        "evidence_claims": evidence_claims,
        "clean_source_records": clean_source_records,
        "quarantined_source_records": quarantined_source_records,
        "prior_position_review": prior_position_review,
        "memory_consulted": memory_consulted,
        "socratic_challenges": socratic_challenges,
        "urgent": urgent_flag,
        "backend": backend_name,
        "model": model_name,
        "as_of_utc": shown_as_of,
        "order_utc": order_utc,
        "freshness": freshness_report,
        "voice_score": voice_score,
        "cost_usd": cost_usd,
        "clean_sources": int(counts.get("clean_sources", len(clean_source_records))),
        "quarantined_sources": int(counts.get("quarantined_sources", len(quarantined_source_records))),
        "audit_head_hash": str(receipt.get("audit_head_hash") or ""),
        "artifact_hashes": receipt.get("artifact_hashes") or {},
        "private_draft": private_draft,
        "editorial_review_status": raw_editorial_review,
        "lineage": lineage,
    }
    draft_sha = str(receipt["artifact_hashes"]["draft.md"])
    packet_diff = loaded_diff
    if discover_diff:
        packet_diff = _discover_bound_sidecar(
            run_dir, "claim_diff.json", allowed_roots, lambda doc: _claim_diff_binds(doc, draft_sha),
        )
    packet_lock = loaded_lock
    if discover_lock:
        packet_lock = _discover_bound_sidecar(
            run_dir, "draft.claims.lock", allowed_roots, lambda doc: _claims_lock_binds(doc, draft_sha),
        )
    dissent, rejected_dissents = _discover_dissent(
        run_dir,
        allowed_roots,
        run_id=packet["run_id"],
        majority_receipt_sha256=_hashlib.sha256(receipt_bytes).hexdigest(),
        quotes=quotes_list,
    )
    return packet, packet_diff, packet_lock, dissent, rejected_dissents


def _skip_record(run_id: str, error: BaseException) -> dict:
    return {
        "run_id": redact_secrets(run_id),
        "reason": f"Article could not be rendered or written: {_verification_reason(error)}",
    }


def _render_surviving_pages(
    candidates: list[tuple[dict, dict | None, dict | None, dict | None]],
    *,
    require_audit: bool,
    explicit_diff: bool,
    explicit_lock: bool,
    reconcile_report: dict | None = None,
    flip_distance: dict | None = None,
    sealed_concession: dict | None = None,
    killswitch: KillSwitch | None,
) -> tuple[list[tuple[tuple, bytes]], list[dict]]:
    """Render each candidate in memory; a malformed one is reported without affecting its siblings."""
    rendered: list[tuple[tuple, bytes]] = []
    failures: list[dict] = []
    for index, item in enumerate(candidates, 1):
        if killswitch is not None:
            killswitch.assert_alive("publish", f"render packet {index}")
        packet, packet_diff, packet_lock, dissent = item
        autodiscovered_sidecar = (
            (not explicit_diff and packet_diff is not None)
            or (not explicit_lock and packet_lock is not None)
        )
        has_explicit_xray_sidecar = (
            reconcile_report is not None or flip_distance is not None or sealed_concession is not None
        )
        try:
            page = render_broadsheet_html(
                packet,
                claim_diff=packet_diff,
                claims_lock=packet_lock,
                dissent=dissent,
                superseded_by=packet.get("superseded_by"),
                reconcile_report=reconcile_report,
                flip_distance=flip_distance,
                sealed_concession=sealed_concession,
                require_sidecar_binding=True,
                # Explicit-sidecar / plain default publish preserves byte-exact parity with frozen M14 showcase HTML.
                content_security_policy=(
                    require_audit
                    or dissent is not None
                    or packet.get("superseded_by") is not None
                    or autodiscovered_sidecar
                    or has_explicit_xray_sidecar
                ),
            ).encode("utf-8")
            # The index card must be renderable too, or one packet could still abort the index write.
            _render_edition_card(packet).encode("utf-8")
        except KillSwitchTripped:
            raise
        except _PACKET_ERRORS as error:
            failures.append(_skip_record(packet["run_id"], error))
            continue
        rendered.append((item, page))
    return rendered, failures


def publish_packets(
    output_dir: Path,
    site_dir: Path,
    *,
    claim_diff: dict | Path | None = None,
    claims_lock: dict | Path | None = None,
    reconcile_report: dict | Path | None = None,
    flip_distance: dict | Path | None = None,
    sealed_concession: dict | Path | None = None,
    as_of_utc: str | None = None,
    workspace_root: Path | None = None,
    source_root: Path | None = None,
    require_audit: bool = False,
    killswitch: KillSwitch | None = None,
) -> dict:
    """Render completed editorial packets from output_dir into a confined static site_dir.

    ``require_audit=True`` publishes only packets that pass ``verify_packet`` (artifact hashes plus the
    audit chain and its ``.head``). Supersession banners always require that check on the newer packet.
    Sidecars not passed explicitly are discovered per packet and rendered only when they bind to it.
    """
    if killswitch is not None:
        killswitch.assert_alive("publish", "start")
    out_root = resolve_trusted_root(output_dir)
    site_root = resolve_trusted_root(site_dir)
    site_root.mkdir(parents=True, exist_ok=True)
    articles_dir = assert_path_within(site_root / "articles", site_root)
    articles_dir.mkdir(parents=True, exist_ok=True)
    loaded_diff = _load_optional_json_sidecar(claim_diff, "claim_diff")
    loaded_lock = _load_optional_json_sidecar(claims_lock, "claims_lock")
    loaded_reconcile = _load_optional_json_sidecar(reconcile_report, "reconcile_report")
    loaded_fd = _load_optional_json_sidecar(flip_distance, "flip_distance")
    loaded_sc = _load_optional_json_sidecar(sealed_concession, "sealed_concession")

    run_dirs = _discover_packet_dirs(out_root)

    allowed_roots: tuple[Path, ...] = (out_root,)
    if source_root is not None and ".." not in Path(source_root).parts:
        allowed_roots += (resolve_trusted_root(Path(source_root)),)

    render_inputs: list[tuple[dict, dict | None, dict | None, dict | None]] = []
    skipped_unverified: list[dict] = []
    skipped_dissents: list[dict] = []
    slug_index = 0
    for index, run_dir in enumerate(run_dirs, 1):
        if killswitch is not None:
            killswitch.assert_alive("publish", f"verify packet {index}")
        # Slugs number only packets that have both files, so an incomplete sibling never renames a page.
        if (run_dir / "receipt.json").is_file() and (run_dir / "draft.md").is_file():
            slug_index += 1
        try:
            vetted = _vet_packet(
                run_dir,
                slug_index,
                allowed_roots,
                require_audit=require_audit,
                loaded_diff=loaded_diff,
                discover_diff=claim_diff is None,
                loaded_lock=loaded_lock,
                discover_lock=claims_lock is None,
                as_of_utc=as_of_utc,
                workspace_root=workspace_root,
                source_root=source_root,
            )
        except KillSwitchTripped:
            raise
        except _PacketSkipped as skipped:
            skipped_unverified.append({"run_id": redact_secrets(skipped.run_id), "reason": skipped.reason})
            continue
        except _PACKET_ERRORS as error:
            skipped_unverified.append({
                "run_id": redact_secrets(run_dir.name),
                "reason": f"Packet could not be read or decoded: {_verification_reason(error)}",
            })
            continue
        if vetted is None:
            continue
        packet, packet_diff, packet_lock, dissent, rejected_dissents = vetted
        skipped_dissents.extend(rejected_dissents)
        render_inputs.append((packet, packet_diff, packet_lock, dissent))

    # Pages are written only after every packet is vetted, so a skipped packet can never supersede one.
    # A packet that then fails to render or write is dropped and the survivors are redone, so it cannot
    # leave a supersession banner behind either. Each retry has fewer candidates, so the loop ends.
    candidates = render_inputs
    with _site_publish_lock(site_root):
        # Validate any existing manifest upfront (even when output_dir is missing) so a corrupted
        # or unreadable manifest always fails closed before touching articles/ or index.html.
        _load_published_manifest(site_root)
        withdrawn_all: set[str] = set()
        failed_withdrawals: dict[str, str] = {}
        archived_withdrawals: list[str] = []
        published_entries: dict[str, dict[str, int | str]] = {}
        while True:
            for packet, *_ in candidates:
                packet.pop("superseded_by", None)
            _mark_superseded([item[0] for item in candidates])
            # Withdrawn before any write, so an interrupted pass cannot leave a rejected packet's old page online.
            # Skip withdrawal when output_dir does not exist so a mistyped path cannot wipe an existing site.
            if killswitch is not None:
                killswitch.assert_alive("publish", "withdraw stale pages")
            if out_root.exists():
                just_withdrawn: set[str] = set()
                just_failed: dict[str, str] = {}
                just_archived: list[str] = []
                withdraw_failed = False
                try:
                    _withdraw_stale_articles(
                        site_root,
                        articles_dir,
                        {f"{item[0]['slug']}.html" for item in candidates},
                        withdrawn_out=just_withdrawn,
                        failed_out=just_failed,
                        archived_out=just_archived,
                    )
                except BaseException:
                    withdraw_failed = True
                    raise
                finally:
                    archived_withdrawals.extend(just_archived)
                    if not withdraw_failed:
                        failed_withdrawals.clear()
                    else:
                        for done_name in just_withdrawn:
                            failed_withdrawals.pop(done_name, None)
                    failed_withdrawals.update(just_failed)
                    if just_withdrawn:
                        withdrawn_all.update(just_withdrawn)
                        try:
                            current = _load_published_manifest(site_root)
                            updated = {k: v for k, v in current.items() if k not in just_withdrawn}
                            _write_published_manifest(site_root, updated)
                        except (OSError, ValueError):
                            if not withdraw_failed:
                                raise
            rendered, failures = _render_surviving_pages(
                candidates,
                require_audit=require_audit,
                explicit_diff=claim_diff is not None,
                explicit_lock=claims_lock is not None,
                reconcile_report=loaded_reconcile,
                flip_distance=loaded_fd,
                sealed_concession=loaded_sc,
                killswitch=killswitch,
            )
            if not failures:
                written: list[tuple] = []
                published_entries: dict[str, list[dict[str, int | str]]] = {}
                for index, (item, page) in enumerate(rendered, 1):
                    if killswitch is not None:
                        killswitch.assert_alive("publish", f"write packet {index}")
                    packet = item[0]
                    filename = f"{packet['slug']}.html"
                    prior_manifest = _load_published_manifest(site_root) if out_root.exists() else {}
                    prev_list = list(prior_manifest.get(filename, ()))
                    write_state = {"ok": False}

                    def _record_inode(
                        entry: dict[str, int | str],
                        _fn: str = filename,
                        _pm: dict = prior_manifest,
                        _prev: list = prev_list,
                    ):
                        # Keep any previously live owned entry alongside the fresh temp inode until
                        # os.replace succeeds, so even a simultaneous replace + rollback failure can
                        # never orphan a previously owned article.
                        if out_root.exists():
                            _write_published_manifest(site_root, {**_pm, _fn: [*_prev, entry]})

                    try:
                        html_path = assert_path_within(articles_dir / filename, site_root)
                        written_entry = _atomic_write_tracked(
                            html_path, page, replaced=write_state, before_replace=_record_inode,
                        )
                    except KillSwitchTripped:
                        raise
                    except _PACKET_ERRORS as error:
                        if out_root.exists() and not write_state["ok"]:
                            # Our os.replace never ran, so restore exact prior ownership state.
                            try:
                                cur = _load_published_manifest(site_root)
                                if prev_list:
                                    cur[filename] = prev_list
                                else:
                                    cur.pop(filename, None)
                                _write_published_manifest(site_root, cur)
                            except (OSError, ValueError):
                                pass  # Both prev_list (still live) and temp inode (non-matching) stay safe.
                        failures.append(_skip_record(packet["run_id"], error))
                        continue
                    packet["html_path"] = str(html_path)
                    published_entries[filename] = [written_entry]
                    written.append(item)
                if not failures:
                    break
                candidates = written
            else:
                candidates = [item for item, _page in rendered]
            skipped_unverified.extend(failures)
        published = [item[0] for item in candidates]

        if killswitch is not None:
            killswitch.assert_alive("publish", "write index")
        index_path = assert_path_within(site_root / "index.html", site_root)
        atomic_write(index_path, _render_edition_index_html(published).encode("utf-8"))
        if out_root.exists():
            # Preserve any concurrently added pages and any pages whose unlink failed transiently.
            current = _load_published_manifest(site_root)
            final_owned = {k: v for k, v in current.items() if k not in withdrawn_all}
            for fn, entries in published_entries.items():
                if fn in failed_withdrawals and fn in final_owned:
                    merged = list(final_owned[fn])
                    for entry in entries:
                        if entry not in merged:
                            merged.append(entry)
                    final_owned[fn] = merged
                else:
                    final_owned[fn] = entries
            _write_published_manifest(site_root, final_owned)
    return {
        "site_dir": str(site_root),
        "index_path": str(index_path),
        "articles_published": len(published),
        "skipped_unverified": skipped_unverified,
        "skipped_dissents": skipped_dissents,
        "failed_withdrawals": [
            {"file": fn, "reason": reason} for fn, reason in sorted(failed_withdrawals.items())
        ],
        "archived_withdrawals": archived_withdrawals,
        "articles": [
            {"run_id": p["run_id"], "slug": p["slug"], "title": p["title"], "html_path": p["html_path"]}
            for p in published
        ],
    }


# --- Sandbox Desk Publisher (Pro Figma Broadsheet Light tokens) ---

import hashlib as _hashlib
from dataclasses import asdict as _asdict, dataclass as _dataclass
from frontier._files import canonical_json as _canonical_json
from frontier.contracts import IntentAfterReview, IntentBeforePlan, PersonalVerdict


@_dataclass(frozen=True)
class PublishedArticle:
    slug: str
    run_id: str
    topic: str
    title: str
    deck: str
    body: str
    voice: str
    verdict: PersonalVerdict
    intent_before: IntentBeforePlan
    intent_after: IntentAfterReview
    audit_head_hash: str
    artifact_hashes: dict[str, str]
    cost_usd: float


@_dataclass(frozen=True)
class DeskRejectRecord:
    topic: str
    status: str
    reason: str
    line_no: int | None = None


def _render_paragraphs(body: str) -> str:
    paragraphs = [p.strip() for p in re.split(r"\n\s*\n", body.strip()) if p.strip()]
    return "\n".join(f"<p>{html.escape(p)}</p>" for p in paragraphs)


def _render_article_html(article: PublishedArticle) -> str:
    esc = html.escape
    disclosure_html = ""
    if article.intent_before.requires_opening_disclosure:
        disclosure_html = (
            '<div class="banner" style="border-left-color:var(--amber-ink);background:var(--amber-bg);color:var(--amber-ink)">'
            f'<strong>Low-Confidence Reading Disclosure ({article.intent_before.chosen_reading.confidence:.2f}):</strong> '
            f'{esc(article.intent_before.chosen_reading.interpretation)}'
            "</div>"
        )
    goals_html = ", ".join(esc(gid) for gid in article.verdict.cited_goal_ids)
    alts_html = "".join(
        f"<li><code>{esc(alt.reading_id)}</code> ({alt.confidence:.2f}): {esc(alt.interpretation)}</li>"
        for alt in article.intent_before.alternatives
    )
    hashes_html = "".join(
        f"<li><code>{esc(name)}</code>: <code>{esc(digest[:16])}...</code></li>"
        for name, digest in sorted(article.artifact_hashes.items())
    )
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
{_ARTICLE_CSP_META}
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{esc(article.title)} — Editorial Beast Sandbox</title>
<style>{BROADSHEET_CSS}</style>
</head>
<body>
<div class="page">
<header class="masthead">
  {_render_masthead_brand_html("The Frontier Desk · Offline Sandbox Broadsheet", colophon_edition="Offline Sandbox Edition")}
  <div class="masthead-actions"><a class="masthead-nav" href="../index.html">&larr; Frontier Desk Index</a></div>
</header>
<div class="banner">SANDBOX STATIC PREVIEW ONLY — NO EXTERNAL PUBLISHING · Run <code>{esc(article.run_id)}</code></div>
{disclosure_html}
<article class="prose">
  <h1>{esc(article.title)}</h1>
  <p class="deck">{esc(article.deck)}</p>
  <p class="meta">Topic: {esc(article.topic)} · Voice: {esc(article.voice)} · Intent-After: {article.intent_after.score}/5 ({esc(article.intent_after.reviewer_role)}) · Cost: ${article.cost_usd:.4f}</p>
  {_render_paragraphs(article.body)}
</article>
<section class="card" style="margin-top:18px;border-left:4px solid var(--verified-green)">
  <h2>Personal Verdict: {esc(article.verdict.rating.upper())} (confidence {article.verdict.confidence:.2f})</h2>
  <p class="meta"><strong>Cited Reader Goals:</strong> {goals_html}</p>
  <p>{esc(article.verdict.reason)}</p>
</section>
<details class="provenance">
  <summary>Provenance &amp; Logged Alternatives</summary>
  <p class="meta">Audit chain head: <code>{esc(article.audit_head_hash)}</code></p>
  <ul>{alts_html}</ul>
  <ul>{hashes_html}</ul>
</details>
</div>
</body>
</html>
"""


def _render_index_html(
    desk_run_id: str,
    reader_id: str,
    articles: list[PublishedArticle],
    rejects: list[DeskRejectRecord],
) -> str:
    esc = html.escape
    cards = []
    for article in articles:
        goals = ", ".join(esc(g) for g in article.verdict.cited_goal_ids)
        cards.append(
            f'<article class="card">'
            f'<h2><a href="articles/{esc(safe_component(article.slug))}.html">{esc(article.title)}</a></h2>'
            f'<p class="deck">{esc(article.deck)}</p>'
            f'<p class="meta"><span class="pill">{esc(article.verdict.rating)}</span> '
            f'({article.verdict.confidence:.2f}) · Goals: {goals} · '
            f'Voice: {esc(article.voice)} · Intent-After: {article.intent_after.score}/5</p>'
            f"</article>"
        )
    cards_html = "\n".join(cards) if cards else '<p class="card">No articles passed publication gates in this run.</p>'
    reject_rows = "".join(
        f"<li><strong>{esc(r.status)}</strong> — {esc(r.topic)}: {esc(r.reason)}</li>"
        for r in rejects
    )
    rejects_section = (
        f'<section class="card"><h2>Quarantined &amp; Killed Topics ({len(rejects)})</h2><ul>{reject_rows}</ul></section>'
        if rejects
        else ""
    )
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
{_ARTICLE_CSP_META}
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Editorial Beast — Frontier Desk Sandbox</title>
<style>{BROADSHEET_CSS}</style>
</head>
<body>
<div class="page">
<header class="masthead">
  {_render_masthead_brand_html("The Frontier Desk · Offline Sandbox Broadsheet", colophon_edition="Offline Sandbox Edition")}
  <div class="masthead-actions"><div class="meta" style="margin:0">Reader {esc(reader_id)}</div></div>
</header>
<div class="banner">SANDBOX STATIC SITE ONLY — ZERO EXTERNAL PUBLISHING · Desk Run <code>{esc(desk_run_id)}</code></div>
{cards_html}
{rejects_section}
</div>
</body>
</html>
"""


def publish_sandbox_site(
    site_dir: Path,
    workspace_root: Path,
    *,
    desk_run_id: str,
    reader_id: str,
    articles: list[PublishedArticle],
    rejects: list[DeskRejectRecord] | None = None,
) -> dict:
    """Write confined static HTML pages and a SHA-256 manifest strictly under site_dir."""
    root = Path(workspace_root).resolve(strict=True)
    confined_site = assert_path_within(site_dir, root)
    if confined_site == root:
        raise ValueError("site_dir must be strictly below the workspace root")

    reject_list = list(rejects or [])
    written_hashes: dict[str, str] = {}
    seen_slugs: set[str] = set()
    for article in articles:
        slug = safe_component(article.slug)
        if slug in seen_slugs:
            raise ValueError(f"duplicate article slug: {slug}")
        seen_slugs.add(slug)

    for article in articles:
        slug = safe_component(article.slug)
        rel = f"articles/{slug}.html"
        target = assert_path_within(confined_site / "articles" / f"{slug}.html", confined_site)
        payload = _render_article_html(article).encode("utf-8")
        atomic_write(target, payload)
        written_hashes[rel] = _hashlib.sha256(payload).hexdigest()

    index_target = assert_path_within(confined_site / "index.html", confined_site)
    index_payload = _render_index_html(desk_run_id, reader_id, articles, reject_list).encode("utf-8")
    atomic_write(index_target, index_payload)
    written_hashes["index.html"] = _hashlib.sha256(index_payload).hexdigest()

    manifest = {
        "desk_run_id": desk_run_id,
        "reader_id": reader_id,
        "sandbox_only": True,
        "published_count": len(articles),
        "rejected_count": len(reject_list),
        "articles": [
            {
                "slug": a.slug,
                "run_id": a.run_id,
                "topic": a.topic,
                "title": a.title,
                "voice": a.voice,
                "verdict": _asdict(a.verdict),
                "intent_after_score": a.intent_after.score,
                "audit_head_hash": a.audit_head_hash,
            }
            for a in articles
        ],
        "rejects": [_asdict(r) for r in reject_list],
        "file_hashes": written_hashes,
    }
    manifest_target = assert_path_within(confined_site / "manifest.json", confined_site)
    atomic_write(manifest_target, _canonical_json(manifest) + b"\n")
    return manifest
