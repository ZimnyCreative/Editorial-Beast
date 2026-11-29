"""Offline-first static broadsheet newspaper publisher (zero external JS, CDN, or tracking)."""

from __future__ import annotations

import html
import re
from pathlib import Path

from frontier._brand_assets import ZC_PUBLISHER_NAME, ZC_SEAL_ALT, ZC_SEAL_DATA_URI
from frontier._files import assert_path_within, atomic_write, read_file, resolve_trusted_root, safe_component, strict_json
from frontier.freshness import check_packet_freshness
from frontier.safety.guardrails import (
    build_private_leak_needles, contains_private_leak, is_private_non_quotable, normalize_private_text,
)

_SLUG_CLEAN = re.compile(r"[^a-z0-9]+")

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
    base = _SLUG_CLEAN.sub("-", topic.casefold()).strip("-")[:48]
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
    current = int(s.get("current", 0) or 0)
    stale = int(s.get("stale", 0) or 0)
    missing_total = int(s.get("missing", 0) or 0)
    unverifiable = int(s.get("unverifiable", 0) or 0)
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
    while idx < len(lines) and (not lines[idx].strip() or lines[idx].strip() == _PRIVATE_BANNER):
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
    return is_private_non_quotable(q)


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


def _verify_and_bind_claims_lock(
    claims_lock: dict | None,
    packet: dict,
) -> list[dict]:
    """P1-3: Accept claims_lock ONLY after full seal/chain verification + draft & source hash binding."""
    if not isinstance(claims_lock, dict):
        return []
    from frontier.redline import verify_claims_lock

    ok, _errs = verify_claims_lock(claims_lock)
    if not ok:
        return []
    draft_sha = str((packet.get("artifact_hashes") or {}).get("draft.md") or "").strip().lower()
    lock_draft_sha = str(claims_lock.get("draft_sha256") or "").strip().lower()
    if not draft_sha or not lock_draft_sha or lock_draft_sha != draft_sha:
        return []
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
            return []
        for src in lock_sources:
            ssha = str(src.get("sha256") or "").strip().lower()
            if not ssha or ssha not in packet_source_shas:
                return []
    return [c for c in claims_lock.get("claims") or [] if isinstance(c, dict)]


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
        for qid in rev.get("basis_quote_ids") or ():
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


def _render_packet_article_html(
    packet: dict,
    *,
    claim_diff: dict | None = None,
    claims_lock: dict | None = None,
) -> str:
    esc = html.escape
    private_norms = _private_leak_needles(packet["quotes"])
    private_phrases = _private_source_phrases(packet)
    has_private_sources = (
        any(_is_private_non_quotable(q) for q in packet.get("quotes") or [] if isinstance(q, dict))
        or any(_is_private_source_record(s) for s in packet.get("clean_source_records") or [])
        or any(_is_private_source_record(s) for s in packet.get("quarantined_source_records") or [])
    )
    claims = packet.get("evidence_claims") or []
    # P1-3: Only trust cryptographically verified & draft-bound claims_lock sidecars (never raw unverified lists).
    raw_lock = claims_lock if claims_lock is not None else packet.get("claims_lock")
    locked_claims = _verify_and_bind_claims_lock(raw_lock if isinstance(raw_lock, dict) else None, packet)
    clean_records = packet.get("clean_source_records") or []

    para_blocks: list[str] = []
    epistemic_counts = {"evidence": 0, "inference": 0, "standpoint": 0, "unsourced-assertion": 0}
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
        if any(_text_has_private_leak(f, private_norms) for f in fields):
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
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{esc(packet['title'])} — The Frontier Broadsheet</title>
<style>{BROADSHEET_CSS}</style>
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
<div class="banner">OFFLINE STATIC EDITION · ZERO CDN / ZERO JS / ZERO TRACKING · Run <code>{esc(packet['run_id'])}</code>{dateline} · Cost ${packet['cost_usd']:.4f} · Voice {packet['voice_score']}/50</div>
{draft_banner_html}
{xray_legend_html}
{shift_card_html}
<article class="prose">
  <h1>{esc(packet['title'])}</h1>
  <p class="deck">{esc(packet['deck'])}</p>
  <p class="meta">{status_pills_html} · Backend: {esc(packet['backend'])} · Model: {esc(packet['model'])} · Clean sources: {packet['clean_sources']} · Quarantined: {packet['quarantined_sources']}{fresh_badge}</p>
  {paragraphs_html}
</article>
{quarantine_drawer_html}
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
</div>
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
    return (
        f'<article class="card">'
        f'<div class="kicker">Run {esc(pkt["run_id"])} · {esc(pkt["backend"])}{urgent_badge}</div>'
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
    ranked = sorted(packets, key=lambda p: (not bool(p.get("urgent")), -int(p.get("voice_score", 0)), p["slug"]))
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
) -> str:
    """Public zero-JS broadsheet article renderer with fail-closed privacy check & sentence-span X-Ray."""
    if _detect_private_leak_in_packet(
        str(packet.get("title") or ""),
        str(packet.get("deck") or ""),
        list(packet.get("paragraphs") or []),
        list(packet.get("quotes") or []),
    ):
        raise ValueError("Refusing to render broadsheet: Private-Brief-Only subscription text detected in draft")
    return _render_packet_article_html(packet, claim_diff=claim_diff, claims_lock=claims_lock)


def _load_optional_json_sidecar(spec: dict | Path | None, label: str) -> dict | None:
    if spec is None:
        return None
    if isinstance(spec, dict):
        return spec
    raw_p = Path(spec)
    if ".." in raw_p.parts or raw_p.is_symlink():
        raise ValueError(f"Unsafe {label} path: {spec}")
    resolved = resolve_trusted_root(raw_p)
    if not resolved.is_file():
        raise ValueError(f"{label} file does not exist: {resolved}")
    with read_file(resolved) as fh:
        raw = fh.read(_MAX_SIDECAR_BYTES + 1)
    if len(raw) > _MAX_SIDECAR_BYTES:
        raise ValueError(f"{label} file exceeds maximum allowed size ({_MAX_SIDECAR_BYTES} bytes)")
    loaded = strict_json(raw)
    if not isinstance(loaded, dict):
        raise ValueError(f"{label} JSON must be an object")
    return loaded


def publish_packets(
    output_dir: Path,
    site_dir: Path,
    *,
    claim_diff: dict | Path | None = None,
    claims_lock: dict | Path | None = None,
    as_of_utc: str | None = None,
    workspace_root: Path | None = None,
    source_root: Path | None = None,
) -> dict:
    """Render completed editorial packets from output_dir into a confined static site_dir."""
    out_root = resolve_trusted_root(output_dir)
    site_root = resolve_trusted_root(site_dir)
    site_root.mkdir(parents=True, exist_ok=True)
    articles_dir = assert_path_within(site_root / "articles", site_root)
    articles_dir.mkdir(parents=True, exist_ok=True)
    loaded_diff = _load_optional_json_sidecar(claim_diff, "claim_diff")
    loaded_lock = _load_optional_json_sidecar(claims_lock, "claims_lock")

    run_dirs: list[Path] = []
    if (out_root / "receipt.json").is_file() and (out_root / "draft.md").is_file():
        run_dirs.append(out_root)
    elif out_root.is_dir():
        for child in sorted(out_root.iterdir()):
            if child.is_dir() and (child / "receipt.json").is_file() and (child / "draft.md").is_file():
                run_dirs.append(child)

    published: list[dict] = []
    skipped_unverified: list[dict] = []
    for index, run_dir in enumerate(run_dirs, 1):
        with read_file(run_dir / "receipt.json") as fh:
            receipt = strict_json(fh.read())
        if not isinstance(receipt, dict) or receipt.get("status") != "COMPLETED":
            continue
        if not _verify_packet_hashes(run_dir, receipt.get("artifact_hashes")):
            skipped_unverified.append({
                "run_id": str(receipt.get("run_id") or run_dir.name),
                "reason": "Artifact SHA-256 verification failed against receipt.json",
            })
            continue
        with read_file(run_dir / "draft.md") as fh:
            draft_md = fh.read().decode("utf-8")
        evidence_data: dict = {}
        ev_path = run_dir / "evidence_packet.json"
        if ev_path.is_file():
            with read_file(ev_path) as fh:
                loaded = strict_json(fh.read())
                if isinstance(loaded, dict):
                    evidence_data = loaded
        private_draft = _has_private_draft_header(draft_md) or bool(evidence_data.get("private_draft"))
        # Read editorial_review_status strictly from hash-verified evidence_packet.json (never unauthenticated receipt.json).
        artifact_hashes = receipt.get("artifact_hashes") if isinstance(receipt.get("artifact_hashes"), dict) else {}
        ev_hash_verified = ev_path.is_file() and "evidence_packet.json" in artifact_hashes
        raw_editorial_review = (
            str(evidence_data.get("editorial_review_status") or "").strip().upper()
            if ev_hash_verified
            else ""
        )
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
            skipped_unverified.append({
                "run_id": str(receipt.get("run_id") or run_dir.name),
                "reason": "Private-Brief-Only subscription text detected in draft title, deck, or body",
            })
            continue
        slug = slugify_topic(receipt.get("run_id") or title, index=index)
        counts = evidence_data.get("counts", {}) if isinstance(evidence_data.get("counts"), dict) else {}
        freshness_report = None
        if ev_path.is_file():
            eff_as_of = as_of_utc or (
                receipt.get("as_of_utc") if isinstance(receipt.get("as_of_utc"), str) and receipt.get("as_of_utc").strip() else None
            )
            try:
                freshness_report = check_packet_freshness(
                    run_dir,
                    as_of_utc=eff_as_of,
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
        urgent_flag = bool(
            receipt.get("urgent")
            or evidence_data.get("urgent")
            or re.search(r"\b(?:urgent|breaking|deadline)\b", title, re.I)
        )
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
            "run_id": str(receipt.get("run_id") or run_dir.name),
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
            "backend": str(evidence_data.get("backend") or receipt.get("backend") or "local"),
            "model": str(evidence_data.get("model") or receipt.get("model") or ""),
            "as_of_utc": str(receipt.get("as_of_utc") or evidence_data.get("as_of_utc") or ""),
            "freshness": freshness_report,
            "voice_score": int(receipt.get("voice_score") or 0),
            "cost_usd": float(receipt.get("cost_usd") or 0.0),
            "clean_sources": int(counts.get("clean_sources", len(clean_source_records))),
            "quarantined_sources": int(counts.get("quarantined_sources", len(quarantined_source_records))),
            "audit_head_hash": str(receipt.get("audit_head_hash") or ""),
            "artifact_hashes": receipt.get("artifact_hashes") or {},
            "private_draft": private_draft,
            "editorial_review_status": raw_editorial_review,
        }
        html_path = assert_path_within(articles_dir / f"{slug}.html", site_root)
        atomic_write(
            html_path,
            render_broadsheet_html(packet, claim_diff=loaded_diff, claims_lock=loaded_lock).encode("utf-8"),
        )
        packet["html_path"] = str(html_path)
        published.append(packet)

    index_path = assert_path_within(site_root / "index.html", site_root)
    atomic_write(index_path, _render_edition_index_html(published).encode("utf-8"))
    return {
        "site_dir": str(site_root),
        "index_path": str(index_path),
        "articles_published": len(published),
        "skipped_unverified": skipped_unverified,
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
            f'<h2><a href="articles/{esc(article.slug)}.html">{esc(article.title)}</a></h2>'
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
