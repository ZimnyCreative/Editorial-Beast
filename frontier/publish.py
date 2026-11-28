"""Offline-first static broadsheet newspaper publisher (zero external JS, CDN, or tracking)."""

from __future__ import annotations

import html
import re
from pathlib import Path

from frontier._files import assert_path_within, atomic_write, read_file, resolve_trusted_root, safe_component, strict_json
from frontier.freshness import check_packet_freshness

_SLUG_CLEAN = re.compile(r"[^a-z0-9]+")

# Classic Editorial Broadsheet (Light) — zero external CDN, Pro Figma tokens.
BROADSHEET_CSS = """
:root{
  --font-display:"Playfair Display","Iowan Old Style","Palatino Linotype",Georgia,serif;
  --font-editorial:"Newsreader","Source Serif 4",Georgia,"Times New Roman",serif;
  --font-ui:"IBM Plex Sans",-apple-system,BlinkMacSystemFont,"Segoe UI",system-ui,sans-serif;
  --font-mono:"IBM Plex Mono",ui-monospace,"SFMono-Regular",Menlo,Consolas,monospace;
  --paper-canvas:#F7F4EC;--paper-surface:#FFFDF8;--paper-rule:#D6CFC0;--paper-rule-strong:#1A1917;
  --ink-primary:#141413;--ink-secondary:#47443E;--ink-muted:#6E6A61;--editorial-red:#B81D24;
  --verified-green:#166534;--verified-bg:#E6F4EA;--amber-ink:#9A5B00;--amber-bg:#FEF3C7;
}
*{box-sizing:border-box}
body{margin:0;background:var(--paper-canvas);color:var(--ink-primary);font:18px/1.68 var(--font-editorial)}
.page{max-width:860px;margin:0 auto;padding:28px 20px 64px}
.masthead{border-top:3px solid var(--paper-rule-strong);border-bottom:1px solid var(--paper-rule-strong);padding:16px 0;margin-bottom:28px;display:flex;justify-content:space-between;align-items:baseline;flex-wrap:wrap;gap:10px}
.masthead h1{margin:0;font-family:var(--font-display);font-size:clamp(2rem,4.5vw,3rem);letter-spacing:-0.02em}
.kicker{font-family:var(--font-ui);font-size:.76rem;text-transform:uppercase;letter-spacing:.12em;color:var(--editorial-red);font-weight:700}
.banner{font-family:var(--font-mono);font-size:.78rem;background:var(--paper-surface);border:1px solid var(--paper-rule);border-left:4px solid var(--editorial-red);padding:8px 12px;margin-bottom:22px;color:var(--ink-secondary)}
.card{background:var(--paper-surface);border:1px solid var(--paper-rule);padding:22px 24px;margin-bottom:18px}
.card h2{margin:0 0 8px;font-family:var(--font-display);font-size:1.55rem;line-height:1.2}
.card h2 a{color:var(--ink-primary);text-decoration:none}
.card h2 a:hover{color:var(--editorial-red);text-decoration:underline}
.deck{font-size:1.15rem;color:var(--ink-secondary);font-style:italic;margin:0 0 14px}
.meta{font-family:var(--font-mono);font-size:.8rem;color:var(--ink-muted);margin:0 0 14px}
.pill{display:inline-block;padding:2px 8px;border-radius:3px;font-family:var(--font-mono);font-size:.74rem;font-weight:700;background:var(--verified-bg);color:var(--verified-green)}
.pill-warn{background:var(--amber-bg);color:var(--amber-ink)}
article.prose{background:var(--paper-surface);border:1px solid var(--paper-rule);padding:28px 32px}
article.prose h1{font-family:var(--font-display);font-size:clamp(1.9rem,4vw,2.6rem);line-height:1.15;margin:0 0 10px}
article.prose p{margin:0 0 1.15em}
details.provenance{margin-top:20px;background:var(--paper-surface);border:1px solid var(--paper-rule);padding:14px 18px}
details.provenance summary{cursor:pointer;font-family:var(--font-ui);font-weight:700;font-size:.9rem;color:var(--ink-primary)}
.quote-list{list-style:none;padding:0;margin:12px 0 0}
.quote-list li{border-top:1px solid var(--paper-rule);padding:10px 0;font-size:.92rem}
.quote-list blockquote{margin:4px 0;padding-left:12px;border-left:3px solid var(--verified-green);color:var(--ink-secondary)}
code{font-family:var(--font-mono);font-size:.84em}
a{color:var(--editorial-red)}
"""


def slugify_topic(topic: str, index: int = 1) -> str:
    base = _SLUG_CLEAN.sub("-", topic.casefold()).strip("-")[:48]
    return safe_component(f"{index:02d}-{base or 'article'}")


_PRIVATE_BANNER = "PRIVATE DRAFT — FOR HUMAN EDITORIAL REVIEW ONLY — NOT PUBLISHED"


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


_QUOTE_NORM_TRANS = str.maketrans({"“": '"', "”": '"', "‘": "'", "’": "'"})


def _is_private_non_quotable(q: dict) -> bool:
    if q.get("quotable") is False:
        return True
    if (q.get("source_tier") == "subscription" or q.get("private_brief_only")) and q.get("quotable") is not True:
        return True
    return False


def _normalize_leak(text: str) -> str:
    return " ".join(re.findall(r"[a-z0-9]+", text.translate(_QUOTE_NORM_TRANS).casefold()))


def _private_leak_needles(quotes: list[dict]) -> list[str]:
    needles: list[str] = []
    for q in quotes:
        if not (_is_private_non_quotable(q) and q.get("text")):
            continue
        words = _normalize_leak(str(q.get("text", ""))).split()
        if len(words) >= 3:
            needles.append(" ".join(words))
        if len(words) >= 5:
            for idx in range(len(words) - 4):
                window = " ".join(words[idx:idx + 5])
                if len(window) >= 22:
                    needles.append(window)
    return list(dict.fromkeys(needles))


def _text_has_private_leak(text: str, needles: list[str]) -> bool:
    if not text or not needles:
        return False
    padded = f" {_normalize_leak(text)} "
    return any(f" {n} " in padded for n in needles)


def _detect_private_leak_in_packet(title: str, deck: str, paragraphs: list[str], quotes: list[dict]) -> bool:
    needles = _private_leak_needles(quotes)
    if not needles:
        return False
    return _text_has_private_leak("\n".join([title, deck, *paragraphs]), needles)


def _render_packet_article_html(packet: dict) -> str:
    esc = html.escape
    private_norms = _private_leak_needles(packet["quotes"])
    paragraphs_html = "\n".join(f"<p>{esc(p)}</p>" for p in packet["paragraphs"])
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
    fresh_badge = ""
    if freshness and isinstance(freshness.get("summary"), dict):
        s = freshness["summary"]
        pill_cls = "pill-warn" if s.get("stale", 0) > 0 else "pill"
        fresh_badge = (
            f' <span class="{pill_cls}">Freshness: {s.get("current", 0)} Current · '
            f'{s.get("stale", 0)} Stale · {s.get("missing", 0)} Missing</span>'
        )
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
<header class="masthead">
  <div><div class="kicker">The Frontier · Private Offline Broadsheet</div><h1>Editorial Beast</h1></div>
  <div><a href="../index.html">&larr; Edition Index</a></div>
</header>
<div class="banner">OFFLINE STATIC EDITION · ZERO CDN / ZERO TRACKING · Run <code>{esc(packet['run_id'])}</code>{dateline} · Cost ${packet['cost_usd']:.4f} · Voice {packet['voice_score']}/50</div>
<article class="prose">
  <h1>{esc(packet['title'])}</h1>
  <p class="deck">{esc(packet['deck'])}</p>
  <p class="meta">Backend: {esc(packet['backend'])} · Model: {esc(packet['model'])} · Clean sources: {packet['clean_sources']} · Quarantined: {packet['quarantined_sources']}{fresh_badge}</p>
  {paragraphs_html}
</article>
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
    return (
        f'<article class="card">'
        f'<div class="kicker">Run {esc(pkt["run_id"])} · {esc(pkt["backend"])}{urgent_badge}</div>'
        f'<h2><a href="articles/{esc(pkt["slug"])}.html">{esc(pkt["title"])}</a></h2>'
        f'<p class="deck">{esc(pkt["deck"])}</p>'
        f'<p class="meta"><span class="pill">VERIFIED</span> Voice {pkt["voice_score"]}/50 · '
        f'Quotes: {len(pkt["quotes"])} · Cost: ${pkt["cost_usd"]:.4f} · '
        f'Audit: <code>{esc(pkt["audit_head_hash"][:16])}…</code></p>'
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
<header class="masthead">
  <div><div class="kicker">The Frontier · Private Offline Broadsheet</div><h1>Editorial Beast</h1></div>
  <div class="meta">{len(packets)} Verified Article(s)</div>
</header>
<div class="banner">LOCAL STATIC BROADSHEET · ZERO EXTERNAL JS / ZERO CDN / ZERO TRACKING</div>
{cards_html}
</div>
</body>
</html>
"""


def publish_packets(output_dir: Path, site_dir: Path) -> dict:
    """Render completed editorial packets from output_dir into a confined static site_dir."""
    out_root = resolve_trusted_root(output_dir)
    site_root = resolve_trusted_root(site_dir)
    site_root.mkdir(parents=True, exist_ok=True)
    articles_dir = assert_path_within(site_root / "articles", site_root)
    articles_dir.mkdir(parents=True, exist_ok=True)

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
            try:
                freshness_report = check_packet_freshness(run_dir)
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
        packet = {
            "slug": slug,
            "run_id": str(receipt.get("run_id") or run_dir.name),
            "title": title,
            "deck": deck,
            "paragraphs": paragraphs,
            "quotes": quotes_list,
            "socratic_challenges": socratic_challenges,
            "urgent": urgent_flag,
            "backend": str(evidence_data.get("backend") or receipt.get("backend") or "local"),
            "model": str(evidence_data.get("model") or receipt.get("model") or ""),
            "as_of_utc": str(receipt.get("as_of_utc") or evidence_data.get("as_of_utc") or ""),
            "freshness": freshness_report,
            "voice_score": int(receipt.get("voice_score") or 0),
            "cost_usd": float(receipt.get("cost_usd") or 0.0),
            "clean_sources": int(counts.get("clean_sources", len(evidence_data.get("clean_sources", [])))),
            "quarantined_sources": int(counts.get("quarantined_sources", len(evidence_data.get("quarantined_sources", [])))),
            "audit_head_hash": str(receipt.get("audit_head_hash") or ""),
            "artifact_hashes": receipt.get("artifact_hashes") or {},
        }
        html_path = assert_path_within(articles_dir / f"{slug}.html", site_root)
        atomic_write(html_path, _render_packet_article_html(packet).encode("utf-8"))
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
  <div><div class="kicker">The Frontier Desk · Offline Sandbox Broadsheet</div><h1>Editorial Beast</h1></div>
  <div><a href="../index.html">&larr; Frontier Desk Index</a></div>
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
  <div><div class="kicker">The Frontier Desk · Offline Sandbox Broadsheet</div><h1>Editorial Beast</h1></div>
  <div class="meta">Reader {esc(reader_id)}</div>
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
