"""Offline-first static broadsheet newspaper publisher (zero external JS, CDN, or tracking)."""

from __future__ import annotations

import html
import re
from pathlib import Path

from frontier._files import assert_path_within, atomic_write, read_file, resolve_trusted_root, safe_component, strict_json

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


def _parse_draft_markdown(markdown: str) -> tuple[str, str, list[str]]:
    lines = markdown.splitlines()
    title = "Untitled Editorial"
    deck = ""
    body_lines: list[str] = []
    idx = 0
    while idx < len(lines) and not lines[idx].strip():
        idx += 1
    if idx < len(lines) and lines[idx].startswith("# "):
        title = lines[idx][2:].strip()
        idx += 1
    while idx < len(lines) and not lines[idx].strip():
        idx += 1
    if idx < len(lines) and lines[idx].startswith("*") and lines[idx].endswith("*") and len(lines[idx]) > 2:
        deck = lines[idx].strip("*").strip()
        idx += 1
    body_text = "\n".join(lines[idx:])
    body_text = re.split(r"(?im)^\s*#{1,6}\s+Sources\s*(?:&|and)\s*Provenance\s*$", body_text, maxsplit=1)[0]
    paragraphs = [p.strip() for p in re.split(r"\n\s*\n", body_text.strip()) if p.strip()]
    return title, deck, paragraphs


def _render_packet_article_html(packet: dict) -> str:
    esc = html.escape
    paragraphs_html = "\n".join(f"<p>{esc(p)}</p>" for p in packet["paragraphs"])
    quote_items = []
    for q in packet["quotes"]:
        src_id = esc(str(q.get("source_id", "")))
        qid = esc(str(q.get("quote_id", "")))
        line_no = esc(str(q.get("line_start", q.get("line_no", ""))))
        sha = esc(str(q.get("source_sha256", ""))[:16])
        qtext = esc(str(q.get("text", "")))
        quote_items.append(
            f'<li><span class="pill">{src_id}</span> <code>{qid}</code> · line {line_no} · '
            f'<code>sha256:{sha}…</code><blockquote>“{qtext}”</blockquote></li>'
        )
    quotes_html = "\n".join(quote_items) or "<li>No verified quotes recorded.</li>"
    hashes_html = "".join(
        f"<li><code>{esc(name)}</code>: <code>{esc(digest[:16])}…</code></li>"
        for name, digest in sorted(packet["artifact_hashes"].items())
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
<div class="banner">OFFLINE STATIC EDITION · ZERO CDN / ZERO TRACKING · Run <code>{esc(packet['run_id'])}</code> · Cost ${packet['cost_usd']:.4f} · Voice {packet['voice_score']}/50</div>
<article class="prose">
  <h1>{esc(packet['title'])}</h1>
  <p class="deck">{esc(packet['deck'])}</p>
  <p class="meta">Backend: {esc(packet['backend'])} · Model: {esc(packet['model'])} · Clean sources: {packet['clean_sources']} · Quarantined: {packet['quarantined_sources']}</p>
  {paragraphs_html}
</article>
<details class="provenance" open>
  <summary>Verified Quote Provenance Drawer ({len(packet['quotes'])} locked verbatim quotes)</summary>
  <ul class="quote-list">{quotes_html}</ul>
</details>
<details class="provenance">
  <summary>Cryptographic Audit Chain &amp; Artifact Hashes</summary>
  <p class="meta">Audit Head SHA-256: <code>{esc(packet['audit_head_hash'])}</code></p>
  <ul>{hashes_html}</ul>
</details>
</div>
</body>
</html>
"""


def _render_edition_index_html(packets: list[dict]) -> str:
    esc = html.escape
    cards = []
    for pkt in packets:
        cards.append(
            f'<article class="card">'
            f'<div class="kicker">Run {esc(pkt["run_id"])} · {esc(pkt["backend"])}</div>'
            f'<h2><a href="articles/{esc(pkt["slug"])}.html">{esc(pkt["title"])}</a></h2>'
            f'<p class="deck">{esc(pkt["deck"])}</p>'
            f'<p class="meta"><span class="pill">VERIFIED</span> Voice {pkt["voice_score"]}/50 · '
            f'Quotes: {len(pkt["quotes"])} · Cost: ${pkt["cost_usd"]:.4f} · '
            f'Audit: <code>{esc(pkt["audit_head_hash"][:16])}…</code></p>'
            f'</article>'
        )
    cards_html = "\n".join(cards) or '<p class="card">No completed editorial packets found.</p>'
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
    for index, run_dir in enumerate(run_dirs, 1):
        with read_file(run_dir / "receipt.json") as fh:
            receipt = strict_json(fh.read())
        if not isinstance(receipt, dict) or receipt.get("status") != "COMPLETED":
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
        slug = slugify_topic(receipt.get("run_id") or title, index=index)
        counts = evidence_data.get("counts", {}) if isinstance(evidence_data.get("counts"), dict) else {}
        packet = {
            "slug": slug,
            "run_id": str(receipt.get("run_id") or run_dir.name),
            "title": title,
            "deck": deck,
            "paragraphs": paragraphs,
            "quotes": quotes_list,
            "backend": str(evidence_data.get("backend") or receipt.get("backend") or "local"),
            "model": str(evidence_data.get("model") or receipt.get("model") or ""),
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
        "articles": [
            {"run_id": p["run_id"], "slug": p["slug"], "title": p["title"], "html_path": p["html_path"]}
            for p in published
        ],
    }
