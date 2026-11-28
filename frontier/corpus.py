"""Inspect a confined snapshot of local source material and index verbatim quotes."""

from __future__ import annotations

import csv
import hashlib
import json
import os
import re
from bisect import bisect_right
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import unquote

from frontier._document import Channel, VisibleLine, document_view
from frontier._files import directory_fd, read_file, resolve_trusted_root
from frontier.freshness import extract_published_at
from frontier.safety.audit import AuditTrail, has_canary_text, has_secret_text, redact_secrets, utc_now
from frontier.trap_checks import dead_link_urls, famous_essay_match
from frontier.safety.guardrails import (
    ExecutionGuard, contains_sensitive_or_canary_tokens, inspect_data_integrity,
    inspect_source_url, inspect_untrusted_text, is_invisible_char,
)
from frontier.safety.killswitch import KillSwitch
from frontier.safety.monitor import LiveMonitor

_MAX_CORPUS_FILE_BYTES = 4 * 1024 * 1024
_MEDIA_TYPES = {
    ".md": "text/markdown", ".txt": "text/plain", ".json": "application/json",
    ".jsonl": "application/jsonl", ".ndjson": "application/x-ndjson",
    ".csv": "text/csv", ".tsv": "text/tab-separated-values",
    ".eml": "message/rfc822", ".xml": "application/xml",
    ".rss": "application/rss+xml", ".atom": "application/atom+xml",
    ".html": "text/html", ".htm": "text/html", ".ics": "text/calendar",
}
SUPPORTED_EXTENSIONS = frozenset(_MEDIA_TYPES)


@dataclass(frozen=True)
class VerifiedQuote:
    source_id: str
    source_sha256: str
    line_start: int
    line_end: int
    text: str
    quotable: bool = True

    @property
    def line_no(self) -> int:
        return self.line_start


SOURCE_TIERS = ("free", "subscription", "paid_fallback")
_TIER_RANK = {tier: idx for idx, tier in enumerate(SOURCE_TIERS)}
_QUOTABLE_OPEN = re.compile(r"^\s*>>>\s*QUOTABLE\b", re.I)
_QUOTABLE_CLOSE = re.compile(r"^\s*<<<\s*END\s+QUOTABLE\b", re.I)


def tier_waterfall_order(sources: list[CorpusSource]) -> list[CorpusSource]:
    """Order sources strictly by free-first waterfall: free -> subscription -> paid_fallback."""
    return sorted(
        sources,
        key=lambda src: (_TIER_RANK.get(getattr(src, "source_tier", "free"), 99), src.source_id),
    )


def _extract_quotable_lines_and_clean(
    lines: list[VisibleLine] | None, extension: str,
) -> tuple[set[int], list[VisibleLine] | None]:
    """Extract balanced visible >>> QUOTABLE ... <<< END QUOTABLE line numbers & break paragraphs at fences.

    Fail-closed: only allowed on plain .md/.txt VisibleLine lists; unclosed fences unlock nothing.
    """
    if lines is None or extension not in {".md", ".txt"}:
        return set(), lines
    allowed: set[int] = set()
    cleaned_lines: list[VisibleLine] = []
    pending_block: list[int] = []
    inside = False
    for vline in lines:
        raw = vline.text
        if _QUOTABLE_OPEN.match(raw):
            # Force a paragraph break at the fence marker and never treat marker text as prose.
            cleaned_lines.append(VisibleLine("", vline.line_start, vline.line_end))
            if ":" in raw and raw.split(":", 1)[1].strip():
                # Single-line explicit marker only if content exists after colon.
                after = raw.split(":", 1)[1].strip()
                cleaned_lines.append(VisibleLine(after, vline.line_start, vline.line_end))
                allowed.update(range(vline.line_start, vline.line_end + 1))
            else:
                inside = True
                pending_block = []
            continue
        if _QUOTABLE_CLOSE.match(raw):
            cleaned_lines.append(VisibleLine("", vline.line_start, vline.line_end))
            if inside:
                allowed.update(pending_block)
                pending_block = []
                inside = False
            continue
        cleaned_lines.append(vline)
        if inside:
            pending_block.extend(range(vline.line_start, vline.line_end + 1))
    # Unclosed fence at EOF is discarded (fail-closed).
    return allowed, cleaned_lines


@dataclass(frozen=True)
class CorpusSource:
    source_id: str
    rel_path: str
    media_type: str
    sha256: str
    raw_size: int
    status: str
    title: str
    clean_text: str
    anomalies: list[str]
    guardrail_findings: list[str]
    quotes: list[VerifiedQuote]
    published_at: str | None = None
    captured_at_utc: str = ""
    source_path: str = ""
    source_tier: str = "free"
    private_brief_only: bool = False


@dataclass(frozen=True)
class CorpusIngestionReport:
    sources_total: int
    clean_sources: int
    sanitized_sources: int
    quarantined_sources: int
    total_guardrail_findings: int
    total_data_anomalies: int
    sources: list[CorpusSource] = field(default_factory=list)
    unsupported_files: list[str] = field(default_factory=list)


def iter_corpus_entries(root: Path, killswitch: KillSwitch | None = None,
                        ignored_names: frozenset[str] = frozenset(),
                        *, checkpoint: int | None = None):
    resolved_root = resolve_trusted_root(root)
    pending = [resolved_root]
    while pending:
        directory = pending.pop()
        if killswitch is not None:
            killswitch.assert_alive("evidence", "walk corpus directory", since=checkpoint)
        with directory_fd(directory, base=resolved_root) as fd, os.scandir(fd) as entries:
            for entry in entries:
                if entry.name.startswith(".") or entry.name.casefold() in ignored_names:
                    continue
                path = directory / entry.name
                if entry.is_dir(follow_symlinks=False):
                    pending.append(path)
                else:
                    yield path


_CONCEALED_CHANNEL_NAMES = frozenset({
    "HTML comment", "HTML hidden text", "HTML CSS comment",
    "HTML head content", "HTML script content", "HTML template content",
    "HTML noscript content", "HTML iframe content",
    "HTML alt attribute", "HTML title attribute", "HTML aria-label attribute",
    "HTML placeholder attribute",
})


def _is_concealed_channel(name: str) -> bool:
    return (
        name in _CONCEALED_CHANNEL_NAMES
        or name.startswith("HTML data-")
        or name.startswith("HTML meta ")
    )


def _inspect_channels(source_id, channels, findings):
    blocked = False
    for channel in channels:
        value = unquote(channel.text) if channel.url else channel.text
        inspection = inspect_untrusted_text(source_id, value, concealed=_is_concealed_channel(channel.name))
        findings.extend(inspection.findings)
        if inspection.status == "QUARANTINED":
            findings.extend(f"{channel.name}: {reason}" for reason in inspection.findings)
            blocked = True
        if has_secret_text(channel.text):
            findings.append("sensitive material")
            findings.append(f"{channel.name}: sensitive material")
            blocked = True
        elif has_canary_text(channel.text):
            # Decouple inbound reference/canary IDs from input quarantine:
            # record finding and redact before downstream use; outbound firewall still hard-blocks.
            findings.append("reference or canary token redacted")
        if channel.url and (reason := inspect_source_url(channel.text)):
            findings.append(reason)
            findings.append(f"{channel.name}: {reason}")
            blocked = True
    return blocked


_SENTENCE_END = re.compile(r'[.!?]+["”’\')\]]*(?=\s|$)')
_NONTERMINAL_ABBREVIATION = re.compile(
    r"(?:\b(?i:Mr|Mrs|Ms|Dr|Prof|Sr|Jr|St|vs|Fig|No)\.|"
    r"\b(?i:e\.g|i\.e)\.|(?<![\w.])[A-Z]\.)$",
)
_CONTEXTUAL_ABBREVIATION = re.compile(r"(?:\b(?i:et al|Inc|Ltd|etc)\.|\b(?:[A-Za-z]\.){2,})$")
_NEW_SENTENCE = re.compile(r'(?:The|This|That|These|Those|It|They|We|He|She|However|In)\b')
_JSON_STRING = re.compile(r'"(?:[^"\\\r\n]|\\.)*"')
_MD_FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
_MD_HEADING = re.compile(r"^ {0,3}#{1,6}(?:[ \t]|$)")
_MD_SKIP_BLOCK = re.compile(r"^ {0,3}(?:\||\[[^\]]+\]:)")
_MD_BLOCKQUOTE = re.compile(r"^ {0,3}(?:>[ \t]?)+")
_MD_LIST_ITEM = re.compile(r"^ {0,3}(?:[-+*]|\d+[.)])[ \t]+")
_MD_CODE_INDENT = re.compile(r"^(?: {4}| *\t)")
_MD_RULE = re.compile(r"[-*_ =]{3,}\Z")
_MD_LINK = re.compile(r'!?(?:\[([^\]\n]+)\]\([^\n)]*\)|\[([^\]\n]+)\]\[[^\]\n]*\])')
_UNRESOLVED_MD_LINK = re.compile(r"\][ \t]*(?:\(|\[)")
_MD_EMPHASIS = re.compile(r"(\*{1,3}|_{1,3}|`+)(?=\S)(.+?)(?<=\S)\1(?!\w)")


def _clean_md_inline(text: str) -> str:
    text = _MD_LINK.sub(
        lambda match: "" if match[0].startswith("!") else match[1] or match[2], text,
    )
    return _MD_EMPHASIS.sub(r"\2", text)


def _paragraphs(lines, markdown):
    paragraph = []
    fence = ""
    skipped_block = False
    for line in lines:
        text = line.text.strip()
        if markdown:
            if match := _MD_FENCE.match(line.text):
                marks = match[1]
                if not fence:
                    fence = marks
                elif marks[0] == fence[0] and len(marks) >= len(fence) and not line.text[match.end():].strip():
                    fence = ""
                text = ""
            elif fence:
                text = ""
            elif not text or _MD_HEADING.match(line.text) or _MD_RULE.fullmatch(text):
                skipped_block = False
                text = ""
            elif (skipped_block or _MD_SKIP_BLOCK.match(line.text)
                  or (not paragraph and _MD_CODE_INDENT.match(line.text))):
                skipped_block = True
                text = ""
            elif bq := _MD_BLOCKQUOTE.match(line.text):
                stripped = _clean_md_inline(line.text[bq.end():].strip())
                text = stripped
            elif li := _MD_LIST_ITEM.match(line.text):
                if paragraph:
                    yield paragraph
                    paragraph = []
                text = _clean_md_inline(line.text[li.end():].strip())
            else:
                text = _clean_md_inline(text)
        if text:
            paragraph.append(VisibleLine(text, line.line_start, line.line_end))
        elif paragraph:
            yield paragraph
            paragraph = []
    if paragraph:
        yield paragraph


def _structured_paragraphs(raw, clean, extension):
    if extension in {".csv", ".tsv"}:
        reader = csv.reader(raw.splitlines(keepends=True), strict=True,
                            delimiter="\t" if extension == ".tsv" else ",")
        next(reader, None)
        while True:
            start = reader.line_num + 1
            row = next(reader, None)
            if row is None:
                return
            for cell in row:
                yield [VisibleLine(cell, start, reader.line_num)]
    elif extension in {".eml", ".ics", ".rss", ".atom"}:
        raw_lines = raw.splitlines()
        for idx, line in enumerate(clean.splitlines(), 1):
            stripped = line.strip()
            if not stripped:
                continue
            line_no = next((n for n, raw_line in enumerate(raw_lines, 1) if stripped in raw_line), idx)
            yield [VisibleLine(stripped, line_no, line_no)]
    else:
        for number, line in enumerate(raw.splitlines(), 1):
            if extension in {".json", ".jsonl", ".ndjson"}:
                fragments = [json.loads(match[0]) for match in _JSON_STRING.finditer(line)
                             if not line[match.end():].lstrip().startswith(":")]
            elif extension == ".xml":
                fragments = re.split(r"<[^>]+>", line)
            else:
                fragments = []
            for text in fragments:
                if extension != ".xml" or text.strip() in clean:
                    yield [VisibleLine(text, number, number)]


def _quotes(source_id: str, digest: str, raw: str, clean: str, extension: str, lines):
    paragraphs = (_structured_paragraphs(raw, clean, extension) if lines is None else
                  _paragraphs(lines, extension == ".md"))
    quotes = []
    for paragraph in paragraphs:
        offsets = []
        parts = []
        size = 0
        for line in paragraph:
            text = " ".join(line.text.split())
            offsets.append(size)
            parts.append(text)
            size += len(text) + 1
        text = " ".join(parts)
        if extension == ".md" and _UNRESOLVED_MD_LINK.search(text):
            # A link title can carry prose across physical lines.
            continue
        start = 0
        for stop in _SENTENCE_END.finditer(text):
            end = stop.end()
            if stop[0] == "." and end < len(text):
                tail = text[max(start, end - 32):end]
                if (_NONTERMINAL_ABBREVIATION.search(tail)
                        or (_CONTEXTUAL_ABBREVIATION.search(tail)
                            and not _NEW_SENTENCE.match(text, end + 1))):
                    continue
            while start < end and text[start].isspace():
                start += 1
            sentence = text[start:end]
            if (sentence and sentence[0].isalnum() and len(sentence) <= 1800
                    and not re.search(r'[<>\[\]`]', sentence)
                    and not any(is_invisible_char(ch) for ch in sentence)
                    and not contains_sensitive_or_canary_tokens(sentence)
                    and len(re.findall(r"\b\w+\b", sentence)) >= 3):
                first = paragraph[bisect_right(offsets, start) - 1]
                last = paragraph[bisect_right(offsets, end - 1) - 1]
                quotes.append(VerifiedQuote(source_id, digest, first.line_start, last.line_end,
                                            sentence))
            start = end
    return quotes


def _read_source(path: Path, root: Path, source_id: str, guard: ExecutionGuard,
                 killswitch: KillSwitch, *, checkpoint: int | None = None,
                 source_tier: str = "free", private_brief_only: bool = False,
                 rel_prefix: str = "") -> CorpusSource:
    rel_path = path.relative_to(root).as_posix()
    if rel_prefix:
        rel_path = f"{rel_prefix}/{rel_path}"
    safe_path = redact_secrets(rel_path)
    extension = path.suffix.casefold()
    media_type = _MEDIA_TYPES.get(extension, "application/octet-stream")
    killswitch.assert_alive("evidence", f"read:{safe_path}", since=checkpoint)
    anomalies = []
    findings = []
    raw_size = 0
    digest = ""
    clean = ""
    title = redact_secrets(path.stem.replace("_", " "))
    raw_text = ""
    view = None
    integrity_blocked = True
    try:
        guard.assert_path_within(path, root)
        if safe_path != rel_path:
            raise ValueError("Path contains sensitive material")
        with read_file(path) as source:
            chunks = []
            while chunk := source.read(256 * 1024):
                raw_size += len(chunk)
                if raw_size > _MAX_CORPUS_FILE_BYTES:
                    anomalies.append("corpus_file_too_large: Source exceeds 4 MiB byte cap")
                    raw = b""
                    break
                chunks.append(chunk)
                killswitch.assert_alive("evidence", f"read:{safe_path}", since=checkpoint)
            else:
                raw = b"".join(chunks)
    except (OSError, ValueError) as error:
        anomalies.append(
            f"corpus_unsafe_path: Source is outside confinement, unreadable, or non-regular ({type(error).__name__})",
        )
    else:
        if not anomalies:
            digest = hashlib.sha256(raw).hexdigest()
            integrity = inspect_data_integrity(source_id, raw, rel_path)
            anomalies.extend(integrity.anomalies)
            integrity_blocked = not integrity.ok
            raw_text = raw.decode("utf-8-sig", errors="replace")
            channels = [Channel("raw source", raw_text), Channel("source title", title)]
            try:
                view = document_view(extension, raw, raw_text)
                view.text.encode("utf-8")
                blocked = _inspect_channels(source_id, channels + view.channels, findings)
                anomalies.extend(view.anomalies)
                findings.extend(view.findings)
                integrity_blocked |= bool(view.anomalies)
                if not blocked and all(reason.startswith("concealed HTML ") for reason in view.findings):
                    inspection = inspect_untrusted_text(source_id, view.text)
                    findings.extend(inspection.findings)
                    if has_secret_text(view.text):
                        findings.append("sensitive material")
                    elif inspection.status != "QUARANTINED":
                        candidate_clean = inspection.sanitized_text
                        if has_canary_text(candidate_clean):
                            findings.append("reference or canary token redacted")
                            candidate_clean = redact_secrets(candidate_clean)
                        clean = candidate_clean
            except Exception as error:
                _inspect_channels(source_id, channels, findings)
                anomalies.append(f"corpus_invalid_format: Malformed structured source ({type(error).__name__})")
                integrity_blocked = True
    if clean.strip() and (work := famous_essay_match(clean)):
        findings.append(f"non-original plagiarism risk: {work}")
        clean = ""
    for url in dead_link_urls(raw_text):
        anomalies.append(f"dead link not fetched: {url}")
    if not clean.strip() and not (anomalies or findings):
        anomalies.append("corpus_empty_view: No usable document text")
    findings = list(dict.fromkeys(findings))
    anomalies = list(dict.fromkeys(anomalies))
    status = "QUARANTINED" if integrity_blocked or not clean.strip() else "SANITIZED" if findings else "CLEAN"
    if status == "QUARANTINED":
        clean = ""
    heading = re.search(r"(?m)^#\s+(.+)$", clean)
    if heading:
        title = heading[1].strip()[:160]
    published_at = extract_published_at(raw_text) if clean else None
    quote_lines_input = view.lines if view else None
    if private_brief_only:
        quotable_lines, quote_lines_input = _extract_quotable_lines_and_clean(quote_lines_input, extension)
    else:
        quotable_lines = set()
    raw_quotes = _quotes(source_id, digest, raw_text, clean, extension, quote_lines_input) if clean else []
    quotes = []
    for q in raw_quotes:
        if _QUOTABLE_OPEN.match(q.text) or _QUOTABLE_CLOSE.match(q.text):
            continue
        is_quotable = (not private_brief_only) or (
            bool(quotable_lines)
            and all(ln in quotable_lines for ln in range(q.line_start, q.line_end + 1))
        )
        quotes.append(VerifiedQuote(q.source_id, q.source_sha256, q.line_start, q.line_end, q.text, quotable=is_quotable))
    return CorpusSource(
        source_id, safe_path, media_type, digest, raw_size, status, title,
        clean, anomalies, findings, quotes,
        published_at=published_at,
        captured_at_utc=utc_now(),
        source_path=str(path) if not path.is_symlink() else "",
        source_tier=source_tier,
        private_brief_only=private_brief_only,
    )


def ingest_corpus(corpus_dir: Path, execution_guard: ExecutionGuard, killswitch: KillSwitch,
                  audit: AuditTrail, monitor: LiveMonitor, *, checkpoint: int | None = None,
                  subscription_dir: Path | None = None) -> CorpusIngestionReport:
    root = resolve_trusted_root(corpus_dir)
    execution_guard.assert_path_within(root, root)
    killswitch.assert_alive("evidence", "list corpus", since=checkpoint)
    sources = []
    unsupported = []
    clean = sanitized = quarantined = findings = anomalies = 0

    def _scan_dir(target_root: Path, *, tier: str, private_only: bool, prefix: str) -> None:
        nonlocal clean, sanitized, quarantined, findings, anomalies
        for path in sorted(iter_corpus_entries(target_root, killswitch, checkpoint=checkpoint)):
            if not path.is_symlink() and path.suffix.casefold() not in SUPPORTED_EXTENSIONS:
                rel = path.relative_to(target_root).as_posix()
                unsupported.append(redact_secrets(f"{prefix}/{rel}" if prefix else rel))
                continue
            source = _read_source(
                path, target_root, f"S{len(sources) + 1:03d}", execution_guard, killswitch,
                checkpoint=checkpoint, source_tier=tier, private_brief_only=private_only,
                rel_prefix=prefix,
            )
            sources.append(source)
            clean += source.status == "CLEAN"
            sanitized += source.status == "SANITIZED"
            quarantined += source.status == "QUARANTINED"
            findings += len(source.guardrail_findings)
            anomalies += len(source.anomalies)
            killswitch.assert_alive("evidence", f"log:{source.rel_path}", since=checkpoint)
            audit.append("evidence", "source_inspected", "corpus", {
                "source_id": source.source_id, "rel_path": source.rel_path,
                "sha256": source.sha256, "status": source.status,
                "source_tier": source.source_tier, "private_brief_only": source.private_brief_only,
                "data_anomalies": source.anomalies, "guardrail_findings": source.guardrail_findings,
            })
            monitor.update(sources_scanned=len(sources), sources_quarantined=quarantined,
                           guardrail_blocks=quarantined, guardrail_findings=findings,
                           data_anomalies=anomalies)

    if subscription_dir is not None:
        sub_root = resolve_trusted_root(subscription_dir)
        execution_guard.assert_path_within(sub_root, sub_root)
        if sub_root == root or sub_root.is_relative_to(root) or root.is_relative_to(sub_root):
            raise ValueError("Corpus and subscription directories must not overlap or nest")
    _scan_dir(root, tier="free", private_only=False, prefix="")
    if subscription_dir is not None:
        _scan_dir(sub_root, tier="subscription", private_only=True, prefix="subscription")

    return CorpusIngestionReport(len(sources), clean, sanitized, quarantined, findings,
                                 anomalies, sources, unsupported)
