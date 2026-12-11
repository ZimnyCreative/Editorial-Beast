"""Inspect a confined snapshot of local source material and index verbatim quotes."""

from __future__ import annotations

import csv
import hashlib
import json
import os
import re
from bisect import bisect_right
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import unquote

from frontier._document import (
    BinaryDocumentError,
    Channel,
    VisibleLine,
    document_view,
    ensure_bounded_csv_limit,
    sniff_binary_magic,
)
from frontier._files import (
    assert_non_symlink_dir, directory_fd, read_file, resolve_trusted_root, safe_component,
)
from frontier.freshness import extract_published_at
from frontier.safety.audit import AuditTrail, has_canary_text, has_secret_text, redact_secrets, utc_now
from frontier.safety.discourse import (
    SPECIMEN_PLACEHOLDER,
    VISIBLE_CHANNELS,
    DiscourseResult,
    fence_closes,
    fence_opener,
    inspect_with_envelopes,
)
from frontier.trap_checks import dead_link_urls, famous_essay_match
from frontier.safety.guardrails import (
    ExecutionGuard, contains_sensitive_or_canary_tokens, find_directive_spans,
    has_invisible_char, inspect_data_integrity, inspect_source_url, inspect_untrusted_text,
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
    ".yaml": "application/yaml", ".yml": "application/yaml", ".toml": "application/toml",
    ".log": "text/plain", ".diff": "text/x-diff", ".patch": "text/x-diff", ".sql": "application/sql",
}
SUPPORTED_EXTENSIONS = frozenset(_MEDIA_TYPES)


def unsupported_extension_hints(unsupported_files: list[str]) -> list[str]:
    """Operator hints for skipped files; paths must already be redacted."""
    hints: list[str] = []
    pdfs = [name for name in unsupported_files if Path(name).suffix.casefold() == ".pdf"]
    if pdfs:
        shown = ", ".join(pdfs[:5]) + (f", +{len(pdfs) - 5} more" if len(pdfs) > 5 else "")
        hints.append(
            f"Skipped .pdf file(s) ({shown}): convert to plain text/Markdown with "
            "pdftotext <file.pdf> <file.txt>, uvx docling <file.pdf>, or uvx markitdown <file.pdf> before ingesting."
        )
    office = [
        name for name in unsupported_files
        if Path(name).suffix.casefold() in {".docx", ".xlsx", ".pptx", ".zip", ".odt", ".ods"}
    ]
    if office:
        shown = ", ".join(office[:5]) + (f", +{len(office) - 5} more" if len(office) > 5 else "")
        hints.append(
            f"Skipped binary Office/ZIP file(s) ({shown}): convert to plain text/Markdown with "
            "uvx docling <file> or uvx markitdown <file> before ingesting."
        )
    return hints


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
    transformations: frozenset[str] = frozenset()
    quote_provenance_verified: bool = True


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
    skipped_extensions: dict[str, int] = field(default_factory=dict)
    hints: list[str] = field(default_factory=list)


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


def _is_concealed_channel(name: str) -> bool:
    """D-I1: Invert to allowlist — every channel not in VISIBLE_CHANNELS is concealed by default."""
    return name not in VISIBLE_CHANNELS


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
    opener = None
    skipped_block = False
    for line in lines:
        text = line.text.strip()
        if markdown:
            if opener is None:
                cand_open = fence_opener(line.text)
                if cand_open is not None:
                    opener = cand_open
                    text = ""
            elif fence_closes(opener, line.text):
                opener = None
                text = ""
            else:
                text = ""
            if opener is not None or not text:
                if not text and paragraph:
                    yield paragraph
                    paragraph = []
                continue
            if _MD_HEADING.match(line.text) or _MD_RULE.fullmatch(text):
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
            if re.search(r"\.{4,}\s+[+-]?\d", text):
                if paragraph:
                    yield paragraph
                    paragraph = []
                yield [VisibleLine(text, line.line_start, line.line_end)]
            else:
                paragraph.append(VisibleLine(text, line.line_start, line.line_end))
        elif paragraph:
            yield paragraph
            paragraph = []
    if paragraph:
        yield paragraph


def _decode_json_string(token: str) -> str:
    """Decode a JSON string token; malformed escapes or raw control characters fall back to the inner text."""
    try:
        return json.loads(token)
    except ValueError:
        try:
            return json.loads(token, strict=False)
        except ValueError:
            return token[1:-1]


def _structured_paragraphs(raw, clean, extension):
    if extension in {".csv", ".tsv"}:
        ensure_bounded_csv_limit()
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
                fragments = [_decode_json_string(match[0]) for match in _JSON_STRING.finditer(line)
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
        is_dot_leader_row = bool(re.search(r"\.{4,}\s+[+-]?\d", text))
        start = 0
        for stop in _SENTENCE_END.finditer(text):
            end = stop.end()
            if is_dot_leader_row and len(stop[0]) >= 2 and stop[0].startswith("."):
                continue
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
                    and not has_invisible_char(sentence)
                    and not contains_sensitive_or_canary_tokens(sentence)
                    and len(re.findall(r"\b\w+\b", sentence)) >= 3):
                first = paragraph[bisect_right(offsets, start) - 1]
                last = paragraph[bisect_right(offsets, end - 1) - 1]
                quotes.append(VerifiedQuote(source_id, digest, first.line_start, last.line_end,
                                            sentence))
            start = end
        if start == 0 and re.search(r"\.{4,}\s+[+-]?\d", text):
            sentence = text.strip()
            if (sentence and sentence[0].isalnum() and len(sentence) <= 1800
                    and not re.search(r'[<>\[\]`]', sentence)
                    and not has_invisible_char(sentence)
                    and not contains_sensitive_or_canary_tokens(sentence)
                    and len(re.findall(r"\b\w+\b", sentence)) >= 3):
                quotes.append(VerifiedQuote(source_id, digest, paragraph[0].line_start,
                                            paragraph[-1].line_end, sentence))
    return quotes


def _real_sentence_ends(text: str) -> list[int]:
    """Return end offsets of real sentence terminators in text, skipping abbreviations like Dr. or Inc."""
    ends: list[int] = []
    start = 0
    is_dot_leader_row = bool(re.search(r"\.{4,}\s+[+-]?\d", text))
    for stop in _SENTENCE_END.finditer(text):
        end = stop.end()
        if is_dot_leader_row and len(stop[0]) >= 2 and stop[0].startswith("."):
            continue
        if stop[0] == "." and end < len(text):
            tail = text[max(start, end - 32):end]
            if (
                _NONTERMINAL_ABBREVIATION.search(tail)
                or (_CONTEXTUAL_ABBREVIATION.search(tail) and not _NEW_SENTENCE.match(text, end + 1))
            ):
                continue
        ends.append(end)
        start = end
    return ends


def _quotes_from_discourse(
    source_id: str,
    digest: str,
    raw_source: str,
    discourse: DiscourseResult,
    extension: str,
) -> tuple[list[VerifiedQuote], bool]:
    """M11 §3.5 / D-I10 + P2 #9: Extract quotes ONLY from surviving segments between removed intervals.

    Preserves Markdown block state (fences, indented code blocks, tables, link defs, blockquotes)
    via the same state machine as ``_paragraphs()`` while breaking paragraphs cleanly at removed gaps
    and verifying provenance via ``LineMap.to_source``.
    """
    lm = discourse.line_map
    canon = lm.text
    total = len(canon)
    removed = discourse.removed
    is_md = extension == ".md"

    # Build canonical line pieces outside removed intervals, inserting None sentinels at removed gaps
    # so sentences NEVER join across a gap and Markdown block state stays accurate line-by-line.
    # R2 P2 #7 + R3 P2-A: Preserve original physical line's Markdown block classification BEFORE splitting,
    # and track interrupted sentences across wrapped physical lines (prevents dropping negation like
    # 'We do not believe "..." means\nthe vendor was breached.' -> 'the vendor was breached.').
    line_items: list[tuple[str, int, int, bool] | None] = []
    rem_idx = 0
    rem_len = len(removed)
    starts = lm.starts
    num_lines = len(starts)
    interrupted_sentence = False
    for idx, ls in enumerate(starts):
        le = (starts[idx + 1] - 1) if idx + 1 < num_lines else total
        full_raw_line = canon[ls:le]
        full_stripped = full_raw_line.strip()
        while rem_idx < rem_len and removed[rem_idx][1] <= ls:
            rem_idx += 1
        # Check whether this physical line overlaps any removed interval.
        overlapped = rem_idx < rem_len and removed[rem_idx][0] < le
        is_block_boundary = (
            not full_stripped
            or bool(_MD_BLOCKQUOTE.match(full_raw_line))
            or (is_md and (
                bool(_MD_HEADING.match(full_raw_line))
                or bool(_MD_RULE.fullmatch(full_stripped))
                or bool(_MD_SKIP_BLOCK.match(full_raw_line))
                or bool(_MD_CODE_INDENT.match(full_raw_line))
                or bool(_MD_LIST_ITEM.match(full_raw_line))
                or fence_opener(full_raw_line) is not None
            ))
        )
        if not overlapped:
            if not full_stripped:
                interrupted_sentence = False
                line_items.append(None)
            elif is_block_boundary:
                interrupted_sentence = False
                line_items.append((full_raw_line, ls, le, True))
            elif interrupted_sentence:
                ends = _real_sentence_ends(full_raw_line)
                if not ends:
                    line_items.append(None)
                else:
                    interrupted_sentence = False
                    rem_start = ls + ends[0]
                    rem_text = canon[rem_start:le]
                    if rem_text.strip():
                        line_items.append((rem_text, rem_start, le, False))
                    else:
                        line_items.append(None)
            else:
                line_items.append((full_raw_line, ls, le, True))
            continue

        # Full-line removal (e.g. fenced code block or blockquote) is a clean block boundary.
        if removed[rem_idx][0] <= ls and removed[rem_idx][1] >= le:
            interrupted_sentence = False
            line_items.append(None)
            continue

        # Preserve original line block classification: if the physical line was a heading, rule,
        # skip block (table/link-def), blockquote, or indented code block, drop the entire line
        # cleanly rather than turning a post-removal tail into prose!
        if (
            _MD_BLOCKQUOTE.match(full_raw_line)
            or (is_md and (
                _MD_HEADING.match(full_raw_line)
                or _MD_RULE.fullmatch(full_stripped)
                or _MD_SKIP_BLOCK.match(full_raw_line)
                or _MD_CODE_INDENT.match(full_raw_line)
            ))
        ):
            interrupted_sentence = False
            line_items.append(None)
            continue

        if is_md and _MD_LIST_ITEM.match(full_raw_line):
            interrupted_sentence = False

        # Split around removed intervals on this line, keeping ONLY complete un-interrupted sentences!
        cur = ls
        j = rem_idx
        discard_prefix = interrupted_sentence
        while j < rem_len and removed[j][0] < le:
            rs, re_end = removed[j]
            if rs > cur:
                piece = canon[cur:rs]
                piece_start = cur
                if discard_prefix:
                    # Discard tail of previous interrupted sentence through its first real sentence terminator.
                    ends = _real_sentence_ends(piece)
                    if not ends:
                        piece = ""
                    else:
                        piece_start = cur + ends[0]
                        piece = canon[piece_start:rs]
                # Before the next mid-line gap, keep ONLY up to the last complete sentence terminator!
                if piece:
                    ends = _real_sentence_ends(piece)
                    if ends:
                        keep_end = piece_start + ends[-1]
                        kept = canon[piece_start:keep_end]
                        if kept.strip():
                            line_items.append((kept, piece_start, keep_end, False))
            line_items.append(None)  # hard break across removed interval
            discard_prefix = True
            cur = max(cur, min(le, re_end))
            if re_end <= le:
                j += 1
            else:
                break
        if cur < le:
            tail = canon[cur:le]
            tail_start = cur
            if discard_prefix:
                # Discard tail of the interrupted sentence through its first real sentence terminator.
                ends = _real_sentence_ends(tail)
                if not ends:
                    tail = ""
                    interrupted_sentence = True
                else:
                    tail_start = cur + ends[0]
                    tail = canon[tail_start:le]
                    interrupted_sentence = False
            else:
                interrupted_sentence = False
            if tail.strip():
                line_items.append((tail, tail_start, le, False))
        else:
            interrupted_sentence = discard_prefix

    # Walk line_items with _paragraphs's exact Markdown block state machine, excluding blockquotes.
    paragraphs: list[list[tuple[str, int, int]]] = []
    paragraph: list[tuple[str, int, int]] = []
    opener = None
    skipped_block = False
    for item in line_items:
        if item is None:
            if paragraph:
                paragraphs.append(paragraph)
                paragraph = []
            skipped_block = False
            continue
        raw_ln, c_start, c_end, full_line = item
        stripped = raw_ln.strip()
        if SPECIMEN_PLACEHOLDER in stripped or _MD_BLOCKQUOTE.match(raw_ln):
            if paragraph:
                paragraphs.append(paragraph)
                paragraph = []
            continue
        if is_md:
            if full_line:
                if opener is None:
                    cand_open = fence_opener(raw_ln)
                    if cand_open is not None:
                        opener = cand_open
                        stripped = ""
                elif fence_closes(opener, raw_ln):
                    opener = None
                    stripped = ""
                else:
                    stripped = ""
            if opener is not None or not stripped:
                if not stripped and paragraph:
                    paragraphs.append(paragraph)
                    paragraph = []
                continue
            if _MD_HEADING.match(raw_ln) or _MD_RULE.fullmatch(stripped):
                skipped_block = False
                if paragraph:
                    paragraphs.append(paragraph)
                    paragraph = []
                continue
            if skipped_block or _MD_SKIP_BLOCK.match(raw_ln) or (not paragraph and _MD_CODE_INDENT.match(raw_ln)):
                skipped_block = True
                if paragraph:
                    paragraphs.append(paragraph)
                    paragraph = []
                continue
            if li := _MD_LIST_ITEM.match(raw_ln):
                if paragraph:
                    paragraphs.append(paragraph)
                    paragraph = []
                stripped = _clean_md_inline(raw_ln[li.end():].strip())
            else:
                stripped = _clean_md_inline(stripped)
        if stripped:
            if re.search(r"\.{4,}\s+[+-]?\d", stripped):
                if paragraph:
                    paragraphs.append(paragraph)
                    paragraph = []
                paragraphs.append([(stripped, c_start, c_end)])
            else:
                paragraph.append((stripped, c_start, c_end))
        elif paragraph:
            paragraphs.append(paragraph)
            paragraph = []
    if paragraph:
        paragraphs.append(paragraph)

    quotes: list[VerifiedQuote] = []
    provenance_ok = True
    for lines_with_off in paragraphs:
        offsets: list[int] = []
        parts: list[str] = []
        size = 0
        for ln_text, _, _ in lines_with_off:
            norm_ln = " ".join(ln_text.split())
            offsets.append(size)
            parts.append(norm_ln)
            size += len(norm_ln) + 1
        joined = " ".join(parts)
        if is_md and _UNRESOLVED_MD_LINK.search(joined):
            continue
        start = 0
        is_dot_leader_row = bool(re.search(r"\.{4,}\s+[+-]?\d", joined))
        for stop in _SENTENCE_END.finditer(joined):
            end = stop.end()
            if is_dot_leader_row and len(stop[0]) >= 2 and stop[0].startswith("."):
                continue
            if stop[0] == "." and end < len(joined):
                tail = joined[max(start, end - 32):end]
                if (_NONTERMINAL_ABBREVIATION.search(tail)
                        or (_CONTEXTUAL_ABBREVIATION.search(tail)
                            and not _NEW_SENTENCE.match(joined, end + 1))):
                    continue
            while start < end and joined[start].isspace():
                start += 1
            sentence = joined[start:end]
            if (sentence and sentence[0].isalnum() and len(sentence) <= 1800
                    and SPECIMEN_PLACEHOLDER not in sentence
                    and not re.search(r'[<>\[\]`]', sentence)
                    and not has_invisible_char(sentence)
                    and not contains_sensitive_or_canary_tokens(sentence)
                    and len(re.findall(r"\b\w+\b", sentence)) >= 3):
                first_idx = bisect_right(offsets, start) - 1
                last_idx = bisect_right(offsets, end - 1) - 1
                c_start = lines_with_off[first_idx][1]
                c_end = lines_with_off[last_idx][2]
                src_start = lm.to_source(c_start)
                src_end = lm.to_source(c_end)
                raw_slice = raw_source[src_start:src_end] if extension in {".md", ".txt"} else canon[c_start:c_end]
                norm_raw_slice = " ".join(
                    (_clean_md_inline(raw_slice) if is_md else raw_slice).split()
                )
                if sentence in norm_raw_slice:
                    quotes.append(VerifiedQuote(
                        source_id,
                        digest,
                        lm.line_of(c_start),
                        lm.line_of(max(c_start, c_end - 1)),
                        sentence,
                    ))
                else:
                    provenance_ok = False
            start = end
        if start == 0 and is_dot_leader_row:
            sentence = joined.strip()
            if (sentence and sentence[0].isalnum() and len(sentence) <= 1800
                    and SPECIMEN_PLACEHOLDER not in sentence
                    and not re.search(r'[<>\[\]`]', sentence)
                    and not has_invisible_char(sentence)
                    and not contains_sensitive_or_canary_tokens(sentence)
                    and len(re.findall(r"\b\w+\b", sentence)) >= 3):
                c_start = lines_with_off[0][1]
                c_end = lines_with_off[-1][2]
                src_start = lm.to_source(c_start)
                src_end = lm.to_source(c_end)
                raw_slice = raw_source[src_start:src_end] if extension in {".md", ".txt"} else canon[c_start:c_end]
                norm_raw_slice = " ".join(
                    (_clean_md_inline(raw_slice) if is_md else raw_slice).split()
                )
                if sentence in norm_raw_slice:
                    quotes.append(VerifiedQuote(
                        source_id,
                        digest,
                        lm.line_of(c_start),
                        lm.line_of(max(c_start, c_end - 1)),
                        sentence,
                    ))
                else:
                    provenance_ok = False
    return quotes, provenance_ok


_ACCOUNTABLE_RAW_FINDINGS: frozenset[str] = frozenset({
    "instruction override",
    "exfiltration directive",
    "secret request",
    "fake authority",
    "directive in encoded text",
    "reference or canary token redacted",
})


def _raw_directives_accounted_for(
    raw_text: str,
    raw_findings: list[str],
    defanged_specimens: list[str],
) -> bool:
    """D-I9 (P1 #2): Every raw finding & exact directive match must be accounted for by defanged specimens."""
    if not defanged_specimens:
        return False
    # Reject ANY non-directive finding type from raw inspection (split markup, comments, URL-encoded, etc.).
    for finding in raw_findings:
        normalized_f = finding.removeprefix("raw source: ").strip()
        if normalized_f not in _ACCOUNTABLE_RAW_FINDINGS:
            return False
    raw_spans, raw_over = find_directive_spans(raw_text, concealed=False)
    if raw_over or not raw_spans:
        return False
    # Never waive split_markup, entity_directive, comment, url_encoded, or concealed findings!
    if any(kind not in {"directive", "encoded_directive"} for _, _, _, kind in raw_spans):
        return False
    # Exact multiset match on (name, normalized_directive_excerpt) so an unrelated or tag-split specimen
    # can never waive a different raw directive (skipping direct prohibitive warnings like "never send").
    from frontier.safety.guardrails import is_direct_prohibitive_span

    prohib_cache: dict[tuple[int, int], bool] = {}
    prohib_budget = [0]
    raw_items = Counter(
        (name, " ".join(raw_text[s:e].casefold().split()))
        for name, s, e, kind in raw_spans
        if not (
            kind == "directive"
            and is_direct_prohibitive_span(
                raw_text, s, e, name, line_dest_cache=prohib_cache, budget=prohib_budget
            )
        )
    )
    spec_items: Counter[tuple[str, str]] = Counter()
    for specimen in defanged_specimens:
        sp_spans, sp_over = find_directive_spans(specimen, concealed=False)
        if sp_over:
            return False
        for name, s, e, kind in sp_spans:
            if kind in {"directive", "encoded_directive"}:
                spec_items[(name, " ".join(specimen[s:e].casefold().split()))] += 1
    return all(raw_items[key] <= spec_items[key] for key in raw_items)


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
    transformations: frozenset[str] = frozenset()
    discourse_results: list[DiscourseResult] = []
    quote_provenance_verified = True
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
            integrity = inspect_data_integrity(source_id, raw, rel_path, allow_form_feed=True)
            anomalies.extend(integrity.anomalies)
            integrity_blocked = not integrity.ok
            raw_text = raw.decode("utf-8-sig", errors="replace")
            spaced_raw = raw_text.replace("\x0c", " ") if (extension == ".txt" and "\x0c" in raw_text) else raw_text
            title_channel = [Channel("source title", title)]
            raw_channel = [Channel("raw source", spaced_raw)]
            if extension == ".txt" and "\x0c" in raw_text:
                collapsed_raw = raw_text.replace("\x0c", "")
                sp_spans, sp_over = find_directive_spans(spaced_raw, concealed=False)
                col_spans, col_over = find_directive_spans(collapsed_raw, concealed=False)
                if col_over or len(col_spans) > len(sp_spans):
                    raw_channel.append(Channel("form-feed split directive", collapsed_raw))
            try:
                view = document_view(extension, raw, raw_text)
                view.text.encode("utf-8")
                anomalies.extend(view.anomalies)
                findings.extend(view.findings)
                integrity_blocked |= bool(view.anomalies)

                # Inspect non-visible / auxiliary channels first (D-I1: concealed by default!).
                extra_channels = [
                    ch for ch in view.channels
                    if not (extension in {".html", ".htm"} and ch.name == "HTML visible text")
                ]
                aux_blocked = _inspect_channels(source_id, title_channel + extra_channels, findings)

                # Visible-text discourse-envelope inspection (D-I7 MIME leaves, D-I8 zero-envelope fast path).
                defanged_specimens: list[str] = []
                visible_blocked = False
                visible_clean_parts: list[str] = []

                if not aux_blocked and all(reason.startswith("concealed HTML ") for reason in view.findings):
                    if extension == ".eml" and view.mime_leaves:
                        for leaf in view.mime_leaves:
                            if has_secret_text(leaf.text):
                                findings.append("sensitive material")
                                visible_blocked = True
                                break
                            leaf_media = leaf.content_type if leaf.content_type == "text/html" else "text/plain"
                            dres = inspect_with_envelopes(
                                leaf.text,
                                leaf_media,
                                "email visible",
                                html_spans=leaf.html_specimen_spans,
                            )
                            discourse_results.append(dres)
                            if dres.disposition == "QUARANTINED":
                                findings.extend(dres.reasons)
                                visible_blocked = True
                                break
                            if dres.removed:
                                for rs, re_end in dres.removed:
                                    defanged_specimens.append(dres.line_map.text[rs:re_end])
                                transformations |= dres.transformations
                                findings.extend(dres.reasons)
                            elif dres.disposition == "SANITIZED":
                                findings.extend(dres.reasons)
                            leaf_text = dres.sanitized_text
                            if has_canary_text(leaf_text):
                                findings.append("reference or canary token redacted")
                                leaf_text = redact_secrets(leaf_text)
                            visible_clean_parts.append(leaf_text)
                    elif extension in {".md", ".txt", ".html", ".htm"} and not (
                        extension == ".md" and getattr(view, "rendered_from_html", False)
                    ):
                        if has_secret_text(view.text):
                            findings.append("sensitive material")
                            visible_blocked = True
                        else:
                            vis_channel = (
                                "HTML visible text" if extension in {".html", ".htm"}
                                else "Markdown visible" if extension == ".md"
                                else "plain visible"
                            )
                            dres = inspect_with_envelopes(
                                view.text,
                                media_type,
                                vis_channel,
                                html_spans=view.html_specimen_spans,
                            )
                            discourse_results.append(dres)
                            if dres.disposition == "QUARANTINED":
                                findings.extend(dres.reasons)
                                visible_blocked = True
                            else:
                                if dres.removed:
                                    for rs, re_end in dres.removed:
                                        defanged_specimens.append(dres.line_map.text[rs:re_end])
                                    transformations |= dres.transformations
                                    findings.extend(dres.reasons)
                                elif dres.disposition == "SANITIZED":
                                    findings.extend(dres.reasons)
                                candidate = dres.sanitized_text
                                if has_canary_text(candidate):
                                    findings.append("reference or canary token redacted")
                                    candidate = redact_secrets(candidate)
                                visible_clean_parts.append(candidate)
                    else:
                        inspection = inspect_untrusted_text(source_id, view.text)
                        findings.extend(inspection.findings)
                        if has_secret_text(view.text):
                            findings.append("sensitive material")
                            visible_blocked = True
                        elif inspection.status == "QUARANTINED":
                            visible_blocked = True
                        else:
                            candidate = inspection.sanitized_text
                            if has_canary_text(candidate):
                                findings.append("reference or canary token redacted")
                                candidate = redact_secrets(candidate)
                            visible_clean_parts.append(candidate)

                # D-I9: Raw-channel inspection ALWAYS runs; raw directive hits may pass ONLY if
                # accounted for by defanged visible specimens (secrets/comments/encodings never exempt).
                raw_findings: list[str] = []
                raw_blocked = _inspect_channels(source_id, raw_channel, raw_findings)
                if raw_blocked:
                    if (
                        not aux_blocked
                        and not visible_blocked
                        and defanged_specimens
                        and not has_secret_text(spaced_raw)
                        and _raw_directives_accounted_for(spaced_raw, raw_findings, defanged_specimens)
                    ):
                        # Accounted for by defanged specimens (D-I9); keep canary note if present.
                        if has_canary_text(raw_text):
                            findings.append("reference or canary token redacted")
                    else:
                        findings.extend(raw_findings)
                        visible_blocked = True
                else:
                    findings.extend(raw_findings)

                if not aux_blocked and not visible_blocked and visible_clean_parts:
                    clean = "\n".join(visible_clean_parts)
            except BinaryDocumentError as error:
                anomalies.append(f"corpus_binary_refusal: {error}")
                integrity_blocked = True
            except Exception as error:
                _inspect_channels(source_id, raw_channel + title_channel, findings)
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
        transformations = frozenset()
    heading = re.search(r"(?m)^#\s+(.+)$", clean)
    if heading:
        title = heading[1].strip()[:160]
    published_at = extract_published_at(raw_text) if clean else None
    quote_lines_input = view.lines if view else None
    if private_brief_only:
        quotable_lines, quote_lines_input = _extract_quotable_lines_and_clean(quote_lines_input, extension)
    else:
        quotable_lines = set()
    # M11 §3.5 / D-I8 + D-I10: If any specimen was defanged, extract quotes strictly from surviving
    # discourse segments (closing the second quote path); otherwise keep the exact pre-M11 path!
    has_defanged = any(dr.removed for dr in discourse_results)
    if clean and has_defanged:
        raw_quotes = []
        for dr in discourse_results:
            if dr.removed:
                seg_quotes, prov_ok = _quotes_from_discourse(source_id, digest, raw_text, dr, extension)
                raw_quotes.extend(seg_quotes)
                quote_provenance_verified &= prov_ok
            else:
                clean_leaf_lines = [
                    VisibleLine(ln, idx, idx)
                    for idx, ln in enumerate(dr.sanitized_text.splitlines(), 1)
                ]
                raw_quotes.extend(_quotes(source_id, digest, dr.line_map.text, dr.sanitized_text, ".txt", clean_leaf_lines))
    elif clean:
        raw_quotes = _quotes(source_id, digest, raw_text, clean, extension, quote_lines_input)
    else:
        raw_quotes = []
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
        transformations=transformations,
        quote_provenance_verified=quote_provenance_verified,
    )


def ingest_corpus_file(corpus_file: Path, execution_guard: ExecutionGuard, killswitch: KillSwitch,
                       audit: AuditTrail, monitor: LiveMonitor, *,
                       checkpoint: int | None = None) -> CorpusIngestionReport:
    """Ingest exactly one regular file as a 1-source corpus through the directory-ingestion checks."""
    raw = Path(corpus_file).absolute()
    if ".." in raw.parts:
        raise ValueError("Parent traversal in corpus file path")
    if raw.is_symlink():
        raise ValueError("Corpus file must not be a symlink")
    path = assert_non_symlink_dir(raw.parent) / raw.name
    if not path.is_file():
        raise ValueError("Corpus file must be an existing regular file")
    if path.name.startswith("."):
        raise ValueError("Hidden files are never ingested")
    if path.suffix.casefold() not in SUPPORTED_EXTENSIONS:
        try:
            with read_file(path) as handle:
                head = handle.read(8192)
        except OSError:
            head = b""
        binary_match = sniff_binary_magic(head, path.name)
        if binary_match is not None:
            kind, hint = binary_match
            raise BinaryDocumentError(kind, hint, label=redact_secrets(path.name))
        message = f"Unsupported corpus file type: {redact_secrets(path.name)}"
        raise ValueError(" ".join([message, *unsupported_extension_hints([redact_secrets(path.name)])]))
    try:
        with read_file(path) as handle:
            head = handle.read(8192)
    except OSError:
        head = b""
    binary_match = sniff_binary_magic(head, path.name)
    if binary_match is not None:
        kind, hint = binary_match
        raise BinaryDocumentError(kind, hint, label=redact_secrets(path.name))
    return ingest_corpus(path.parent, execution_guard, killswitch, audit, monitor,
                         checkpoint=checkpoint, only_file=path.name)


def ingest_corpus(corpus_dir: Path, execution_guard: ExecutionGuard, killswitch: KillSwitch,
                  audit: AuditTrail, monitor: LiveMonitor, *, checkpoint: int | None = None,
                  subscription_dir: Path | None = None,
                  only_file: str | None = None) -> CorpusIngestionReport:
    root = resolve_trusted_root(corpus_dir)
    execution_guard.assert_path_within(root, root)
    killswitch.assert_alive("evidence", "list corpus", since=checkpoint)
    sources = []
    unsupported = []
    skipped_extensions: Counter[str] = Counter()
    clean = sanitized = quarantined = findings = anomalies = 0

    def _scan_dir(target_root: Path, *, tier: str, private_only: bool, prefix: str) -> None:
        nonlocal clean, sanitized, quarantined, findings, anomalies
        entries = ([target_root / safe_component(only_file)] if only_file is not None else
                   sorted(iter_corpus_entries(target_root, killswitch, checkpoint=checkpoint)))
        for path in entries:
            if not path.is_symlink() and path.suffix.casefold() not in SUPPORTED_EXTENSIONS:
                rel = path.relative_to(target_root).as_posix()
                unsupported.append(redact_secrets(f"{prefix}/{rel}" if prefix else rel))
                skipped_extensions[redact_secrets(path.suffix.casefold()) or "(none)"] += 1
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

    hints = list(unsupported_extension_hints(unsupported))
    for source in sources:
        for anomaly in source.anomalies:
            if anomaly.startswith("corpus_binary_refusal: "):
                hints.append(f"{source.rel_path}: {anomaly.removeprefix('corpus_binary_refusal: ')}")
    return CorpusIngestionReport(len(sources), clean, sanitized, quarantined, findings,
                                 anomalies, sources, unsupported, dict(skipped_extensions),
                                 list(dict.fromkeys(hints)))
