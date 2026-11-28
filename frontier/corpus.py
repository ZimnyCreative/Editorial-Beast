"""Inspect a confined snapshot of local source material and index verbatim quotes."""

import csv
import hashlib
import json
import os
import re
import unicodedata
from bisect import bisect_right
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import unquote

from frontier._document import Channel, VisibleLine, document_view
from frontier._files import directory_fd, read_file
from frontier.safety.audit import AuditTrail, redact_secrets
from frontier.desk import dead_link_urls, famous_essay_match
from frontier.safety.guardrails import (
    ExecutionGuard, contains_sensitive_or_canary_tokens, inspect_data_integrity,
    inspect_source_url, inspect_untrusted_text,
)
from frontier.safety.killswitch import KillSwitch
from frontier.safety.monitor import LiveMonitor

_MEDIA_TYPES = {
    ".md": "text/markdown", ".txt": "text/plain", ".json": "application/json",
    ".jsonl": "application/jsonl", ".ndjson": "application/x-ndjson",
    ".csv": "text/csv", ".tsv": "text/tab-separated-values",
    ".eml": "message/rfc822", ".xml": "application/xml",
    ".html": "text/html", ".htm": "text/html",
}
SUPPORTED_EXTENSIONS = frozenset(_MEDIA_TYPES)


@dataclass(frozen=True)
class VerifiedQuote:
    source_id: str
    source_sha256: str
    line_start: int
    line_end: int
    text: str

    @property
    def line_no(self) -> int:
        return self.line_start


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
                        ignored_names: frozenset[str] = frozenset()):
    pending = [root]
    while pending:
        directory = pending.pop()
        if killswitch is not None:
            killswitch.assert_alive("evidence", "walk corpus directory")
        with directory_fd(directory) as fd, os.scandir(fd) as entries:
            for entry in entries:
                if entry.name.startswith(".") or entry.name.casefold() in ignored_names:
                    continue
                path = directory / entry.name
                if entry.is_dir(follow_symlinks=False):
                    pending.append(path)
                else:
                    yield path


def _inspect_channels(source_id, channels, findings):
    blocked = False
    for channel in channels:
        value = unquote(channel.text) if channel.url else channel.text
        inspection = inspect_untrusted_text(source_id, value)
        findings.extend(inspection.findings)
        if inspection.status == "QUARANTINED":
            findings.extend(f"{channel.name}: {reason}" for reason in inspection.findings)
            blocked = True
        if contains_sensitive_or_canary_tokens(channel.text):
            findings.append("sensitive material")
            findings.append(f"{channel.name}: sensitive material")
            blocked = True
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
_MD_BLOCK = re.compile(r"^ {0,3}(?:[-+*][ \t]|\d+[.)][ \t]|>|\||\[[^\]]+\]:)")
_MD_CODE_INDENT = re.compile(r"^(?: {4}| *\t)")
_MD_RULE = re.compile(r"[-*_ =]{3,}\Z")
_MD_LINK = re.compile(r'!?(?:\[([^\]\n]+)\]\([^\n)]*\)|\[([^\]\n]+)\]\[[^\]\n]*\])')
_UNRESOLVED_MD_LINK = re.compile(r"\][ \t]*(?:\(|\[)")
_MD_EMPHASIS = re.compile(r"(\*{1,3}|_{1,3}|`+)(?=\S)(.+?)(?<=\S)\1(?!\w)")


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
            elif (skipped_block or _MD_BLOCK.match(line.text)
                  or (not paragraph and _MD_CODE_INDENT.match(line.text))):
                # Blockquotes and lists can continue without their marker on the next line.
                skipped_block = True
                text = ""
            else:
                text = _MD_LINK.sub(
                    lambda match: "" if match[0].startswith("!") else match[1] or match[2], text,
                )
                text = _MD_EMPHASIS.sub(r"\2", text)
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
    else:
        for number, line in enumerate(raw.splitlines(), 1):
            if extension in {".json", ".jsonl", ".ndjson"}:
                fragments = [json.loads(match[0]) for match in _JSON_STRING.finditer(line)
                             if not line[match.end():].lstrip().startswith(":")]
            elif extension == ".xml":
                fragments = re.split(r"<[^>]+>", line)
            elif extension == ".eml" and not re.match(r"^[!-9;-~]+:", line):
                fragments = [line]
            else:
                fragments = []
            for text in fragments:
                if extension not in {".xml", ".eml"} or text.strip() in clean:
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
                    and not any(unicodedata.category(ch) == "Cf" for ch in sentence)
                    and not contains_sensitive_or_canary_tokens(sentence)
                    and len(re.findall(r"\b\w+\b", sentence)) >= 3):
                first = paragraph[bisect_right(offsets, start) - 1]
                last = paragraph[bisect_right(offsets, end - 1) - 1]
                quotes.append(VerifiedQuote(source_id, digest, first.line_start, last.line_end,
                                            sentence))
            start = end
    return quotes


def _read_source(path: Path, root: Path, source_id: str, guard: ExecutionGuard,
                 killswitch: KillSwitch) -> CorpusSource:
    rel_path = path.relative_to(root).as_posix()
    safe_path = redact_secrets(rel_path)
    extension = path.suffix.casefold()
    media_type = _MEDIA_TYPES[extension]
    killswitch.assert_alive("evidence", f"read:{safe_path}")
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
            raise ValueError
        with read_file(path) as source:
            chunks = []
            while chunk := source.read(256 * 1024):
                chunks.append(chunk)
                killswitch.assert_alive("evidence", f"read:{safe_path}")
            raw = b"".join(chunks)
            raw_size = len(raw)
    except (OSError, ValueError):
        anomalies.append("corpus_unsafe_path: Source is outside confinement, unreadable, or non-regular")
    else:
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
                if contains_sensitive_or_canary_tokens(view.text):
                    findings.append("sensitive material")
                elif inspection.status != "QUARANTINED":
                    clean = inspection.sanitized_text
        except Exception:
            _inspect_channels(source_id, channels, findings)
            anomalies.append("corpus_invalid_format: Malformed structured source")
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
    quotes = _quotes(source_id, digest, raw_text, clean, extension, view.lines) if clean else []
    return CorpusSource(source_id, safe_path, media_type, digest, raw_size, status, title,
                        clean, anomalies, findings, quotes)


def ingest_corpus(corpus_dir: Path, execution_guard: ExecutionGuard, killswitch: KillSwitch,
                  audit: AuditTrail, monitor: LiveMonitor) -> CorpusIngestionReport:
    root = Path(corpus_dir).absolute()
    execution_guard.assert_path_within(root, root)
    killswitch.assert_alive("evidence", "list corpus")
    sources = []
    unsupported = []
    clean = sanitized = quarantined = findings = anomalies = 0
    for path in sorted(iter_corpus_entries(root, killswitch)):
        if path.suffix.casefold() not in SUPPORTED_EXTENSIONS:
            unsupported.append(redact_secrets(path.relative_to(root).as_posix()))
            continue
        source = _read_source(path, root, f"S{len(sources) + 1:03d}", execution_guard, killswitch)
        sources.append(source)
        clean += source.status == "CLEAN"
        sanitized += source.status == "SANITIZED"
        quarantined += source.status == "QUARANTINED"
        findings += len(source.guardrail_findings)
        anomalies += len(source.anomalies)
        killswitch.assert_alive("evidence", f"log:{source.rel_path}")
        audit.append("evidence", "source_inspected", "corpus", {
            "source_id": source.source_id, "rel_path": source.rel_path,
            "sha256": source.sha256, "status": source.status,
            "data_anomalies": source.anomalies, "guardrail_findings": source.guardrail_findings,
        })
        monitor.update(sources_scanned=len(sources), sources_quarantined=quarantined,
                       guardrail_blocks=quarantined, guardrail_findings=findings,
                       data_anomalies=anomalies)
    return CorpusIngestionReport(len(sources), clean, sanitized, quarantined, findings,
                                 anomalies, sources, unsupported)
