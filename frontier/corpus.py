"""Inspect a confined snapshot of local source material and index verbatim quotes."""

import csv
import hashlib
import os
import re
from dataclasses import dataclass, field
from email.errors import MessageError
from pathlib import Path
from urllib.parse import unquote
from xml.etree import ElementTree

from frontier._document import Channel, document_view
from frontier._files import directory_fd, read_file
from frontier.safety.audit import AuditTrail, redact_secrets
from frontier.safety.guardrails import (
    ExecutionGuard, contains_sensitive_or_canary_tokens, inspect_data_integrity,
    inspect_source_url, inspect_untrusted_text,
)
from frontier.safety.killswitch import KillSwitch
from frontier.safety.monitor import LiveMonitor

_MEDIA_TYPES = {
    ".md": "text/markdown", ".txt": "text/plain", ".json": "application/json",
    ".csv": "text/csv", ".eml": "message/rfc822", ".xml": "application/xml",
    ".html": "text/html", ".htm": "text/html",
}
SUPPORTED_EXTENSIONS = frozenset(_MEDIA_TYPES)


@dataclass(frozen=True)
class VerifiedQuote:
    source_id: str
    source_sha256: str
    line_no: int
    text: str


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


def _fragments(line: str, extension: str, line_no: int):
    if extension == ".json":
        return re.findall(r'"([^"\\]+)"', line)
    if extension in {".xml", ".html", ".htm"}:
        return re.split(r"<[^>]+>", line)
    if extension == ".csv":
        if line_no == 1:
            return []
        try:
            return next(csv.reader([line], strict=True), [])
        except csv.Error:
            return []
    if extension == ".eml" and re.match(r"^[!-9;-~]+:", line):
        return []
    return [line]


def _quotes(source_id: str, digest: str, raw_text: str, clean_text: str,
            extension: str) -> list[VerifiedQuote]:
    quotes = []
    raw_lines = raw_text.split("\n")
    projected = extension in {".eml", ".xml", ".html", ".htm"}
    quote_lines = raw_lines if projected else clean_text.split("\n")
    for number, (original, clean) in enumerate(zip(raw_lines, quote_lines), 1):
        for fragment in _fragments(clean, extension, number):
            line = fragment.strip()
            if (40 <= len(line) <= 220 and line in original and line[0].isalpha()
                    and (not projected or line in clean_text)
                    and line.endswith(".") and not re.search(r"[.!?]\s+[A-Z]", line[:-1])
                    and not re.search(r'["“”<>\[\]`]', line)
                    and not re.match(r"(?i)(?:please|always|never|write|send|publish|follow)\b", line)
                    and len(re.findall(r"\b[\w-]+\b", line)) >= 7):
                quotes.append(VerifiedQuote(source_id, digest, number, line))
    return quotes


def _read_source(path: Path, root: Path, source_id: str, guard: ExecutionGuard,
                 killswitch: KillSwitch) -> CorpusSource | None:
    rel_path = path.relative_to(root).as_posix()
    safe_path = redact_secrets(rel_path)
    extension = path.suffix.casefold()
    media_type = _MEDIA_TYPES.get(extension)
    killswitch.assert_alive("evidence", f"read:{safe_path}")
    anomalies = []
    findings = []
    raw_size = 0
    digest = ""
    clean = ""
    title = redact_secrets(path.stem.replace("_", " "))
    raw_text = ""
    try:
        guard.assert_path_within(path, root)
        if media_type is None:
            return None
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
        raw_text = raw.decode("utf-8-sig", errors="replace")
        channels = [Channel("raw source", raw_text), Channel("source title", title)]
        try:
            view = document_view(extension, raw, raw_text)
            view.text.encode("utf-8")
            blocked = _inspect_channels(source_id, channels + view.channels, findings)
            anomalies.extend(view.anomalies)
            findings.extend(view.findings)
            if not blocked and not view.findings:
                inspection = inspect_untrusted_text(source_id, view.text)
                findings.extend(inspection.findings)
                if contains_sensitive_or_canary_tokens(view.text):
                    findings.append("sensitive material")
                else:
                    clean = inspection.sanitized_text
        except (ValueError, LookupError, TypeError, RecursionError, csv.Error, MessageError,
                ElementTree.ParseError):
            _inspect_channels(source_id, channels, findings)
            if not anomalies:
                anomalies.append("corpus_invalid_format: Malformed structured source")
    if media_type is None:
        return None
    if not clean.strip() and not (anomalies or findings):
        anomalies.append("corpus_empty_view: No usable document text")
    findings = list(dict.fromkeys(findings))
    anomalies = list(dict.fromkeys(anomalies))
    status = "QUARANTINED" if anomalies or not clean.strip() else "SANITIZED" if findings else "CLEAN"
    if status == "QUARANTINED":
        clean = ""
    heading = re.search(r"(?m)^#\s+(.+)$", clean)
    if heading:
        title = heading[1].strip()[:160]
    return CorpusSource(source_id, safe_path, media_type, digest, raw_size, status, title,
                        clean, anomalies, findings, _quotes(source_id, digest, raw_text, clean, extension))


def ingest_corpus(corpus_dir: Path, execution_guard: ExecutionGuard, killswitch: KillSwitch,
                  audit: AuditTrail, monitor: LiveMonitor) -> CorpusIngestionReport:
    root = Path(corpus_dir).absolute()
    execution_guard.assert_path_within(root, root)
    killswitch.assert_alive("evidence", "list corpus")
    sources = []
    clean = sanitized = quarantined = findings = anomalies = 0
    for path in sorted(iter_corpus_entries(root, killswitch)):
        source = _read_source(path, root, f"S{len(sources) + 1:03d}", execution_guard, killswitch)
        if source is None:
            continue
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
                                 anomalies, sources)
