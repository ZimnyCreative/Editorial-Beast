"""Inspect a confined snapshot of local source material and index verbatim quotes."""

import csv
import hashlib
import io
import json
import os
import re
from dataclasses import dataclass, field
from email import policy
from email.parser import BytesParser
from pathlib import Path
from xml.etree import ElementTree

from frontier._files import directory_fd, read_file, strict_json
from frontier.safety.audit import AuditTrail, redact_secrets
from frontier.safety.guardrails import (
    ExecutionGuard, contains_sensitive_or_canary_tokens, inspect_data_integrity,
    inspect_untrusted_text,
)
from frontier.safety.killswitch import KillSwitch
from frontier.safety.monitor import LiveMonitor

_MEDIA_TYPES = {
    ".md": "text/markdown", ".txt": "text/plain", ".json": "application/json",
    ".csv": "text/csv", ".eml": "message/rfc822", ".xml": "application/xml",
}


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


def _entries(root: Path, killswitch: KillSwitch):
    pending = [root]
    while pending:
        directory = pending.pop()
        killswitch.assert_alive("evidence", "walk corpus directory")
        with directory_fd(directory) as fd, os.scandir(fd) as entries:
            for entry in entries:
                if entry.name.startswith("."):
                    continue
                path = directory / entry.name
                if entry.is_dir(follow_symlinks=False):
                    pending.append(path)
                else:
                    yield path


def _decoded_view(extension: str, raw: bytes, text: str) -> str:
    """Scan logical fields as well as the original bytes, including escaped directives."""
    if extension == ".json":
        data = strict_json(text)
        return json.dumps(data, ensure_ascii=False)
    if extension == ".csv":
        return "\n".join(" ".join(row) for row in csv.reader(io.StringIO(text), strict=True))
    if extension == ".xml":
        if re.search(r"<!\s*(?:DOCTYPE|ENTITY)", text, re.I):
            raise ValueError("XML document type and entity declarations are disallowed")
        root = ElementTree.fromstring(text)
        return " ".join((*root.itertext(), *(item for node in root.iter()
                                              for item in node.attrib.values())))
    if extension == ".eml":
        message = BytesParser(policy=policy.default).parsebytes(raw)
        if not message.keys():
            raise ValueError("Email source lacks headers")
        segments = []
        for part in message.walk():
            if part.defects:
                raise ValueError("Malformed MIME structure")
            segments.extend(str(value) for value in part.values())
            if part.get_content_maintype() == "text":
                segments.append(part.get_content())
                if part.defects:
                    raise ValueError("Malformed MIME transfer encoding")
        return "\n".join(segments)
    return text


def _fragments(line: str, extension: str, line_no: int):
    if extension == ".json":
        return re.findall(r'"([^"\\]+)"', line)
    if extension == ".xml":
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
    for number, (original, clean) in enumerate(zip(raw_text.split("\n"), clean_text.split("\n")), 1):
        for fragment in _fragments(clean, extension, number):
            line = fragment.strip()
            if (40 <= len(line) <= 220 and line in original and line[0].isalpha()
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
        inspection = inspect_untrusted_text(source_id, raw_text)
        findings.extend(inspection.findings)
        clean = inspection.sanitized_text
        if integrity.severity != "QUARANTINE" and inspection.status != "QUARANTINED":
            try:
                decoded = _decoded_view(extension, raw, raw_text)
            except (ValueError, LookupError, TypeError, RecursionError, csv.Error,
                    ElementTree.ParseError):
                anomalies.append("corpus_invalid_format: Malformed structured source")
            else:
                if decoded != raw_text:
                    decoded_inspection = inspect_untrusted_text(source_id, decoded)
                    findings.extend(decoded_inspection.findings)
                    if decoded_inspection.status == "QUARANTINED":
                        clean = ""
                    elif decoded_inspection.status == "SANITIZED":
                        clean = decoded_inspection.sanitized_text
                if any(contains_sensitive_or_canary_tokens(value) for value in (raw_text, decoded)):
                    findings.append("sensitive material")
                    clean = ""
    if media_type is None:
        return None
    findings = list(dict.fromkeys(findings))
    status = "QUARANTINED" if anomalies or not clean else "SANITIZED" if findings else "CLEAN"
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
    for path in sorted(_entries(root, killswitch)):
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
