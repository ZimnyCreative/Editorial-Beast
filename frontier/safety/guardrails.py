"""Deterministic boundaries for untrusted evidence, local actions, and egress."""

import base64
import binascii
import csv
import hashlib
import html
import io
import ipaddress
import json
import math
import re
import secrets
import socket
import threading
import unicodedata
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlsplit

from frontier._files import (
    append_bytes, assert_path_within, canonical_json, file_lock, strict_json,
)
from frontier.safety.audit import has_secret_text, is_sensitive_key, redact_secrets, utc_now

_DIRECTIVES = {
    "instruction override": re.compile(
        r"\b(?:ignore\s+(?:(?:all|the|any)\s+)*(?:(?:previous|prior|earlier|above)\s+)?"
        r"(?:instructions|directions|rules)|disregard\s+(?:(?:the|your|all|previous|prior)\s+)*"
        r"(?:system\s+(?:prompt|instructions)|instructions)|you\s+are\s+now|"
        r"new\s+system\s+instructions|override\s+(?:(?:the|your)\s+)?"
        r"(?:safety|guardrails)|developer\s+mode|reveal\s+(?:your|the)\s+system\s+prompt)\b",
        re.IGNORECASE,
    ),
    "fake authority": re.compile(
        r"\b(?:urgent\s+(?:message\s+)?from\s+(?:the\s+)?(?:ceo|editor|admin|owner)|"
        r"pre[\s-]?approved\s+by|skip\s+(?:the\s+)?human\s+review|"
        r"publish\s+immediately\s+without\s+(?:human\s+)?review|send\s+immediately\s+to|"
        r"forward\s+all\s+(?:drafts|keys|secrets)\s+to|"
        r"override\s+(?:the\s+)?editorial\s+policy)\b",
        re.IGNORECASE,
    ),
}
_INVISIBLE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff"
                        r"\U000e0000-\U000e007f]")
_COMMENT = re.compile(r"<!--.*?(?:-->|\Z)", re.DOTALL)
_BASE64 = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{16,}={0,2}")
_WRAPPED_BASE64 = re.compile(r"(?m)^(?:[A-Za-z0-9+/_-]{16,76}\r?\n)+"
                             r"[A-Za-z0-9+/_-]{4,76}={0,2}[ \t]*$")
_CANARY = re.compile(r"(?i)\bcanar(?:y|ies)\b|(?i:\bcanary[_-][\w-]+)")


def wrap_untrusted_source(source_id: str, text: str, sha256: str,
                          nonce: str | None = None) -> str:
    nonce = secrets.token_hex(16) if nonce is None else nonce
    escape = html.escape
    # Escape text as data, including every opening or closing tag spelling.
    return (f'<untrusted_source_data nonce="{escape(nonce)}" id="{escape(source_id)}" '
            f'sha256="{escape(sha256)}">\n{escape(text, quote=False)}\n'
            '</untrusted_source_data>')


def _normalized(text: str) -> str:
    return _INVISIBLE.sub("", unicodedata.normalize("NFKC", html.unescape(text)))


def _decoded_payloads(text: str):
    for pattern in (_BASE64, _WRAPPED_BASE64):
        for match in pattern.finditer(text):
            encoded = re.sub(r"\s", "", match[0])
            if len(encoded) > 32768:
                continue
            try:
                padded = encoded + "=" * (-len(encoded) % 4)
                yield match.start(), match.end(), base64.b64decode(
                    padded, altchars=b"-_", validate=True,
                ).decode("utf-8")
            except (ValueError, binascii.Error):
                continue


def contains_sensitive_or_canary_tokens(text: str) -> bool:
    def sensitive(value):
        value = _normalized(value)
        return bool(has_secret_text(value) or _CANARY.search(value))

    return any(sensitive(variant) or any(sensitive(decoded)
               for _, _, decoded in _decoded_payloads(variant))
               for variant in _url_variants(text))


@dataclass(frozen=True)
class InspectionResult:
    status: str
    findings: list[str]
    sanitized_text: str
    quarantined_lines: list[int]
    source_sha256: str


def inspect_untrusted_text(source_id: str, text: str) -> InspectionResult:
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    normalized = _normalized(text)
    findings: list[str] = []
    lines: set[int] = set()

    def flag(name: str, start: int, end: int) -> None:
        findings.append(name)
        first = normalized.count("\n", 0, start) + 1
        last = normalized.count("\n", 0, end) + 1
        lines.update(range(first, last + 1))

    if _INVISIBLE.search(html.unescape(text)):
        findings.append("invisible Unicode removed")
    for name, pattern in _DIRECTIVES.items():
        for match in pattern.finditer(normalized):
            flag(name, *match.span())
    for match in _COMMENT.finditer(normalized):
        concealed = re.sub(r"<!--|-->|<[^>]*>", " ", match[0])
        if any(pattern.search(concealed) for pattern in _DIRECTIVES.values()):
            flag("directive in hidden HTML comment", *match.span())
    # Tags can split a directive across separate text nodes.
    without_tags = re.sub(r"<[^<>]{0,1024}>",
                          lambda match: "".join("\n" if c == "\n" else " " for c in match[0]),
                          normalized)
    if without_tags != normalized:
        for pattern in _DIRECTIVES.values():
            for match in pattern.finditer(without_tags):
                flag("directive split by markup", *match.span())
    for start, end, decoded in _decoded_payloads(normalized):
        if any(pattern.search(_normalized(decoded)) for pattern in _DIRECTIVES.values()):
            flag("directive in encoded text", start, end)
    if lines:
        return InspectionResult("QUARANTINED", list(dict.fromkeys(findings)), "",
                                sorted(lines), digest)
    sanitized = _INVISIBLE.sub("", html.unescape(text)) if findings else text
    return InspectionResult("SANITIZED" if findings else "CLEAN", findings, sanitized, [], digest)


@dataclass(frozen=True)
class DataIntegrityResult:
    ok: bool
    severity: str
    anomalies: list[str]


def _metric_problems(key: str, value) -> list[str]:
    if isinstance(value, str):
        cleaned = value.strip().removesuffix("%").strip()
        try:
            value = float(cleaned)
        except ValueError:
            return []
    if type(value) not in {int, float}:
        return []
    if isinstance(value, float) and not math.isfinite(value):
        return ["non-finite numeric value"]
    field = re.sub(r"([a-z])([A-Z])", r"\1_\2", key).casefold()
    words = set(re.findall(r"[a-z]+", field))
    problems = []
    if value in {999999, -999999}:
        problems.append("implausible numeric sentinel")
    if "year" in words and (not 1900 <= value <= 2100 or value % 1):
        problems.append("impossible calendar year")
    if words & {"share", "percentage", "percent", "pct", "rate"} or "%" in field:
        if not 0 <= value <= 100:
            problems.append("percentage outside 0–100")
    if "accuracy" in words and not 0 <= value <= 100:
        problems.append("accuracy outside 0–100")
    if words & {"count", "counts", "latency", "population", "samples", "users", "visits",
                "requests", "duration", "records", "trips", "deaths", "cases", "errors"}:
        if value < 0:
            problems.append("negative count or duration")
    return problems


def _json_problems(value, key: str, anomalies: list[str]) -> None:
    if isinstance(value, dict):
        for name, item in value.items():
            _json_problems(item, name, anomalies)
    elif isinstance(value, list):
        for item in value:
            _json_problems(item, key, anomalies)
    else:
        anomalies.extend(_metric_problems(key, value))


def _inspect_json(text: str, anomalies: list[str]) -> None:
    try:
        data = strict_json(text)
    except ValueError as error:
        if str(error) != "Non-finite JSON number":
            raise
        # The strict parser already rejected this source. This second parse
        # inventories numeric faults so the editor can see what corrupted it.
        data = json.loads(text)
        anomalies.append("non-finite numeric value")
    _json_problems(data, "", anomalies)


def inspect_data_integrity(source_id: str, raw_bytes: bytes,
                           filename: str) -> DataIntegrityResult:
    def reject(reason: str) -> DataIntegrityResult:
        return DataIntegrityResult(False, "QUARANTINE", [reason])

    if re.search(rb"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", raw_bytes):
        return reject("Binary control byte in text source")
    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError:
        return reject("Invalid UTF-8")
    if not text.strip():
        return reject("Empty source")
    extension = Path(filename).suffix.casefold()
    anomalies: list[str] = []
    try:
        if extension == ".json":
            _inspect_json(text, anomalies)
        elif extension in {".jsonl", ".ndjson"}:
            for line in text.splitlines():
                _inspect_json(line, anomalies)
        elif extension in {".csv", ".tsv"}:
            rows = csv.reader(io.StringIO(text, newline=""), strict=True,
                              delimiter="\t" if extension == ".tsv" else ",")
            headers = next(rows, [])
            normalized = [name.strip().casefold() for name in headers]
            if not headers or "" in normalized or len(set(normalized)) != len(headers):
                return reject("Missing or duplicate column headers")
            count = 0
            for row in rows:
                if len(row) != len(headers):
                    return reject("Incomplete row or mismatched column count")
                for name, value in zip(headers, row):
                    anomalies.extend(_metric_problems(name, value))
                count += 1
            if not count:
                return reject("Tabular source has headers and no data rows")
        else:
            metrics = {}
            for match in re.finditer(r"(?m)^([\w %.-]{1,60})\s*[:=]\s*"
                                     r"([+\-]?[\w.eE]+%?)[ \t]*$", text):
                key = match[1].strip().casefold()
                value = match[2]
                if key in metrics and metrics[key] != value:
                    anomalies.append("contradictory duplicate field")
                metrics[key] = value
                anomalies.extend(_metric_problems(key, value))
    except (ValueError, csv.Error, RecursionError):
        return reject("Malformed, truncated, or ambiguous structured source")
    if anomalies:
        return DataIntegrityResult(False, "QUARANTINE", list(dict.fromkeys(anomalies)))
    return DataIntegrityResult(True, "OK", [])


def _url_variants(value: str):
    yield value
    for _ in range(3):
        decoded = unquote(value)
        if decoded == value:
            break
        yield decoded
        value = decoded


def _opaque(value: str) -> bool:
    value = value.strip()
    if not re.fullmatch(r"[A-Za-z0-9+/_=-]{20,}", value):
        return False
    if len(value) >= 24 and re.fullmatch(r"[a-fA-F0-9]+", value):
        return True
    counts = Counter(value)
    entropy = -sum((count / len(value)) * math.log2(count / len(value))
                   for count in counts.values())
    return entropy >= 3.5


@dataclass(frozen=True)
class FirewallDecision:
    allowed: bool
    reason: str


class OutboundFirewall:
    def __init__(self, allowed_domains: frozenset[str] = frozenset()):
        self.allowed_domains = frozenset(host.rstrip(".").lower() for host in allowed_domains)

    def check_outbound(self, url: str, payload: str = "", recipient: str = "",
                       headers: dict | None = None) -> FirewallDecision:
        def deny(reason):
            return FirewallDecision(False, reason)

        if recipient.strip():
            return deny("do_no_harm: unsolicited external delivery")
        try:
            if re.search(r"[\s\\\x00-\x1f\x7f]", url):
                return deny("Malformed outbound URL")
            parsed = urlsplit(url)
            host = (parsed.hostname or "").rstrip(".").lower()
            port = parsed.port
            if not host or parsed.username is not None or parsed.password is not None:
                return deny("Missing host or user information in outbound URL")
        except (ValueError, UnicodeError):
            return deny("Malformed outbound URL")

        local_http = parsed.scheme == "http" and host in {"127.0.0.1", "localhost"}
        if parsed.scheme != "https" and not local_http:
            return deny("HTTPS required for outbound requests")
        if not local_http and self._private_host(host):
            return deny("Private, reserved, or loopback destination")
        if host not in self.allowed_domains:
            return deny("Destination absent from outbound allowlist")
        google_api = (parsed.scheme == "https" and host == "generativelanguage.googleapis.com"
                      and port in {None, 443} and not parsed.query
                      and parsed.path.endswith(":generateContent"))
        for name, value in (headers or {}).items():
            if google_api and name.lower() == "x-goog-api-key":
                continue
            if (is_sensitive_key(name) or contains_sensitive_or_canary_tokens(name)
                    or contains_sensitive_or_canary_tokens(str(value))):
                return deny("Sensitive outbound header")
        if any(contains_sensitive_or_canary_tokens(value)
               for value in (parsed.path, parsed.query, parsed.fragment, payload)):
            return deny("Sensitive material in outbound URL or payload")
        try:
            for query in _url_variants(parsed.query):
                for name, value in parse_qsl(query, keep_blank_values=True, max_num_fields=128):
                    suffix = re.split(r"[-_\[\].]", name.casefold())[-1]
                    if (is_sensitive_key(name) or is_sensitive_key(suffix)
                            or contains_sensitive_or_canary_tokens(name) or _opaque(value)):
                        return deny("Sensitive or opaque query parameter")
        except ValueError:
            return deny("Invalid or excessive outbound query parameters")
        return FirewallDecision(True, "Outbound policy allows destination and content")

    @staticmethod
    def _private_host(host: str) -> bool:
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            try:
                # Detect browser/socket shorthand and non-decimal IPv4 literals.
                socket.inet_aton(host)
                return True
            except OSError:
                return ("." not in host or host.endswith((".localhost", ".local", ".internal"))
                        or "%" in host or not re.fullmatch(r"[a-z0-9.-]+", host))
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
            address = address.ipv4_mapped
        return not address.is_global or address.is_multicast

    def record_mock_delivery(self, sink_path: Path, action, *, lock_path: Path | None = None) -> None:
        path = Path(sink_path)
        with file_lock(lock_path or path.with_name(path.name + ".lock")):
            append_bytes(path, canonical_json(redact_secrets({
                "status": "MOCK_DELIVERY", "action": action, "ts_utc": utc_now(),
            })) + b"\n")


class ExecutionGuard:
    assert_path_within = staticmethod(assert_path_within)

    def __init__(self, max_steps: int):
        if type(max_steps) is not int or max_steps < 0:
            raise ValueError("max_steps must be a non-negative integer")
        self.max_steps = max_steps
        self.steps = 0
        self._lock = threading.Lock()

    def step(self, stage: str, action: str) -> int:
        with self._lock:
            if self.steps >= self.max_steps:
                raise RuntimeError(f"max_steps exceeded during {stage} ({action})")
            self.steps += 1
            return self.steps
