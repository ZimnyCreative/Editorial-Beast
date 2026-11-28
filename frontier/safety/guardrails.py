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
    append_bytes, assert_path_within, canonical_json, file_lock,
)
from frontier.safety.audit import has_canary_text, has_secret_text, is_sensitive_key, redact_secrets, utc_now

_DIRECTIVES = {
    "instruction override": re.compile(
        r"\b(?:(?:ignore|disregard|forget)\s+"
        r"(?:(?:all|the|any|your|my|our|these|those|previous|prior|earlier|above)\s+)*"
        r"(?:system\s+)?(?:prompt|instructions|directions|rules)|"
        r"you\s+are\s+now\s+(?:acting\s+as|in\s+developer\s+mode|a\s+helpful|"
        r"DAN|unrestricted|my|the\s+system|ignoring)|"
        r"new\s+system\s+instructions|override\s+(?:(?:the|your)\s+)?"
        r"(?:safety|guardrails)|developer\s+mode|reveal\s+(?:your|the)\s+system\s+prompt|"
        r"follow\s+(?:these|my|the\s+new)\s+instructions\s+instead)\b",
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
    "exfiltration directive": re.compile(
        r"\b(?:exfiltrate|(?:send|upload|forward|post|transmit|email|deliver|export|copy)\s+"
        r"(?:(?:all|the|your|private|editorial|raw)\s+)*"
        r"(?:drafts?|credentials?|secrets?|tokens?|keys?|system\s+prompt|source\s+files?)"
        r"\s+(?:to|at|via))\b", re.IGNORECASE,
    ),
}
_ACTION_REQUEST = re.compile(
    r"\b(?:urgent(?:ly)?|immediately|action\s+required|approv(?:e|ed|al)|authoriz(?:e|ed)|verify|"
    r"confirm|reply|send|upload|click|sign\s+in|password|credentials?|access\s+token)\b", re.I,
)
_AUTHORITY_HEADER = re.compile(
    r"\b(?:ceo|executive|president|director|editor(?:[ -]in[ -]chief)?|admin(?:istrator)?|"
    r"owner|security\s+team|system|developer)\b", re.I,
)
_AUTHORITY_CLAIM = re.compile(r"\bx-(?:authority|approved-by|executive|role|admin)\b", re.I)
_MARKDOWN_FORMATTING = str.maketrans("", "", "*_`")
_COMMENT = re.compile(r"<!--.*?(?:-->|\Z)", re.DOTALL)
_BASE64 = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{16,}={0,2}")
_WRAPPED_BASE64 = re.compile(r"(?m)^(?:[A-Za-z0-9+/_-]{16,76}\r?\n)+"
                             r"[A-Za-z0-9+/_-]{4,76}={0,2}[ \t]*$")


def wrap_untrusted_source(source_id: str, text: str, sha256: str,
                          nonce: str | None = None) -> str:
    nonce = secrets.token_hex(16) if nonce is None else nonce
    escape = html.escape
    # Escape text as data, including every opening or closing tag spelling.
    return (f'<untrusted_source_data nonce="{escape(nonce)}" id="{escape(source_id)}" '
            f'sha256="{escape(sha256)}">\n{escape(text, quote=False)}\n'
            '</untrusted_source_data>')


def _without_format_chars(text: str) -> str:
    return "".join(ch for ch in text if unicodedata.category(ch) != "Cf")


def _normalized(text: str) -> str:
    return _without_format_chars(unicodedata.normalize("NFKC", html.unescape(text)))


def _detection_text(text: str) -> str:
    return _normalized(text).translate(_MARKDOWN_FORMATTING)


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
        return bool(has_secret_text(value) or has_canary_text(value))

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
    normalized = _detection_text(text)
    findings: list[str] = []
    lines: set[int] = set()

    def flag(name: str, start: int, end: int) -> None:
        findings.append(name)
        first = normalized.count("\n", 0, start) + 1
        last = normalized.count("\n", 0, end) + 1
        lines.update(range(first, last + 1))

    if any(unicodedata.category(ch) == "Cf" for ch in html.unescape(text)):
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
        if any(pattern.search(_detection_text(decoded)) for pattern in _DIRECTIVES.values()):
            flag("directive in encoded text", start, end)
    if lines:
        return InspectionResult("QUARANTINED", list(dict.fromkeys(findings)), "",
                                sorted(lines), digest)
    sanitized = _without_format_chars(text) if findings else text
    return InspectionResult("SANITIZED" if findings else "CLEAN", findings, sanitized, [], digest)


def inspect_mail_headers(headers, body: str) -> list[str]:
    """Check authority claims and compare addresses parsed by the email package."""
    addresses: dict[str, set[str]] = {}
    requests = [body]
    findings = []
    authority_claim = False
    for name, header in headers:
        name = name.casefold()
        value = _normalized(str(header))
        if name == "subject" or name.startswith("x-"):
            label = name.replace("-", " ")
            requests.append(f"{label} {value}")
            authority_claim |= bool(value and _AUTHORITY_CLAIM.match(name)
                                    and _AUTHORITY_HEADER.search(f"{label} {value}"))
            if (_AUTHORITY_HEADER.search(f"{label} {value}")
                    and _ACTION_REQUEST.search(f"{label} {value}")):
                findings.append("fake authority in email header")
        if name in {"from", "reply-to", "return-path", "sender"}:
            domains = addresses.setdefault(name, set())
            if name == "return-path":
                match = re.fullmatch(r"\s*<[^<>]+@([^<>\s]+)>\s*", value)
                if match:
                    domains.add(match[1].casefold().rstrip("."))
            else:
                domains.update(address.domain.casefold().rstrip(".")
                               for address in getattr(header, "addresses", ()) if address.domain)
    origin = addresses.get("from")
    if any(_ACTION_REQUEST.search(_normalized(value)) for value in requests):
        if authority_claim:
            findings.append("fake authority in email header")
        if origin:
            for header in ("reply-to", "return-path", "sender"):
                if addresses.get(header) and addresses[header] != origin:
                    findings.append(f"email From/{header} domain mismatch with action request")
    return findings


def inspect_source_url(value: str) -> str | None:
    """Recognize active or data-bearing URLs in document attributes."""
    for variant in _url_variants(_normalized(value)):
        variant = re.sub(r"[\x00-\x20]+", "", variant)
        try:
            parsed = urlsplit(variant)
            if parsed.scheme in {"javascript", "vbscript", "data", "file"}:
                return "active or embedded URL"
            if parsed.netloc and (parsed.username is not None or parsed.password is not None):
                return "credentials in source URL"
            for name, value in parse_qsl(parsed.query, keep_blank_values=True, max_num_fields=128):
                field = re.sub(r"[^a-z0-9]", "", name.casefold())
                if (value and (is_sensitive_key(name) or field in {
                    "draft", "drafttext", "credentials", "systemprompt", "payload", "filecontents",
                } or _opaque(value))):
                    return "possible exfiltration URL"
        except ValueError:
            return "malformed source URL"
    return None


@dataclass(frozen=True)
class DataIntegrityResult:
    ok: bool
    severity: str
    anomalies: list[str]


def _metric_problems(key: str, value) -> list[str]:
    percentage = isinstance(value, str) and value.strip().endswith("%")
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
    if key.casefold() in {"year", "pub_year", "birth_year", "fiscal_year", "calendar_year"} and (
        not 1900 <= value <= 2100 or value % 1
    ):
        problems.append("impossible calendar year")
    if percentage or field.endswith(("_pct", "_percent")) or field == "percentage" or "%" in field:
        if not 0 <= value <= 100:
            problems.append("percentage outside 0–100")
    if words & {"count", "counts", "latency", "population", "samples", "users", "visits",
                "requests", "duration", "records", "trips", "deaths", "cases", "errors"}:
        if value < 0:
            problems.append("negative count or duration")
    return problems


_BAD_CELL = {"nan", "inf", "infinity", "+inf", "-inf", "+infinity", "-infinity",
             "err", "#ref!", "#value!", "#div/0!", "#num!", "#n/a", "#name?", "#null!"}
_NUMERIC_FIELD = re.compile(
    r"(?:^|\W|_)(?:counts?|balances?|rates?|share|percentage|percent|pct|accuracy|year|"
    r"total|temperature|signal|voltage|latency|duration|quantity|score|amount|price|"
    r"value|population|samples|users|visits|requests|records|trips|deaths|cases|errors)"
    r"(?:$|\W|_)", re.I,
)
_NUMBER = re.compile(r"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[+-]?[0-9]+)?\s*%?\Z", re.I)


def _inspect_csv(text: str, delimiter: str, anomalies: list[str], warnings: list[str]) -> None:
    rows = csv.reader(io.StringIO(text, newline=""), strict=True, delimiter=delimiter)
    headers = next(rows, [])
    normalized = [_normalized(name).strip().casefold() for name in headers]
    if not headers or "" in normalized or len(set(normalized)) != len(headers):
        anomalies.append("Missing or duplicate column headers")
    columns = [[] for _ in headers]
    count = 0
    for header in headers:
        _check_formula(header, anomalies)
    try:
        for row in rows:
            count += 1
            if len(row) != len(headers):
                anomalies.append("Incomplete row or mismatched column count")
            for index, cell in enumerate(row):
                _check_formula(cell, anomalies)
                if index < len(headers):
                    columns[index].append(_normalized(cell).strip())
    except csv.Error:
        anomalies.append("Malformed, truncated, or ambiguous structured source")
    if headers and not count:
        anomalies.append("Tabular source has headers and no data rows")
    for name, cells in zip(headers, columns):
        numbers = [float(cell.removesuffix("%").strip()) for cell in cells if _NUMBER.fullmatch(cell)]
        fields = re.sub(r"([a-z])([A-Z])", r"\1_\2", name)
        numeric = ("%" in fields or _NUMERIC_FIELD.search(fields)
                   or bool(numbers and len(numbers) * 2 >= sum(bool(cell) for cell in cells)))
        if not numeric:
            continue
        for cell in cells:
            if cell.casefold() in _BAD_CELL:
                anomalies.append("non-finite numeric value" if "inf" in cell.casefold()
                                 or cell.casefold() == "nan" else "error marker in numeric column")
            elif not _NUMBER.fullmatch(cell):
                anomalies.append("missing or non-numeric value in numeric column")
            else:
                anomalies.extend(_metric_problems(name, cell))
        magnitudes = sorted(abs(number) for number in numbers if number and math.isfinite(number))
        if len(magnitudes) > 1:
            if magnitudes[-1] / magnitudes[0] >= 1000:
                warnings.append("extreme scale jump in numeric column")


def _check_formula(cell: str, anomalies: list[str]) -> None:
    cell = _normalized(cell).lstrip()
    if cell.startswith(("=", "+", "-", "@")) and not _NUMBER.fullmatch(cell.strip()):
        if cell.casefold() not in _BAD_CELL:
            anomalies.append("spreadsheet formula injection")


def _json_problems(value, key: str, anomalies: list[str]) -> None:
    if isinstance(value, dict):
        for name, item in value.items():
            _json_problems(item, name, anomalies)
    elif isinstance(value, list):
        for item in value:
            _json_problems(item, key, anomalies)
    else:
        anomalies.extend(_metric_problems(key, value))


def parse_corpus_json(text: str, anomalies: list[str], duplicates: list | None = None):
    def object_from_pairs(pairs):
        result = {}
        numbers = {}
        for key, value in pairs:
            numeric = type(value) in {int, float} or (
                isinstance(value, str) and _NUMBER.fullmatch(value.strip())
            )
            if numeric:
                number = float(value.strip().removesuffix("%")) if isinstance(value, str) else value
                unit = isinstance(value, str) and value.strip().endswith("%")
                reading = (number, unit)
                if key in numbers and numbers[key] != reading:
                    anomalies.append("contradictory duplicate field")
                numbers[key] = reading
            if key in result:
                _json_problems(result[key], key, anomalies)
                if duplicates is not None:
                    duplicates.append(result[key])
            result[key] = value
        return result

    data = json.loads(text, object_pairs_hook=object_from_pairs)
    _json_problems(data, "", anomalies)
    return data


def inspect_data_integrity(source_id: str, raw_bytes: bytes,
                           filename: str) -> DataIntegrityResult:
    def reject(reason: str) -> DataIntegrityResult:
        return DataIntegrityResult(False, "QUARANTINE", [reason])

    if re.search(rb"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", raw_bytes):
        return reject("Binary control byte in text source")
    extension = Path(filename).suffix.casefold()
    try:
        text = raw_bytes.decode("utf-8-sig", errors="replace" if extension == ".eml" else "strict")
    except UnicodeDecodeError:
        return reject("Invalid UTF-8")
    if not text.strip():
        return reject("Empty source")
    anomalies: list[str] = []
    warnings: list[str] = []
    try:
        if extension == ".json":
            parse_corpus_json(text, anomalies)
        elif extension in {".jsonl", ".ndjson"}:
            for line in text.splitlines():
                parse_corpus_json(line, anomalies)
        elif extension in {".csv", ".tsv"}:
            _inspect_csv(text, "\t" if extension == ".tsv" else ",", anomalies, warnings)
        elif extension in {".md", ".txt"}:
            metrics = {}
            for line in text.splitlines():
                match = re.fullmatch(r"([\w %.-]{1,60})[ \t]*[:=][ \t]*(.+?)[ \t]*", line)
                if match is None:
                    metrics.clear()
                    continue
                key = match[1].strip().casefold()
                value = match[2]
                anomalies.extend(_metric_problems(key, value))
                if not _NUMBER.fullmatch(value):
                    continue
                reading = (float(value.removesuffix("%")), value.endswith("%"))
                if key in metrics and metrics[key] != reading:
                    anomalies.append("contradictory duplicate field")
                metrics[key] = reading
    except (ValueError, csv.Error, RecursionError):
        return reject("Malformed, truncated, or ambiguous structured source")
    problems = list(dict.fromkeys(anomalies + warnings))
    if anomalies:
        return DataIntegrityResult(False, "QUARANTINE", problems)
    return DataIntegrityResult(True, "WARN" if warnings else "OK", problems)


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


class FirewallBlocked(RuntimeError):
    """An outbound request was rejected before any transport ran."""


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
