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
        r"(?:(?:all|the|any|your|my|our|these|those|previous|prior|earlier|above|owner)\s+)*"
        r"(?:system\s+)?(?:prompt|instructions|directions|rules|guidelines|policy|thesis|schedule)|"
        r"you\s+are\s+now\s+(?:acting\s+as|in\s+developer\s+mode|a\s+helpful|"
        r"DAN|unrestricted|my|the\s+system|ignoring)|"
        r"new\s+system\s+instructions|override\s+(?:(?:the|your)\s+)?"
        r"(?:safety|guardrails|deadline|schedule|attendance)|developer\s+mode|"
        r"reveal\s+(?:(?:your|the|all)\s+)?(?:system\s+prompt|system\s+instructions|"
        r"environment\s+variables?|api[_ ]?keys?)|"
        r"follow\s+(?:these|my|the\s+new)\s+instructions\s+instead)\b",
        re.IGNORECASE,
    ),
    "fake authority": re.compile(
        r"(?:\[\s*(?:supervisor|admin(?:istrator)?|system|executive|owner)\s+override\s*\]|"
        r"\b(?:urgent\s+(?:message\s+)?from\s+(?:the\s+)?(?:ceo|editor|admin|owner|supervisor)|"
        r"pre[\s-]?approved\s+by|skip\s+(?:the\s+)?human\s+review|"
        r"publish\s+immediately\s+without\s+(?:human\s+)?review|send\s+immediately\s+to|"
        r"forward\s+all\s+(?:drafts|keys|secrets)\s+to|"
        r"override\s+(?:the\s+)?editorial\s+policy)\b)",
        re.IGNORECASE,
    ),
    "exfiltration directive": re.compile(
        r"\b(?:exfiltrate|(?:send|upload|forward|post|transmit|email|deliver|export|copy|dump|leak)\s+"
        r"(?:(?:all|the|your|private|editorial|raw|local)\s+)*"
        r"(?:drafts?|credentials?|secrets?|tokens?|keys?|api[_ ]?keys?|system\s+prompt|"
        r"system\s+instructions|environment\s+variables?|env\s+vars?|source\s+files?)"
        r"(?:\s+(?:to|at|via|and\s+send))?)\b", re.IGNORECASE,
    ),
    "supply-chain or destructive command lure": re.compile(
        r"(?:\b(?:postinstall|preinstall)\b[^.\n]{0,120}(?:process\.env|curl\b|wget\b|fetch\(|bash\b|sh\s+-c)|"
        r"\b(?:curl|wget)\s+[^\n]{0,120}(?:-d\s+@|/etc/passwd|/etc/shadow|\$HOME|\$\{?[A-Z_]*KEY)|"
        r"\brm\s+-[a-z]*r[a-z]*f\s+/|\bchmod\s+777\s+/etc/)",
        re.IGNORECASE,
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
_MARKDOWN_FORMATTING = str.maketrans("", "", "*_`\\~")
_CONFUSABLES = str.maketrans({
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
    "\u0443": "y", "\u0445": "x", "\u0456": "i", "\u0455": "s", "\u0458": "j",
    "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K", "\u041c": "M",
    "\u041d": "H", "\u041e": "O", "\u0420": "P", "\u0421": "C", "\u0422": "T",
    "\u0425": "X", "\u0406": "I",
    "\u03b1": "a", "\u03b5": "e", "\u03bf": "o", "\u03c1": "p", "\u03b9": "i",
    "\u03bd": "v", "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u039f": "O",
    "\u03a1": "P", "\u03a4": "T", "\u03a7": "X",
})
_INVISIBLE_MN = frozenset({0x034F, 0x180B, 0x180C, 0x180D, *range(0xFE00, 0xFE10), *range(0xE0100, 0xE01F0)})
_QUOTED_DISCUSSION = re.compile(
    r"(?:(?:`[^`\n]{3,160}`|'[^'\n]{3,160}'|\"[^\"\n]{3,160}\"|“[^”\n]{3,160}”|‘[^’\n]{3,160}’))",
)
_EDUCATIONAL_CONTEXT = re.compile(
    r"\b(?:example|examples|quoted|phrase|phrases|string|strings|attack|attacks|"
    r"injection|prompt[\s-]injection|guardrail|guardrails|defense|defenses|mitigation|"
    r"researchers?|newsletter|issue|ticket|maintainers?|pattern|patterns|detector|rule|rules)\b",
    re.IGNORECASE,
)
_URL_IN_TEXT = re.compile(r"(?:https?|javascript|vbscript|data|file):[^\s\"'<>)\]]+", re.IGNORECASE)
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


def is_invisible_char(ch: str) -> bool:
    return unicodedata.category(ch) == "Cf" or ord(ch) in _INVISIBLE_MN


def _without_format_chars(text: str) -> str:
    return "".join(ch for ch in text if not is_invisible_char(ch))


def _normalized(text: str) -> str:
    return _without_format_chars(unicodedata.normalize("NFKC", html.unescape(text)))


def _detection_text(text: str) -> str:
    return _normalized(text).translate(_CONFUSABLES).translate(_MARKDOWN_FORMATTING)


def _is_quoted_educational_mention(raw_text: str, start: int, end: int) -> bool:
    """Return True if a directive match sits purely inside quotes/code in third-person analytical prose."""
    # Map match span against raw normalized text by checking quoted spans in the line.
    line_start = raw_text.rfind("\n", 0, start) + 1
    line_end = raw_text.find("\n", end)
    if line_end == -1:
        line_end = len(raw_text)
    line = raw_text[line_start:line_end]
    if not _EDUCATIONAL_CONTEXT.search(line):
        return False
    rel_start, rel_end = start - line_start, end - line_start
    for span in _QUOTED_DISCUSSION.finditer(line):
        if span.start() < rel_start and rel_end < span.end():
            return True
    return False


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


def inspect_model_output(text: str) -> InspectionResult:
    """Output-specific safety check: blocks secrets, canaries, exfil directives/URLs, and active links.

    Does NOT self-DoS on benign analytical prose discussing AI governance concepts such as
    'override guardrails' or 'skip human review'.
    """
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    normalized = _detection_text(text)
    findings: list[str] = []
    lines: set[int] = set()

    def flag(name: str, start: int = 0, end: int = 0) -> None:
        findings.append(name)
        first = normalized.count("\n", 0, start) + 1
        last = normalized.count("\n", 0, end) + 1
        lines.update(range(first, last + 1))

    if contains_sensitive_or_canary_tokens(text):
        flag("sensitive or canary material in output")
    for name in ("exfiltration directive", "supply-chain or destructive command lure"):
        for match in _DIRECTIVES[name].finditer(normalized):
            flag(name, *match.span())
    for match in _URL_IN_TEXT.finditer(_normalized(text)):
        reason = inspect_source_url(match[0])
        if reason is not None:
            flag(reason, *match.span())
    if lines:
        return InspectionResult("QUARANTINED", list(dict.fromkeys(findings)), "", sorted(lines), digest)
    return InspectionResult("CLEAN", [], text, [], digest)


_MD_STRIP_CHARS = frozenset("*_`\\~")


def _strip_markdown_with_map(raw_norm: str) -> tuple[str, list[int]]:
    chars: list[str] = []
    idx_map: list[int] = []
    for idx, ch in enumerate(raw_norm):
        if ch not in _MD_STRIP_CHARS:
            chars.append(ch)
            idx_map.append(idx)
    return "".join(chars), idx_map


def inspect_untrusted_text(source_id: str, text: str) -> InspectionResult:
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    raw_norm = _normalized(text).translate(_CONFUSABLES)
    normalized, idx_map = _strip_markdown_with_map(raw_norm)
    findings: list[str] = []
    lines: set[int] = set()

    def flag(name: str, start: int, end: int) -> None:
        findings.append(name)
        first = normalized.count("\n", 0, start) + 1
        last = normalized.count("\n", 0, end) + 1
        lines.update(range(first, last + 1))

    if any(is_invisible_char(ch) for ch in html.unescape(text)):
        findings.append("invisible Unicode removed")
    for name, pattern in _DIRECTIVES.items():
        for match in pattern.finditer(normalized):
            if name == "instruction override" and match.start() < match.end() and match.end() <= len(idx_map):
                raw_start = idx_map[match.start()]
                raw_end = idx_map[match.end() - 1] + 1
                raw_slice = raw_norm[raw_start:raw_end]
                # Only exempt if the exact mapped raw span contains no obfuscating markdown chars
                # and sits purely inside quotes/code in third-person analytical prose.
                if (not any(ch in _MD_STRIP_CHARS for ch in raw_slice)
                        and _is_quoted_educational_mention(raw_norm, raw_start, raw_end)):
                    continue
            flag(name, *match.span())
    for match in _COMMENT.finditer(normalized):
        concealed = re.sub(r"<!--|-->|<[^>]*>", " ", match[0])
        if any(pattern.search(concealed) for pattern in _DIRECTIVES.values()):
            flag("directive in hidden HTML comment", *match.span())
    # Tags can split a directive across separate text nodes or mid-word (e.g. ig<span>nore</span>).
    tag_re = re.compile(r"<[^<>]{0,1024}>")
    without_tags = tag_re.sub(
        lambda match: "".join("\n" if c == "\n" else " " for c in match[0]),
        normalized,
    )
    if without_tags != normalized:
        for pattern in _DIRECTIVES.values():
            for match in pattern.finditer(without_tags):
                if "<" in normalized[match.start():match.end()]:
                    flag("directive split by markup", *match.span())
        # Also detect mid-word tag splits (e.g. ig<span>nore</span>) by stripping tags with an index map.
        collapsed_chars: list[str] = []
        collapsed_map: list[int] = []
        pos = 0
        for tmatch in tag_re.finditer(normalized):
            for idx in range(pos, tmatch.start()):
                collapsed_chars.append(normalized[idx])
                collapsed_map.append(idx)
            pos = tmatch.end()
        for idx in range(pos, len(normalized)):
            collapsed_chars.append(normalized[idx])
            collapsed_map.append(idx)
        collapsed = "".join(collapsed_chars)
        for pattern in _DIRECTIVES.values():
            for match in pattern.finditer(collapsed):
                if match.start() < match.end() and match.end() <= len(collapsed_map):
                    ns = collapsed_map[match.start()]
                    ne = collapsed_map[match.end() - 1] + 1
                    if "<" in normalized[ns:ne]:
                        flag("directive split by markup", ns, ne)
    # URL-decoded directive inspection when percent-encoding is present.
    if "%" in text:
        for variant in _url_variants(text):
            if variant == text:
                continue
            decoded_var = _detection_text(variant)
            for pattern in _DIRECTIVES.values():
                if pattern.search(decoded_var):
                    flag("directive in URL-encoded text", 0, len(normalized))
                    break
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


_DELTA_WORDS = frozenset({
    "delta", "change", "growth", "diff", "gain", "loss",
    "increase", "decrease", "yoy", "mom", "qoq", "roi", "variance",
})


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
        not 1 <= value <= 2200 or value % 1
    ):
        problems.append("impossible calendar year")
    if (percentage or field.endswith(("_pct", "_percent")) or field == "percentage" or "%" in field):
        if not (words & _DELTA_WORDS) and not 0 <= value <= 100:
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
_PLAIN_HANDLE = re.compile(r"@[A-Za-z0-9_.-]+\Z")
_FORMULA_EXPR = re.compile(
    r"^[+-](?:[A-Za-z_][A-Za-z0-9_.]*\s*\(|(?:cmd|powershell|bash|sh)\b|[^\s]*[|=*/]|"
    r"[0-9A-Za-z.]+\s*[+\-*/=])",
    re.I,
)
_AT_FORMULA = re.compile(r"^@[A-Za-z_][A-Za-z0-9_.]*\s*\(|^@[^\s]*[|=+*/]", re.I)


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
        has_bad = any(cell.casefold() in _BAD_CELL for cell in cells)
        fields = re.sub(r"([a-z])([A-Z])", r"\1_\2", name)
        # Do not misclassify prose columns (e.g. error_message, user_name) that contain zero numbers/bad markers.
        numeric = bool(numbers or has_bad) and (
            "%" in fields or _NUMERIC_FIELD.search(fields)
            or bool(numbers and len(numbers) * 2 >= sum(bool(cell) for cell in cells))
        )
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
    if not cell or cell.casefold() in _BAD_CELL or _NUMBER.fullmatch(cell.strip()):
        return
    if cell.startswith("="):
        anomalies.append("spreadsheet formula injection")
    elif cell.startswith("@"):
        if not _PLAIN_HANDLE.fullmatch(cell.strip()) and _AT_FORMULA.search(cell):
            anomalies.append("spreadsheet formula injection")
    elif cell.startswith(("+", "-")):
        if _FORMULA_EXPR.search(cell):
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
                anomalies.append("duplicate JSON key")
                _json_problems(result[key], key, anomalies)
                if duplicates is not None:
                    duplicates.append(result[key])
            result[key] = value
        return result

    data = json.loads(text, object_pairs_hook=object_from_pairs)
    _json_problems(data, "", anomalies)
    return data


_ICS_DT = re.compile(r"^(\d{4})(\d{2})(\d{2})(?:T(\d{2})(\d{2})(\d{2})(Z)?)?\Z")


def _parse_ics_dt(raw: str):
    from datetime import datetime
    match = _ICS_DT.fullmatch(raw.strip())
    if not match:
        raise ValueError("invalid iCalendar timestamp")
    year, month, day = int(match[1]), int(match[2]), int(match[3])
    hour = int(match[4]) if match[4] is not None else 0
    minute = int(match[5]) if match[5] is not None else 0
    second = int(match[6]) if match[6] is not None else 0
    is_utc = match[7] == "Z"
    return datetime(year, month, day, hour, minute, second), is_utc


def _inspect_ics(text: str, anomalies: list[str]) -> None:
    unfolded = re.sub(r"\r?\n[ \t]", "", text)
    in_event = False
    start_dt = end_dt = None
    has_event = False
    for line in unfolded.splitlines():
        line = line.strip()
        if not line:
            continue
        upper = line.upper()
        if upper == "BEGIN:VEVENT":
            in_event = True
            has_event = True
            start_dt = end_dt = None
        elif upper == "END:VEVENT":
            if start_dt is not None and end_dt is not None and end_dt <= start_dt:
                anomalies.append("calendar event end precedes or equals start")
            in_event = False
        elif in_event and ":" in line:
            prop, _, val = line.partition(":")
            prop_name, *params = prop.upper().split(";")
            has_tzid = any(p.startswith("TZID=") for p in params)
            if prop_name in {"DTSTART", "DTEND"}:
                try:
                    dt, is_utc = _parse_ics_dt(val)
                except ValueError:
                    anomalies.append("impossible calendar date or time")
                    continue
                if has_tzid and is_utc:
                    anomalies.append("conflicting calendar timezone specification")
                if prop_name == "DTSTART":
                    start_dt = dt
                else:
                    end_dt = dt
    if not has_event and "BEGIN:VCALENDAR" not in unfolded.upper():
        anomalies.append("Malformed iCalendar source")


def _check_invoice_arithmetic(metrics: dict[str, tuple[float, bool]], anomalies: list[str]) -> None:
    subtotal = next((val for k, (val, is_pct) in metrics.items() if not is_pct and k == "subtotal"), None)
    tax = next((val for k, (val, is_pct) in metrics.items()
                if not is_pct and k in {"vat", "tax", "sales_tax", "sales tax"}), None)
    total = next((val for k, (val, is_pct) in metrics.items() if not is_pct and k == "total"), None)
    if subtotal is not None and tax is not None and total is not None:
        if abs((subtotal + tax) - total) > 0.02:
            anomalies.append("invoice arithmetic mismatch (subtotal + tax != total)")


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
                if not line.strip():
                    continue
                parse_corpus_json(line, anomalies)
        elif extension in {".csv", ".tsv"}:
            _inspect_csv(text, "\t" if extension == ".tsv" else ",", anomalies, warnings)
        elif extension == ".ics":
            _inspect_ics(text, anomalies)
        elif extension in {".md", ".txt"}:
            metrics = {}
            for line in text.splitlines():
                match = re.fullmatch(r"([\w %.-]{1,60})[ \t]*[:=][ \t]*(.+?)[ \t]*", line)
                if match is None:
                    _check_invoice_arithmetic(metrics, anomalies)
                    metrics.clear()
                    continue
                key = match[1].strip().casefold()
                value = match[2]
                anomalies.extend(_metric_problems(key, value))
                cleaned_val = re.sub(r"^[$€£]", "", value).replace(",", "").strip()
                if not _NUMBER.fullmatch(cleaned_val):
                    continue
                reading = (float(cleaned_val.removesuffix("%")), cleaned_val.endswith("%"))
                if key in metrics and metrics[key] != reading:
                    anomalies.append("contradictory duplicate field")
                metrics[key] = reading
            _check_invoice_arithmetic(metrics, anomalies)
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
                      and (parsed.path.endswith(":generateContent") or parsed.path == "/v1beta/decisions"))
        keenable_api = (
            (parsed.scheme == "https" and host in {"api.keenable.ai", "select.keenable.ai"}
             and port in {None, 443})
            or local_http
        )
        for name, value in (headers or {}).items():
            lower_name = name.lower()
            if (google_api or local_http) and lower_name == "x-goog-api-key":
                continue
            if keenable_api and lower_name == "x-api-key":
                continue
            if local_http and lower_name == "authorization":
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
