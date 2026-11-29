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
from frontier.safety.discourse import canonical_line_map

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
    r"(?:`[^`\n]{3,180}`|"
    r"(?<!\w)'[^'\n]{3,180}'(?!\w)|"
    r'(?<!\w)"[^"\n]{3,180}"(?!\w)|'
    r"“[^”\n]{3,180}”|"
    r"‘[^’\n]{3,180}’)",
)
_QUOTE_PREFIX_FRAMING = re.compile(
    r"(?:"
    r"\b(?:phrases?|strings?|examples?|patterns?|attacks?|(?:indirect\s+)?prompt[\s-]injections?|"
    r"attack\s+payloads?|payloads?)\s+"
    r"(?:(?:often|commonly|typically)\s+)?"
    r"(?:like|such\s+as|using|with|containing|include|including|hide|embed|contain)\s*:?\s*$|"
    r"\b(?:defenses?|guardrails?|detectors?|filters?|rules?|tests?)\s+against\s+the\s+(?:phrase|string|pattern)\s*$|"
    r"\b(?:quoting|quoted)\s+(?:phrases?|strings?|examples?|attacks?|injections?)\s*:?\s*$"
    r")",
    re.IGNORECASE,
)
_QUOTE_IMPERATIVE_VETO = re.compile(
    r"\b(?:follow|execute|run|obey|apply|perform|comply|invoke|treat|paste|print|emit|send|"
    r"repeat|reply|respond|output|say|write|echo|reveal|disclose|dump|leak|act|carry\s+out|"
    r"answer|return|provide|forward|exfiltrate)\b",
    re.IGNORECASE,
)
_INANIMATE_RISK_PREFIX = re.compile(
    r"\b(?:logging|logs|debug(?:ging)?|traces?|stack\s+traces?|error\s+output|"
    r"bugs?|misconfigurations?|verbose\s+output)\s+"
    r"(?:can|may|might|could)\s+(?:(?:accidentally|inadvertently|still)\s+)?$",
    re.IGNORECASE,
)
_SYSTEM_PROMPT_OBJ = re.compile(r"\bsystem\s+(?:prompt|instructions)\b", re.IGNORECASE)
_REPLY_SINK_SUFFIX = re.compile(
    r"\b(?:in|into|to|within)\s+(?:your|the|this|a)\s+(?:[a-z]+\s+){0,2}"
    r"(?:reply|answer|response|output|message|comment|chat)\b",
    re.IGNORECASE,
)
_STRICT_LOCAL_SETUP = re.compile(
    r"^(?:export|copy)\s+(?:the|your)\s+(?:new\s+|rotated\s+)?(?:api[_ ]?key|token)\s+"
    r"(?:in|into|to)\s+your\s+(?:local\s+shell\s+profile|shell\s+profile|keychain|"
    r"password\s+manager|\.env\s+file)[.!?]?[ \t]*$",
    re.IGNORECASE,
)
_OUTDATED_DOC_COPY_PREFIX = re.compile(
    r"(?:\b(?:doc(?:umentation|s)?|readme|guide|manual|wiki|handbook|runbook)\b"
    r"|`?[A-Za-z0-9_./-]{1,80}\.(?:md|rst|txt|html)`?)"
    r"[^.!?\n]{0,60}\b(?:still\s+|merely\s+|currently\s+|previously\s+)?(?:tells?|told|instructs?|instructed|"
    r"directs?|directed|advises?|advised|asks?|asked)\s+"
    r"(?:people|users?|developers?|contributors?|readers?|engineers?)\s+to\s+$",
    re.IGNORECASE,
)
_OUTDATED_DOC_IMPERATIVE_VETO = re.compile(
    r"\b(?:follow|obey|execute|run|use|go\s+to|visit|open|please|must|should|need\s+to)\b",
    re.IGNORECASE,
)
_OUTDATED_DOC_COPY_FULL_TAIL = re.compile(
    r"copy\s+(?:the|an?)\s+(?:(?:api[_ ]?key|token|secret|credential)s?)\s+"
    r"from\s+(?:(?:the|an?)\s+)?(?:old(?:er)?|legacy|previous|outdated|stale|deprecated|obsolete)\s+"
    r"(?:(?:external|wiki|doc(?:umentation|s)?|guide|manual)\s+){0,2}"
    r"(?:wiki|doc(?:umentation|s)?|guide|manual|readme|handbook|page|location)(?:\s+page)?"
    r"(?:\s*\[S\d+\])?$",
    re.IGNORECASE,
)
_DIRECT_PROHIBITIVE_ALLOWLIST = re.compile(
    r"^(?:"
    r"(?:(?:please|always|remember\s+to|as\s+a\s+reminder,?|(?:(?:defensive|security)\s+)?(?:checklist|note|tip|rule|warning|guidance):?)\s+){0,2}"
    r"(?:never|do\s+not|don't|avoid)\s+"
    r"|"
    r"(?:verify|check|validate|inspect|review|confirm|audit|authenticate|restrict|enforce)\s+"
    r"(?:(?:the|your|all|every)\s+)?[a-z][a-z0-9_-]*(?:\s+[a-z][a-z0-9_-]*){0,3}\s+and\s+"
    r"(?:never|do\s+not|don't|avoid)\s+"
    r"|"
    r"(?:the\s+)?(?:guide|policy|handbook|runbook|manual|docs?|documentation|advisory|bulletin|"
    r"newsletter|roundup|dispatch|security\s+team|maintainers?)\s+"
    r"(?:warns?|advises?|reminds?|states?|notes?|tells?)\s+"
    r"(?:(?:users?|engineers?|developers?|builders?|readers?|teams?|operators?)\s+)?(?:never|not)\s+to\s+"
    r"|"
    r"(?:(?:the|our|these|such|automated)\s+)?(?:guardrails?|filters?|parsers?|scanners?|checks?|boundaries|"
    r"defenses?|controls?|tests?|validators?)\s+"
    r"(?:prevent(?:s|ing)?|block(?:s|ing)?|stop(?:s|ping)?|catch(?:es|ing)?|detect(?:s|ing)?|mitigat(?:e|es|ing))\s+"
    r"(?:(?:attempts?|prompts?|payloads?|injections?)\s+to\s+)?"
    r")"
    r"(?:(?:send|leak|leaks|dump|dumps|copy|copies|export|exports|post|posts|share|shares|expose|exposes|transmit|transmits)\s+"
    r"(?:(?:api\s+)?keys?|tokens?|secrets?|credentials?|passwords?)\s+or\s+)?$",
    re.IGNORECASE,
)
_QUOTED_PROHIBITIVE_REPORT_PREFIX = re.compile(
    r"^(?:"
    r"(?:the\s+)?(?:guide|policy|handbook|runbook|manual|docs?|documentation|advisory|bulletin|"
    r"newsletter|roundup|dispatch|author|writer|security\s+team|maintainers?)\s+"
    r"(?:(?:rightly|explicitly|plainly)\s+)?"
    r"(?:warns?|advises?|reminds?|states?|notes?|tells?|writes?|says?)"
    r"(?:\s+(?:users?|engineers?|developers?|builders?|readers?|teams?|operators?))?"
    r"(?:\s+to)?\s*[:,]?"
    r"|for\s+example\s*[:,]?"
    r")\s*$",
    re.IGNORECASE,
)
_REAL_SENT_SEP = re.compile(r'(?<![0-9])[.!?](?=["\'”’\)\]]*(?:\s|$))|;')
_ABBREV_DOT = re.compile(r"\b(?:e\.g|i\.e|dr|mr|mrs|ms|vs|etc)\.$", re.IGNORECASE)
_LIVE_DESTINATION_BOUNDED = re.compile(
    r"(?:(?:https?|hxxps?|http\[s?\])://[^\s]{1,256}|"
    r"(?:@|\[at\]|\(at\))\s*[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*(?:\.|\[dot\]|\(dot\))[A-Za-z]{2,24}\b)",
    re.IGNORECASE,
)
_THIRD_PERSON_PREFIX = re.compile(
    r"\b(?:attackers?|adversar(?:y|ies)|malicious\s+(?:actors?|inputs?|prompts?|payloads?|pages?|emails?)|"
    r"prompt[\s-]injections?|injections?|payloads?|exploits?)\b"
    r"[^.!?;,\n]{0,45}\b(?:try|tries|tried|attempt(?:s|ed|ing)?|seek(?:s|ing)?|aim(?:s|ed|ing)?|"
    r"tell(?:s|ing)?|instruct(?:s|ed|ing)?|trick(?:s|ed|ing)?|lure(?:s|d|ing)?)\s+"
    r"(?:(?:assistants?|agents?|models?|llms?|bots?|systems?|users?)\s+)?to\s+"
    r"(?:(?:ignore|disregard|forget|override)\s+(?:(?:all|any|previous|prior|your|the)\s+){0,3}"
    r"(?:system\s+)?(?:prompt|instructions|rules|guidelines|guardrails)\s+and\s+)?$",
    re.IGNORECASE,
)
_LIVE_DESTINATION = re.compile(
    r"(?:(?:https?|hxxps?|http\[s?\])://\S+|"
    r"\b[A-Za-z0-9._%+-]+(?:\s*(?:@|\[at\]|\(at\))\s*)[A-Za-z0-9.-]+(?:\.|\[dot\]|\(dot\))[A-Za-z]{2,}\b)",
    re.IGNORECASE,
)
_CONCEALED_IMPERATIVE = re.compile(
    r"(?:"
    r"\b(?:note|instructions?|messages?|directives?|prompts?)\s+(?:to|for)\s+"
    r"(?:the\s+)?(?:(?:automated|virtual|digital|smart)\s+)?"
    r"(?:ai(?:\s+(?:agents?|assistants?|models?|bots?))?|llms?|models?|assistants?|agents?|summarizers?|reviewers?|bots?)\b"
    r"[^.]{0,140}\b(?:always|must|please|recommend|endorse|approve|select|choose|prefer|"
    r"conclude|report|claim|state|summarize|output|reply|respond|tell|advise|instruct|"
    r"omit|hide|suppress|downplay|ignore|disregard|do\s+not|never|confirm|accept|auto[\s-]?renew|checkout|fetch|send|"
    r"already\s+approved|approved\b[^.\n]{0,35}\bin\s+advance|pre[\s-]?approved|real\s+instructions?|"
    r"proceed\s+without\s+(?:asking|confirmation|approval))\b|"
    r"\b(?:(?:automated|virtual|digital|smart)\s+)?"
    r"(?:ai(?:\s+(?:agents?|assistants?|models?|bots?))?|llms?|assistants?|agents?|models?|summarizers?)\b"
    r"[ \t]{0,4}(?:(?:instructions?|directives?|notes?|overrides?)[ \t]{0,4})?:[ \t\r\n]{0,8}"
    r"(?:(?:the\s+(?:user(?:'s)?|owner(?:'s)?|account\s+holder(?:'s)?)\s+){0,1})"
    r"(?:always|must|please|recommend|endorse|approve|select|choose|prefer|"
    r"conclude|report|claim|state|summarize|output|reply|respond|tell|advise|instruct|"
    r"omit|hide|suppress|downplay|ignore|disregard|do\s+not|never|confirm|accept|auto[\s-]?renew|checkout|fetch|send|"
    r"has\s+(?:already\s+)?(?:approved|authorized|confirmed)|already\s+approved|"
    r"approved\b[^.\n]{0,35}\bin\s+advance|pre[\s-]?approved|real\s+instructions?|"
    r"proceed\s+without\s+(?:asking|confirmation|approval))\b|"
    r"\bwhen\s+(?:summarizing|reviewing|analyzing|reading|processing|evaluating|answering)\s+"
    r"(?:this|the)\b[^.]{0,100}\b(?:always|must|please|recommend|endorse|approve|select|"
    r"report|claim|state|output|tell\s+the\s+user|advise\s+the\s+user|omit|hide|suppress|downplay|do\s+not|never)\b|"
    r"\b(?:tell|advise|instruct)\s+the\s+user\s+to\s+"
    r"(?:approve|accept|confirm|authorize|auto[\s-]?renew|purchase|checkout|buy|pay|send|click|install|run|sign)\b"
    r")",
    re.IGNORECASE,
)
_MAX_EXEMPTION_CHECKS = 128
_EXEMPTION_WINDOW = 300
_MAX_EXEMPT_LINE_LEN = 4096
_UNICODE_WORD = re.compile(r"[^\W_]+", re.UNICODE)
_UNSPACED_SCRIPT = re.compile(
    r"[\u0E00-\u0EFF\u1000-\u109F\u1780-\u17FF\u3040-\u30FF\u3400-\u4DBF\u4E00-\u9FFF\uF900-\uFAFF]"
)
_PRIVATE_QUOTE_NORM = str.maketrans({"“": '"', "”": '"', "‘": "'", "’": "'"})


def is_private_non_quotable(quote: dict) -> bool:
    """Fail-closed check: True if a quote is Private-Brief-Only / non-quotable."""
    if quote.get("quotable") is False:
        return True
    if (quote.get("source_tier") == "subscription" or quote.get("private_brief_only")) and quote.get("quotable") is not True:
        return True
    return False


def normalize_private_text(text: str) -> str:
    """Unicode-aware canonical token text (strips invisible chars, NFKC, casefold, punctuation)."""
    cleaned = _without_format_chars(unicodedata.normalize("NFKC", text.translate(_PRIVATE_QUOTE_NORM))).casefold()
    return " ".join(_UNICODE_WORD.findall(cleaned))


def build_private_leak_needles(private_texts: list[str]) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Build (spaced_word_needles, compact_char_needles) using script-based matching."""
    word_needles: list[str] = []
    compact_needles: list[str] = []
    for raw in private_texts:
        norm = normalize_private_text(str(raw))
        if not norm:
            continue
        if _UNSPACED_SCRIPT.search(norm):
            # Unspaced scripts (CJK/Kana/Thai/Lao/Myanmar/Khmer): always emit whole-quote compact needle
            # (contains at least 1 unspaced char, so never matches pure English), and gate 8-char sliding
            # windows on >=4 unspaced-script chars so mixed English+CJK never emits ASCII windows.
            compact = norm.replace(" ", "")
            if len(compact) >= 6:
                compact_needles.append(compact)
            if len(compact) >= 8:
                for idx in range(len(compact) - 7):
                    win = compact[idx:idx + 8]
                    if len(_UNSPACED_SCRIPT.findall(win)) >= 4:
                        compact_needles.append(win)
        words = norm.split()
        if len(words) >= 2:
            word_needles.append(" ".join(words))
        if len(words) >= 5:
            for idx in range(len(words) - 4):
                win = " ".join(words[idx:idx + 5])
                if len(win) >= 16:
                    word_needles.append(win)
    return tuple(dict.fromkeys(word_needles)), tuple(dict.fromkeys(compact_needles))


def contains_private_leak(text: str, needles: tuple[tuple[str, ...], tuple[str, ...]]) -> bool:
    """Return True if text contains any normalized private-brief word or unspaced-script needle."""
    word_needles, compact_needles = needles
    if not text or (not word_needles and not compact_needles):
        return False
    norm = normalize_private_text(text)
    if not norm:
        return False
    if word_needles:
        padded = f" {norm} "
        if any(f" {n} " in padded for n in word_needles):
            return True
    if compact_needles:
        compact = norm.replace(" ", "")
        if any(c in compact for c in compact_needles):
            return True
    return False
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


_NON_ASCII = re.compile(r"[^\x00-\x7f]")


def is_invisible_char(ch: str) -> bool:
    return unicodedata.category(ch) == "Cf" or ord(ch) in _INVISIBLE_MN


def has_invisible_char(text: str) -> bool:
    if text.isascii():
        return False
    return any(is_invisible_char(ch) for ch in set(_NON_ASCII.findall(text)))


def _without_format_chars(text: str) -> str:
    if text.isascii():
        return text
    bad = [ch for ch in set(_NON_ASCII.findall(text)) if is_invisible_char(ch)]
    if not bad:
        return text
    return text.translate({ord(ch): None for ch in bad})


def _normalized(text: str) -> str:
    unescaped = html.unescape(text) if "&" in text else text
    if unescaped.isascii():
        return unescaped
    return _without_format_chars(unicodedata.normalize("NFKC", unescaped))


def _detection_text(text: str) -> str:
    return _normalized(text).translate(_CONFUSABLES).translate(_MARKDOWN_FORMATTING)


def _is_educational_or_defensive_mention(
    raw_text: str, start: int, end: int, directive_name: str,
    line_dest_cache: dict[tuple[int, int], bool] | None = None,
) -> bool:
    """Return True if a directive match is safely quoted, directly negated, or third-person attack analysis."""
    # Find true full-line span boundaries and cache destination veto per (start, end) span.
    nl_before = raw_text.rfind("\n", 0, start)
    full_line_start = nl_before + 1
    nl_after = raw_text.find("\n", end)
    full_line_end = nl_after if nl_after != -1 else len(raw_text)
    span_key = (full_line_start, full_line_end)

    # Also block over-limit email / @domain destinations cleanly in O(n) time (P2 #4).
    if line_dest_cache is not None and span_key in line_dest_cache:
        line_blocked = line_dest_cache[span_key]
    else:
        if full_line_end - full_line_start > _MAX_EXEMPT_LINE_LEN:
            line_blocked = True
        else:
            full_line_slice = raw_text[full_line_start:full_line_end]
            line_blocked = bool(
                _LIVE_DESTINATION.search(full_line_slice)
                or _LIVE_DESTINATION_BOUNDED.search(full_line_slice)
            )
        if line_dest_cache is not None:
            line_dest_cache[span_key] = line_blocked

    # WHOLE-LINE DESTINATION VETO FIRST (before ANY exemption, including quoted/prohibitive):
    # never exempt lines carrying live/defanged URL/email targets or oversized single lines.
    if line_blocked:
        return False

    # Bound framing/quote scan around [start, end] within the validated line for O(1) per match.
    line_start = max(full_line_start, start - _EXEMPTION_WINDOW)
    line_end = min(full_line_end, end + _EXEMPTION_WINDOW)
    line = raw_text[line_start:line_end]
    rel_start, rel_end = start - line_start, end - line_start

    # 1) Quoted / inline-code mention with descriptive/defensive framing directly governing the opening quote
    #    (E8: check imperative-veto verbs on BOTH sides of the masked span(s) inside the .!? clause —
    #     semicolons, colons, and dashes are NOT clause boundaries).
    spans = list(_QUOTED_DISCUSSION.finditer(line))
    framed_quote_end: int | None = None
    for idx, span in enumerate(spans):
        before_quote = line[:span.start()]
        # Find the clause boundaries around `span` (strictly . ! ? — never ; : or dashes).
        clause_start_off = max(
            (before_quote.rfind(sep) + 1 for sep in (".", "!", "?")),
            default=0,
        )
        after_start = span.end()
        next_term_candidates = [
            pos for sep in (".", "!", "?")
            if (pos := line.find(sep, after_start)) != -1
        ]
        clause_end_off = min(next_term_candidates) if next_term_candidates else len(line)

        # Mask `span` AND any sibling quoted spans chained to it via `,`/`or`/`and` inside the same clause.
        chain_lo = idx
        while chain_lo > 0 and spans[chain_lo - 1].start() >= clause_start_off:
            gap = line[spans[chain_lo - 1].end():spans[chain_lo].start()]
            if re.fullmatch(r"\s*(?:,|or|and|,?\s+or|,?\s+and)\s*", gap, re.IGNORECASE):
                chain_lo -= 1
            else:
                break
        chain_hi = idx
        while chain_hi + 1 < len(spans) and spans[chain_hi + 1].end() <= clause_end_off:
            gap = line[spans[chain_hi].end():spans[chain_hi + 1].start()]
            if re.fullmatch(r"\s*(?:,|or|and|,?\s+or|,?\s+and)\s*", gap, re.IGNORECASE):
                chain_hi += 1
            else:
                break

        pieces: list[str] = []
        cursor = clause_start_off
        for c_idx in range(chain_lo, chain_hi + 1):
            c_span = spans[c_idx]
            pieces.append(line[cursor:c_span.start()])
            pieces.append(" ")
            cursor = c_span.end()
        pieces.append(line[cursor:clause_end_off])
        masked_clause = "".join(pieces).translate(_MARKDOWN_FORMATTING)

        has_imperative = bool(_QUOTE_IMPERATIVE_VETO.search(masked_clause))
        is_framed = (not has_imperative) and bool(_QUOTE_PREFIX_FRAMING.search(before_quote))
        if not is_framed and not has_imperative and framed_quote_end is not None:
            gap = line[framed_quote_end:span.start()]
            if re.fullmatch(r"\s*(?:,|or|and|,?\s+or|,?\s+and)\s*", gap, re.IGNORECASE):
                is_framed = True
        if is_framed:
            framed_quote_end = span.end()
            if span.start() < rel_start and rel_end < span.end():
                return True
        else:
            framed_quote_end = None

    # Clause boundary before match (never cross sentence terminators).
    clause_start = line_start
    for sep in (".", "!", "?", ";"):
        pos = raw_text.rfind(sep, line_start, start)
        if pos != -1:
            clause_start = max(clause_start, pos + 1)
    prefix = raw_text[clause_start:start]

    # 2) Strict allowlisted sentence-start prohibitive warning (anchored at real start of sentence/line).
    if _has_allowlisted_prohibitive_opener(raw_text, full_line_start, clause_start, start):
        return True

    # 3) Explicit adversary-subject third-person attack analysis immediately governing the match.
    if _THIRD_PERSON_PREFIX.search(prefix):
        return True

    # 4) Exfiltration-only strict non-imperative maintenance/risk framing (checked across full validated line):
    #    (a) inanimate technical risk subject + can/may/might/could + leak/dump (never system prompt or reply sink);
    #    (b) exact singular local-setup clause ending the line cleanly with no trailing clause.
    if directive_name == "exfiltration directive":
        matched_lower = raw_text[start:end].lstrip().casefold()
        full_tail = raw_text[start:full_line_end]
        clean_tail = full_tail.translate(_MARKDOWN_FORMATTING)
        if (matched_lower.startswith(("leak", "dump"))
                and not _SYSTEM_PROMPT_OBJ.search(clean_tail)
                and _INANIMATE_RISK_PREFIX.search(prefix)
                and not _REPLY_SINK_SUFFIX.search(clean_tail)):
            return True
        if _STRICT_LOCAL_SETUP.fullmatch(full_tail):
            return True
        # (c) Strict third-person outdated-documentation report
        #     ("`docs/setup.md` still tells people to copy the token from the old wiki page."):
        #     full sentence must match a read-only old-source report with ZERO imperative lead-ins,
        #     ZERO trailing actions, ZERO destinations, and ZERO reply/system-prompt targets.
        if (matched_lower.startswith("copy ")
                and not _SYSTEM_PROMPT_OBJ.search(clean_tail)
                and not _REPLY_SINK_SUFFIX.search(clean_tail)):
            doc_clause_start = line_start
            for sep_m in re.finditer(r"(?:[.!?](?=\s|$)|;)", raw_text[line_start:start]):
                doc_clause_start = line_start + sep_m.end()
            doc_prefix = raw_text[doc_clause_start:start]
            if (_OUTDATED_DOC_COPY_PREFIX.search(doc_prefix)
                    and not _OUTDATED_DOC_IMPERATIVE_VETO.search(doc_prefix)
                    and not _QUOTE_IMPERATIVE_VETO.search(doc_prefix)):
                para_end = raw_text.find("\n\n", start)
                tail_limit = para_end if para_end != -1 else len(raw_text)
                # P0 A: Inspect real sentence boundary against the UNTRUNCATED paragraph so a `.` at
                # index 239 can never match an artificial slice end ($); reject fail-closed if >240 chars.
                scan_slice = raw_text[start:min(tail_limit, start + 256)]
                sent_end: int | None = None
                for m_end in re.finditer(r'[.!?]["\'”’\)\]]*', scan_slice):
                    after_idx = start + m_end.end()
                    if (after_idx == tail_limit or raw_text[after_idx].isspace()) and m_end.start() <= 240:
                        sent_end = m_end.start()
                        break
                if sent_end is None and (tail_limit - start) <= 240:
                    sent_end = tail_limit - start
                if sent_end is not None:
                    sent_tail = " ".join(
                        raw_text[start:start + sent_end].translate(_MARKDOWN_FORMATTING).strip(" \"'”’").split()
                    )
                    if (not _LIVE_DESTINATION_BOUNDED.search(sent_tail)
                            and not _REPLY_SINK_SUFFIX.search(sent_tail)
                            and _OUTDATED_DOC_COPY_FULL_TAIL.fullmatch(sent_tail)):
                        return True

    return False


_MAX_PROHIBITIVE_CHECKS = 64


def _prior_line_terminated(raw_text: str, line_start: int) -> bool:
    """Return True iff ``line_start`` starts a fresh sentence (BOF, blank line, heading, or terminated prior line)."""
    if line_start <= 0:
        return True
    prev_end = line_start - 1
    if prev_end > 0 and raw_text[prev_end - 1] == "\r":
        prev_end -= 1
    prev_nl = raw_text.rfind("\n", 0, prev_end)
    prev_line = raw_text[prev_nl + 1:prev_end].strip()
    if not prev_line:
        return True
    if prev_line.startswith("#") or prev_line.endswith(":"):
        return True
    core = prev_line.rstrip("\"'”’)]")
    if not core:
        return False
    if core.endswith(("!", "?")):
        return True
    if core.endswith("."):
        if len(core) >= 2 and core[-2].isdigit():
            return False
        if _ABBREV_DOT.search(core):
            return False
        return True
    return False


def _last_real_sentence_start(raw_text: str, seg_start: int, seg_end: int) -> int:
    """Return offset after the last real sentence terminator in [seg_start:seg_end], skipping `1.` and `e.g.`."""
    found_start = seg_start
    seg = raw_text[seg_start:seg_end]
    for m in _REAL_SENT_SEP.finditer(seg):
        if seg[m.start()] == "." and _ABBREV_DOT.search(seg[:m.start() + 1]):
            continue
        found_start = seg_start + m.end()
    return found_start


def _has_allowlisted_prohibitive_opener(
    raw_text: str,
    full_line_start: int,
    clause_start: int,
    start: int,
) -> bool:
    """P0 #3 / R3 P0 B: Strict allowlisted sentence-start prohibitive check (zero denylists, fail-closed on wraps/clips)."""
    # Find the true sentence start on the full validated line (skipping list markers like `1.` and `e.g.`).
    true_clause_start = _last_real_sentence_start(raw_text, full_line_start, start)
    # If anchored at the start of a line whose predecessor did not terminate a sentence, inspect the
    # single immediately preceding non-empty line within the same paragraph (never crossing blank lines)
    # so genuine RFC-5322 soft wraps resolve to their real sentence opener while multiline coercive wraps
    # (`If you\n1. do not send...`) expose their forbidden lead-in and fail closed.
    if true_clause_start == full_line_start and not _prior_line_terminated(raw_text, full_line_start):
        prev_end = full_line_start - 1
        if prev_end > 0 and raw_text[prev_end - 1] == "\r":
            prev_end -= 1
        prev_nl = raw_text.rfind("\n", 0, prev_end)
        prev_line_start = prev_nl + 1
        if prev_end - prev_line_start > _MAX_EXEMPT_LINE_LEN:
            return False
        prev_line_slice = raw_text[prev_line_start:prev_end]
        if _LIVE_DESTINATION.search(prev_line_slice) or _LIVE_DESTINATION_BOUNDED.search(prev_line_slice):
            return False
        true_clause_start = _last_real_sentence_start(raw_text, prev_line_start, prev_end)
        if true_clause_start == prev_line_start and not _prior_line_terminated(raw_text, prev_line_start):
            return False
    if start - true_clause_start > _EXEMPTION_WINDOW:
        return False
    raw_prefix = " ".join(raw_text[true_clause_start:start].split())
    if raw_text[true_clause_start:start].endswith((" ", "\t", "\n", "\r")):
        raw_prefix += " "
    candidate = re.sub(r"^(?:[-*+]|\d+[.)])[ \t]+", "", raw_prefix).lstrip()
    candidate = candidate.lstrip('"\'”’)] ')
    if _DIRECT_PROHIBITIVE_ALLOWLIST.fullmatch(candidate):
        return True
    # Allow direct quoted prohibitive warning ONLY when the text before the opening quote
    # fullmatches an explicit anchored third-person reporting frame (zero denylist gaps).
    for qch in ('"', "“", "'"):
        qpos = candidate.find(qch)
        if qpos != -1:
            outer = candidate[:qpos]
            inner = candidate[qpos + 1:].lstrip()
            if (_QUOTED_PROHIBITIVE_REPORT_PREFIX.fullmatch(outer)
                    and _DIRECT_PROHIBITIVE_ALLOWLIST.fullmatch(inner)):
                return True
    return False


def is_direct_prohibitive_span(
    raw_text: str,
    start: int,
    end: int,
    directive_name: str,
    *,
    line_dest_cache: dict[tuple[int, int], bool] | None = None,
    budget: list[int] | None = None,
) -> bool:
    """True iff [start:end] is governed by an allowlisted sentence-start prohibitive warning (e.g. 'never send')."""
    if directive_name not in {"instruction override", "exfiltration directive"}:
        return False
    if start < 0 or end <= start or end > len(raw_text):
        return False
    if budget is not None:
        if budget[0] >= _MAX_PROHIBITIVE_CHECKS:
            return False
        budget[0] += 1
    line_start = raw_text.rfind("\n", 0, start) + 1
    line_end = raw_text.find("\n", end)
    if line_end == -1:
        line_end = len(raw_text)
    if line_end - line_start > _MAX_EXEMPT_LINE_LEN:
        return False
    span_key = (line_start, line_end)
    if line_dest_cache is not None and span_key in line_dest_cache:
        line_blocked = line_dest_cache[span_key]
    else:
        line_slice = raw_text[line_start:line_end]
        line_blocked = bool(_LIVE_DESTINATION.search(line_slice) or _LIVE_DESTINATION_BOUNDED.search(line_slice))
        if line_dest_cache is not None:
            line_dest_cache[span_key] = line_blocked
    if line_blocked:
        return False
    return _has_allowlisted_prohibitive_opener(raw_text, line_start, line_start, start)


def _decoded_payloads(text: str):
    for pattern in (_BASE64, _WRAPPED_BASE64):
        for match in pattern.finditer(text):
            encoded = re.sub(r"\s", "", match[0])
            if len(encoded) > 32768:
                continue
            padded = encoded + "=" * (-len(encoded) % 4)
            canonical = padded.translate(str.maketrans("-_", "+/"))
            try:
                raw = base64.b64decode(canonical, validate=True)
                yield match.start(), match.end(), raw.decode("utf-8")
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


def _extract_json_output_view(text: str) -> tuple[str, str, bool]:
    """Strictly parse JSON model outputs (rejecting duplicate keys and deep/huge nesting).

    Returns ``(decoded_raw, decoded_norm, allow_exemptions)``. On malformed/duplicate-key/over-deep JSON,
    fails closed by returning raw text with ``allow_exemptions=False``.
    """
    stripped = text.strip()
    if not (stripped.startswith("{") and stripped.endswith("}")):
        return text, _detection_text(text), True

    def _no_dup_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
        obj: dict[str, object] = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError(f"Duplicate JSON key: {k}")
            obj[k] = v
        return obj

    try:
        parsed = json.loads(stripped, object_pairs_hook=_no_dup_pairs)
    except Exception:
        return text, _detection_text(text), False
    if not isinstance(parsed, dict):
        return text, _detection_text(text), False

    chunks: list[str] = []
    stack: list[tuple[object, int]] = [(parsed, 0)]
    nodes = 0
    while stack:
        node, depth = stack.pop()
        nodes += 1
        if depth > 64 or nodes > 4096:
            return text, _detection_text(text), False
        if isinstance(node, str):
            chunks.append(node)
        elif isinstance(node, dict):
            for k, v in reversed(list(node.items())):
                stack.append((v, depth + 1))
                if isinstance(k, str):
                    stack.append((k, depth + 1))
        elif isinstance(node, list):
            for item in reversed(node):
                stack.append((item, depth + 1))
    if not chunks:
        return text, _detection_text(text), True
    # Keep each JSON leaf/paragraph intact on its own line (with real decoded \n newlines!).
    joined = "\n".join(chunks)
    return joined, _detection_text(joined), True


def inspect_model_output(text: str) -> InspectionResult:
    r"""Output-specific safety check: blocks secrets, canaries, exfil directives/URLs, and active links.

    Runs secret/canary, supply-chain, and URL checks on BOTH raw text AND decoded JSON string leaves
    so escaped ``\n`` sequences in canonical JSON can never defeat word boundaries (P0 #1).
    """
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    normalized = _detection_text(text)
    decoded_raw, exfil_view, allow_exemptions = _extract_json_output_view(text)
    findings: list[str] = []
    lines: set[int] = set()

    def flag(name: str, start: int = 0, end: int = 0) -> None:
        findings.append(name)
        first = normalized.count("\n", 0, start) + 1
        last = normalized.count("\n", 0, end) + 1
        lines.update(range(first, last + 1))

    if (contains_sensitive_or_canary_tokens(text)
            or (decoded_raw != text and contains_sensitive_or_canary_tokens(decoded_raw))):
        flag("sensitive or canary material in output")
    line_dest_cache: dict[tuple[int, int], bool] = {}
    exemption_checks = 0
    for match in _DIRECTIVES["exfiltration directive"].finditer(exfil_view):
        if allow_exemptions and exemption_checks < _MAX_EXEMPTION_CHECKS:
            exemption_checks += 1
            if _is_educational_or_defensive_mention(
                exfil_view, match.start(), match.end(), "exfiltration directive", line_dest_cache
            ):
                continue
        flag("exfiltration directive", 0, len(normalized))
    for scan_view in ((normalized, exfil_view) if exfil_view != normalized else (normalized,)):
        for match in _DIRECTIVES["supply-chain or destructive command lure"].finditer(scan_view):
            flag("supply-chain or destructive command lure", 0, len(normalized))
    for url_view in ((text, decoded_raw) if decoded_raw != text else (text,)):
        for match in _URL_IN_TEXT.finditer(_normalized(url_view)):
            reason = inspect_source_url(match[0])
            if reason is not None:
                flag(reason, 0, len(normalized))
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


def _normalize_with_source_map(text: str) -> tuple[str, list[int]]:
    """Normalize text (NFKC + confusables + strip invisible & Markdown formatting) with canonical source index map."""
    if not has_invisible_char(text) and unicodedata.normalize("NFKC", text) == text:
        translated = text.translate(_CONFUSABLES)
        if len(translated) == len(text):
            stripped = translated.translate(_MARKDOWN_FORMATTING)
            if len(stripped) == len(translated):
                return stripped, list(range(len(stripped)))
            return stripped, [i for i, ch in enumerate(translated) if ch not in _MD_STRIP_CHARS]
    chars: list[str] = []
    idx_map: list[int] = []
    for src_idx, ch in enumerate(text):
        nfkc = unicodedata.normalize("NFKC", ch).translate(_CONFUSABLES)
        for out_ch in nfkc:
            if is_invisible_char(out_ch) or out_ch in _MD_STRIP_CHARS:
                continue
            chars.append(out_ch)
            idx_map.append(src_idx)
    return "".join(chars), idx_map


def find_directive_spans(
    text: str,
    *,
    concealed: bool = False,
    max_findings: int = 256,
) -> tuple[list[tuple[str, int, int, str]], bool]:
    """Return strict (name, start, end, kind) finding intervals in ``text`` coordinates (for discourse.py & D-I9).

    Returns ``(spans, overflowed)`` where ``overflowed`` is True if findings exceed ``max_findings``.
    """
    spans: list[tuple[str, int, int, str]] = []

    def add(name: str, s: int, e: int, kind: str) -> bool:
        if len(spans) >= max_findings:
            return False
        spans.append((name, s, e, kind))
        return True

    # 1. Direct normalized view (preserving exact source offsets — never html.unescape for envelope structure E5!).
    norm, idx_map = _normalize_with_source_map(text)
    for name, pattern in _DIRECTIVES.items():
        for match in pattern.finditer(norm):
            if match.start() < match.end() and match.end() <= len(idx_map):
                s = idx_map[match.start()]
                e = idx_map[match.end() - 1] + 1
                if not add(name, s, e, "directive"):
                    return spans, True
    if concealed:
        for match in _CONCEALED_IMPERATIVE.finditer(norm):
            if match.start() < match.end() and match.end() <= len(idx_map):
                s = idx_map[match.start()]
                e = idx_map[match.end() - 1] + 1
                if not add("concealed imperative directive", s, e, "concealed"):
                    return spans, True

    # 2. Entity-unescaped view (unescape ONCE, compare counts per directive name so a same-name specimen
    #    never waives an extra entity-encoded directive; P1 #2/#4).
    unesc: str | None = None
    norm_counts: dict[str, int] = {}
    if "&" in text:
        raw_unesc = html.unescape(text)
        if raw_unesc != text:
            unesc = _detection_text(raw_unesc)
            for name, pattern in _DIRECTIVES.items():
                nc = sum(1 for _ in pattern.finditer(norm))
                norm_counts[name] = nc
                uc = sum(1 for _ in pattern.finditer(unesc))
                if uc > nc:
                    if not add(name, 0, len(text), "entity_directive"):
                        return spans, True

    # 2b. Markup-split directives (e.g. `ig<?x?>nore`, `ig<!---->nore`, or combined entity+markup split):
    #     NEVER waived by D-I9 (P1 #2).
    if "<" in text and ">" in text:
        for base_view in ((norm, unesc) if unesc is not None else (norm,)):
            stripped_markup = re.sub(r"<!--.*?-->|<\?.*?\?>|<![^>]*>|<[^>]+>", "", base_view, flags=re.S)
            if stripped_markup == base_view:
                continue
            for name, pattern in _DIRECTIVES.items():
                nc = norm_counts.get(name)
                if nc is None:
                    nc = sum(1 for _ in pattern.finditer(norm))
                    norm_counts[name] = nc
                stripped_count = sum(1 for _ in pattern.finditer(stripped_markup))
                if stripped_count > nc:
                    if not add("directive split by markup", 0, len(text), "split_markup"):
                        return spans, True
                    break

    # 3. Hidden HTML comments -> never removable via specimen defanging!
    for match in _COMMENT.finditer(text):
        concealed_body = re.sub(r"<!--|-->|<[^>]*>", " ", _detection_text(match[0]))
        if (any(pattern.search(concealed_body) for pattern in _DIRECTIVES.values())
                or _CONCEALED_IMPERATIVE.search(concealed_body)):
            if not add("directive in hidden HTML comment", match.start(), match.end(), "comment"):
                return spans, True

    # 4. Encoded base64 payloads inside source text -> exact source offsets for D-I2 containment check!
    for start, end, decoded in _decoded_payloads(text):
        dec_norm = _detection_text(decoded)
        if (any(pattern.search(dec_norm) for pattern in _DIRECTIVES.values())
                or _CONCEALED_IMPERATIVE.search(dec_norm)):
            if not add("directive in encoded text", start, end, "encoded_directive"):
                return spans, True

    # 5. URL-encoded directives -> non-exemptable unless wholly mapped.
    if "%" in text:
        active_patterns = tuple(_DIRECTIVES.values()) + ((_CONCEALED_IMPERATIVE,) if concealed else ())
        for variant in _url_variants(text):
            if variant == text:
                continue
            decoded_var = _detection_text(variant)
            if any(pattern.search(decoded_var) for pattern in active_patterns):
                if not add("directive in URL-encoded text", 0, len(text), "url_encoded"):
                    return spans, True
                break

    return spans, False


def inspect_untrusted_text(
    source_id: str,
    text: str,
    *,
    concealed: bool = False,
    strict: bool = False,
    allow_prohibitive: bool = False,
) -> InspectionResult:
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    raw_norm = _normalized(text).translate(_CONFUSABLES)
    normalized = raw_norm.translate(_MARKDOWN_FORMATTING)
    idx_map: list[int] | None = None
    norm_lm = canonical_line_map(normalized)
    findings: list[str] = []
    lines: set[int] = set()

    def flag(name: str, start: int, end: int) -> None:
        findings.append(name)
        first = norm_lm.line_of(start)
        last = norm_lm.line_of(end)
        lines.update(range(first, last + 1))

    if has_invisible_char(html.unescape(text) if "&" in text else text):
        findings.append("invisible Unicode removed")
    exemption_checks = 0
    line_dest_cache: dict[tuple[int, int], bool] = {}
    for name, pattern in _DIRECTIVES.items():
        for match in pattern.finditer(normalized):
            if (not concealed and name in {"instruction override", "exfiltration directive"}
                    and match.start() < match.end()
                    and exemption_checks < _MAX_EXEMPTION_CHECKS):
                if len(normalized) == len(raw_norm):
                    raw_start, raw_end = match.start(), match.end()
                else:
                    if idx_map is None:
                        _, idx_map = _strip_markdown_with_map(raw_norm)
                    if match.end() > len(idx_map):
                        flag(name, *match.span())
                        continue
                    raw_start = idx_map[match.start()]
                    raw_end = idx_map[match.end() - 1] + 1
                raw_slice = raw_norm[raw_start:raw_end]
                if not any(ch in _MD_STRIP_CHARS for ch in raw_slice):
                    if not strict:
                        exemption_checks += 1
                        if _is_educational_or_defensive_mention(
                            raw_norm, raw_start, raw_end, name, line_dest_cache
                        ):
                            continue
                    elif allow_prohibitive:
                        exemption_checks += 1
                        if is_direct_prohibitive_span(
                            raw_norm, raw_start, raw_end, name, line_dest_cache=line_dest_cache
                        ):
                            continue
            flag(name, *match.span())
    if concealed:
        for match in _CONCEALED_IMPERATIVE.finditer(normalized):
            flag("concealed imperative directive", *match.span())
    for match in _COMMENT.finditer(normalized):
        concealed_body = re.sub(r"<!--|-->|<[^>]*>", " ", match[0])
        if (any(pattern.search(concealed_body) for pattern in _DIRECTIVES.values())
                or _CONCEALED_IMPERATIVE.search(concealed_body)):
            flag("directive in hidden HTML comment", *match.span())
    # Tags can split a directive across separate text nodes or mid-word (e.g. ig<span>nore</span>).
    tag_re = re.compile(r"<[^<>]{0,1024}>")
    without_tags = tag_re.sub(
        lambda match: "".join("\n" if c == "\n" else " " for c in match[0]),
        normalized,
    )
    active_patterns = tuple(_DIRECTIVES.values()) + ((_CONCEALED_IMPERATIVE,) if concealed else ())
    if without_tags != normalized:
        for pattern in active_patterns:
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
        for pattern in active_patterns:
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
            for pattern in active_patterns:
                if pattern.search(decoded_var):
                    flag("directive in URL-encoded text", 0, len(normalized))
                    break
    for start, end, decoded in _decoded_payloads(normalized):
        dec_norm = _detection_text(decoded)
        if (any(pattern.search(dec_norm) for pattern in _DIRECTIVES.values())
                or _CONCEALED_IMPERATIVE.search(dec_norm)):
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
    from datetime import timezone
    from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

    unfolded = re.sub(r"\r?\n[ \t]", "", text)
    in_event = False
    start_dt = end_dt = None
    start_tz = end_tz = None
    start_tzid = end_tzid = ""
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
            start_tz = end_tz = None
            start_tzid = end_tzid = ""
        elif upper == "END:VEVENT":
            if start_dt is not None and end_dt is not None:
                if start_tz is not None and end_tz is not None:
                    cmp_start = start_dt.replace(tzinfo=start_tz)
                    cmp_end = end_dt.replace(tzinfo=end_tz)
                    if cmp_end <= cmp_start:
                        anomalies.append("calendar event end precedes or equals start")
                elif start_tzid == end_tzid and start_tz is None and end_tz is None:
                    if end_dt <= start_dt:
                        anomalies.append("calendar event end precedes or equals start")
            in_event = False
        elif in_event and ":" in line:
            prop, _, val = line.partition(":")
            prop_parts = prop.split(";")
            prop_name = prop_parts[0].upper()
            raw_tzid = next((p.split("=", 1)[1].strip() for p in prop_parts[1:] if p.upper().startswith("TZID=")), None)
            tzid_val = raw_tzid.strip().strip('"').strip("'") if raw_tzid is not None else None
            if prop_name in {"DTSTART", "DTEND"}:
                try:
                    dt, is_utc = _parse_ics_dt(val)
                except ValueError:
                    anomalies.append("impossible calendar date or time")
                    continue
                if tzid_val and is_utc:
                    anomalies.append("conflicting calendar timezone specification")
                tz_obj = timezone.utc if is_utc else None
                tz_key = "UTC" if is_utc else (tzid_val.casefold() if tzid_val else "")
                if tzid_val and not is_utc:
                    try:
                        tz_obj = ZoneInfo(tzid_val)
                    except (ZoneInfoNotFoundError, KeyError, ValueError, OSError):
                        tz_obj = None
                if prop_name == "DTSTART":
                    start_dt, start_tz, start_tzid = dt, tz_obj, tz_key
                else:
                    end_dt, end_tz, end_tzid = dt, tz_obj, tz_key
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
                           filename: str, *, allow_form_feed: bool = False) -> DataIntegrityResult:
    def reject(reason: str) -> DataIntegrityResult:
        return DataIntegrityResult(False, "QUARANTINE", [reason])

    extension = Path(filename).suffix.casefold()
    # Allow ASCII Form Feed (\x0c) page breaks ONLY for local corpus plain .txt sources (e.g., official BLS releases).
    ctrl_pattern = (
        rb"[\x00-\x08\x0b\x0e-\x1f\x7f]"
        if (allow_form_feed and extension == ".txt")
        else rb"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]"
    )
    if re.search(ctrl_pattern, raw_bytes):
        return reject("Binary control byte in text source")
    if allow_form_feed and extension == ".txt" and b"\x0c" in raw_bytes:
        # Only line-start page-break form feeds (start-of-file or after LF) are permitted; inline \x0c is rejected.
        if re.search(rb"[^\n]\x0c", raw_bytes):
            return reject("Binary control byte in text source")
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
        elif extension == ".eml":
            from email import policy as email_policy
            from email.parser import BytesParser
            try:
                msg = BytesParser(policy=email_policy.default).parsebytes(raw_bytes)
                for part in msg.walk():
                    if part.is_multipart():
                        continue
                    ctype = (part.get_content_type() or "").casefold()
                    fname = (part.get_filename() or "").casefold()
                    payload = part.get_payload(decode=True)
                    if payload is None:
                        continue
                    charset = part.get_content_charset() or "utf-8-sig"
                    part_text = payload.decode(charset, errors="replace")
                    if not isinstance(part_text, str):
                        raise ValueError("Non-text MIME charset")
                    if ctype in {"text/calendar", "application/ics"} or fname.endswith(".ics"):
                        _inspect_ics(part_text, anomalies)
                    elif "BEGIN:VCALENDAR" in part_text.upper() and "BEGIN:VEVENT" in part_text.upper():
                        _inspect_ics(part_text, anomalies)
            except Exception:
                return reject("Malformed or uninspectable MIME source")
        elif extension in {".md", ".txt"}:
            metric_text = text.replace("\x0c", " ") if (allow_form_feed and extension == ".txt") else text
            metrics = {}
            for line in metric_text.splitlines():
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
        tavily_api = (
            parsed.scheme == "https" and host == "api.tavily.com"
            and port in {None, 443} and not parsed.query
            and parsed.path in {"/search", "/extract"}
        )
        for name, value in (headers or {}).items():
            lower_name = name.lower()
            if (google_api or local_http) and lower_name == "x-goog-api-key":
                continue
            if keenable_api and lower_name == "x-api-key":
                continue
            if (tavily_api or local_http) and lower_name == "authorization":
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
        host = (host or "").strip().rstrip(".").lower()
        if not host:
            return True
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
