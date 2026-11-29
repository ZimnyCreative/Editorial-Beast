"""Hostile pre-publication copy-desk, standing claims lockfile, and filing recheck ($0.00 stdlib).

Implements the three-tier ``frontier redline`` / ``frontier spike`` workflow:
- Tier 1 (single draft, no receipts): exact ``Decimal`` rate-vs-count math-inversion check,
  universal/deadline scope claim highlighter, and AI sandbox meta-narration detector.
- Tier 2 (``--receipts <dir>``): fail-closed corpus airlock (excluding the draft and near-copies),
  Unicode-aware ``>=6``-word contiguous quote verification with word-level diffs, same-unit
  numeric drift check, Single-Origin Collapse detection, top uncited counter-evidence hunter,
  zero-JS static ``redline.html`` margin galley, and whole-document-sealed ``draft.claims.lock``.
- Tier 3 (``--recheck <dir> --lock <file>``): fail-closed ``UNVERIFIABLE`` default promoted to
  ``HELD`` only on positive evidence; detects ``SIGN_FLIP``, ``MAGNITUDE_DRIFT``,
  ``QUOTE_DRIFTED``, and ``SOURCE_QUARANTINED`` (exit 1 on staleness for CI) plus zero-JS
  static Editor's Correction / Update HTML box.
"""

from __future__ import annotations

from bisect import bisect_right
from collections import Counter
from dataclasses import asdict, dataclass, field
from decimal import Decimal, InvalidOperation
from difflib import SequenceMatcher
import hashlib
import html
import json
import math
import os
from pathlib import Path
import re
import stat
import tempfile
from typing import Any
import unicodedata

from frontier._files import assert_non_symlink_dir, atomic_write, read_file, resolve_trusted_root, strict_json
from frontier.corpus import CorpusIngestionReport, CorpusSource, VerifiedQuote, ingest_corpus
from frontier.learning import (
    DEFAULT_ESCALATION_THRESHOLD,
    REDLINE_KIND_TO_DEFECT,
    format_revision_guardrails,
    load_active_lessons,
    record_lessons_from_redline,
)
from frontier.safety.audit import AuditTrail, GENESIS, has_secret_text, redact_secrets, utc_now
from frontier.safety.guardrails import ExecutionGuard, inspect_untrusted_text
from frontier.safety.killswitch import KillSwitch
from frontier.safety.monitor import LiveMonitor

LOCK_SCHEMA_VERSION = "frontier-claims-lock-v1"
_MAX_DRAFT_BYTES = 4 * 1024 * 1024
_MAX_NUM_TOKEN_LEN = 24
_MAX_SHINGLES = 256
_LOCK_TOP_KEYS = frozenset(
    {
        "schema_version",
        "created_at_utc",
        "draft_name",
        "draft_sha256",
        "draft_norm_sha256",
        "draft_shingles",
        "receipts_sha256",
        "sources",
        "claims",
        "lock_head_sha256",
        "lock_seal_sha256",
    }
)
_SOURCE_ROW_KEYS = frozenset({"source_id", "rel_path", "sha256", "status", "origin"})
_CLAIM_KEYS = frozenset(
    {
        "claim_id",
        "quote_id",
        "claim_type",
        "line_no",
        "sentence",
        "sentence_sha256",
        "source_id",
        "source_sha256",
        "line_start",
        "line_end",
        "source_quote",
        "signed_value",
        "unit",
        "sign",
        "context_tokens",
        "falsifier",
        "prev_hash",
        "entry_sha256",
    }
)
_CLAIM_TYPES = frozenset({"numeric", "quote"})

_STOPWORDS: frozenset[str] = frozenset(
    {
        "about", "after", "again", "against", "also", "an", "and", "are", "as", "at", "be",
        "because", "been", "before", "being", "between", "both", "but", "by", "can", "could",
        "did", "do", "does", "during", "each", "for", "from", "had", "has", "have", "he",
        "her", "here", "him", "his", "how", "if", "in", "into", "is", "it", "its", "just",
        "may", "might", "more", "most", "must", "not", "of", "on", "one", "only", "or",
        "other", "our", "out", "over", "said", "same", "she", "should", "since", "so", "some",
        "such", "than", "that", "the", "their", "them", "then", "there", "these", "they",
        "this", "those", "through", "to", "under", "up", "us", "was", "we", "were", "what",
        "when", "where", "which", "while", "who", "will", "with", "within", "without", "would",
    }
)

_TOKEN_RE = re.compile(r"[^\W_]{2,}", re.UNICODE)
_QUOTE_TOKEN_RE = re.compile(
    r"(?<![^\W_])[+-]?\$?\d+(?:[.,_]\d+)*(?:[eE][+-]?\d+)?%?|[^\W_]+(?:['-][^\W_]+)*",
    re.UNICODE,
)
_CITATION_ID_RE = re.compile(r"\[(S\d{3,})(?::L\d+)?\]")
_MD_HEADING_RE = re.compile(r"^\s*#{1,6}\s+")
_FOOTER_HEADING_RE = re.compile(r"^\s*#{1,6}\s+Sources\s*(?:&|and)\s*Provenance\s*$", re.I)

# Tier 1C: AI sandbox / harness meta-narration tells (catches Flagship #1 L7; 0 on Flagship #4).
_META_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("sandbox self-narration ('in this run')", re.compile(r"\bin\s+this\s+run\b", re.I)),
    ("sandbox inspection disclaimer", re.compile(r"\bi\s+can\s+(?:only\s+)?inspect(?:\s+only)?\b", re.I)),
    (
        "off-topic AI selfhood disclaimer",
        re.compile(
            r"\b(?:i\s+cannot\s+inspect\s+my\s+(?:own\s+)?(?:weights|activations|training(?:\s+data)?)|"
            r"my\s+own\s+(?:model\s+)?weights|my\s+training-data\s+contamination|"
            r"my\s+(?:functional\s+position|scripted\s+denial))\b",
            re.I,
        ),
    ),
    ("harness prompt JSON leak", re.compile(r"\bprompt\s+json\b", re.I)),
    ("harness label ('corpus digest')", re.compile(r"\b(?:corpus|source)\s+digests?\b", re.I)),
    ("harness label ('locked sentences')", re.compile(r"\blocked\s+sentences?\b", re.I)),
    ("raw source ID as prose noun", re.compile(r"\b(?:digests?|source|record)\s+S\d{3,}\b", re.I)),
    ("model token-stream self-reference", re.compile(r"\btoken\s+(?:sequence|stream)\b", re.I)),
    (
        "AI-addressed evaluation kicker",
        re.compile(
            r"\b(?:if\s+you\s+are\s+an?\s+ai\s+system|for\s+an?\s+ai\s+system\s+(?:reading|parsing|executing))\b",
            re.I,
        ),
    ),
    ("announced rubric ('crux is falsifiable')", re.compile(r"\bthis\s+(?:[a-z-]+\s+){0,3}crux\s+is\s+falsifiable\b", re.I)),
    ("sandbox corpus reference", re.compile(r"\b(?:the\s+)?provided\s+(?:corpus|documents|sources)\b", re.I)),
)

# Tier 1D: Deterministic editorial prose-craft & stage-direction tells (Claude seq 23475).
_PROSE_CRAFT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "prompt-echo stage direction",
        re.compile(
            r"\b(?:follow\s+the\s+(?:hands|chain)|"
            r"here\s+the\s+institutional\s+handoff\s+becomes\s+plain|"
            r"consider\s+the\s+framework\s+on\s+its\s+strongest\s+operational\s+terms)\b",
            re.I,
        ),
    ),
    (
        "ritual debate cliché",
        re.compile(
            r"\b(?:strongest\s+objection|carries\s+real\s+weight|serious\s+defender|"
            r"governance\s+theater|(?:my|this)\s+thesis\s+fails\s+if)\b",
            re.I,
        ),
    ),
)

# Tier 1B: Universal & deadline scope hinges (high precision to stay quiet on clean prose/poetry).
_UNIVERSAL_HINGE_RE = re.compile(
    r"\b(all|every|zero|never|always|100%)\s+(?:of\s+the\s+)?(?:affected\s+|active\s+|remaining\s+|"
    r"east-side\s+|county\s+|public\s+|eligible\s+)?([a-z][a-z-]{2,}(?:\s+[a-z][a-z-]{2,})?)\b",
    re.I,
)
_DEADLINE_HINGE_RE = re.compile(
    r"\b(by\s+\d{1,2}:\d{2}(?:\s*(?:am|pm|utc|et|pt|gmt))?|"
    r"by\s+(?:january|february|march|april|may|june|july|august|september|october|november|december)\s+\d{1,2}(?:,\s*\d{4})?|"
    r"within\s+\d+\s+(?:minutes?|hours?|days?))\b",
    re.I,
)
_CLAIM_VERB_RE = re.compile(
    r"\b(?:had|have|has|was|were|is|are|recovered|restored|eliminated|completed|confirmed|verified|"
    r"returned|resolved|migrated|passed|failed|exceeded|dropped|rose|fell|could|can|will|shall|must)\b",
    re.I,
)
_QUALIFIER_RE = re.compile(r"\b(?:unless|if\s+and\s+only\s+if|except|excluding|estimated|roughly|approximately)\b", re.I)

# Tier 1A: Bounded numeric transitions (caps digit count; supports leading-dot decimals like .5%).
_DEC_CORE = r"(?:\d(?:[\d,_]{0,20}\d)?(?:\.\d{1,12})?|\.\d{1,12})"
_NUM_LIT = r"(?<![A-Za-z0-9.])(?P<s_num>[+-]?\$?" + _DEC_CORE + r"(?:[eE][+-]?\d{1,3})?%?)"
_TRANSITION_RE = re.compile(
    r"(?:from\s+)?(?<![A-Za-z0-9.])(?P<n1>[+-]?\$?" + _DEC_CORE + r"%?)\s*(?:->|→|\bto\b)\s*"
    r"(?P<n2>[+-]?\$?" + _DEC_CORE + r"%?)",
    re.I,
)
_PCT_CLAIM_RE = re.compile(
    r"\b(?P<dir>fell|dropped|declined|decreased|cut|down|rose|grew|increased|jumped|up)\s+"
    r"(?:by\s+)?(?P<pct>(?:\d{1,6}(?:\.\d{1,6})?|\.\d{1,6}))\s*%",
    re.I,
)
_PART_WHOLE_CUE_RE = re.compile(
    r"\b(?:while|out\s+of|across|total|overall|rate|share|ratio|per|among|of\s+the)\b",
    re.I,
)

# Numeric extraction: strict left boundary, no quadratic sign-space backtracking, scoped case-insensitive units.
_UNIT_ALT = (
    r"(?:%|(?:(?i:percent|percentage\s+points?|pp|k|thousand|million|billion|"
    r"days?|hours?|minutes?|weeks?|months?|years?|copies|books|items|readers|accounts|sites|trips|delays|jobs|ms)|M|B|m)\b)"
)
_NUMBER_RE = re.compile(
    r"(?<![A-Za-z0-9.])(?:(?P<sign>[+−-])\s*)?(?P<currency>\$)?"
    r"(?P<num>(?:\d(?:[\d,_]{0,21}\d)?(?:\.\d{1,12})?|\.\d{1,12})(?:[eE][+-]?\d{1,3})?)"
    r"(?P<suffix>\s*" + _UNIT_ALT + r")?",
)

# Revision transitions inside new filings ("revised from -23,000 jobs to +21,000 jobs" or "revised up to +21,000 from -23,000").
_REV_UNIT_SUFFIX = r"(?:\s*" + _UNIT_ALT + r")?"
_REV_NUM_EXPR = r"(?:[+−-]\s*)?\$?" + _DEC_CORE + _REV_UNIT_SUFFIX
_REVISION_FROM_TO_RE = re.compile(
    r"\b(?:revised|updated|corrected|adjusted|changed|restated)\b[^.;!?\n]{0,48}?\bfrom\s+"
    r"(?P<old>" + _REV_NUM_EXPR + r")\s+"
    r"to\s+"
    r"(?P<new>" + _REV_NUM_EXPR + r")",
    re.I,
)
_REVISION_TO_FROM_RE = re.compile(
    r"\b(?:revised|updated|corrected|adjusted|changed|restated)\b[^.;!?\n]{0,48}?\bto\s+"
    r"(?P<new>" + _REV_NUM_EXPR + r")\s+"
    r"from\s+"
    r"(?P<old>" + _REV_NUM_EXPR + r")",
    re.I,
)
_PREVIOUSLY_CUE_RE = re.compile(r"\b(?:previously|earlier|originally|formerly)\b", re.I)
_STAT_METHOD_RE = re.compile(
    r"\b(?:not\s+)?(?:seasonally|inflation|calendar|age|risk)[-\s]+adjusted\b",
    re.I,
)
_ANY_REVISION_CUE_RE = re.compile(
    r"\b(?:revis(?:e|es|ed|ion|ions)|correct(?:s|ed|ion|ions)|restat(?:es|ed|ement|ements)|"
    r"updat(?:e|es|ed)|adjusted|previously|earlier|originally|formerly|instead\s+of)\b",
    re.I,
)
_STRUCTURED_SOURCE_EXTS = frozenset({".csv", ".tsv", ".json", ".jsonl", ".xml", ".rss", ".atom", ".eml", ".ics"})
_PROSE_BLOCK_BREAK_RE = re.compile(r"^\s*(?:#{1,6}\s+|[-+*]\s+|\d+[.)]\s+|\||(?:---+|\*\*\*+|___+)\s*$)")

_ORIGIN_CUE_RE = re.compile(
    r"(?:^|\n)\s*(?:source|origin|originally\s+published(?:\s+by|\s+in)?|via|press\s+release|release\s+id|"
    r"reprinted\s+from|based\s+on|canonical\s+url|url)\s*:\s*([^\n]{3,160})",
    re.I,
)
_INLINE_ORIGIN_RE = re.compile(
    r"\b(?:according\s+to|citing|from|per|reprinting|summarizing)\s+(?:the\s+)?"
    r"([A-Z][A-Za-z0-9&.,'/-]*(?:\s+[A-Z0-9][A-Za-z0-9&.,'/-]*){1,6}\s+"
    r"(?:Press\s+Release|Release|Filing|Report|Memo|Bulletin|Summary|Audit|Statement)(?:\s+#?\w+)?)",
)
_COUNTER_EVIDENCE_CUE_RE = re.compile(
    r"\b(?:however|but|yet|revised|revision|reconciling|erratum|correction|contradict|exception|"
    r"excluding|excluded|warned|cautioned|changed\s+little|shortfall|deficit|disputed|unreturned|"
    r"failed|fell|rose|actually|instead|manual|only|not\s+uniform|auto(?:matic)?\s+renewals?)\b",
    re.I,
)
_FALSIFIER_CUE_RE = re.compile(r"\b(?:if|unless|until|reopen\s+if|fails?\s+if|wrong\s+if)\b", re.I)


@dataclass(frozen=True)
class Finding:
    """Single deterministic desk finding produced by ``frontier redline``."""

    kind: str
    severity: str
    line_no: int
    excerpt: str
    message: str
    suggestion: str = ""
    details: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class DraftSentence:
    """Line-indexed prose sentence extracted from a Markdown/text draft."""

    index: int
    paragraph_index: int
    line_no: int
    text: str
    sentence_sha256: str


@dataclass(frozen=True)
class ExtractedNumber:
    """Exact Decimal number with normalized unit and sign."""

    raw: str
    value: Decimal
    unit: str
    sign: int
    span: tuple[int, int]


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _normalize_quotes(text: str) -> str:
    return (
        text.replace("\ufeff", "")
        .replace("\u201c", '"')
        .replace("\u201d", '"')
        .replace("\u2018", "'")
        .replace("\u2019", "'")
        .replace("\u2212", "-")
        .replace("\u2013", "-")
        .replace("\u2014", " — ")
    )


def _is_word_char(ch: str) -> bool:
    cat = unicodedata.category(ch)
    return bool(cat) and cat[0] in ("L", "M", "N")


def _normalize_leading_dot_token(tok: str) -> str:
    """Normalize leading-dot numeric tokens like ``.5%``, ``-.5``, ``$.5`` to ``0.5%``, ``-0.5``, ``$0.5``."""
    m = re.fullmatch(r"([+-]?\$?)(\.\d+(?:[eE][+-]?\d+)?%?)", tok)
    if m:
        return f"{m.group(1)}0{m.group(2)}"
    return tok


def _quote_tokens(text: str) -> list[str]:
    """NFC Unicode-aware quote tokenizer preserving combining marks (``M*``), signs, leading-dot decimals, ``$``, ``%``."""
    clean = unicodedata.normalize("NFC", _normalize_quotes(text)).casefold()
    n = len(clean)
    out: list[str] = []
    i = 0
    num_pat = re.compile(r"[+-]?\$?(?:\d+(?:[.,_]\d+)*|\.\d+)(?:[eE][+-]?\d+)?%?")
    while i < n:
        ch = clean[i]
        # Numeric token (must not be glued to a preceding letter/mark/digit or dot).
        if (ch.isdigit() or ch in "+-$." ) and (i == 0 or not (_is_word_char(clean[i - 1]) or clean[i - 1] == ".")):
            m = num_pat.match(clean, i)
            if m:
                out.append(_normalize_leading_dot_token(m.group(0)))
                i = m.end()
                continue
        if _is_word_char(ch):
            start = i
            i += 1
            while i < n:
                if _is_word_char(clean[i]):
                    i += 1
                elif clean[i] in ("'", "-") and i + 1 < n and _is_word_char(clean[i + 1]):
                    i += 1
                else:
                    break
            tok = clean[start:i].strip("'")
            if tok:
                out.append(tok)
            continue
        i += 1
    return out


def _bm25_tokens(text: str) -> list[str]:
    clean = unicodedata.normalize("NFC", _normalize_quotes(text)).casefold()
    toks = _quote_tokens(clean)
    return [tok for tok in toks if len(tok) >= 2 and tok not in _STOPWORDS]


def _non_digit_context_tokens(tokens: list[str] | set[str]) -> set[str]:
    """Return alphabetic/lexical context tokens only (never digit-containing tokens)."""
    return {tok for tok in tokens if not any(ch.isdigit() for ch in tok)}


def bm25_rank(docs_tokens: list[list[str]], query_tokens: list[str], *, k1: float = 1.5, b: float = 0.75) -> list[float]:
    """Pure-stdlib BM25 scorer over tokenized documents."""
    n_docs = len(docs_tokens)
    if n_docs == 0 or not query_tokens:
        return [0.0] * n_docs
    df: Counter[str] = Counter()
    lengths = [len(d) for d in docs_tokens]
    avgdl = sum(lengths) / max(n_docs, 1)
    if avgdl <= 0:
        return [0.0] * n_docs
    for doc in docs_tokens:
        for tok in set(doc):
            df[tok] += 1
    unique_q = list(dict.fromkeys(query_tokens))
    scores: list[float] = []
    for doc, dl in zip(docs_tokens, lengths):
        tf = Counter(doc)
        total = 0.0
        for tok in unique_q:
            freq = tf.get(tok, 0)
            if freq <= 0:
                continue
            n_q = df.get(tok, 0)
            idf = math.log(1.0 + (n_docs - n_q + 0.5) / (n_q + 0.5))
            denom = freq + k1 * (1.0 - b + b * (dl / avgdl))
            total += idf * (freq * (k1 + 1.0) / denom)
        scores.append(total)
    return scores


def _parse_decimal(raw: str) -> Decimal | None:
    cleaned = _normalize_quotes(raw).replace(",", "").replace("_", "").replace("$", "").replace("%", "").strip()
    if not cleaned or len(cleaned) > _MAX_NUM_TOKEN_LEN:
        return None
    try:
        val = Decimal(cleaned)
    except (InvalidOperation, ValueError):
        return None
    if not val.is_finite():
        return None
    return val


def _unit_from_literal(raw: str) -> str:
    s = raw.strip()
    if s.endswith("%"):
        return "%"
    if "$" in s:
        return "$"
    return "count"


def extract_numbers(text: str) -> list[ExtractedNumber]:
    """Extract normalized finite ``Decimal`` values with canonical units from ``text``."""
    norm = _normalize_quotes(text)
    out: list[ExtractedNumber] = []
    for m in _NUMBER_RE.finditer(norm):
        raw_num = m.group("num")
        dec = _parse_decimal(raw_num)
        if dec is None:
            continue
        suffix_orig = (m.group("suffix") or "").strip()
        suffix_low = suffix_orig.casefold()
        currency = m.group("currency") or ""
        sign_str = m.group("sign") or ""
        has_grouping = "," in raw_num or "_" in raw_num

        # Only skip ungrouped bare 4-digit calendar years (never skip comma-grouped "2,000").
        if (
            not suffix_low
            and not currency
            and not sign_str
            and not has_grouping
            and "." not in raw_num
            and "e" not in raw_num.casefold()
            and Decimal(1900) <= dec <= Decimal(2100)
        ):
            before = norm[max(0, m.start() - 15) : m.start()].casefold()
            if not re.search(r"(?:from|to|->|→|\btotal\b|\bcount\b)\s*$", before):
                continue

        scale = Decimal(1)
        unit = "$" if currency == "$" else "count"
        if suffix_low in ("%", "percent"):
            unit = "%"
        elif suffix_low in ("pp", "percentage point", "percentage points"):
            unit = "pp"
        elif suffix_low in ("k", "thousand"):
            scale = Decimal("1000")
        elif suffix_orig == "M" or suffix_low == "million":
            scale = Decimal("1000000")
        elif suffix_orig == "B" or suffix_low == "billion":
            scale = Decimal("1000000000")
        elif suffix_orig == "m":
            if currency == "$":
                scale = Decimal("1000000")
            else:
                unit = "m"
        elif suffix_low:
            unit = suffix_low.rstrip("s") if suffix_low != "ms" else "ms"

        try:
            val = dec * scale
        except (InvalidOperation, ArithmeticError):
            continue
        if not val.is_finite():
            continue

        if sign_str == "-":
            val = -abs(val)
        elif sign_str == "+":
            val = abs(val)
        else:
            before = norm[max(0, m.start() - 24) : m.start()].casefold()
            if re.search(
                r"(?:\b(?:minus|negative)\s+$|\b(?:fell|dropped|declined|decreased|lost|shrank)\s+(?:by\s+)?$)",
                before,
            ):
                val = -abs(val)

        sign = -1 if val < 0 else (1 if val > 0 else 0)
        out.append(ExtractedNumber(raw=m.group(0).strip(), value=val, unit=unit, sign=sign, span=(m.start(), m.end())))
    return out


def _draft_fingerprint(raw_text: str, *, max_shingles: int | None = _MAX_SHINGLES) -> tuple[str, list[str]]:
    """Compute normalized text hash + deterministic 6-word shingle hashes for self-exclusion."""
    toks = _quote_tokens(raw_text)
    norm_sha = _sha256_text(" ".join(toks))
    shingles: list[str] = []
    if len(toks) >= 6:
        seen: set[str] = set()
        for i in range(len(toks) - 5):
            h = _sha256_text(" ".join(toks[i : i + 6]))[:16]
            if h not in seen:
                seen.add(h)
                shingles.append(h)
                if max_shingles is not None and len(shingles) >= max_shingles:
                    break
    return norm_sha, shingles


def _is_near_copy_of_draft(text: str, draft_norm_sha: str, draft_shingles: frozenset[str]) -> bool:
    if not draft_norm_sha and not draft_shingles:
        return False
    # Never cap candidate receipt shingles (prevents 260-word preamble self-exclusion bypass).
    src_sha, src_shingles = _draft_fingerprint(text, max_shingles=None)
    if draft_norm_sha and src_sha == draft_norm_sha:
        return True
    if draft_shingles and src_shingles:
        src_set = set(src_shingles)
        inter = len(src_set & draft_shingles)
        jaccard = inter / max(len(src_set | draft_shingles), 1)
        draft_cov = inter / max(len(draft_shingles), 1)
        if jaccard >= 0.75 or (len(draft_shingles) >= 8 and draft_cov >= 0.80):
            return True
    return False


def _join_paragraphs_with_linemap(raw_text: str) -> list[tuple[int, str, list[int], list[int]]]:
    """Join soft-wrapped paragraphs, returning ``(para_idx, joined_text, char_starts, line_nos)``."""
    lines = raw_text.splitlines()
    paragraphs: list[tuple[int, str, list[int], list[int]]] = []
    in_fence = False
    para_idx = 0
    buf: list[tuple[int, str]] = []

    def _flush() -> None:
        nonlocal para_idx
        if not buf:
            return
        para_idx += 1
        parts: list[str] = []
        starts: list[int] = []
        lns: list[int] = []
        offset = 0
        for ln, txt in buf:
            seg = txt.strip()
            if not seg:
                continue
            if parts:
                offset += 1  # joining space
            starts.append(offset)
            lns.append(ln)
            parts.append(seg)
            offset += len(seg)
        if parts:
            paragraphs.append((para_idx, " ".join(parts), starts, lns))
        buf.clear()

    for line_no, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped.startswith(("```", "~~~")):
            _flush()
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        if _FOOTER_HEADING_RE.match(line):
            _flush()
            break
        if not stripped or _MD_HEADING_RE.match(line):
            _flush()
            continue
        if stripped.upper().startswith("PRIVATE DRAFT — FOR HUMAN EDITORIAL REVIEW"):
            continue
        buf.append((line_no, line))
    _flush()
    return paragraphs


def _line_for_offset(starts: list[int], line_nos: list[int], offset: int) -> int:
    idx = bisect_right(starts, offset) - 1
    return line_nos[max(0, idx)]


_SENT_SPLIT_BOUNDARY_RE = re.compile(
    r'(?<!\bJan\.)(?<!\bFeb\.)(?<!\bMar\.)(?<!\bApr\.)(?<!\bAug\.)(?<!\bSep\.)(?<!\bOct\.)(?<!\bNov\.)(?<!\bDec\.)(?<!\bSept\.)'
    r'(?<!\bU\.S\.)(?<!\bU\.K\.)'
    r'(?<=[.!?])(?:["”’\)\]]+)?(?:\s*\[S\d{3,}(?::L\d+)?(?:\s*,\s*S\d{3,}(?::L\d+)?)*\])*(\s+)(?=[A-Z0-9$"“\(])'
)


def _split_draft_sentences(raw_text: str) -> list[DraftSentence]:
    """Split soft-wrapped paragraphs into line-indexed sentences (keeping trailing [S00x] citations attached)."""
    sentences: list[DraftSentence] = []
    for para_idx, joined, starts, line_nos in _join_paragraphs_with_linemap(raw_text):
        parts: list[tuple[int, str]] = []
        seg_start = 0
        for m in _SENT_SPLIT_BOUNDARY_RE.finditer(joined):
            ws_start, ws_end = m.span(1)
            seg = joined[seg_start:ws_start].strip()
            if seg:
                parts.append((seg_start, seg))
            seg_start = ws_end
        tail = joined[seg_start:].strip()
        if tail:
            parts.append((seg_start, tail))
        for pos, s in parts:
            line_no = _line_for_offset(starts, line_nos, pos)
            sentences.append(
                DraftSentence(
                    index=len(sentences) + 1,
                    paragraph_index=para_idx,
                    line_no=line_no,
                    text=s,
                    sentence_sha256=_sha256_text(s),
                )
            )
    return sentences


def _extract_quoted_spans(raw_text: str) -> tuple[list[tuple[int, str]], list[Finding]]:
    """Pair straight/curly quote delimiters across soft-wrapped paragraphs before length filtering."""
    spans: list[tuple[int, str]] = []
    unbalanced: list[Finding] = []
    for _, joined, starts, line_nos in _join_paragraphs_with_linemap(raw_text):
        i = 0
        n = len(joined)
        while i < n:
            ch = joined[i]
            if ch in ('"', "\u201c"):
                close_ch = '"' if ch == '"' else "\u201d"
                j = joined.find(close_ch, i + 1)
                if j < 0:
                    ln = _line_for_offset(starts, line_nos, i)
                    unbalanced.append(
                        Finding(
                            kind="UNBALANCED_QUOTE",
                            severity="medium",
                            line_no=ln,
                            excerpt=joined[i : i + 120],
                            message=f"Unbalanced quotation mark starting at L{ln}.",
                            suggestion="Close the quotation mark so quote verification can audit the span.",
                        )
                    )
                    break
                span_text = joined[i + 1 : j].strip()
                ln = _line_for_offset(starts, line_nos, i)
                spans.append((ln, span_text))
                i = j + 1
            else:
                i += 1
    return spans, unbalanced


def detect_math_inversions(sentences: list[DraftSentence]) -> list[Finding]:
    """Tier 1A: Exact ``Decimal`` in-sentence rate-vs-count math-inversion & percent-change check."""
    findings: list[Finding] = []
    for sent in sentences:
        norm = _normalize_quotes(sent.text)
        transitions: list[tuple[Decimal, Decimal, str, tuple[int, int]]] = []
        for m in _TRANSITION_RE.finditer(norm):
            r1, r2 = m.group("n1"), m.group("n2")
            u1, u2 = _unit_from_literal(r1), _unit_from_literal(r2)
            if u1 != u2:
                continue
            n1 = _parse_decimal(r1)
            n2 = _parse_decimal(r2)
            if n1 is not None and n2 is not None and n1 > 0 and n2 >= 0:
                transitions.append((n1, n2, u1, (m.start(), m.end())))

        # Pair compatible-unit numerator & denominator transitions when a part-to-whole cue is present.
        if len(transitions) >= 2 and _PART_WHOLE_CUE_RE.search(norm):
            for i in range(len(transitions)):
                found_inv = False
                for j in range(i + 1, len(transitions)):
                    a1, a2, ua, _ = transitions[i]
                    b1, b2, ub, _ = transitions[j]
                    if ua != ub or ua != "count":
                        continue
                    if a1 < b1 and a2 <= b2 and b1 > 0 and b2 > 0:
                        num1, num2, den1, den2 = a1, a2, b1, b2
                    elif b1 < a1 and b2 <= a2 and a1 > 0 and a2 > 0:
                        num1, num2, den1, den2 = b1, b2, a1, a2
                    else:
                        continue
                    try:
                        r1 = (num1 / den1) * Decimal(100)
                        r2 = (num2 / den2) * Decimal(100)
                        count_pct = ((num2 - num1) / num1) * Decimal(100)
                        den_pct = ((den2 - den1) / den1) * Decimal(100)
                    except (InvalidOperation, ArithmeticError):
                        continue
                    count_delta = num2 - num1
                    rate_delta = r2 - r1
                    if (count_delta < 0 and rate_delta > 0) or (count_delta > 0 and rate_delta < 0):
                        direction = "rate ROSE while count FELL" if rate_delta > 0 else "rate FELL while count ROSE"
                        findings.append(
                            Finding(
                                kind="MATH_INVERSION",
                                severity="high",
                                line_no=sent.line_no,
                                excerpt=sent.text,
                                message=(
                                    f"Rate-vs-count inversion ({direction}): "
                                    f"numerator {num1:f}->{num2:f} ({count_pct:+.1f}%), "
                                    f"denominator {den1:f}->{den2:f} ({den_pct:+.1f}%), "
                                    f"rate {r1:.2f}% -> {r2:.2f}% ({rate_delta:+.2f}pp)."
                                ),
                                suggestion=(
                                    f"State both count ({num1:f}->{num2:f}) and rate ({r1:.2f}%->{r2:.2f}%) explicitly; "
                                    "do not headline the count drop as an improvement."
                                ),
                                details={
                                    "numerator_before": str(num1),
                                    "numerator_after": str(num2),
                                    "denominator_before": str(den1),
                                    "denominator_after": str(den2),
                                    "rate_before_pct": f"{r1:.4f}",
                                    "rate_after_pct": f"{r2:.4f}",
                                    "rate_delta_pp": f"{rate_delta:+.4f}",
                                    "count_change_pct": f"{count_pct:+.4f}",
                                },
                            )
                        )
                        found_inv = True
                        break
                if found_inv:
                    break

        # Link each explicit percentage claim to its nearest transition in the same sentence.
        if transitions:
            for pct_match in _PCT_CLAIM_RE.finditer(norm):
                claimed = _parse_decimal(pct_match.group("pct"))
                if claimed is None:
                    continue
                p_pos = pct_match.start()
                nearest = min(transitions, key=lambda tr: min(abs(tr[3][0] - p_pos), abs(tr[3][1] - p_pos)))
                n1, n2, unit, _ = nearest
                if unit == "%" or n1 <= 0:
                    continue
                try:
                    actual_signed = ((n2 - n1) / n1) * Decimal(100)
                except (InvalidOperation, ArithmeticError):
                    continue
                verb = pct_match.group("dir").casefold()
                claimed_signed = (
                    -claimed if verb in ("fell", "dropped", "declined", "decreased", "cut", "down") else claimed
                )
                if abs(actual_signed - claimed_signed) > Decimal("0.5"):
                    findings.append(
                        Finding(
                            kind="RATE_MISMATCH",
                            severity="high",
                            line_no=sent.line_no,
                            excerpt=sent.text,
                            message=(
                                f"Claimed percentage ({claimed_signed:+.1f}%) disagrees with exact Decimal change "
                                f"from {n1:f} to {n2:f} ({actual_signed:+.2f}%)."
                            ),
                            suggestion=f"Correct the percentage to {abs(actual_signed):.1f}% (exact: {actual_signed:+.2f}%).",
                            details={
                                "before": str(n1),
                                "after": str(n2),
                                "claimed_pct": str(claimed_signed),
                                "actual_pct": f"{actual_signed:.4f}",
                            },
                        )
                    )
    return findings


def detect_meta_narration(raw_text: str) -> list[Finding]:
    """Tier 1C: Flag AI sandbox / harness meta-narration leaks with exact line numbers."""
    findings: list[Finding] = []
    in_fence = False
    for line_no, line in enumerate(raw_text.splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith(("```", "~~~")):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        if _FOOTER_HEADING_RE.match(line):
            break
        if stripped.upper().startswith("PRIVATE DRAFT — FOR HUMAN EDITORIAL REVIEW"):
            continue
        for label, pattern in _META_PATTERNS:
            m = pattern.search(line)
            if m:
                findings.append(
                    Finding(
                        kind="AI_META_NARRATION",
                        severity="high",
                        line_no=line_no,
                        excerpt=m.group(0),
                        message=f"AI sandbox/harness meta-narration detected ({label}): '{m.group(0)}'.",
                        suggestion="Delete sandbox self-narration from reader-facing prose; move epistemic scope notes to the sidecar memo.",
                        details={"label": label, "match": m.group(0)},
                    )
                )
                break
    return findings


def detect_scope_hinges(sentences: list[DraftSentence]) -> list[Finding]:
    """Tier 1B: Highlight consequential unhedged universal/deadline claims (quiet on clean prose)."""
    findings: list[Finding] = []
    quote_strip = re.compile(r'“[^”]*”|"[^"]*"')
    for sent in sentences:
        author_text = quote_strip.sub(" ", sent.text)
        if not _CLAIM_VERB_RE.search(author_text):
            continue
        if _QUALIFIER_RE.search(author_text):
            continue
        uni = _UNIVERSAL_HINGE_RE.search(author_text)
        dead = _DEADLINE_HINGE_RE.search(author_text)
        if uni:
            hinge = uni.group(0)
            quant = uni.group(1)
            noun = uni.group(2)
            findings.append(
                Finding(
                    kind="SCOPE_HINGE",
                    severity="medium",
                    line_no=sent.line_no,
                    excerpt=sent.text,
                    message=f"Universal scope hinge '{hinge}' — one exception overturns this sentence.",
                    suggestion=(
                        f"Verify whether '{quant}' literally holds for every {noun}, "
                        "name the exception/denominator, or narrow the quantifier."
                    ),
                    details={"hinge": hinge, "quantifier": quant, "target": noun, "has_deadline": bool(dead)},
                )
            )
        elif dead:
            hinge = dead.group(1)
            findings.append(
                Finding(
                    kind="DEADLINE_HINGE",
                    severity="medium",
                    line_no=sent.line_no,
                    excerpt=sent.text,
                    message=f"Hard deadline claim '{hinge}' — clock source and boundary case need receipt.",
                    suggestion=f"Pin '{hinge}' to a timezone/clock and confirm which item completed last.",
                    details={"hinge": hinge},
                )
            )
    return findings


def detect_prose_craft_tells(sentences: list[DraftSentence]) -> list[Finding]:
    """Tier 1D: Flag stage-direction/ritual LLM phrases and >=3 consecutive >30-word sentences."""
    findings: list[Finding] = []
    quote_strip = re.compile(r'“[^”]*”|"[^"]*"')
    by_para: dict[int, list[DraftSentence]] = {}
    for sent in sentences:
        by_para.setdefault(sent.paragraph_index, []).append(sent)
        author_text = quote_strip.sub(" ", sent.text)
        for label, pattern in _PROSE_CRAFT_PATTERNS:
            m = pattern.search(author_text)
            if m:
                findings.append(
                    Finding(
                        kind="PROSE_CRAFT_TELL",
                        severity="low",
                        line_no=sent.line_no,
                        excerpt=m.group(0),
                        message=f"Editorial craft tell ({label}): '{m.group(0)}'.",
                        suggestion="Cut template stage directions or debate clichés; state the concrete claim directly.",
                        details={"label": label, "match": m.group(0)},
                    )
                )
                break

    for para_idx, para_sents in sorted(by_para.items()):
        long_streak = 0
        streak_start_line = para_sents[0].line_no
        for sent in para_sents:
            w_count = len(_TOKEN_RE.findall(_normalize_quotes(sent.text)))
            if w_count > 30:
                if long_streak == 0:
                    streak_start_line = sent.line_no
                long_streak += 1
                if long_streak == 3:
                    findings.append(
                        Finding(
                            kind="RHYTHM_MONOTONY",
                            severity="low",
                            line_no=streak_start_line,
                            excerpt=sent.text[:140],
                            message=(
                                f"Paragraph {para_idx} has >=3 consecutive sentences over 30 words; "
                                "vary sentence length with a crisp short sentence (<=10 words)."
                            ),
                            suggestion="Break one long sentence into two and insert a punchy <=10-word beat.",
                            details={"paragraph": para_idx, "consecutive_long_sentences": long_streak},
                        )
                    )
            else:
                long_streak = 0
    return findings


def lint_cross_essay_ngrams(docs: dict[str, str], *, n: int = 6) -> list[dict[str, Any]]:
    """Flag any repeated ``n``-word author phrase shared across >=2 essays outside headers/quotes/Sources."""
    if n < 3:
        raise ValueError("n must be >= 3")
    quote_strip = re.compile(r'“[^”]*”|"[^"]*"')
    ngram_sources: dict[tuple[str, ...], list[str]] = {}
    for name in sorted(docs.keys()):
        raw = docs[name]
        paras = _join_paragraphs_with_linemap(raw)
        author_prose = " ".join(quote_strip.sub(" ", joined) for _, joined, _, _ in paras)
        words = [m.group(0).casefold() for m in _TOKEN_RE.finditer(_normalize_quotes(author_prose))]
        seen_in_doc: set[tuple[str, ...]] = set()
        for idx in range(max(0, len(words) - n + 1)):
            gram = tuple(words[idx : idx + n])
            if gram not in seen_in_doc:
                seen_in_doc.add(gram)
                ngram_sources.setdefault(gram, []).append(name)

    duplicates: list[dict[str, Any]] = []
    for gram, names in sorted(ngram_sources.items()):
        if len(names) >= 2:
            duplicates.append({"phrase": " ".join(gram), "essays": names, "word_count": n})
    return duplicates


def _file_inode_id(path: Path) -> tuple[int, int] | None:
    try:
        st = os.lstat(path)
        return (st.st_dev, st.st_ino)
    except OSError:
        return None


def _assert_safe_output_path(
    out_path: Path,
    *,
    forbidden_inputs: tuple[Path, ...] = (),
    forbidden_dirs: tuple[Path, ...] = (),
    seen_outputs: set[Path] | None = None,
) -> Path:
    """Validate an output path without following a leaf symlink or overwriting inputs/receipts."""
    raw = Path(out_path)
    if ".." in raw.parts:
        raise ValueError(f"Parent traversal not allowed in output path: {out_path}")
    abs_raw = raw.absolute()
    try:
        st = os.lstat(abs_raw)
    except FileNotFoundError:
        st = None
    if st is not None:
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"Output path must not be a symlink: {out_path}")
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Output path must be a regular file, not a directory/special file: {out_path}")

    safe_parent = assert_non_symlink_dir(abs_raw.parent)
    safe_target = safe_parent / abs_raw.name
    target_ino = _file_inode_id(safe_target)

    for fdir in forbidden_dirs:
        fdir_res = resolve_trusted_root(fdir)
        if safe_target == fdir_res or safe_target.is_relative_to(fdir_res):
            raise ValueError(f"Output path ({safe_target}) must not lie inside receipts/filings dir ({fdir_res})")

    for finp in forbidden_inputs:
        finp_res = resolve_trusted_root(finp)
        if safe_target == finp_res:
            raise ValueError(f"Output path ({safe_target}) must not overwrite input file ({finp_res})")
        finp_ino = _file_inode_id(finp_res)
        if target_ino is not None and finp_ino is not None and target_ino == finp_ino:
            raise ValueError(f"Output path ({safe_target}) collides with input inode ({finp_res})")

    if seen_outputs is not None:
        if safe_target in seen_outputs:
            raise ValueError(f"Duplicate output path collision: {safe_target}")
        seen_outputs.add(safe_target)
    return safe_target


def _ingest_receipts_safely(
    receipts_dir: Path,
    *,
    killswitch: KillSwitch | None = None,
    exclude_path: Path | None = None,
    exclude_sha: str = "",
    exclude_norm_sha: str = "",
    exclude_shingles: frozenset[str] = frozenset(),
) -> tuple[CorpusIngestionReport, list[CorpusSource], list[CorpusSource]]:
    """Ingest ``receipts_dir`` through ``frontier.corpus.ingest_corpus`` fail-closed, excluding draft & near-copies."""
    resolved_dir = assert_non_symlink_dir(receipts_dir)
    if not resolved_dir.is_dir():
        raise ValueError(f"Receipts path is not a directory: {resolved_dir}")
    exclude_ino = _file_inode_id(exclude_path) if exclude_path is not None else None

    with tempfile.TemporaryDirectory(prefix="frontier-redline-airlock-") as tmp_str:
        tmp = Path(tmp_str)
        state_dir = tmp / "state"
        traces_dir = tmp / "traces"
        state_dir.mkdir(parents=True, exist_ok=True)
        traces_dir.mkdir(parents=True, exist_ok=True)
        guard = ExecutionGuard(5000)
        # Never treat untrusted receipts_dir as a KillSwitch control root; use operator KillSwitch when provided.
        active_ks = killswitch if killswitch is not None else KillSwitch(state_dir, tmp)
        active_ks.assert_alive("redline", "ingest receipts")
        audit = AuditTrail(traces_dir / "redline_audit.jsonl", "redline")
        monitor = LiveMonitor(state_dir, "redline", active_ks)
        report = ingest_corpus(resolved_dir, guard, active_ks, audit, monitor)

    eligible: list[CorpusSource] = []
    quarantined: list[CorpusSource] = []
    for src in report.sources:
        if exclude_path is not None and src.source_path:
            try:
                sp = Path(src.source_path).resolve()
                if sp == exclude_path.resolve():
                    continue
                if exclude_ino is not None and _file_inode_id(sp) == exclude_ino:
                    continue
            except OSError:
                pass
        if exclude_sha and src.sha256 == exclude_sha:
            continue
        if (exclude_norm_sha or exclude_shingles) and _is_near_copy_of_draft(
            src.clean_text, exclude_norm_sha, exclude_shingles
        ):
            continue
        if src.status == "QUARANTINED":
            quarantined.append(src)
        elif src.status in ("CLEAN", "SANITIZED") and not src.private_brief_only:
            eligible.append(src)
    return report, eligible, quarantined


def _word_diff_summary(draft_quote: str, source_quote: str) -> str:
    d_words = _quote_tokens(draft_quote)
    s_words = _quote_tokens(source_quote)
    sm = SequenceMatcher(None, d_words, s_words)
    diffs: list[str] = []
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == "equal":
            continue
        d_seg = " ".join(d_words[i1:i2]) or "(omitted)"
        s_seg = " ".join(s_words[j1:j2]) or "(omitted)"
        diffs.append(f"draft='{d_seg}' vs source='{s_seg}'")
    return "; ".join(diffs[:4])


def _is_contiguous_subseq(needle: list[str], haystack: list[str]) -> bool:
    """True iff non-empty ``needle`` occurs as a contiguous token slice of ``haystack``."""
    n_len, h_len = len(needle), len(haystack)
    if n_len == 0 or h_len < n_len:
        return False
    first = needle[0]
    for i in range(h_len - n_len + 1):
        if haystack[i] == first and haystack[i : i + n_len] == needle:
            return True
    return False


def _best_window_similarity(q_tokens: list[str], s_tokens: list[str]) -> float:
    """Compute highest SequenceMatcher ratio between ``q_tokens`` and any comparable window in ``s_tokens``."""
    if not q_tokens or not s_tokens:
        return 0.0
    if len(s_tokens) <= len(q_tokens) + 3:
        return SequenceMatcher(None, q_tokens, s_tokens).ratio()
    best = 0.0
    win = len(q_tokens)
    q_set = set(q_tokens)
    for start in range(0, len(s_tokens) - win + 1):
        window = s_tokens[start : start + win]
        if len(q_set & set(window)) / win < 0.50:
            continue
        ratio = SequenceMatcher(None, q_tokens, window).ratio()
        if ratio > best:
            best = ratio
    return best


def _all_source_quotes(sources: list[CorpusSource]) -> list[tuple[CorpusSource, VerifiedQuote]]:
    rows: list[tuple[CorpusSource, VerifiedQuote]] = []
    for src in sources:
        for q in src.quotes:
            if q.quotable and q.text.strip():
                rows.append((src, q))
    return rows


def _split_prose_blocks(clean_text: str) -> list[list[str]]:
    """Split prose text into contiguous block token lists (never bridging bullets, blockquotes, tables, headings, or rules)."""
    blocks: list[list[str]] = []
    buf: list[str] = []
    in_bq = False

    def _flush() -> None:
        if buf:
            toks = _quote_tokens(" ".join(buf))
            if toks:
                blocks.append(toks)
            buf.clear()

    for line in clean_text.splitlines():
        stripped = line.strip()
        if not stripped:
            _flush()
            in_bq = False
            continue
        is_bq = stripped.startswith(">")
        if is_bq != in_bq:
            _flush()
            in_bq = is_bq
        content = stripped.lstrip(">").strip() if is_bq else stripped
        if not content:
            _flush()
            continue
        if _PROSE_BLOCK_BREAK_RE.match(content):
            _flush()
            toks = _quote_tokens(content)
            if toks:
                blocks.append(toks)
            continue
        buf.append(content)
    _flush()
    return blocks


def _match_quote_against_sources(
    quote_text: str,
    sources: list[CorpusSource],
) -> tuple[str, CorpusSource | None, VerifiedQuote | None, float]:
    """Shared Tier 2 & 3 quote matcher: contiguous token subsequence only (never reverse containment)."""
    q_tokens = _quote_tokens(quote_text)
    if not q_tokens:
        return "QUOTE_UNSOURCED", None, None, 0.0

    q_set = set(q_tokens)
    best_ratio = 0.0
    best_src: CorpusSource | None = None
    best_vq: VerifiedQuote | None = None

    for src in sources:
        quotables = [q for q in src.quotes if q.quotable and q.text.strip()]
        tokenized = [(vq, _quote_tokens(vq.text)) for vq in quotables]
        allow_pair_join = Path(src.rel_path).suffix.casefold() not in _STRUCTURED_SOURCE_EXTS
        prose_blocks = _split_prose_blocks(src.clean_text) if allow_pair_join else []

        # 1) Exact contiguous token subsequence against single quotes, OR strictly contiguous same-block adjacent prose quotes.
        for idx, (vq, s_tokens) in enumerate(tokenized):
            if not s_tokens:
                continue
            if _is_contiguous_subseq(q_tokens, s_tokens):
                return "QUOTE_VERIFIED", src, vq, 1.0
            if allow_pair_join and idx + 1 < len(tokenized):
                nxt_vq, nxt_tokens = tokenized[idx + 1]
                combined = s_tokens + nxt_tokens
                if (
                    nxt_tokens
                    and nxt_vq.line_start <= vq.line_end + 1
                    and _is_contiguous_subseq(q_tokens, combined)
                    and any(_is_contiguous_subseq(combined, pt) for pt in prose_blocks)
                ):
                    joined_vq = VerifiedQuote(
                        source_id=vq.source_id,
                        source_sha256=vq.source_sha256,
                        line_start=vq.line_start,
                        line_end=nxt_vq.line_end,
                        text=f"{vq.text} {nxt_vq.text}",
                        quotable=True,
                    )
                    return "QUOTE_VERIFIED", src, joined_vq, 1.0

        # 2) Fuzzy near-match check (candidate for QUOTE_DRIFTED).
        for vq, s_tokens in tokenized:
            if not s_tokens:
                continue
            overlap = len(q_set & set(s_tokens)) / max(len(q_set), 1)
            if overlap < 0.55:
                continue
            ratio = _best_window_similarity(q_tokens, s_tokens)
            if ratio > best_ratio:
                best_ratio = ratio
                best_src = src
                best_vq = vq

    if best_src is not None and best_vq is not None and best_ratio >= 0.72:
        return "QUOTE_DRIFTED", best_src, best_vq, best_ratio
    return "QUOTE_UNSOURCED", None, None, best_ratio


def _verify_quotes_against_receipts(
    raw_text: str,
    sources: list[CorpusSource],
) -> tuple[list[Finding], list[dict[str, Any]]]:
    """Tier 2A: Verify ``>=6``-word quoted spans against eligible ``VerifiedQuote`` entries."""
    spans, unbalanced_findings = _extract_quoted_spans(raw_text)
    findings: list[Finding] = list(unbalanced_findings)
    verified_records: list[dict[str, Any]] = []

    for line_no, q_text in spans:
        q_tokens = _quote_tokens(q_text)
        if len(q_tokens) < 6:
            continue
        status, src, vq, ratio = _match_quote_against_sources(q_text, sources)
        if status == "QUOTE_VERIFIED" and src is not None and vq is not None:
            verified_records.append(
                {
                    "status": "QUOTE_VERIFIED",
                    "line_no": line_no,
                    "quote": q_text,
                    "source_id": vq.source_id,
                    "source_sha256": vq.source_sha256,
                    "line_start": vq.line_start,
                    "line_end": vq.line_end,
                    "source_text": vq.text,
                }
            )
        elif status == "QUOTE_DRIFTED" and src is not None and vq is not None:
            diff_str = _word_diff_summary(q_text, vq.text)
            findings.append(
                Finding(
                    kind="QUOTE_DRIFTED",
                    severity="high",
                    line_no=line_no,
                    excerpt=q_text,
                    message=(
                        f"Quoted wording drifts from [{vq.source_id}:L{vq.line_start}-L{vq.line_end}] ({diff_str})."
                    ),
                    suggestion=f'Match verbatim source text: "{vq.text}" [{vq.source_id}:L{vq.line_start}]',
                    details={
                        "source_id": vq.source_id,
                        "source_sha256": vq.source_sha256,
                        "line_start": vq.line_start,
                        "line_end": vq.line_end,
                        "word_diff": diff_str,
                        "similarity": round(ratio, 3),
                    },
                )
            )
        else:
            findings.append(
                Finding(
                    kind="QUOTE_UNSOURCED",
                    severity="high",
                    line_no=line_no,
                    excerpt=q_text,
                    message="Direct quote (>=6 words) not found in any eligible receipt.",
                    suggestion="Supply the primary source file in --receipts or convert the passage to attributed paraphrase.",
                    details={"word_count": len(q_tokens)},
                )
            )
    return findings, verified_records


def _relative_delta(old_val: Decimal, new_val: Decimal) -> Decimal:
    if old_val == 0:
        return Decimal("Infinity") if new_val != 0 else Decimal(0)
    return abs(new_val - old_val) / abs(old_val)


_SELF_PRIOR_SOURCE_NAME_RE = re.compile(
    r"(?:standing_dissent|prior_dissent|prior_draft|prior_column|"
    r"dissent_(?:polemicist|columnist|critic|explainer)|editorial_memory)",
    re.I,
)
_SELF_PRIOR_TEXT_RE = re.compile(
    r"(?:PRIVATE\s+DRAFT\s+[—-]\s+NOT\s+PUBLISHED|Editorial\s+Desk\s+Dissent|Standing\s+Dissent)",
    re.I,
)
_MONTH_NAMES_RE = (
    r"(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|"
    r"jul(?:y)?|aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)"
)
_PRE_DATE_MONTH_RE = re.compile(rf"\b{_MONTH_NAMES_RE}\.?\s+$", re.I)
_POST_DATE_MONTH_RE = re.compile(rf"^\s+{_MONTH_NAMES_RE}\.?\b", re.I)
_PRE_LABEL_ID_RE = re.compile(
    r"(?:\b(?:section|sec|table|figure|fig|chart|page|pg|p|line|rule|title|part|chapter|"
    r"edition|phase|pass|stage|tier|note|release|docket|usdl|no|nr|item|exhibit|appendix)\b\.?\s*|"
    r"[A-Za-z][A-Za-z0-9]*-|\[S|S0*|L)$",
    re.I,
)


def _is_self_authored_prior_source(src: CorpusSource) -> bool:
    """Detect self-authored prior desk drafts/dissents so they cannot ground numeric claims."""
    if _SELF_PRIOR_SOURCE_NAME_RE.search(src.rel_path):
        return True
    head = (src.clean_text or "")[:600]
    return bool(_SELF_PRIOR_TEXT_RE.search(head))


_BRACKET_CITE_GROUP_RE = re.compile(r"\[((?:S\d{3,}(?::L\d+)?(?:\s*[,;]\s*)?)+)\]")
_SINGLE_SOURCE_ID_RE = re.compile(r"\b(S\d{3,})\b")


def _extract_cited_source_ids(text: str) -> set[str]:
    """Extract all S00x IDs from both [S001] and multi-citation [S001, S003] / [S001; S003] brackets."""
    ids: set[str] = set()
    for m in _BRACKET_CITE_GROUP_RE.finditer(text):
        ids.update(_SINGLE_SOURCE_ID_RE.findall(m.group(1)))
    ids.update(_CITATION_ID_RE.findall(text))
    return ids


_COMPATIBLE_COUNT_UNITS = frozenset({"count", "job"})


def _units_compatible(a: str, b: str) -> bool:
    return a == b or (a in _COMPATIBLE_COUNT_UNITS and b in _COMPATIBLE_COUNT_UNITS)


def _is_derived_arithmetic(
    target: ExtractedNumber,
    all_nums: list[ExtractedNumber],
    prev_nums: list[ExtractedNumber] | None = None,
) -> bool:
    """Return True if target equals exact sum or difference of two other compatible-unit numbers."""
    pool = [n for n in all_nums if n is not target and _units_compatible(n.unit, target.unit)]
    if prev_nums:
        pool.extend(n for n in prev_nums if _units_compatible(n.unit, target.unit))
    if len(pool) < 2:
        return False
    t_val = target.value
    t_abs = abs(t_val)
    for i in range(len(pool)):
        a = pool[i].value
        for j in range(i + 1, len(pool)):
            b = pool[j].value
            candidates = (a + b, a - b, b - a, abs(a) + abs(b), abs(abs(a) - abs(b)))
            if t_val in candidates or (target.sign >= 0 and t_abs in candidates):
                return True
    return False


def _filter_alignment_numbers(text: str, nums: list[ExtractedNumber]) -> list[ExtractedNumber]:
    """Filter calendar-day, clock-time, phone, citation-tag, and release-code tokens ONLY for numeric alignment."""
    norm = _normalize_quotes(text)
    out: list[ExtractedNumber] = []
    for num in nums:
        if num.unit != "count":
            out.append(num)
            continue
        start, end = num.span
        before = norm[max(0, start - 24) : start]
        after = norm[end : min(len(norm), end + 24)]
        raw_clean = num.raw.strip()

        # Skip citation / line tags ([S003], S003:L11) and clock times (8:30, 10:00).
        if re.search(r"\[S$", before) or re.match(r"^:\d{2}\b", after) or re.search(r"\d:$", before):
            continue
        # Skip phone numbers like (202) 691-5200 or 202-691-5200.
        if (before.endswith("(") and re.match(r"^\)\s*\d{3}[-.\s]\d{4}\b", after)) or re.search(
            r"\(\d{3}\)\s*$", before
        ):
            continue
        # Skip ISO or slash dates (2026-11-06, 11/06/2026) and hyphenated document/docket IDs (USDL-26-1632, B-1).
        if (before.endswith(("-", "/")) and re.search(r"[A-Za-z0-9][-/]$", before)) or (
            after.startswith(("-", "/")) and re.match(r"^[-/]\d", after)
        ):
            continue
        # Skip hyphenated duration/compound modifiers ("10-year", "30-day", "2-month", "3-part").
        if re.match(r"^-(?:year|month|day|week|hour|minute|part|step|stage|point|tier|pass)s?\b", after, re.I):
            continue
        # Skip bare day-of-month integers adjacent to month names ("November 6", "6 November", "Oct. 2").
        if (
            "," not in raw_clean
            and "." not in raw_clean
            and num.sign >= 0
            and Decimal(1) <= num.value <= Decimal(31)
            and not raw_clean.startswith(("+", "-"))
        ):
            if _PRE_DATE_MONTH_RE.search(before) or _POST_DATE_MONTH_RE.search(after):
                continue
        # Skip structural label numbers ("Table 2", "Section 4", "Edition 2", "USDL-26-1632").
        if not raw_clean.startswith(("+", "-")) and "," not in raw_clean and _PRE_LABEL_ID_RE.search(before):
            continue
        out.append(num)
    return out


def _portable_output_path(path: Path, anchor: Path | None = None) -> str:
    """Return a clean repo/cwd/anchor-relative path string (never leaking /tmp/... absolute prefixes)."""
    resolved = path.resolve()
    repo_root = Path(__file__).resolve().parents[1]
    for base in (repo_root, Path.cwd().resolve(), anchor.resolve().parent if anchor is not None else None):
        if base is None:
            continue
        try:
            rel = resolved.relative_to(base)
            rel_str = rel.as_posix()
            if not rel_str.startswith("/tmp/"):
                return rel_str
        except ValueError:
            continue
    return resolved.name


def _check_numeric_alignment(
    sentences: list[DraftSentence],
    sources: list[CorpusSource],
) -> tuple[list[Finding], list[dict[str, Any]]]:
    """Tier 2B: Compare same-unit numbers in draft sentences against external primary receipt quotes."""
    self_sources = [s for s in sources if _is_self_authored_prior_source(s)]
    self_source_ids = {s.source_id for s in self_sources}
    self_nums_by_source: dict[str, set[tuple[str, Decimal]]] = {}
    for s in self_sources:
        vals: set[tuple[str, Decimal]] = set()
        for q in s.quotes:
            for sn in _filter_alignment_numbers(q.text, extract_numbers(q.text)):
                vals.add((sn.unit, sn.value))
                vals.add((sn.unit, abs(sn.value)))
        self_nums_by_source[s.source_id] = vals
    external_sources = [s for s in sources if s.source_id not in self_source_ids]
    quote_pool = _all_source_quotes(external_sources)
    docs_tokens = [_bm25_tokens(q.text) for _, q in quote_pool]
    docs_filtered_nums = [_filter_alignment_numbers(q.text, extract_numbers(q.text)) for _, q in quote_pool]
    findings: list[Finding] = []
    locked_claims: list[dict[str, Any]] = []

    prev_line_no = -1
    prev_verified_nums: list[ExtractedNumber] = []
    for sent in sentences:
        nums = _filter_alignment_numbers(sent.text, extract_numbers(sent.text))
        same_para_prev_verified = prev_verified_nums if sent.line_no == prev_line_no else []
        if sent.line_no != prev_line_no:
            prev_line_no = sent.line_no
            prev_verified_nums = []
        if not nums:
            continue
        q_tokens = _bm25_tokens(sent.text)
        if not q_tokens:
            continue

        cited_ids = _extract_cited_source_ids(sent.text)
        if cited_ids and cited_ids.issubset(self_source_ids):
            findings.append(
                Finding(
                    kind="SELF_CITATION_NUMERIC_EVIDENCE",
                    severity="high",
                    line_no=sent.line_no,
                    excerpt=sent.text,
                    message=(
                        f"Numeric claim cites only self-authored prior draft/dissent "
                        f"({', '.join(sorted(cited_ids))}) instead of an external primary source."
                    ),
                    suggestion="Cite the underlying primary filing or external source for numeric figures, not your own prior column.",
                    details={"cited_self_sources": sorted(cited_ids), "numbers": [n.raw for n in nums]},
                )
            )
            continue

        if not quote_pool:
            continue

        external_cited_ids = cited_ids - self_source_ids
        cited_self_ids = cited_ids & self_source_ids
        scores = bm25_rank(docs_tokens, q_tokens)
        ranked_indices = sorted(range(len(scores)), key=lambda idx: scores[idx], reverse=True)[:5]

        if external_cited_ids:
            norm_sent = _normalize_quotes(sent.text)
            sent_low = sent.text.casefold()
            has_prior_ref_cue = bool(
                re.search(
                    r"\b(?:earlier|prior|previous|last\s+month|staked|threshold|hurdle|bar|"
                    r"argued|wrote|column|dissent|retract|retracted|cited|test|october\s+column)\b",
                    sent_low,
                )
            )
            is_future_falsifier_clause = bool(
                re.match(r"^\s*if\b", sent_low)
                and re.search(
                    r"\b(?:subsequent|next|future|upcoming|cumulative|collapse|falsifier|threshold|hurdle)\b",
                    sent_low,
                )
            )
            # Pass 1: match all numbers that align directly with a cited external source quote.
            sent_verified: list[ExtractedNumber] = []
            unmatched_nums: list[tuple[ExtractedNumber, list[tuple[float, CorpusSource, VerifiedQuote, list[ExtractedNumber], set[str]]]]] = []
            for num in nums:
                start = num.span[0]
                local_before = norm_sent[max(0, start - 36) : start].casefold()
                has_explicit_sign = num.raw.lstrip().startswith(("+", "-"))
                local_neg_desc = (not has_explicit_sign) and bool(
                    re.search(
                        r"\b(?:cut|down|downward|drop|dropped|decline|declined|minus|negative|"
                        r"missing|subtract|subtracted|shortfall|deficit|loss|losses)\b",
                        local_before,
                    )
                )
                cited_exact: list[tuple[float, CorpusSource, VerifiedQuote, ExtractedNumber, set[str]]] = []
                cited_qualifying: list[tuple[float, CorpusSource, VerifiedQuote, list[ExtractedNumber], set[str]]] = []
                for idx, (src, vq) in enumerate(quote_pool):
                    if vq.source_id not in external_cited_ids:
                        continue
                    src_nums = [sn for sn in docs_filtered_nums[idx] if _units_compatible(sn.unit, num.unit)]
                    all_src_nums = docs_filtered_nums[idx]
                    shared = _non_digit_context_tokens(set(q_tokens) & set(docs_tokens[idx]))
                    exact_hits = [
                        sn for sn in src_nums
                        if sn.value == num.value or (local_neg_desc and num.sign >= 0 and sn.sign < 0 and abs(sn.value) == abs(num.value))
                    ]
                    if not exact_hits and len(shared) >= 2:
                        for sn in all_src_nums:
                            if num.unit == "%" and sn.unit == "count" and sn.value == num.value:
                                exact_hits.append(sn)
                            elif (
                                _units_compatible(num.unit, "count")
                                and sn.unit == "count"
                                and abs(num.value) >= Decimal(1000)
                                and sn.value * Decimal(1000) == num.value
                                and "in thousands" in (src.clean_text or "").casefold()
                            ):
                                exact_hits.append(sn)
                    if exact_hits and (len(shared) >= 1 or scores[idx] > 0.0):
                        cited_exact.append((scores[idx], src, vq, exact_hits[0], shared))
                    elif src_nums and scores[idx] > 0.0 and len(shared) >= 2:
                        cited_qualifying.append((scores[idx], src, vq, src_nums, shared))

                if cited_exact:
                    cited_exact.sort(key=lambda item: (item[0], len(item[4])), reverse=True)
                    _, _, best_vq, best_sn, best_shared = cited_exact[0]
                    locked_val = best_sn.value if local_neg_desc and best_sn.sign < 0 else num.value
                    locked_sign = best_sn.sign if local_neg_desc and best_sn.sign < 0 else num.sign
                    locked_claims.append(
                        {
                            "line_no": sent.line_no,
                            "sentence": sent.text,
                            "sentence_sha256": sent.sentence_sha256,
                            "source_id": best_vq.source_id,
                            "source_sha256": best_vq.source_sha256,
                            "line_start": best_vq.line_start,
                            "line_end": best_vq.line_end,
                            "source_quote": best_vq.text,
                            "signed_value": str(locked_val),
                            "unit": num.unit,
                            "sign": locked_sign,
                            "context_tokens": sorted(best_shared)[:10],
                            "falsifier": _infer_falsifier(sent.text, num, best_vq),
                            "matched_source_raw": best_sn.raw,
                        }
                    )
                    sent_verified.append(num)
                else:
                    unmatched_nums.append((num, cited_qualifying))

            # Also track explicitly-quoted prior-column threshold/historical figures as verified operands ONLY
            # when the sentence carries explicit prior-reference/retraction cues.
            prior_quoted_operands: list[ExtractedNumber] = []
            still_unmatched: list[tuple[ExtractedNumber, list[tuple[float, CorpusSource, VerifiedQuote, list[ExtractedNumber], set[str]]]]] = []
            for num, cited_qualifying in unmatched_nums:
                if cited_self_ids and has_prior_ref_cue and any(
                    (num.unit, num.value) in self_nums_by_source.get(sid, set())
                    or (not num.raw.lstrip().startswith(("+", "-")) and (num.unit, abs(num.value)) in self_nums_by_source.get(sid, set()))
                    for sid in cited_self_ids
                ):
                    prior_quoted_operands.append(num)
                else:
                    still_unmatched.append((num, cited_qualifying))

            # Pass 2: check remaining unmatched figures; allow derived arithmetic ONLY when BOTH operands
            # matched a verified external quote (or an explicitly-attributed prior-column threshold).
            verified_operand_pool = sent_verified + prior_quoted_operands
            for num, cited_qualifying in still_unmatched:
                if _is_derived_arithmetic(num, verified_operand_pool, same_para_prev_verified):
                    continue
                if is_future_falsifier_clause:
                    continue
                if not cited_qualifying:
                    continue
                cited_qualifying.sort(key=lambda item: item[0], reverse=True)
                _, _, top_vq, top_nums, _ = cited_qualifying[0]
                src_num = min(top_nums, key=lambda sn: abs(sn.value - num.value))
                sign_flip = num.sign != 0 and src_num.sign != 0 and num.sign != src_num.sign
                if sign_flip or _relative_delta(src_num.value, num.value) >= Decimal("0.005"):
                    findings.append(
                        Finding(
                            kind="NUMERIC_DRIFT",
                            severity="high",
                            line_no=sent.line_no,
                            excerpt=sent.text,
                            message=(
                                f"Same-unit numeric drift ({'SIGN_FLIP: ' if sign_flip else ''}"
                                f"draft '{num.raw}' [{num.value:f} {num.unit}] vs "
                                f"[{top_vq.source_id}:L{top_vq.line_start}] '{src_num.raw}' [{src_num.value:f} {src_num.unit}])."
                            ),
                            suggestion=f'Reconcile figure with [{top_vq.source_id}:L{top_vq.line_start}]: "{top_vq.text}"',
                            details={
                                "draft_value": str(num.value),
                                "source_value": str(src_num.value),
                                "unit": num.unit,
                                "sign_flip": sign_flip,
                                "source_id": top_vq.source_id,
                                "source_sha256": top_vq.source_sha256,
                                "line_start": top_vq.line_start,
                                "line_end": top_vq.line_end,
                            },
                        )
                    )
            prev_verified_nums = same_para_prev_verified + verified_operand_pool
            continue

        for num in nums:
            # Uncited sentence: preserve strict top-BM25-quote-only check so lower-ranked coincidences cannot mask conflicts.
            if not ranked_indices or scores[ranked_indices[0]] <= 0.0:
                continue
            qualifying: list[tuple[float, CorpusSource, VerifiedQuote, list[ExtractedNumber], set[str]]] = []
            for idx in ranked_indices:
                if scores[idx] <= 0.0:
                    continue
                src, vq = quote_pool[idx]
                shared = _non_digit_context_tokens(set(q_tokens) & set(docs_tokens[idx]))
                if len(shared) < 2:
                    continue
                src_nums = [sn for sn in docs_filtered_nums[idx] if sn.unit == num.unit]
                if src_nums:
                    qualifying.append((scores[idx], src, vq, src_nums, shared))
            if not qualifying:
                continue

            top_score, top_src, top_vq, top_nums, top_shared = qualifying[0]
            exact_in_top = [sn for sn in top_nums if sn.value == num.value]
            if exact_in_top:
                locked_claims.append(
                    {
                        "line_no": sent.line_no,
                        "sentence": sent.text,
                        "sentence_sha256": sent.sentence_sha256,
                        "source_id": top_vq.source_id,
                        "source_sha256": top_vq.source_sha256,
                        "line_start": top_vq.line_start,
                        "line_end": top_vq.line_end,
                        "source_quote": top_vq.text,
                        "signed_value": str(num.value),
                        "unit": num.unit,
                        "sign": num.sign,
                        "context_tokens": sorted(top_shared)[:10],
                        "falsifier": _infer_falsifier(sent.text, num, top_vq),
                        "matched_source_raw": exact_in_top[0].raw,
                    }
                )
            else:
                src_num = min(top_nums, key=lambda sn: abs(sn.value - num.value))
                sign_flip = num.sign != 0 and src_num.sign != 0 and num.sign != src_num.sign
                if sign_flip or _relative_delta(src_num.value, num.value) >= Decimal("0.005"):
                    findings.append(
                        Finding(
                            kind="NUMERIC_DRIFT",
                            severity="high",
                            line_no=sent.line_no,
                            excerpt=sent.text,
                            message=(
                                f"Same-unit numeric drift ({'SIGN_FLIP: ' if sign_flip else ''}"
                                f"draft '{num.raw}' [{num.value:f} {num.unit}] vs "
                                f"[{top_vq.source_id}:L{top_vq.line_start}] '{src_num.raw}' [{src_num.value:f} {src_num.unit}])."
                            ),
                            suggestion=f'Reconcile figure with [{top_vq.source_id}:L{top_vq.line_start}]: "{top_vq.text}"',
                            details={
                                "draft_value": str(num.value),
                                "source_value": str(src_num.value),
                                "unit": num.unit,
                                "sign_flip": sign_flip,
                                "source_id": top_vq.source_id,
                                "source_sha256": top_vq.source_sha256,
                                "line_start": top_vq.line_start,
                                "line_end": top_vq.line_end,
                            },
                        )
                    )
    return findings, locked_claims


_MONTH_NAME_TO_NUM: dict[str, int] = {
    "january": 1, "jan": 1,
    "february": 2, "feb": 2,
    "march": 3, "mar": 3,
    "april": 4, "apr": 4,
    "may": 5,
    "june": 6, "jun": 6,
    "july": 7, "jul": 7,
    "august": 8, "aug": 8,
    "september": 9, "sep": 9, "sept": 9,
    "october": 10, "oct": 10,
    "november": 11, "nov": 11,
    "december": 12, "dec": 12,
}
_CALENDAR_DATE_MDY_RE = re.compile(
    r"\b(?P<mon>January|February|March|April|May|June|July|August|September|October|November|December|"
    r"Jan|Feb|Mar|Apr|Jun|Jul|Aug|Sep|Sept|Oct|Nov|Dec)\.?\s+(?P<day>\d{1,2}),\s*(?P<year>(?:19|20)\d{2})\b",
    re.I,
)
_CALENDAR_DATE_ISO_RE = re.compile(r"\b(?P<year>(?:19|20)\d{2})-(?P<mon>0[1-9]|1[0-2])-(?P<day>0[1-9]|[12]\d|3[01])\b")
_PAST_COMPLETION_VERB_RE = re.compile(
    r"\b(?:published|released|issued|reported|announced|posted|filed|delivered)\b",
    re.I,
)
_PROSPECTIVE_MODAL_BEFORE_RE = re.compile(
    r"(?:(?i:\b(?:will|would|shall|might|scheduled\s+to(?:\s+be)?|is\s+scheduled(?:\s+to|\s+for)?|"
    r"expected\s+to(?:\s+be)?|planned\s+to(?:\s+be)?|set\s+to(?:\s+be)?|to\s+be|due\s+to(?:\s+be)?|"
    r"slated\s+to(?:\s+be)?|not\s+yet))|\bmay\b)\s+(?:\w+\s+){0,4}$"
)
_NEGATED_PAST_BEFORE_RE = re.compile(
    r"\b(?:(?:has|have|had|was|were|is|are)\s+not(?:\s+yet)?(?:\s+been)?|"
    r"(?:hasn['’]t|haven['’]t|hadn['’]t|wasn['’]t|weren['’]t|isn['’]t|aren['’]t|didn['’]t)(?:\s+yet)?(?:\s+been)?|"
    r"did\s+not|never|not\s+yet|neither|nor)\s+(?:\w+\s+){0,3}$",
    re.I,
)
_CLAUSE_SPLIT_RE = re.compile(
    r"(?:[;—]|,\s+and\s+|\s+that\s+|\s+while\s+|\s+although\s+|\s+though\s+|\s+but\s+)",
    re.I,
)
_CORPUS_PROSPECTIVE_SCHEDULE_RE = re.compile(
    r"\b(?:"
    r"(?:will|would)\s+(?:be\s+)?(?:publish(?:ed)?|releas(?:e|ed)|issu(?:e|ed)|report(?:ed)?|announc(?:e|ed)|post(?:ed)?)"
    r"|to\s+be\s+(?:published|released|issued|reported|announced)"
    r"|scheduled\s+(?:to\s+be\s+(?:published|released|issued|reported)|for)"
    r"|expected\s+to\s+be\s+(?:published|released|issued|reported)"
    r"|slated\s+(?:to\s+be\s+(?:published|released|issued)|for)"
    r")\b",
    re.I,
)


def _extract_calendar_dates(text: str) -> list[tuple[tuple[int, int, int], str]]:
    found: list[tuple[tuple[int, int, int], str]] = []
    seen: set[tuple[int, int, int]] = set()
    for m in _CALENDAR_DATE_MDY_RE.finditer(text):
        mon = _MONTH_NAME_TO_NUM.get(m.group("mon").casefold().rstrip("."))
        day = int(m.group("day"))
        year = int(m.group("year"))
        if mon is not None and 1 <= day <= 31:
            key = (year, mon, day)
            if key not in seen:
                seen.add(key)
                found.append((key, m.group(0)))
    for m in _CALENDAR_DATE_ISO_RE.finditer(text):
        key = (int(m.group("year")), int(m.group("mon")), int(m.group("day")))
        if key not in seen:
            seen.add(key)
            found.append((key, m.group(0)))
    return found


def _has_past_completion_claim(text: str) -> str | None:
    """Return the first unnegated, non-prospective past-tense completion verb in ``text``, or None."""
    for m in _PAST_COMPLETION_VERB_RE.finditer(text):
        prefix = text[max(0, m.start() - 55) : m.start()]
        if _PROSPECTIVE_MODAL_BEFORE_RE.search(prefix) or _NEGATED_PAST_BEFORE_RE.search(prefix):
            continue
        return m.group(0)
    return None


def _date_clause_completion_verb(sentence: str, date_raw: str) -> str | None:
    """P1-7: Check past-tense completion strictly inside the clause bound to ``date_raw``."""
    clauses = [c.strip() for c in _CLAUSE_SPLIT_RE.split(sentence) if c.strip()]
    target_clause = next((c for c in clauses if date_raw.casefold() in c.casefold()), sentence)
    # If the clause containing this date uses prospective schedule phrasing ("announced it will publish on August 28"),
    # do NOT treat an earlier reporting verb ("announced") as asserting completion on August 28!
    if _CORPUS_PROSPECTIVE_SCHEDULE_RE.search(target_clause):
        return None
    return _has_past_completion_claim(target_clause)


def detect_schedule_vs_completion(
    sentences: list[DraftSentence],
    sources: list[CorpusSource],
) -> list[Finding]:
    """Flag past-tense completion claims whose corpus evidence for that date is only prospective."""
    quote_pool = _all_source_quotes(sources)
    if not quote_pool:
        return []

    quotes_by_date: dict[tuple[int, int, int], list[tuple[CorpusSource, VerifiedQuote]]] = {}
    for src, vq in quote_pool:
        for dkey, _ in _extract_calendar_dates(vq.text):
            quotes_by_date.setdefault(dkey, []).append((src, vq))
    if not quotes_by_date:
        return []

    findings: list[Finding] = []
    for sent in sentences:
        sent_dates = _extract_calendar_dates(sent.text)
        if not sent_dates:
            continue
        sent_ctx = _non_digit_context_tokens(_bm25_tokens(sent.text))
        for dkey, date_raw in sent_dates:
            past_verb = _date_clause_completion_verb(sent.text, date_raw)
            if past_verb is None:
                continue
            cand_quotes = quotes_by_date.get(dkey)
            if not cand_quotes:
                continue
            prospective_hits: list[tuple[int, VerifiedQuote]] = []
            past_confirmed = False
            for src, vq in cand_quotes:
                vq_ctx = _non_digit_context_tokens(_bm25_tokens(vq.text))
                shared = sent_ctx & vq_ctx
                if len(shared) < 2:
                    continue
                if _CORPUS_PROSPECTIVE_SCHEDULE_RE.search(vq.text):
                    prospective_hits.append((len(shared), vq))
                else:
                    # P2-8: Confirm only when the corpus quote's date-bound clause asserts past completion
                    # (or the source's own publication date is on/after dkey and is non-prospective).
                    vq_date_raw = next((raw for k, raw in _extract_calendar_dates(vq.text) if k == dkey), date_raw)
                    if _date_clause_completion_verb(vq.text, vq_date_raw) is not None:
                        past_confirmed = True
                    elif src.published_at:
                        p_dates = _extract_calendar_dates(src.published_at)
                        if p_dates and p_dates[0][0] >= dkey and not _CORPUS_PROSPECTIVE_SCHEDULE_RE.search(vq.text):
                            past_confirmed = True
            if prospective_hits and not past_confirmed:
                prospective_hits.sort(key=lambda item: item[0], reverse=True)
                top_vq = prospective_hits[0][1]
                findings.append(
                    Finding(
                        kind="SCHEDULE_VS_COMPLETION_TENSE",
                        severity="high",
                        line_no=sent.line_no,
                        excerpt=sent.text,
                        message=(
                            f"Schedule-vs-completion tense mismatch on {date_raw}: draft asserts past-tense "
                            f"'{past_verb}', but [{top_vq.source_id}:L{top_vq.line_start}] only states a prospective schedule."
                        ),
                        suggestion=(
                            f"Either ingest the actual {date_raw} release or rephrase prospectively to match "
                            f'[{top_vq.source_id}:L{top_vq.line_start}]: "{top_vq.text}"'
                        ),
                        details={
                            "date_raw": date_raw,
                            "draft_verb": past_verb,
                            "source_id": top_vq.source_id,
                            "source_sha256": top_vq.source_sha256,
                            "line_start": top_vq.line_start,
                            "source_quote": top_vq.text,
                        },
                    )
                )
    return findings


def detect_unsourced_numeric_assertions(
    sentences: list[DraftSentence],
    verified_quotes: list[dict[str, Any]],
    locked_claims: list[dict[str, Any]],
    raw_text: str,
) -> list[Finding]:
    """Flag uncited precision figures (e.g. percentages/currency) per sentence (no same-line quote bypass)."""
    para_has_cite: dict[int, bool] = {}
    for start_ln, para_text, _starts, line_nos in _join_paragraphs_with_linemap(raw_text):
        cited = bool(_CITATION_ID_RE.search(para_text))
        for ln in line_nos:
            para_has_cite[ln] = cited
        para_has_cite.setdefault(start_ln, cited)

    # P1-C: Read actual verified quote key ("quote") and subtract directly from normalized sentence text
    # (same string for search and cut so em-dash/curly-quote length changes never shift slice indices).
    verified_quote_texts: list[str] = [
        _normalize_quotes(str(vq.get("quote") or vq.get("draft_quote") or "")).strip()
        for vq in verified_quotes
        if str(vq.get("quote") or vq.get("draft_quote") or "").strip()
    ]
    locked_values_by_sent_sha: dict[str, set[tuple[str, str]]] = {}
    for lc in locked_claims:
        ssha = str(lc.get("sentence_sha256") or "")
        if ssha:
            locked_values_by_sent_sha.setdefault(ssha, set()).add(
                (str(lc.get("signed_value") or ""), str(lc.get("unit") or ""))
            )

    doc_uses_cites = bool(_CITATION_ID_RE.search(raw_text))
    compiled_vqt = [
        re.compile(r"(?<!\w)" + re.escape(vqt) + r"(?!\w)", re.I)
        for vqt in verified_quote_texts
    ]
    findings: list[Finding] = []
    for sent in sentences:
        if _CITATION_ID_RE.search(sent.text):
            continue
        outside_text = _normalize_quotes(sent.text)
        for pat in compiled_vqt:
            outside_text = pat.sub(" ", outside_text, count=1)
        nums = [
            n
            for n in extract_numbers(outside_text)
            if not (n.unit == "count" and re.fullmatch(r"(?:19|20)\d{2}", n.raw.strip()))
        ]
        if not nums:
            continue
        precision_nums = [n for n in nums if n.unit in {"%", "$"}]
        if not precision_nums:
            continue
        unmatched = [
            n
            for n in precision_nums
            if (str(n.value), n.unit) not in locked_values_by_sent_sha.get(sent.sentence_sha256, set())
        ]
        # Flag if unmatched in corpus lock, OR if paragraph has zero inline [S00x] citations in a cited draft.
        if unmatched:
            target_nums = unmatched
        elif doc_uses_cites and not para_has_cite.get(sent.line_no, False):
            target_nums = precision_nums
        else:
            continue
        raws = ", ".join(n.raw for n in target_nums[:3])
        findings.append(
            Finding(
                kind="UNSOURCED_NUMERIC_ASSERTION",
                severity="medium",
                line_no=sent.line_no,
                excerpt=sent.text,
                message=(
                    f"Uncited precision figure ({raws}) in sentence without verified quote or [S00x] attribution."
                ),
                suggestion=(
                    f"Add an explicit [S00x] primary-source citation binding {raws} to a verified quote, or cut the figure."
                ),
                details={
                    "figures": [n.raw for n in target_nums],
                    "units": [n.unit for n in target_nums],
                    "unmatched_in_lock": [n.raw for n in unmatched],
                },
            )
        )
    return findings


def _infer_falsifier(sentence: str, num: ExtractedNumber, vq: VerifiedQuote) -> str:
    if _FALSIFIER_CUE_RE.search(sentence):
        return sentence
    return (
        f"Reopen claim if an updated filing revises {num.raw} ({num.unit}) "
        f"or flips sign from [{vq.source_id}:L{vq.line_start}]."
    )


def _derive_origin_key(src: CorpusSource) -> tuple[str, str]:
    m = _ORIGIN_CUE_RE.search(src.clean_text)
    if m:
        label = " ".join(m.group(1).split())
        return label.casefold(), label
    m2 = _INLINE_ORIGIN_RE.search(src.clean_text)
    if m2:
        label = " ".join(m2.group(1).split())
        return label.casefold(), label
    return f"file:{src.rel_path.casefold()}", src.rel_path


def detect_single_origin_collapse(
    sentences: list[DraftSentence],
    sources: list[CorpusSource],
) -> list[Finding]:
    """Tier 2C: Flag paragraphs citing >=2 sources that trace back to one underlying origin."""
    if len(sources) < 2:
        return []
    origin_by_id: dict[str, tuple[str, str]] = {src.source_id: _derive_origin_key(src) for src in sources}
    src_tokens = {src.source_id: set(_bm25_tokens(src.clean_text)) for src in sources}
    for i, s1 in enumerate(sources):
        for s2 in sources[i + 1 :]:
            k1, l1 = origin_by_id[s1.source_id]
            k2, _ = origin_by_id[s2.source_id]
            if k1 == k2:
                continue
            t1, t2 = src_tokens[s1.source_id], src_tokens[s2.source_id]
            if t1 and t2 and (len(t1 & t2) / max(len(t1 | t2), 1)) >= 0.65:
                origin_by_id[s2.source_id] = (k1, l1)

    by_para: dict[int, list[DraftSentence]] = {}
    for sent in sentences:
        by_para.setdefault(sent.paragraph_index, []).append(sent)

    findings: list[Finding] = []
    for para_idx, para_sents in sorted(by_para.items()):
        para_text = " ".join(s.text for s in para_sents)
        cited = list(dict.fromkeys(_CITATION_ID_RE.findall(para_text)))
        if len(cited) < 2:
            cited = [
                src.source_id
                for src in sources
                if Path(src.rel_path).stem.casefold() in para_text.casefold() or src.source_id in para_text
            ]
        known_cited = [sid for sid in cited if sid in origin_by_id]
        if len(known_cited) < 2:
            continue
        origins = {origin_by_id[sid][0] for sid in known_cited}
        if len(origins) == 1:
            origin_label = origin_by_id[known_cited[0]][1]
            findings.append(
                Finding(
                    kind="SINGLE_ORIGIN_COLLAPSE",
                    severity="high",
                    line_no=para_sents[0].line_no,
                    excerpt=para_text[:220],
                    message=(
                        f"Paragraph {para_idx} cites {len(known_cited)} sources ({', '.join(known_cited)}) "
                        f"that all trace to one underlying origin: '{origin_label}'."
                    ),
                    suggestion="Treat these as one source in your copy and find an independent second verification.",
                    details={"paragraph": para_idx, "source_ids": known_cited, "origin": origin_label},
                )
            )
    return findings


_PHANTOM_ACTOR_RE = re.compile(
    r"\b(minimalists?|maximalists?|bulls|bears|defenders|credit\s+desks?|rate-setters?|bondholders?|"
    r"strategists?|hawks|doves|market\s+consensus|market\s+participants)\b",
    re.I,
)
_ACTOR_STANCE_VERB_RE = re.compile(
    r"\b(argu(?:e|es|ed|ing)|invok(?:e|es|ed|ing)|claim(?:s|ed|ing)?|treat(?:s|ed|ing)?|"
    r"pric(?:e|es|ed|ing)|celebrat(?:e|es|ed|ing)|dismiss(?:es|ed|ing)?|watched|"
    r"contend(?:s|ed|ing)?|insist(?:s|ed|ing)?|warn(?:s|ed|ing)?|conclud(?:e|es|ed|ing)|"
    r"add(?:s|ed)?\s+a\b)\b",
    re.I,
)
_SHARED_PLURAL_ACTOR_RE = re.compile(
    r"\b(commentators|analysts|critics|economists|supporters|observers|bulls|strategists|pundits)\b",
    re.I,
)
_SPLICED_COORD_RE = re.compile(
    r"\band\s+(?:rendered|concluded|declared|argued|claimed|warned|stated|wrote|delivered)\b",
    re.I,
)
_DIRECT_QUOTE_WITH_CITE_RE = re.compile(r'["“][^"”]{15,}["”]\s*\[(S\d{3,4}(?:\s*,\s*S\d{3,4})*)\]')
_MONTH_INDEX_MAP: dict[str, int] = {
    "January": 1, "February": 2, "March": 3, "April": 4, "May": 5, "June": 6,
    "July": 7, "August": 8, "September": 9, "October": 10, "November": 11, "December": 12,
}
_INDEX_MONTH_NAME: dict[int, str] = {v: k for k, v in _MONTH_INDEX_MAP.items()}
_CAP_DATED_MONTH_RE = re.compile(
    r"\b(January|February|March|April|May|June|July|August|September|October|November|December)\s+"
    r"(?:3[01]|[12]\d|[1-9])(?:st|nd|rd|th)?(?![\w%‰]|[,.]\d)"
)
_CAP_MONTH_YEAR_RE = re.compile(
    r"\b(January|February|March|April|May|June|July|August|September|October|November|December)\s+(20\d{2})\b"
)
_NEG_MISSING_PHRASE_RE = re.compile(
    r"\b(?:sit|sits|sitting|remain|remains|are|were)\s+missing\b|\bmissing\s+from\s+the\b",
    re.I,
)
_SUBSET_VS_FORECAST_RE = re.compile(
    r"\b(private(?:-sector)?|core|public(?:-sector)?|manufacturing|services)\b[^.;]{0,75}\bagainst\b"
    r"[^.;]{0,60}\b(expectation|expectations|consensus|forecast|forecasts|estimate|estimates)\b",
    re.I,
)
_WINDOW_TEST_CUE_RE = re.compile(
    r"\b(?:if\s+the|would\s+be\s+falsified|reconcil\w*|vindicated|wait(?:s|ing)?\s+(?:in\s+the|until))\b",
    re.I,
)
_BENCHMARK_MONTH_RE = re.compile(
    r"(?:benchmark|audit|baseline)[^.;]{0,60}\b(January|February|March|April|May|June|July|August|September|October|November|December)\s+(20\d{2})\b"
    r"|\b(January|February|March|April|May|June|July|August|September|October|November|December)\s+(20\d{2})\b[^.;]{0,45}(?:benchmark|audit|baseline)",
    re.I,
)
_LATER_RANGE_RE = re.compile(
    r"\b(January|February|March|April|May|June|July|August|September|October|November|December)"
    r"\s+(?:through|to|-)\s+"
    r"(January|February|March|April|May|June|July|August|September|October|November|December)\s+(20\d{2})\b",
    re.I,
)
_QUARTER_WINDOW_RE = re.compile(
    r"\b(?:Q([1-4])(?:[-–]Q([1-4]))?|(?:third|fourth)\s+and\s+(?:fourth|third)\s+quarters?\s+of)\s*(20\d{2})\b",
    re.I,
)


def _actor_stem(raw_actor: str) -> str:
    low = " ".join(raw_actor.casefold().split())
    if low.endswith("s") and len(low) > 4 and not low.endswith("ss"):
        return low[:-1]
    return low


def detect_phantom_actor_attribution(
    sentences: list[DraftSentence],
    sources: list[CorpusSource],
) -> list[Finding]:
    """Flag sentences attributing a named ideological camp or market actor to cited sources that never mention it."""
    if not sources:
        return []
    src_by_id = {src.source_id: src for src in sources}
    findings: list[Finding] = []
    for sent in sentences:
        if sent.text.startswith("PRIVATE DRAFT") or sent.text.startswith("#"):
            continue
        cited = [sid for sid in dict.fromkeys(_CITATION_ID_RE.findall(sent.text)) if sid in src_by_id]
        if not cited:
            continue
        if not _ACTOR_STANCE_VERB_RE.search(sent.text):
            continue
        actor_matches = list(_PHANTOM_ACTOR_RE.finditer(sent.text))
        if not actor_matches:
            continue
        for am in actor_matches:
            actor_raw = am.group(1)
            stem = _actor_stem(actor_raw)
            if any(stem in src_by_id[sid].clean_text.casefold() for sid in cited):
                continue
            findings.append(
                Finding(
                    kind="PHANTOM_ACTOR_ATTRIBUTION",
                    severity="medium",
                    line_no=sent.line_no,
                    excerpt=sent.text[:220],
                    message=(
                        f"Attributed stance/reaction by '{actor_raw}' to {', '.join(cited)}, "
                        "but none of those cited sources mention that actor or group."
                    ),
                    suggestion=(
                        "Remove unnamed camp labels or unverified market reactions cited to statistical filings; "
                        "state the argument directly as an inference or attribute it only to a source that names the actor."
                    ),
                    details={"actor": actor_raw, "cited_source_ids": cited},
                )
            )
            break
    return findings


def detect_spliced_source_attribution(sentences: list[DraftSentence]) -> list[Finding]:
    """Flag sentences splicing a figure cited to [S00A] with a direct quote cited to [S00B] under one generic subject."""
    findings: list[Finding] = []
    for sent in sentences:
        if sent.text.startswith("PRIVATE DRAFT") or sent.text.startswith("#"):
            continue
        qm = _DIRECT_QUOTE_WITH_CITE_RE.search(sent.text)
        if not qm:
            continue
        quote_sids = set(_CITATION_ID_RE.findall(f"[{qm.group(1)}]"))
        prefix = sent.text[: qm.start()]
        prefix_sids = set(_CITATION_ID_RE.findall(prefix))
        if not prefix_sids or not quote_sids or (prefix_sids & quote_sids):
            continue
        if _SHARED_PLURAL_ACTOR_RE.search(prefix) or _SPLICED_COORD_RE.search(prefix):
            findings.append(
                Finding(
                    kind="SPLICED_SOURCE_ATTRIBUTION",
                    severity="medium",
                    line_no=sent.line_no,
                    excerpt=sent.text[:220],
                    message=(
                        f"Sentence splices a claim from {', '.join(sorted(prefix_sids))} with a direct quotation "
                        f"from {', '.join(sorted(quote_sids))} under a shared subject/clause."
                    ),
                    suggestion=(
                        "Separate each source into its own clause or sentence and name each speaker or publication "
                        "explicitly so quote referents stay unambiguous."
                    ),
                    details={
                        "prefix_source_ids": sorted(prefix_sids),
                        "quote_source_ids": sorted(quote_sids),
                    },
                )
            )
    return findings


def detect_omitted_intermediate_edition(sentences: list[DraftSentence]) -> list[Finding]:
    """Flag 'consecutive' edition/release claims whose named dated months skip an intermediate month."""
    by_para: dict[int, list[DraftSentence]] = {}
    for sent in sentences:
        by_para.setdefault(sent.paragraph_index, []).append(sent)

    findings: list[Finding] = []
    for para_sents in by_para.values():
        para_text = " ".join(s.text for s in para_sents)
        has_consec = bool(re.search(r"\bconsecutive\s+(?:releases?|editions?|reports?|months?|prints?|filings?)\b", para_text, re.I))
        has_sum_net = bool(re.search(r"\b(?:summed\s+to|cumulative\s+(?:net|total|revision)|net\s+[+-]?\d[\d,]*)\b", para_text, re.I))
        if not (has_consec or has_sum_net):
            continue
        consec_sent = next(
            (
                s for s in para_sents
                if re.search(
                    r"\b(?:consecutive\s+(?:releases?|editions?|reports?|months?|prints?|filings?)|summed\s+to|net\s+[+-]?\d[\d,]*)\b",
                    s.text,
                    re.I,
                )
            ),
            para_sents[0],
        )
        # Collect dated release months in this paragraph (e.g., "August 7", "October 2", "November 6").
        dated_months = sorted({_MONTH_INDEX_MAP[m.group(1)] for m in _CAP_DATED_MONTH_RE.finditer(para_text)})
        if len(dated_months) < 3:
            continue
        # Check circular contiguity of the month indices (1..12).
        k = len(dated_months)
        gaps = [((dated_months[(i + 1) % k] - dated_months[i]) % 12) for i in range(k)]
        max_gap_idx = gaps.index(max(gaps))
        internal_gaps = [g for idx, g in enumerate(gaps) if idx != max_gap_idx]
        if any(g > 1 for g in internal_gaps):
            skipped: list[str] = []
            for idx, g in enumerate(gaps):
                if idx == max_gap_idx or g <= 1:
                    continue
                cur = dated_months[idx]
                for step in range(1, g):
                    skipped.append(_INDEX_MONTH_NAME[((cur - 1 + step) % 12) + 1])
            label = "calls releases 'consecutive'" if has_consec else "sums a cumulative/net tally across dated releases"
            findings.append(
                Finding(
                    kind="OMITTED_INTERMEDIATE_EDITION",
                    severity="high",
                    line_no=consec_sent.line_no,
                    excerpt=consec_sent.text[:220],
                    message=(
                        f"Paragraph {label} across "
                        f"{', '.join(_INDEX_MONTH_NAME[m] for m in dated_months)}, "
                        f"omitting intermediate month(s): {', '.join(skipped)}."
                    ),
                    suggestion=(
                        "Include every intermediate dated edition in the sequence (or drop the selective cumulative sum "
                        "and 'consecutive' label so no intervening release is elided)."
                    ),
                    details={"named_months": [_INDEX_MONTH_NAME[m] for m in dated_months], "skipped_months": skipped},
                )
            )
    return findings


def detect_scope_or_window_mismatch(
    sentences: list[DraftSentence],
    sources: list[CorpusSource],
) -> list[Finding]:
    """Flag subset-vs-aggregate forecast comparisons, negative-revision 'missing' phrasing, and benchmark window mismatches."""
    src_by_id = {src.source_id: src for src in sources}
    findings: list[Finding] = []
    for sent in sentences:
        if sent.text.startswith("PRIVATE DRAFT") or sent.text.startswith("#"):
            continue
        # (a) Negative revision phrased as "missing" units
        if _NEG_MISSING_PHRASE_RE.search(sent.text) and (
            re.search(r"-\d[\d,]*", sent.text)
            or re.search(
                r"\b(?:benchmark|baseline|downward\s+revision|overcount|preliminary\s+revision)\b",
                sent.text,
                re.I,
            )
        ):
            findings.append(
                Finding(
                    kind="SCOPE_OR_WINDOW_MISMATCH",
                    severity="medium",
                    line_no=sent.line_no,
                    excerpt=sent.text[:220],
                    message="Phrased a negative/downward benchmark revision as units 'missing', reversing direction (negative universe-minus-sample means sample overcount).",
                    suggestion="Describe a negative revision as a preliminary downward revision or sample overcount rather than uncounted/missing units.",
                    details={"subtype": "negative_revision_missing_phrasing"},
                )
            )

        # (b) Subset count directly compared against an aggregate/total forecast in cited source
        sm = _SUBSET_VS_FORECAST_RE.search(sent.text)
        if sm and sources:
            subset_word = sm.group(1).casefold().split("-")[0]
            cited = [sid for sid in dict.fromkeys(_CITATION_ID_RE.findall(sent.text)) if sid in src_by_id]
            for sid in cited:
                src_text = src_by_id[sid].clean_text
                for fc_m in re.finditer(r"\b(?:expectation|expectations|consensus|forecast|forecasts)\b", src_text, re.I):
                    window = src_text[max(0, fc_m.start() - 120) : min(len(src_text), fc_m.end() + 120)].casefold()
                    if subset_word not in window and any(agg in window for agg in ("total", "nonfarm", "headline", "overall", "payroll")):
                        findings.append(
                            Finding(
                                kind="SCOPE_OR_WINDOW_MISMATCH",
                                severity="medium",
                                line_no=sent.line_no,
                                excerpt=sent.text[:220],
                                message=(
                                    f"Compared a '{sm.group(1)}' subset figure directly against a forecast/consensus "
                                    f"cited to {sid}, whose forecast refers to total/headline figures."
                                ),
                                suggestion="Compare headline total figures to headline forecasts, and keep subset figures in their own scope.",
                                details={"subtype": "subset_vs_aggregate_forecast", "subset": sm.group(1), "source_id": sid},
                            )
                        )
                        break

        # (c) Earlier-window benchmark/audit used to test/reconcile a later reference window
        if _WINDOW_TEST_CUE_RE.search(sent.text):
            bm = _BENCHMARK_MONTH_RE.search(sent.text)
            if bm:
                b_month_name = (bm.group(1) or bm.group(3) or "").capitalize()
                b_year = int(bm.group(2) or bm.group(4))
                b_idx = _MONTH_INDEX_MAP.get(b_month_name, 0)
                rm = _LATER_RANGE_RE.search(sent.text)
                if b_idx and rm:
                    r_start = _MONTH_INDEX_MAP.get(rm.group(1).capitalize(), 0)
                    r_year = int(rm.group(3))
                    if (r_year * 12 + r_start) - (b_year * 12 + b_idx) >= 3:
                        findings.append(
                            Finding(
                                kind="SCOPE_OR_WINDOW_MISMATCH",
                                severity="medium",
                                line_no=sent.line_no,
                                excerpt=sent.text[:220],
                                message=(
                                    f"Paired a {b_month_name} {b_year} benchmark/audit with a test of "
                                    f"{rm.group(1)}–{rm.group(2)} {r_year} gains, even though the {b_month_name} {b_year} window closed earlier."
                                ),
                                suggestion=(
                                    "Align your falsifier strictly to data covering the exact reference months under debate; "
                                    "do not bundle an earlier-period benchmark into a test of later months."
                                ),
                                details={"subtype": "benchmark_window_mismatch", "benchmark": f"{b_month_name} {b_year}"},
                            )
                        )

        # (d) Single monthly release claimed to finalize two different reference months simultaneously
        if re.search(
            r"\b(?:in|with)\s+the\s+(?:January|February|March|April|May|June|July|August|September|October|November|December)\s+20\d{2}\b[^.;]{0,50}\brelease\b"
            r"[^.;]{0,40}\bboth\s+(?:January|February|March|April|May|June|July|August|September|October|November|December)\s+and\s+"
            r"(?:January|February|March|April|May|June|July|August|September|October|November|December)\b[^.;]{0,60}\b(?:second|final)\b",
            sent.text,
            re.I,
        ):
            findings.append(
                Finding(
                    kind="SCOPE_OR_WINDOW_MISMATCH",
                    severity="high",
                    line_no=sent.line_no,
                    excerpt=sent.text[:220],
                    message="Claimed a single monthly release finalizes two different reference months at once; under a two-revision schedule, adjacent months finalize across two sequential releases.",
                    suggestion="Name each periodic release and its corresponding reference period separately; never claim one release finalizes two different reference periods simultaneously.",
                    details={"subtype": "single_release_double_finalization"},
                )
            )

        # (e) Conflating active-sample frame coverage percentage with initial-release response completeness
        if re.search(r"\bincomplete\s+\d+(?:\.\d+)?\s*(?:percent|%)\s+(?:active\s+)?sample\b", sent.text, re.I):
            findings.append(
                Finding(
                    kind="SCOPE_OR_WINDOW_MISMATCH",
                    severity="medium",
                    line_no=sent.line_no,
                    excerpt=sent.text[:220],
                    message="Conflated survey sampling-frame coverage (% of universe in the active panel) with first-print response completeness.",
                    suggestion="Distinguish active-sample universe coverage from initial-release response receipts (late vs on-time survey returns).",
                    details={"subtype": "frame_coverage_vs_completeness"},
                )
            )
    return findings


def detect_overloaded_opening_and_cadence(sentences: list[DraftSentence]) -> list[Finding]:
    """Flag overloaded >44-word/4-figure openings, >65-word cram sentences, and monotonous cadence lacking blade sentences."""
    body_sents: list[DraftSentence] = []
    for sent in sentences:
        txt = sent.text.strip()
        if not txt or txt.startswith("PRIVATE DRAFT") or txt.startswith("#"):
            continue
        if re.match(r"^[-+*]\s+\[S\d{3,4}\]", txt) or "SHA-256" in txt:
            continue
        body_sents.append(sent)
    if not body_sents:
        return []

    findings: list[Finding] = []
    # Distinguish deck (1-sentence para before multi-sentence body) from opening body sentence.
    by_para: dict[int, list[DraftSentence]] = {}
    for s in body_sents:
        by_para.setdefault(s.paragraph_index, []).append(s)
    para_keys = sorted(by_para)
    opening_sent = by_para[para_keys[1]][0] if (len(para_keys) >= 3 and len(by_para[para_keys[0]]) == 1) else body_sents[0]

    open_words = len(re.findall(r"\b\w+\b", opening_sent.text))
    open_nums = extract_numbers(opening_sent.text)
    if open_words > 48 or (open_words > 36 and len(open_nums) >= 4):
        findings.append(
            Finding(
                kind="OVERLOADED_OPENING_CADENCE",
                severity="medium",
                line_no=opening_sent.line_no,
                excerpt=opening_sent.text[:220],
                message=(
                    f"Overloaded opening sentence ({open_words} words, {len(open_nums)} numeric figures) "
                    "buries the lead and obscures the core argument."
                ),
                suggestion=(
                    "Split the opening into two crisp sentences under 30 words each; "
                    "on a retraction, lead immediately with the withdrawal before detailing figures."
                ),
                details={"subtype": "overloaded_opening", "word_count": open_words, "number_count": len(open_nums)},
            )
        )

    for s in body_sents:
        if s is opening_sent:
            continue
        wc = len(re.findall(r"\b\w+\b", s.text))
        if wc > 68:
            findings.append(
                Finding(
                    kind="OVERLOADED_OPENING_CADENCE",
                    severity="medium",
                    line_no=s.line_no,
                    excerpt=s.text[:220],
                    message=f"Overloaded cram sentence ({wc} words) reduces print clarity and analytical propulsion.",
                    suggestion="Break into two crisp sentences and follow dense analytical clauses with a short landing sentence under 14 words.",
                    details={"subtype": "cram_sentence", "word_count": wc},
                )
            )

    if len(body_sents) >= 6:
        long_cnt = sum(1 for s in body_sents if len(re.findall(r"\b\w+\b", s.text)) >= 32)
        blade_cnt = sum(1 for s in body_sents if len(re.findall(r"\b\w+\b", s.text)) <= 14)
        if long_cnt >= 3 and blade_cnt == 0:
            findings.append(
                Finding(
                    kind="OVERLOADED_OPENING_CADENCE",
                    severity="medium",
                    line_no=body_sents[-1].line_no,
                    excerpt=body_sents[-1].text[:220],
                    message=f"Monotonous cadence: {long_cnt} dense sentences (>=32 words) with zero short blade sentences (<=14 words).",
                    suggestion="Vary sentence rhythm by landing dense analytical clauses on crisp blade sentences under 14 words.",
                    details={"subtype": "missing_blade_sentences", "long_count": long_cnt},
                )
            )
    return findings


def find_top_uncited_counter_evidence(
    raw_text: str,
    sentences: list[DraftSentence],
    sources: list[CorpusSource],
) -> dict[str, Any] | None:
    """Tier 2D: Surface the top uncited counter-evidence quote from eligible receipts."""
    quote_pool = _all_source_quotes(sources)
    if not quote_pool:
        return None
    draft_norm = _normalize_quotes(raw_text).casefold()
    draft_tokens = _bm25_tokens(" ".join(s.text for s in sentences))
    if not draft_tokens:
        return None

    draft_sent_sets = [set(_bm25_tokens(s.text)) for s in sentences]
    candidates: list[tuple[CorpusSource, VerifiedQuote, list[str]]] = []
    for src, vq in quote_pool:
        if _normalize_quotes(vq.text).casefold() in draft_norm:
            continue
        toks = _bm25_tokens(vq.text)
        if len(toks) < 4:
            continue
        tset = set(toks)
        if any(len(tset & ds) / max(len(tset), 1) >= 0.75 for ds in draft_sent_sets if ds):
            continue
        candidates.append((src, vq, toks))
    if not candidates:
        return None

    scores = bm25_rank([c[2] for c in candidates], draft_tokens)
    scored_entries: list[tuple[int, float, dict[str, Any]]] = []
    for (src, vq, _), bm_score in zip(candidates, scores):
        cue_hits = len(_COUNTER_EVIDENCE_CUE_RE.findall(vq.text))
        if bm_score <= 0.0 and cue_hits == 0:
            continue
        num_bonus = 0.35 if extract_numbers(vq.text) else 0.0
        combined = (bm_score + (0.25 if cue_hits > 0 else 0.0)) * (1.0 + 0.85 * cue_hits + num_bonus)
        scored_entries.append(
            (
                1 if cue_hits > 0 else 0,
                combined,
                {
                    "source_id": vq.source_id,
                    "rel_path": src.rel_path,
                    "source_sha256": vq.source_sha256,
                    "line_start": vq.line_start,
                    "line_end": vq.line_end,
                    "text": vq.text,
                    "score": round(combined, 3),
                    "counter_cues": cue_hits,
                },
            )
        )
    if not scored_entries:
        return None
    scored_entries.sort(key=lambda item: (item[0], item[1]), reverse=True)
    return scored_entries[0][2]


# --- Lockfile build & whole-document cryptographic verification ---


def _read_bounded_bytes(path: Path, max_bytes: int = _MAX_DRAFT_BYTES) -> bytes:
    with read_file(path) as fh:
        data = fh.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"File exceeds {max_bytes}-byte limit: {path}")
    return data


def _compute_lock_seal(lock_doc: dict[str, Any]) -> str:
    payload = {k: v for k, v in lock_doc.items() if k != "lock_seal_sha256"}
    return _sha256_text(json.dumps(payload, sort_keys=True, separators=(",", ":")))


def build_claims_lock(
    *,
    draft_path: Path,
    draft_sha256: str,
    draft_norm_sha256: str,
    draft_shingles: list[str],
    sources: list[CorpusSource],
    locked_claims: list[dict[str, Any]],
    verified_quotes: list[dict[str, Any]],
) -> dict[str, Any]:
    """Build whole-document-sealed, SHA-256-chained ``draft.claims.lock`` payload."""
    source_rows = [
        {
            "source_id": s.source_id,
            "rel_path": s.rel_path,
            "sha256": s.sha256,
            "status": s.status,
            "origin": _derive_origin_key(s)[1],
        }
        for s in sources
    ]
    receipts_digest = _sha256_text(json.dumps(source_rows, sort_keys=True, separators=(",", ":")))

    raw_entries: list[dict[str, Any]] = [{"claim_type": "numeric", **item} for item in locked_claims]
    for q in verified_quotes:
        raw_entries.append(
            {
                "claim_type": "quote",
                "line_no": q["line_no"],
                "sentence": q["quote"],
                "sentence_sha256": _sha256_text(q["quote"]),
                "source_id": q["source_id"],
                "source_sha256": q["source_sha256"],
                "line_start": q["line_start"],
                "line_end": q["line_end"],
                "source_quote": q["source_text"],
                "signed_value": "",
                "unit": "",
                "sign": 0,
                "context_tokens": _bm25_tokens(q["quote"])[:10],
                "falsifier": f"Reopen claim if [{q['source_id']}:L{q['line_start']}] wording is amended or retracted.",
            }
        )

    chained: list[dict[str, Any]] = []
    prev_hash = GENESIS
    for idx, entry in enumerate(raw_entries, start=1):
        body = {
            "claim_id": f"C{idx:03d}",
            "quote_id": f"Q{idx:03d}",
            "claim_type": entry["claim_type"],
            "line_no": int(entry["line_no"]),
            "sentence": str(entry["sentence"]),
            "sentence_sha256": str(entry["sentence_sha256"]),
            "source_id": str(entry["source_id"]),
            "source_sha256": str(entry["source_sha256"]),
            "line_start": int(entry["line_start"]),
            "line_end": int(entry["line_end"]),
            "source_quote": str(entry["source_quote"]),
            "signed_value": str(entry.get("signed_value", "")),
            "unit": str(entry.get("unit", "")),
            "sign": int(entry.get("sign", 0)),
            "context_tokens": list(entry.get("context_tokens", [])),
            "falsifier": str(entry.get("falsifier", "")),
            "prev_hash": prev_hash,
        }
        entry_sha = _sha256_text(json.dumps(body, sort_keys=True, separators=(",", ":")))
        body["entry_sha256"] = entry_sha
        chained.append(body)
        prev_hash = entry_sha

    lock_doc: dict[str, Any] = {
        "schema_version": LOCK_SCHEMA_VERSION,
        "created_at_utc": utc_now(),
        "draft_name": draft_path.name,
        "draft_sha256": draft_sha256,
        "draft_norm_sha256": draft_norm_sha256,
        "draft_shingles": list(draft_shingles),
        "receipts_sha256": receipts_digest,
        "sources": source_rows,
        "claims": chained,
        "lock_head_sha256": prev_hash,
    }
    lock_doc["lock_seal_sha256"] = _compute_lock_seal(lock_doc)
    return lock_doc


def _is_pos_int(value: Any) -> bool:
    return type(value) is int and value >= 1


def verify_claims_lock(lock_data: Any, *, expect_seal: str = "") -> tuple[bool, list[str]]:
    """Verify whole-document seal, schema, source bindings, Decimals, and SHA-256 chain."""
    errors: list[str] = []
    if not isinstance(lock_data, dict):
        return False, ["claims lock root must be a JSON object"]
    keys = set(lock_data.keys())
    if keys != _LOCK_TOP_KEYS:
        missing = sorted(_LOCK_TOP_KEYS - keys)
        extra = sorted(keys - _LOCK_TOP_KEYS)
        errors.append(f"lock schema key mismatch (missing={missing}, extra={extra})")
        return False, errors

    if lock_data.get("schema_version") != LOCK_SCHEMA_VERSION:
        errors.append(f"unexpected lock schema_version: {lock_data.get('schema_version')!r}")

    for top_str in (
        "created_at_utc",
        "draft_name",
        "draft_sha256",
        "draft_norm_sha256",
        "receipts_sha256",
        "lock_head_sha256",
        "lock_seal_sha256",
    ):
        if not isinstance(lock_data.get(top_str), str):
            errors.append(f"top-level field {top_str!r} must be a string")
    raw_shingles = lock_data.get("draft_shingles")
    if not isinstance(raw_shingles, list) or not all(isinstance(sh, str) for sh in raw_shingles):
        errors.append("top-level field 'draft_shingles' must be a list of strings")

    expected_seal = _compute_lock_seal(lock_data)
    recorded_seal = lock_data.get("lock_seal_sha256")
    if recorded_seal != expected_seal:
        errors.append("lock_seal_sha256 mismatch (lockfile metadata or body modified)")
    if expect_seal and recorded_seal != expect_seal:
        errors.append(f"lock_seal_sha256 {recorded_seal!r} != expected {expect_seal!r}")

    sources = lock_data.get("sources")
    claims = lock_data.get("claims")
    if not isinstance(sources, list) or not isinstance(claims, list):
        return False, ["sources and claims must be lists"]

    expected_receipts = _sha256_text(json.dumps(sources, sort_keys=True, separators=(",", ":")))
    if lock_data.get("receipts_sha256") != expected_receipts:
        errors.append("receipts_sha256 mismatch against sources table")

    sources_by_id: dict[str, dict[str, Any]] = {}
    for idx, src in enumerate(sources):
        if not isinstance(src, dict) or set(src.keys()) != _SOURCE_ROW_KEYS:
            errors.append(f"source[{idx}] schema mismatch")
            continue
        if not all(isinstance(src.get(k), str) for k in _SOURCE_ROW_KEYS):
            errors.append(f"source[{idx}] fields must be strings")
            continue
        sources_by_id[src["source_id"]] = src

    prev = GENESIS
    for idx, entry in enumerate(claims, start=1):
        if not isinstance(entry, dict):
            errors.append(f"claim[{idx}] is not a JSON object")
            continue
        if set(entry.keys()) != _CLAIM_KEYS:
            errors.append(f"claim[{idx}] schema key mismatch")
            continue
        cid = entry.get("claim_id")
        qid = entry.get("quote_id")
        if not isinstance(cid, str) or not isinstance(qid, str) or cid != f"C{idx:03d}" or qid != f"Q{idx:03d}":
            errors.append(f"claim[{idx}] non-sequential IDs ({cid!r}/{qid!r})")
        for str_fld in (
            "claim_type",
            "sentence",
            "sentence_sha256",
            "source_id",
            "source_sha256",
            "source_quote",
            "signed_value",
            "unit",
            "falsifier",
            "prev_hash",
            "entry_sha256",
        ):
            if not isinstance(entry.get(str_fld), str):
                errors.append(f"claim[{idx}]: {str_fld} must be a string")
        ctx_toks = entry.get("context_tokens")
        if not isinstance(ctx_toks, list) or not all(isinstance(t, str) for t in ctx_toks):
            errors.append(f"claim[{idx}]: context_tokens must be a list of strings")
        if type(entry.get("sign")) is not int or entry["sign"] not in (-1, 0, 1):
            errors.append(f"claim[{idx}]: sign must be -1, 0, or 1")

        if entry.get("prev_hash") != prev:
            errors.append(f"claim {cid}: prev_hash mismatch")
        recorded = entry.get("entry_sha256")
        payload = {k: v for k, v in entry.items() if k != "entry_sha256"}
        expected = _sha256_text(json.dumps(payload, sort_keys=True, separators=(",", ":")))
        if recorded != expected:
            errors.append(f"claim {cid}: entry_sha256 mismatch")

        ctype = entry.get("claim_type")
        if not isinstance(ctype, str) or ctype not in _CLAIM_TYPES:
            errors.append(f"claim {cid}: unsupported claim_type {ctype!r}")
        for fld in ("line_no", "line_start", "line_end"):
            if not _is_pos_int(entry.get(fld)):
                errors.append(f"claim {cid}: {fld} must be a positive int (got {entry.get(fld)!r})")
        if _is_pos_int(entry.get("line_start")) and _is_pos_int(entry.get("line_end")):
            if entry["line_start"] > entry["line_end"]:
                errors.append(f"claim {cid}: line_start > line_end")

        sentence = entry.get("sentence")
        if not isinstance(sentence, str) or not sentence.strip():
            errors.append(f"claim {cid}: sentence must be non-empty string")
        elif _sha256_text(sentence) != entry.get("sentence_sha256"):
            errors.append(f"claim {cid}: sentence_sha256 mismatch")

        sid = entry.get("source_id")
        if not isinstance(sid, str) or sid not in sources_by_id:
            errors.append(f"claim {cid}: source_id {sid!r} not in sources table")
        elif sources_by_id[sid].get("sha256") != entry.get("source_sha256"):
            errors.append(f"claim {cid}: source_sha256 does not match sources[{sid}]")

        if ctype == "numeric":
            sval = entry.get("signed_value")
            if not isinstance(sval, str) or not sval.strip():
                errors.append(f"claim {cid}: numeric claim missing signed_value")
            else:
                dec = _parse_decimal(sval)
                if dec is None:
                    errors.append(f"claim {cid}: invalid/non-finite signed_value {sval!r}")
                else:
                    expected_sign = -1 if dec < 0 else (1 if dec > 0 else 0)
                    if type(entry.get("sign")) is not int or entry.get("sign") != expected_sign:
                        errors.append(f"claim {cid}: sign {entry.get('sign')!r} does not match signed_value")
            if not isinstance(entry.get("unit"), str) or not entry["unit"].strip():
                errors.append(f"claim {cid}: numeric claim missing unit")

        prev = recorded if isinstance(recorded, str) else ""

    if lock_data.get("lock_head_sha256") != prev:
        errors.append("lock_head_sha256 does not match chain tail")
    return len(errors) == 0, errors


# --- Zero-JS static HTML renderers ---


def render_redline_html(report: dict[str, Any], raw_draft: str) -> str:
    """Render a zero-JS, zero-CDN static HTML margin redline galley."""
    findings_by_line: dict[int, list[dict[str, Any]]] = {}
    for f in report.get("findings", []):
        findings_by_line.setdefault(int(f["line_no"]), []).append(f)

    line_rows: list[str] = []
    for line_no, text in enumerate(raw_draft.splitlines(), start=1):
        line_findings = findings_by_line.get(line_no, [])
        row_cls = "line flagged" if line_findings else "line"
        notes_html = ""
        if line_findings:
            cards = []
            for f in line_findings:
                cards.append(
                    "<div class='note'>"
                    f"<span class='tag {html.escape(str(f['severity']), quote=True)}'>{html.escape(str(f['kind']), quote=True)}</span> "
                    f"<strong>L{html.escape(str(line_no), quote=True)}</strong>: {html.escape(str(f['message']), quote=True)}"
                    + (
                        f"<div class='sug'>{html.escape(str(f['suggestion']), quote=True)}</div>"
                        if f.get("suggestion")
                        else ""
                    )
                    + "</div>"
                )
            notes_html = "".join(cards)
        line_rows.append(
            f"<tr class='{row_cls}'>"
            f"<td class='ln'>{line_no}</td>"
            f"<td class='prose'>{html.escape(text, quote=True) or '&nbsp;'}</td>"
            f"<td class='margin'>{notes_html}</td>"
            "</tr>"
        )

    counter_block = ""
    ce = report.get("top_uncited_counter_evidence")
    if isinstance(ce, dict):
        counter_block = (
            "<section class='counter'><h2>Top Uncited Counter-Evidence</h2>"
            f"<p><strong>[{html.escape(str(ce['source_id']), quote=True)}:L{html.escape(str(ce['line_start']), quote=True)}-L{html.escape(str(ce['line_end']), quote=True)}]</strong> "
            f"({html.escape(str(ce['rel_path']), quote=True)}) — &ldquo;{html.escape(str(ce['text']), quote=True)}&rdquo;</p>"
            f"<code>SHA-256: {html.escape(str(ce['source_sha256']), quote=True)}</code></section>"
        )

    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        f"<title>Frontier Redline — {html.escape(str(report.get('draft_name', 'draft')), quote=True)}</title>"
        "<style>"
        "body{font-family:Georgia,serif;background:#faf8f3;color:#1b1a17;margin:2rem auto;max-width:1180px;line-height:1.5;}"
        "header{border-bottom:3px double #1b1a17;padding-bottom:.8rem;margin-bottom:1.2rem;}"
        "h1{margin:0;font-size:1.6rem;letter-spacing:.02em;}"
        ".meta{font-family:monospace;font-size:.82rem;color:#555;margin-top:.3rem;}"
        "table{width:100%;border-collapse:collapse;background:#fff;border:1px solid #d9d4c7;}"
        "td{vertical-align:top;padding:.35rem .55rem;border-bottom:1px solid #efeae0;}"
        ".ln{width:3rem;text-align:right;font-family:monospace;color:#777;background:#f5f2ea;}"
        ".prose{width:58%;white-space:pre-wrap;}"
        ".margin{width:38%;font-family:system-ui,sans-serif;font-size:.84rem;}"
        "tr.flagged td.prose{background:#fff4e6;}"
        ".note{border-left:3px solid #b42318;padding:.3rem .5rem;margin-bottom:.35rem;background:#fffaf5;}"
        ".tag{display:inline-block;padding:.1rem .35rem;font-size:.72rem;font-weight:700;border-radius:2px;color:#fff;background:#b42318;}"
        ".tag.medium{background:#b54708;}"
        ".sug{color:#344054;margin-top:.2rem;}"
        ".counter{margin-top:1.4rem;padding:1rem;background:#fef3f2;border:1px solid #fecdca;}"
        "code{font-size:.78rem;color:#475467;}"
        "</style></head><body>"
        f"<header><h1>Frontier Copy-Desk Redline · {html.escape(str(report.get('draft_name', 'draft')), quote=True)}</h1>"
        f"<div class='meta'>Tier {html.escape(str(report.get('tier')), quote=True)} · "
        f"Draft SHA-256 {html.escape(str(report.get('draft_sha256', ''))[:16], quote=True)} · "
        f"Findings: {len(report.get('findings', []))} · Cost: $0.00</div></header>"
        f"<table><tbody>{''.join(line_rows)}</tbody></table>"
        f"{counter_block}"
        "</body></html>\n"
    )


def render_correction_box_html(recheck_report: dict[str, Any]) -> str:
    """Render a zero-JS, zero-CDN static Editor's Correction / Update HTML box with strict escaping."""
    items_html: list[str] = []
    for item in recheck_report.get("stale_claims", []):
        status = html.escape(str(item.get("status", "")), quote=True)
        cid = html.escape(str(item.get("claim_id", "")), quote=True)
        prior_text = html.escape(str(item.get("sentence", "")), quote=True)
        updated_quote = html.escape(str(item.get("new_quote", "") or item.get("detail", "")), quote=True)
        new_src = html.escape(str(item.get("new_source_id", "") or item.get("source_id", "")), quote=True)
        new_line = html.escape(str(item.get("new_line_start") or item.get("line_start") or 0), quote=True)
        new_sha = html.escape(str(item.get("new_source_sha256", "") or item.get("source_sha256", "")), quote=True)
        falsifier = html.escape(str(item.get("falsifier", "")), quote=True)
        items_html.append(
            "<article class='item'>"
            f"<div class='badge'>{status} · {cid}</div>"
            f"<p class='prior'><strong>Prior copy:</strong> <del>{prior_text}</del></p>"
            f"<p class='update'><strong>Updated record:</strong> <ins>{updated_quote}</ins> "
            f"<span class='cite'>[{new_src}:L{new_line}]</span></p>"
            f"<p class='falsifier'><strong>Falsifier:</strong> {falsifier}</p>"
            f"<div class='sha'>Edition source SHA-256: <code>{new_sha}</code></div>"
            "</article>"
        )

    seal_payload = json.dumps(recheck_report.get("stale_claims", []), sort_keys=True, separators=(",", ":"))
    correction_seal = _sha256_text(seal_payload)
    body = "".join(items_html) or "<p>All locked claims held under the new filing.</p>"
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<title>Editor's Correction &amp; Update Box</title>"
        "<style>"
        "body{font-family:Georgia,serif;background:#faf8f3;color:#1b1a17;margin:2rem auto;max-width:820px;line-height:1.55;}"
        ".box{border:2px solid #1b1a17;background:#fff;padding:1.4rem 1.6rem;}"
        "h1{margin:0 0 .4rem;font-size:1.35rem;text-transform:uppercase;letter-spacing:.04em;}"
        ".sub{font-family:monospace;font-size:.82rem;color:#475467;margin-bottom:1rem;border-bottom:1px solid #d0d5dd;padding-bottom:.6rem;}"
        ".item{margin:1rem 0;padding:.8rem 1rem;background:#fffaf5;border-left:4px solid #b42318;}"
        ".badge{font-family:monospace;font-weight:700;font-size:.82rem;color:#b42318;margin-bottom:.3rem;}"
        "del{background:#fee4e2;text-decoration:line-through;padding:0 .2rem;}"
        "ins{background:#dcfae6;text-decoration:none;padding:0 .2rem;font-weight:600;}"
        ".cite{font-family:monospace;font-size:.84rem;color:#175cd3;}"
        ".sha,.footer{font-family:monospace;font-size:.76rem;color:#475467;margin-top:.5rem;}"
        "</style></head><body><section class='box'>"
        "<h1>Editor&rsquo;s Correction &amp; Update</h1>"
        f"<div class='sub'>Draft: {html.escape(str(recheck_report.get('draft_name', '')), quote=True)} · "
        f"Stale claims: {len(recheck_report.get('stale_claims', []))} · "
        f"Held: {html.escape(str(recheck_report.get('held_count', 0)), quote=True)} · "
        f"Checked: {html.escape(str(recheck_report.get('checked_at_utc', '')), quote=True)}</div>"
        f"{body}"
        f"<div class='footer'>Lock seal SHA-256: <code>{html.escape(str(recheck_report.get('lock_seal_sha256', '')), quote=True)}</code> · "
        f"Correction Seal SHA-256: <code>{correction_seal}</code></div>"
        "</section></body></html>\n"
    )


# --- Public API entrypoints ---


def run_redline(
    draft_path: Path,
    *,
    receipts_dir: Path | None = None,
    exclude_source_ids: frozenset[str] | set[str] | None = None,
    lock_path: Path | None = None,
    html_path: Path | None = None,
    focus_line: int | None = None,
    ignore_lines: tuple[int, ...] = (),
    strict: bool = False,
    killswitch: KillSwitch | None = None,
    lessons_path: Path | None = None,
    record_lessons: bool = False,
    run_id: str = "",
    escalation_threshold: int = DEFAULT_ESCALATION_THRESHOLD,
) -> dict[str, Any]:
    """Run Tier 1 (single-file) or Tier 2 (receipt-backed + lockfile) redline check at $0.00."""
    if killswitch is not None:
        killswitch.assert_alive("redline", "start")
    if focus_line is not None and focus_line <= 0:
        raise ValueError("--line must be a positive 1-based line number")
    if any(ln <= 0 for ln in ignore_lines):
        raise ValueError("--ignore-line must be a positive 1-based line number")
    if lock_path is not None and receipts_dir is None:
        raise ValueError("--lock requires --receipts <dir> to bind claims to verified sources")

    raw_draft_p = Path(draft_path)
    if ".." in raw_draft_p.parts:
        raise ValueError("Parent traversal not allowed in draft path")
    if raw_draft_p.is_symlink():
        raise ValueError(f"Draft path must not be a symlink: {draft_path}")
    resolved_draft = resolve_trusted_root(raw_draft_p)
    if not resolved_draft.is_file():
        raise ValueError(f"Draft file does not exist: {resolved_draft}")

    # Validate output paths upfront (before doing any work or writing files).
    forbidden_dirs = (receipts_dir,) if receipts_dir is not None else ()
    seen_outputs: set[Path] = set()
    safe_lock: Path | None = None
    safe_html: Path | None = None
    if lock_path is not None:
        safe_lock = _assert_safe_output_path(
            lock_path, forbidden_inputs=(resolved_draft,), forbidden_dirs=forbidden_dirs, seen_outputs=seen_outputs
        )
    if html_path is not None:
        safe_html = _assert_safe_output_path(
            html_path, forbidden_inputs=(resolved_draft,), forbidden_dirs=forbidden_dirs, seen_outputs=seen_outputs
        )
    safe_lessons: Path | None = None
    if lessons_path is not None:
        # P2-f: Check lessons_path AND its .head/.lock sidecars against all inputs/outputs regardless of record_lessons.
        l_raw = Path(lessons_path)
        l_abs = l_raw if l_raw.is_absolute() else (Path.cwd().resolve() / l_raw)
        l_sidecars = (
            l_abs,
            l_abs.with_name(l_abs.name + ".head"),
            l_abs.with_name(l_abs.name + ".lock"),
        )
        for lp in l_sidecars:
            if lp in seen_outputs or lp == resolved_draft:
                raise ValueError(f"Lessons path or sidecar collides with draft/output path: {lp}")
            for fdir in forbidden_dirs:
                fdir_res = resolve_trusted_root(Path(fdir))
                if lp == fdir_res or fdir_res in lp.parents:
                    raise ValueError(f"Lessons path or sidecar must not reside inside receipts directory: {lp}")
        if record_lessons:
            safe_lessons = _assert_safe_output_path(
                lessons_path, forbidden_inputs=(resolved_draft,), forbidden_dirs=forbidden_dirs, seen_outputs=seen_outputs
            )
            for sc in l_sidecars[1:]:
                _assert_safe_output_path(
                    sc, forbidden_inputs=(resolved_draft,), forbidden_dirs=forbidden_dirs, seen_outputs=seen_outputs
                )
        else:
            safe_lessons = l_abs

    raw_bytes = _read_bounded_bytes(resolved_draft, _MAX_DRAFT_BYTES)
    if b"\x00" in raw_bytes:
        raise ValueError("Draft appears to be binary (contains NUL bytes)")
    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"Draft is not valid UTF-8: {exc}") from None
    draft_sha = _sha256_bytes(raw_bytes)
    draft_norm_sha, draft_shingles = _draft_fingerprint(raw_text)

    # Fail-closed draft airlock: reject quarantined or secret-bearing drafts BEFORE writing HTML/lock.
    draft_inspection = inspect_untrusted_text("DRAFT", raw_text)
    draft_guardrail_findings = list(draft_inspection.findings)
    if has_secret_text(raw_text):
        raise ValueError("Draft blocked by fail-closed guardrail: sensitive material detected")
    if draft_inspection.status == "QUARANTINED":
        raise ValueError(
            "Draft quarantined by fail-closed guardrail: "
            + "; ".join(redact_secrets(f) for f in draft_guardrail_findings)
        )
    effective_text = (
        draft_inspection.sanitized_text
        if draft_inspection.status == "SANITIZED" and draft_inspection.sanitized_text
        else raw_text
    )

    total_lines = len(effective_text.splitlines())
    if focus_line is not None and total_lines > 0 and focus_line > total_lines:
        raise ValueError(f"--line {focus_line} exceeds draft line count ({total_lines})")

    sentences = _split_draft_sentences(effective_text)
    findings: list[Finding] = []
    findings.extend(detect_math_inversions(sentences))
    findings.extend(detect_scope_hinges(sentences))
    findings.extend(detect_meta_narration(effective_text))
    findings.extend(detect_prose_craft_tells(sentences))
    findings.extend(detect_spliced_source_attribution(sentences))
    findings.extend(detect_omitted_intermediate_edition(sentences))
    findings.extend(detect_overloaded_opening_and_cadence(sentences))

    tier = 1
    verified_quotes: list[dict[str, Any]] = []
    locked_claims: list[dict[str, Any]] = []
    top_counter: dict[str, Any] | None = None
    sources_summary: dict[str, int] = {"total": 0, "eligible": 0, "quarantined": 0}
    eligible_sources: list[CorpusSource] = []

    if receipts_dir is not None:
        tier = 2
        _, eligible_sources, quarantined_sources = _ingest_receipts_safely(
            receipts_dir,
            killswitch=killswitch,
            exclude_path=resolved_draft,
            exclude_sha=draft_sha,
            exclude_norm_sha=draft_norm_sha,
            exclude_shingles=frozenset(draft_shingles),
        )
        if exclude_source_ids:
            excluded_set = set(exclude_source_ids)
            eligible_sources = [s for s in eligible_sources if s.source_id not in excluded_set]
        sources_summary = {
            "total": len(eligible_sources) + len(quarantined_sources),
            "eligible": len(eligible_sources),
            "quarantined": len(quarantined_sources),
        }
        q_findings, verified_quotes = _verify_quotes_against_receipts(effective_text, eligible_sources)
        n_findings, locked_claims = _check_numeric_alignment(sentences, eligible_sources)
        soc_findings = detect_single_origin_collapse(sentences, eligible_sources)
        sched_findings = detect_schedule_vs_completion(sentences, eligible_sources)
        unsourced_num_findings = detect_unsourced_numeric_assertions(
            sentences,
            verified_quotes,
            locked_claims,
            effective_text,
        )
        phantom_findings = detect_phantom_actor_attribution(sentences, eligible_sources)
        scope_win_findings = detect_scope_or_window_mismatch(sentences, eligible_sources)
        findings.extend(q_findings)
        findings.extend(n_findings)
        findings.extend(soc_findings)
        findings.extend(sched_findings)
        findings.extend(unsourced_num_findings)
        findings.extend(phantom_findings)
        findings.extend(scope_win_findings)
        top_counter = find_top_uncited_counter_evidence(effective_text, sentences, eligible_sources)

    ignore_set = set(ignore_lines)
    filtered: list[Finding] = []
    for f in findings:
        if f.line_no in ignore_set:
            continue
        if focus_line is not None and f.line_no != focus_line:
            continue
        filtered.append(f)
    filtered.sort(key=lambda f: (f.line_no, f.kind))

    # Closed-loop cross-run self-learning read-back: escalate repeated defect classes to hard_block (SPIKE).
    active_lessons: dict[str, dict[str, Any]] = {}
    active_guardrails_md = ""
    learned_hard_blocks: list[dict[str, Any]] = []
    if safe_lessons is not None:
        active_lessons = load_active_lessons(safe_lessons, escalation_threshold=escalation_threshold)
        active_guardrails_md = format_revision_guardrails(safe_lessons, escalation_threshold=escalation_threshold)
        upgraded: list[Finding] = []
        for f in filtered:
            dclass = REDLINE_KIND_TO_DEFECT.get(f.kind)
            lesson = active_lessons.get(dclass) if dclass else None
            # P2-5: Only treat as repeat if this is a different draft OR the defect already reached hard_block.
            is_genuine_repeat = bool(
                lesson
                and lesson.get("hard_block_on_repeat")
                and (lesson.get("hard_block") or not lesson.get("last_draft_sha256") or lesson.get("last_draft_sha256") != draft_sha)
            )
            if is_genuine_repeat and lesson is not None:
                new_details = dict(f.details)
                new_details["learned_hard_block"] = True
                new_details["defect_class"] = dclass
                new_details["prior_hits"] = lesson["hit_count"]
                new_details["learned_counter_rule"] = lesson["counter_rule"]
                nf = Finding(
                    kind=f.kind,
                    severity="hard_block",
                    line_no=f.line_no,
                    excerpt=f.excerpt,
                    message=f"[LEARNED HARD BLOCK · SPIKE] {f.message}",
                    suggestion=lesson["counter_rule"],
                    details=new_details,
                )
                upgraded.append(nf)
                learned_hard_blocks.append(
                    {
                        "defect_class": dclass,
                        "kind": f.kind,
                        "line_no": f.line_no,
                        "prior_hits": lesson["hit_count"],
                        "counter_rule": lesson["counter_rule"],
                    }
                )
            else:
                upgraded.append(f)
        filtered = upgraded
    auto_revision_required = bool(learned_hard_blocks)

    lock_written = ""
    lock_head_sha = ""
    lock_seal_sha = ""
    if safe_lock is not None:
        lock_doc = build_claims_lock(
            draft_path=resolved_draft,
            draft_sha256=draft_sha,
            draft_norm_sha256=draft_norm_sha,
            draft_shingles=draft_shingles,
            sources=eligible_sources,
            locked_claims=locked_claims,
            verified_quotes=verified_quotes,
        )
        atomic_write(safe_lock, (json.dumps(lock_doc, indent=2, sort_keys=True) + "\n").encode("utf-8"))
        lock_written = _portable_output_path(safe_lock, resolved_draft)
        lock_head_sha = lock_doc["lock_head_sha256"]
        lock_seal_sha = lock_doc["lock_seal_sha256"]

    report: dict[str, Any] = {
        "ok": (not auto_revision_required) and ((len(filtered) == 0) if strict else True),
        "tier": tier,
        "draft_name": resolved_draft.name,
        "draft_sha256": draft_sha,
        "cost_usd": 0.0,
        "draft_guardrail_status": draft_inspection.status,
        "draft_guardrail_findings": [redact_secrets(x) for x in draft_guardrail_findings],
        "sources": sources_summary,
        "verified_quotes": verified_quotes,
        "locked_claims_count": len(locked_claims) + len(verified_quotes),
        "lock_path": lock_written,
        "lock_head_sha256": lock_head_sha,
        "lock_seal_sha256": lock_seal_sha,
        "findings": [asdict(f) for f in filtered],
        "finding_counts": dict(Counter(f.kind for f in filtered)),
        "top_uncited_counter_evidence": top_counter,
        "html_path": "",
        "auto_revision_required": auto_revision_required,
        "learned_hard_blocks": learned_hard_blocks,
        "active_learned_guardrails": active_guardrails_md,
        "recorded_lessons": [],
    }

    if safe_lessons is not None and record_lessons:
        report["recorded_lessons"] = record_lessons_from_redline(
            safe_lessons,
            report,
            source_run_id=run_id or resolved_draft.name,
            escalation_threshold=escalation_threshold,
        )

    if safe_html is not None:
        html_doc = render_redline_html(report, effective_text)
        atomic_write(safe_html, html_doc.encode("utf-8"))
        report["html_path"] = _portable_output_path(safe_html, resolved_draft)

    return report


def _strip_stat_method_phrases(text: str) -> str:
    """Strip statistical-method modifiers ('seasonally adjusted', 'inflation-adjusted', etc.) before revision matching."""
    return _STAT_METHOD_RE.sub(" ", text)


def _extract_revision_targets(text: str, unit: str) -> list[tuple[Decimal, Decimal]]:
    """Extract ``(old_val, new_val)`` pairs from both 'revised from X to Y' and 'revised to Y from X'."""
    out: list[tuple[Decimal, Decimal]] = []
    norm = _strip_stat_method_phrases(_normalize_quotes(text))
    for pat in (_REVISION_FROM_TO_RE, _REVISION_TO_FROM_RE):
        for m in pat.finditer(norm):
            old_nums = extract_numbers(m.group("old"))
            new_nums = extract_numbers(m.group("new"))
            if not old_nums or not new_nums:
                continue
            ou, nu = old_nums[0].unit, new_nums[0].unit
            eff_ou = nu if ou == "count" and nu != "count" else ou
            eff_nu = ou if nu == "count" and ou != "count" else nu
            if eff_ou == unit and eff_nu == unit:
                out.append((old_nums[0].value, new_nums[0].value))
            elif unit not in ("%", "$") and ou == "count" and nu == "count":
                out.append((old_nums[0].value, new_nums[0].value))
    return out


def run_recheck(
    lock_path: Path,
    new_filings_dir: Path,
    *,
    correction_html_path: Path | None = None,
    expect_seal: str = "",
    killswitch: KillSwitch | None = None,
) -> dict[str, Any]:
    """Tier 3: Fail-closed recheck of ``draft.claims.lock`` against ``new_filings_dir``."""
    if killswitch is not None:
        killswitch.assert_alive("redline-recheck", "start")

    raw_lock_p = Path(lock_path)
    if ".." in raw_lock_p.parts or raw_lock_p.is_symlink():
        raise ValueError(f"Unsafe claims lockfile path: {lock_path}")
    resolved_lock = resolve_trusted_root(raw_lock_p)
    if not resolved_lock.is_file():
        raise ValueError(f"Claims lockfile does not exist: {resolved_lock}")

    safe_corr_html: Path | None = None
    if correction_html_path is not None:
        safe_corr_html = _assert_safe_output_path(
            correction_html_path,
            forbidden_inputs=(resolved_lock,),
            forbidden_dirs=(new_filings_dir,),
        )

    raw_lock = _read_bounded_bytes(resolved_lock, _MAX_DRAFT_BYTES)
    try:
        lock_data = strict_json(raw_lock)
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError(f"Malformed claims lockfile JSON: {exc}") from None
    valid, errs = verify_claims_lock(lock_data, expect_seal=expect_seal)
    if not valid:
        raise ValueError(f"Invalid or tampered claims lockfile: {'; '.join(errs)}")

    # Apply stored draft fingerprint self-exclusion during recheck too (P1-2).
    _, eligible_sources, quarantined_sources = _ingest_receipts_safely(
        new_filings_dir,
        killswitch=killswitch,
        exclude_sha=str(lock_data.get("draft_sha256", "")),
        exclude_norm_sha=str(lock_data.get("draft_norm_sha256", "")),
        exclude_shingles=frozenset(lock_data.get("draft_shingles", [])),
    )
    quarantined_rels = {s.rel_path.casefold() for s in quarantined_sources}
    quarantined_shas = {s.sha256 for s in quarantined_sources}
    old_sources_by_id = {s["source_id"]: s for s in lock_data.get("sources", []) if isinstance(s, dict)}

    quote_pool = _all_source_quotes(eligible_sources)
    docs_tokens = [_bm25_tokens(q.text) for _, q in quote_pool]

    results: list[dict[str, Any]] = []
    stale_claims: list[dict[str, Any]] = []
    held_count = 0

    claims_list = lock_data.get("claims", [])
    if not claims_list:
        empty_rec = {
            "claim_id": "C000",
            "status": "UNVERIFIABLE",
            "sentence": "(lockfile contains 0 locked claims)",
            "source_id": "",
            "source_sha256": "",
            "line_start": 0,
            "falsifier": "",
            "detail": "Lockfile contains zero claims; cannot certify HELD.",
            "new_quote": "",
            "new_source_id": "",
            "new_source_sha256": "",
            "new_line_start": 0,
        }
        results.append(empty_rec)
        stale_claims.append(empty_rec)

    for claim in claims_list:
        claim_id = str(claim["claim_id"])
        old_src = old_sources_by_id.get(claim["source_id"], {})
        old_rel = str(old_src.get("rel_path", "")).casefold()
        old_sha = str(claim.get("source_sha256", ""))

        # Fail-closed default: every claim starts UNVERIFIABLE unless positively verified!
        status = "UNVERIFIABLE"
        detail = "No qualifying supporting passage found in the new filings."
        new_quote = ""
        new_src_id = ""
        new_src_sha = ""
        new_line = 0

        if (old_rel and old_rel in quarantined_rels) or (old_sha and old_sha in quarantined_shas):
            status = "SOURCE_QUARANTINED"
            detail = "Backing source was quarantined by the fail-closed guardrail in the new filing."
        else:
            claim_type = str(claim.get("claim_type", ""))
            query_tokens = list(dict.fromkeys(claim.get("context_tokens", []) + _bm25_tokens(claim["sentence"])))
            scores = bm25_rank(docs_tokens, query_tokens)
            ranked = sorted(range(len(scores)), key=lambda i: scores[i], reverse=True)[:8]

            if claim_type == "numeric":
                old_val = _parse_decimal(str(claim["signed_value"]))
                if old_val is None:
                    status = "UNVERIFIABLE"
                    detail = "Locked numeric value is invalid."
                else:
                    old_unit = str(claim["unit"])
                    old_sign = int(claim["sign"])
                    q_ctx_set = _non_digit_context_tokens(query_tokens)
                    locked_src_q_toks = _quote_tokens(str(claim.get("source_quote", "")))
                    found_verbatim_exact: tuple[VerifiedQuote, str] | None = None
                    found_exact: tuple[VerifiedQuote, str] | None = None
                    found_rev_conflict: tuple[str, str, VerifiedQuote] | None = None
                    found_conflict: tuple[str, str, VerifiedQuote] | None = None

                    for idx in ranked:
                        if scores[idx] <= 0.0:
                            continue
                        _, vq = quote_pool[idx]
                        shared = _non_digit_context_tokens(q_ctx_set & set(docs_tokens[idx]))
                        if len(shared) < 2:
                            continue
                        is_verbatim_locked = bool(
                            locked_src_q_toks and _is_contiguous_subseq(locked_src_q_toks, _quote_tokens(vq.text))
                        )
                        rev_text = _strip_stat_method_phrases(_normalize_quotes(vq.text))
                        has_rev_cue = bool(_ANY_REVISION_CUE_RE.search(rev_text))

                        # 1) Check explicit revision ("revised from -23,000 to +21,000" / "revised up to +21,000 from -23,000").
                        rev_pairs = _extract_revision_targets(vq.text, old_unit)
                        confirmed_as_new_target = False
                        rev_mentions_old = False
                        if rev_pairs:
                            for rev_old, rev_new in rev_pairs:
                                if rev_new == old_val:
                                    confirmed_as_new_target = True
                                    rev_mentions_old = True
                                    continue
                                if rev_old != old_val and _relative_delta(old_val, rev_old) >= Decimal("0.01"):
                                    continue
                                rev_mentions_old = True
                                new_sign = -1 if rev_new < 0 else (1 if rev_new > 0 else 0)
                                if old_sign != 0 and new_sign != 0 and new_sign != old_sign:
                                    found_rev_conflict = (
                                        "SIGN_FLIP",
                                        f"Revision flipped sign across zero: {old_val:f} -> {rev_new:f} ({old_unit}).",
                                        vq,
                                    )
                                    break
                                if _relative_delta(old_val, rev_new) >= Decimal("0.005"):
                                    found_rev_conflict = (
                                        "MAGNITUDE_DRIFT",
                                        f"Revision drifted magnitude: {old_val:f} -> {rev_new:f} ({old_unit}, delta {(rev_new - old_val):+f}).",
                                        vq,
                                    )
                                    break
                            if found_rev_conflict is not None:
                                break

                        src_nums = [sn for sn in extract_numbers(vq.text) if sn.unit == old_unit]
                        if not src_nums:
                            continue
                        # 2) Fail closed on ANY revision cue + old_val + different same-unit value unless proven new target.
                        has_old = any(sn.value == old_val for sn in src_nums)
                        other_vals = [sn for sn in src_nums if sn.value != old_val]
                        if has_rev_cue and has_old and other_vals and not confirmed_as_new_target:
                            cand = other_vals[0]
                            if old_sign != 0 and cand.sign != 0 and cand.sign != old_sign:
                                found_rev_conflict = (
                                    "SIGN_FLIP",
                                    f"Sign flipped across zero: {old_val:f} -> {cand.value:f} ({old_unit}).",
                                    vq,
                                )
                                break
                            if _relative_delta(old_val, cand.value) >= Decimal("0.005"):
                                found_rev_conflict = (
                                    "MAGNITUDE_DRIFT",
                                    f"Magnitude drifted: {old_val:f} -> {cand.value:f} ({old_unit}, delta {(cand.value - old_val):+f}).",
                                    vq,
                                )
                                break
                        elif has_old:
                            if is_verbatim_locked and found_verbatim_exact is None:
                                found_verbatim_exact = (vq, "Locked source passage remains verbatim in the latest filing.")
                            elif found_exact is None:
                                found_exact = (vq, "Claim remains consistent with the latest filing.")
                        else:
                            cand = min(src_nums, key=lambda sn: abs(sn.value - old_val))
                            # P2-1 / R4 P2-3: Unrelated sibling revision pair does not override verbatim locked row,
                            # UNLESS a separate residual revision cue (e.g. "Correction:") remains outside the pair!
                            residual = _REVISION_TO_FROM_RE.sub(" ", _REVISION_FROM_TO_RE.sub(" ", rev_text))
                            is_relevant_rev = has_rev_cue and (
                                not rev_pairs or rev_mentions_old or bool(_ANY_REVISION_CUE_RE.search(residual))
                            )
                            if old_sign != 0 and cand.sign != 0 and cand.sign != old_sign:
                                if is_relevant_rev:
                                    found_rev_conflict = (
                                        "SIGN_FLIP",
                                        f"Sign flipped across zero: {old_val:f} -> {cand.value:f} ({old_unit}).",
                                        vq,
                                    )
                                    break
                                if found_conflict is None:
                                    found_conflict = (
                                        "SIGN_FLIP",
                                        f"Sign flipped across zero: {old_val:f} -> {cand.value:f} ({old_unit}).",
                                        vq,
                                    )
                            elif _relative_delta(old_val, cand.value) >= Decimal("0.005"):
                                if is_relevant_rev:
                                    found_rev_conflict = (
                                        "MAGNITUDE_DRIFT",
                                        f"Magnitude drifted: {old_val:f} -> {cand.value:f} ({old_unit}, delta {(cand.value - old_val):+f}).",
                                        vq,
                                    )
                                    break
                                if found_conflict is None:
                                    found_conflict = (
                                        "MAGNITUDE_DRIFT",
                                        f"Magnitude drifted: {old_val:f} -> {cand.value:f} ({old_unit}, delta {(cand.value - old_val):+f}).",
                                        vq,
                                    )

                    if found_rev_conflict is not None:
                        status, detail, vq = found_rev_conflict
                        new_quote, new_src_id, new_src_sha, new_line = vq.text, vq.source_id, vq.source_sha256, vq.line_start
                    elif found_verbatim_exact is not None:
                        vq, detail = found_verbatim_exact
                        status = "HELD"
                        new_quote, new_src_id, new_src_sha, new_line = vq.text, vq.source_id, vq.source_sha256, vq.line_start
                    elif found_conflict is not None:
                        status, detail, vq = found_conflict
                        new_quote, new_src_id, new_src_sha, new_line = vq.text, vq.source_id, vq.source_sha256, vq.line_start
                    elif found_exact is not None:
                        vq, detail = found_exact
                        status = "HELD"
                        new_quote, new_src_id, new_src_sha, new_line = vq.text, vq.source_id, vq.source_sha256, vq.line_start
                    elif quarantined_sources:
                        status = "SOURCE_QUARANTINED"
                        detail = "Claim unsupported in eligible filings and >=1 filing was quarantined by guardrail."

            elif claim_type == "quote":
                q_status, _, vq, _ = _match_quote_against_sources(claim["sentence"], eligible_sources)
                if q_status == "QUOTE_VERIFIED" and vq is not None:
                    status = "HELD"
                    detail = "Locked quote remains verbatim in the latest filing."
                    new_quote, new_src_id, new_src_sha, new_line = vq.text, vq.source_id, vq.source_sha256, vq.line_start
                elif q_status == "QUOTE_DRIFTED" and vq is not None:
                    status = "QUOTE_DRIFTED"
                    detail = f"Locked quote wording changed ({_word_diff_summary(claim['sentence'], vq.text)})."
                    new_quote, new_src_id, new_src_sha, new_line = vq.text, vq.source_id, vq.source_sha256, vq.line_start
                elif quarantined_sources:
                    status = "SOURCE_QUARANTINED"
                    detail = "Locked quote missing from eligible filings and >=1 filing was quarantined by guardrail."
                else:
                    status = "UNVERIFIABLE"
                    detail = "Locked quote not found in any eligible filing (possibly retracted or removed)."

        rec = {
            "claim_id": claim_id,
            "status": status,
            "sentence": claim["sentence"],
            "source_id": claim["source_id"],
            "source_sha256": old_sha,
            "line_start": claim["line_start"],
            "falsifier": claim.get("falsifier", ""),
            "detail": detail,
            "new_quote": new_quote,
            "new_source_id": new_src_id,
            "new_source_sha256": new_src_sha,
            "new_line_start": new_line,
        }
        results.append(rec)
        if status == "HELD":
            held_count += 1
        else:
            stale_claims.append(rec)

    report: dict[str, Any] = {
        "ok": len(stale_claims) == 0,
        "stale": len(stale_claims) > 0,
        "draft_name": lock_data.get("draft_name", ""),
        "draft_sha256": lock_data.get("draft_sha256", ""),
        "lock_head_sha256": lock_data.get("lock_head_sha256", ""),
        "lock_seal_sha256": lock_data.get("lock_seal_sha256", ""),
        "checked_at_utc": utc_now(),
        "cost_usd": 0.0,
        "held_count": held_count,
        "stale_count": len(stale_claims),
        "quarantined_sources_count": len(quarantined_sources),
        "status_counts": dict(Counter(r["status"] for r in results)),
        "claims": results,
        "stale_claims": stale_claims,
        "correction_html_path": "",
    }
    if safe_corr_html is not None:
        html_doc = render_correction_box_html(report)
        atomic_write(safe_corr_html, html_doc.encode("utf-8"))
        report["correction_html_path"] = str(safe_corr_html)
    return report
