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

from bisect import bisect_left, bisect_right
from collections import Counter
from dataclasses import asdict, dataclass, field
import datetime
from decimal import Decimal, InvalidOperation
from difflib import SequenceMatcher
import functools
import hashlib
import html
import json
import math
import os
from pathlib import Path
import re
import stat
import tempfile
from typing import Any, Callable
import unicodedata

from frontier._files import assert_non_symlink_dir, atomic_write, read_file, resolve_trusted_root, strict_json
from frontier.corpus import (
    CorpusIngestionReport,
    CorpusSource,
    VerifiedQuote,
    ingest_corpus,
    ingest_corpus_file,
)
from frontier.lint_arithmetic import (
    ArithmeticFinding,
    BPS_PP_RELATIVE_PCT_CONFLATION,
    POWER_ENERGY_UNIT_MISMATCH,
    UNICODE_NUMERIC_HAZARD,
    TableScaleHeader,
    detect_table_scale_headers,
    is_suppressed_value,
    lint_draft_arithmetic,
    lint_quant_units,
    lint_unicode_numeric_hazards,
    normalize_power_energy_unit,
)
from frontier.learning import (
    DEFAULT_ESCALATION_THRESHOLD,
    REDLINE_KIND_TO_DEFECT,
    format_revision_guardrails,
    load_active_lessons,
    record_lessons_from_redline,
)
from frontier.safety.audit import AuditTrail, GENESIS, has_secret_text, redact_secrets, utc_now
from frontier.safety.guardrails import ExecutionGuard, _without_format_chars, inspect_untrusted_text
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

# Truth firewall: ONLY these recheck statuses are positive evidence of contradiction. Anything else
# (UNVERIFIABLE, SOURCE_QUARANTINED, unknown) is "not re-confirmed" and must never be struck through.
CONTRADICTED_STATUSES = frozenset({"SIGN_FLIP", "MAGNITUDE_DRIFT", "QUOTE_DRIFTED", "FALSIFIER_MET"})
CORRECTION_FRAMES = frozenset({"editorial", "decision"})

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

# H-08: Unbounded universal-absence assertions (absence across searched receipts never proves universal non-existence).
UNIVERSAL_NEGATIVE_UNVERIFIABLE = "UNIVERSAL_NEGATIVE_UNVERIFIABLE"
_UNIVERSAL_NEGATIVE_RE = re.compile(
    r"\b(?:"
    r"never\s+(?:issued|occurred|happened|experienced|violated|breached|disclosed|trained|shared)"
    r"|zero\s+(?:instances|occurrences|waivers|violations|incidents|cases)\s+of"
    r"|not\s+a\s+single\s+(?:instance|case|waiver|violation)"
    r"|no\s+record\s+exists\s+anywhere"
    r")\b",
    re.I,
)
_BOUNDED_ABSENCE_SCOPE_RE = re.compile(
    r"\b(?:"
    r"in\s+(?:this|the)\s+(?:report|snapshot|table|dataset|corpus|filing|audit|window|period|export|bulletin|log|sample|summary|review)"
    r"|during\s+(?:this|the)\s+(?:window|period|quarter|month|year|drill|test|audit|observation\s+window|reporting\s+period)"
    r"|across\s+(?:the\s+)?(?:inspected|searched|reviewed|provided|audited|observed)\s+(?:corpus|receipts?|sources?|records?|files?|window)"
    r"|as\s+of\s+(?:the\s+)?(?:snapshot|report|filing|cutoff|date)"
    r"|within\s+(?:the\s+)?(?:inspected|audited|observed|reporting)\s+(?:window|period|corpus|scope)"
    r")\b",
    re.I,
)
_UNVERIFIABLE_FINDING_KINDS = frozenset(
    {
        "SUPPRESSED_VALUE_AS_ZERO",
        "QUOTE_UNSOURCED",
        "UNSOURCED_NUMERIC_ASSERTION",
        UNIVERSAL_NEGATIVE_UNVERIFIABLE,
    }
)
_CLAIM_CHECK_FINDING_KINDS = frozenset(
    {
        "QUOTE_DRIFTED",
        "QUOTE_UNSOURCED",
        "NUMERIC_DRIFT",
        "SUPPRESSED_VALUE_AS_ZERO",
        "UNSOURCED_NUMERIC_ASSERTION",
        "UNIT_MISMATCH",
        "SELF_CITATION_NUMERIC_EVIDENCE",
        "SCHEDULE_VS_COMPLETION_TENSE",
        "SCOPE_OR_WINDOW_MISMATCH",
        "PHANTOM_ACTOR_ATTRIBUTION",
        "MATH_INVERSION",
        "RATE_MISMATCH",
        "ARITHMETIC_DRIFT",
    }
)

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
    r"(?:%|(?:kWh|MWh|GWh|TWh|mWh|Wh|kW|MW|GW|TW|mW|W|"
    r"(?i:kilowatt[-\s]+hours?|megawatt[-\s]+hours?|gigawatt[-\s]+hours?|terawatt[-\s]+hours?|milliwatt[-\s]+hours?|watt[-\s]+hours?|"
    r"kilowatts?|megawatts?|gigawatts?|terawatts?|milliwatts?|watts?|"
    r"basis\s+points?|bps|percentage\s+points?|pp|percent|k|thousand|million|billion|trillion|"
    r"days?|hours?|minutes?|weeks?|months?|years?|copies|books|items|readers|accounts|sites|trips|delays|jobs|ms)|M|B|T|m)\b)"
)
_NUMBER_RE = re.compile(
    r"(?<![A-Za-z0-9.])(?:(?P<sign>[+−-])\s*)?(?P<currency>\$)?"
    r"(?P<num>(?:\d(?:[\d,_]{0,21}\d)?(?:\.\d{1,12})?|\.\d{1,12})(?:[eE][+-]?\d{1,3})?)"
    r"(?P<suffix>\s*" + _UNIT_ALT + r")?",
)

# Revision transitions inside new filings ("revised from -23,000 jobs to +21,000 jobs" or "revised up to +21,000 from -23,000").
_REV_UNIT_SUFFIX = r"(?:\s*" + _UNIT_ALT + r")?"
_REV_NUM_EXPR = r"(?:[+−-]\s*)?\$?" + _DEC_CORE + _REV_UNIT_SUFFIX
_REV_QUALIFIER = (
    r"(?:(?:approximately|approx\.?|about|roughly|nearly|around|almost|over|under|"
    r"at\s+least|at\s+most|more\s+than|less\s+than)\s+)?"
)
_REV_VERB_EXPR = (
    r"(?:revised|updated|corrected|adjusted|changed|restated|amended|"
    r"revises|updates|corrects|adjusts|changes|restates|amends)"
)
_REVISION_FROM_TO_RE = re.compile(
    r"\b" + _REV_VERB_EXPR + r"\b[^.;!?\n]{0,48}?\bfrom\s+"
    + _REV_QUALIFIER
    + r"(?P<old>" + _REV_NUM_EXPR + r")\s+"
    r"to\s+"
    + _REV_QUALIFIER
    + r"(?P<new>" + _REV_NUM_EXPR + r")",
    re.I,
)
_REVISION_TO_FROM_RE = re.compile(
    r"\b" + _REV_VERB_EXPR + r"\b[^.;!?\n]{0,48}?\bto\s+"
    + _REV_QUALIFIER
    + r"(?P<new>" + _REV_NUM_EXPR + r")\s+"
    r"from\s+"
    + _REV_QUALIFIER
    + r"(?P<old>" + _REV_NUM_EXPR + r")",
    re.I,
)
_PREVIOUSLY_CUE_RE = re.compile(r"\b(?:previously|earlier|originally|formerly)\b", re.I)
_STAT_METHOD_RE = re.compile(
    r"\b(?:not\s+)?(?:seasonally|inflation|calendar|age|risk)[-\s]+adjusted\b",
    re.I,
)
_ANY_REVISION_CUE_RE = re.compile(
    r"\b(?:revis(?:e|es|ed|ing|ion|ions)|correct(?:s|ed|ing|ion|ions)|restat(?:es|ed|ing|ement|ements)|"
    r"updat(?:e|es|ed|ing)|adjust(?:s|ed|ing|ment|ments)|chang(?:e|es|ed|ing)|amend(?:s|ed|ing|ment|ments)|"
    r"previously|earlier|originally|formerly|instead\s+of)\b",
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
    s = (
        text.replace("\ufeff", "")
        .replace("\u201c", '"')
        .replace("\u201d", '"')
        .replace("\u2018", "'")
        .replace("\u2019", "'")
        .replace("\u2212", "-")
        .replace("\u2013", "-")
    )
    if "\u2014" in s:
        parts = s.split("\u2014")
        last = len(parts) - 1
        s = " — ".join(
            part.rstrip(" ") if i == 0 else (part.lstrip(" ") if i == last else part.strip(" "))
            for i, part in enumerate(parts)
        )
    return s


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
        suffix_low = " ".join(suffix_orig.split()).casefold()
        currency = m.group("currency") or ""
        sign_str = m.group("sign") or ""
        has_grouping = "," in raw_num or "_" in raw_num

        # Detect accounting parenthetical negatives such as (1,250.00), ($42.5M), ( 42.5 ), or | (350) | in O(1).
        n_len = len(norm)
        left_i = m.start() - 1
        while left_i >= 0 and m.start() - left_i <= 4 and norm[left_i] in (" ", "\t"):
            left_i -= 1
        has_open_paren = left_i >= 0 and norm[left_i] == "("
        right_i = m.end()
        while right_i < n_len and right_i - m.end() <= 4 and norm[right_i] in (" ", "\t"):
            right_i += 1
        has_close_paren = right_i < n_len and norm[right_i] == ")"
        is_phone_area_code = has_open_paren and has_close_paren and bool(
            re.match(r"^\)[ \t]{0,4}\d{3}[-.\s]\d{4}\b", norm[right_i : min(n_len, right_i + 20)])
        )
        in_table_cell_parens = False
        if has_open_paren and has_close_paren:
            p = left_i - 1
            while p >= 0 and norm[p] in (" ", "\t"):
                p -= 1
            q = right_i + 1
            while q < n_len and norm[q] in (" ", "\t"):
                q += 1
            in_table_cell_parens = (
                (p < 0 or norm[p] in ("|", ",", "\t", ":", "\n"))
                and (q >= n_len or norm[q] in ("|", ",", "\t", "\n"))
            )
        has_decimal = "." in raw_num

        scale = Decimal(1)
        unit = "$" if currency == "$" else "count"
        pe_unit = normalize_power_energy_unit(suffix_orig) if suffix_orig else None
        if suffix_low in ("%", "percent"):
            unit = "%"
        elif suffix_low in ("bps", "basis point", "basis points"):
            unit = "bps"
        elif suffix_low in ("pp", "percentage point", "percentage points"):
            unit = "pp"
        elif suffix_low in ("k", "thousand"):
            scale = Decimal("1000")
        elif suffix_orig == "M" or suffix_low == "million":
            scale = Decimal("1000000")
        elif suffix_orig == "B" or suffix_low == "billion":
            scale = Decimal("1000000000")
        elif suffix_orig == "T" or suffix_low == "trillion":
            scale = Decimal("1000000000000")
        elif suffix_orig == "m":
            if currency == "$":
                scale = Decimal("1000000")
            else:
                unit = "m"
        elif pe_unit is not None:
            unit = pe_unit[1]
        elif suffix_low:
            unit = suffix_low.rstrip("s") if suffix_low != "ms" else "ms"

        is_accounting_neg = (
            has_open_paren
            and has_close_paren
            and not sign_str
            and not is_phone_area_code
            and unit in ("$", "count")
            and (
                currency == "$"
                or has_grouping
                or scale > 1
                or has_decimal
                or in_table_cell_parens
            )
        )

        # Only skip ungrouped bare 4-digit calendar years (never skip comma-grouped "2,000" or accounting negatives).
        if (
            not is_accounting_neg
            and not suffix_low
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

        try:
            val = dec * scale
        except (InvalidOperation, ArithmeticError):
            continue
        if not val.is_finite():
            continue

        span = (m.start(), m.end())
        raw_out = m.group(0).strip()
        if is_accounting_neg:
            val = -abs(val)
            span = (left_i, right_i + 1)
            raw_out = norm[span[0] : span[1]].strip()
        elif sign_str == "-":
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
        out.append(ExtractedNumber(raw=raw_out, value=val, unit=unit, sign=sign, span=span))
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


_ALT_LINE_SEPARATORS = str.maketrans({ch: " " for ch in "\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029"})


def _update_fence_state(line: str, in_fence: bool, fence_marker: str) -> tuple[bool, bool, str]:
    """Track CommonMark-style `` ``` `` / ``~~~`` fences matching the opening marker."""
    lead = line.lstrip(" \t")
    if lead.startswith(("```", "~~~")):
        marker = lead[:3]
        if not in_fence:
            return True, True, marker
        if marker == fence_marker:
            return True, False, ""
    return False, in_fence, fence_marker


def _join_paragraphs_with_linemap(raw_text: str) -> list[tuple[int, str, list[int], list[int]]]:
    """Join soft-wrapped paragraphs, returning ``(para_idx, joined_text, char_starts, line_nos)``."""
    lines = raw_text.splitlines()
    paragraphs: list[tuple[int, str, list[int], list[int]]] = []
    in_fence = False
    fence_marker = ""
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
        is_fence, in_fence, fence_marker = _update_fence_state(line, in_fence, fence_marker)
        if is_fence:
            _flush()
            continue
        if in_fence:
            continue
        stripped = line.strip()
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
    r'(?<!\bU\.S\.)(?<!\bU\.K\.)(?<!\b(?i:approx)\.)(?<!\b(?i:e\.g)\.)(?<!\b(?i:i\.e)\.)(?<!\b(?i:vs)\.)(?<!\b(?i:no)\.)'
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
    fence_marker = ""
    for line_no, line in enumerate(raw_text.splitlines(), start=1):
        is_fence, in_fence, fence_marker = _update_fence_state(line, in_fence, fence_marker)
        if is_fence:
            continue
        if in_fence:
            continue
        stripped = line.strip()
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


def _is_verified_zero_claim(claim: dict[str, Any]) -> bool:
    raw_val = claim.get("signed_value")
    if raw_val is None:
        return False
    try:
        return Decimal(str(raw_val)) == 0
    except (InvalidOperation, ValueError):
        return False


def detect_universal_negatives(
    sentences: list[DraftSentence],
    *,
    sources_checked: int = 0,
    locked_claims: list[dict[str, Any]] | None = None,
) -> list[Finding]:
    """H-08: Emit ``UNIVERSAL_NEGATIVE_UNVERIFIABLE`` advisories on unbounded universal-absence claims.

    Bounded corpus/table statements (e.g. ``in this report``, ``in the snapshot``, ``during the window``)
    and ``zero ...`` claims backed by a verified numeric ``0`` cell in a receipt are excluded.
    """
    advisories: list[Finding] = []
    quote_strip = re.compile(r'“[^”]*”|"[^"]*"')
    verified_zero_lines: set[int] = set()
    for c in locked_claims or []:
        if not isinstance(c, dict) or c.get("line_no") is None or isinstance(c.get("line_no"), bool):
            continue
        try:
            ln_val = int(c["line_no"])
        except (TypeError, ValueError, OverflowError):
            continue  # malformed/tampered lock row: never crash the advisory pass
        if _is_verified_zero_claim(c):
            verified_zero_lines.add(ln_val)
    for sent in sentences:
        author_text = quote_strip.sub(" ", sent.text)
        if _BOUNDED_ABSENCE_SCOPE_RE.search(author_text):
            continue
        matches = [m.group(0) for m in _UNIVERSAL_NEGATIVE_RE.finditer(author_text)]
        if not matches:
            continue
        if sent.line_no in verified_zero_lines and all(m.casefold().startswith("zero ") for m in matches):
            continue
        matched_str = ", ".join(f"'{m}'" for m in matches)
        advisories.append(
            Finding(
                kind=UNIVERSAL_NEGATIVE_UNVERIFIABLE,
                severity="info",
                line_no=sent.line_no,
                excerpt=sent.text,
                message=(
                    f"Absence across {sources_checked} searched receipts does not prove universal non-existence; "
                    f"scope claim to the inspected corpus/window (matched: {matched_str})."
                ),
                suggestion=(
                    "Scope the absence claim to the inspected corpus, table, or time window "
                    "(e.g. 'in this report', 'in the snapshot', or 'during the observation window')."
                ),
                details={
                    "classification": "UNVERIFIABLE",
                    "match": matches[0],
                    "matches": matches,
                    "sources_checked": sources_checked,
                },
            )
        )
    return advisories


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
    if isinstance(n, bool) or not isinstance(n, int) or n < 3:
        raise ValueError("n must be an integer >= 3")
    for name, doc in docs.items():
        if not isinstance(doc, str):
            raise TypeError(f"docs[{name!r}] must be str, got {type(doc).__name__}")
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


def _is_single_receipt_file(path: Path) -> bool:
    """True for a lone regular receipt file; symlinked files are rejected outright."""
    if not path.is_file():
        return False
    if path.is_symlink():
        raise ValueError(f"Receipts file must not be a symlink: {path}")
    return True


def _ingest_receipts_safely(
    receipts_dir: Path,
    *,
    killswitch: KillSwitch | None = None,
    exclude_path: Path | None = None,
    exclude_sha: str = "",
    exclude_norm_sha: str = "",
    exclude_shingles: frozenset[str] = frozenset(),
) -> tuple[CorpusIngestionReport, list[CorpusSource], list[CorpusSource]]:
    """Ingest ``receipts_dir`` (a directory or one regular file) fail-closed, excluding draft & near-copies."""
    raw_receipts = Path(receipts_dir)
    single_file = _is_single_receipt_file(raw_receipts)
    if not single_file:
        resolved_dir = assert_non_symlink_dir(raw_receipts)
        if not resolved_dir.is_dir():
            raise ValueError(f"Receipts path is not a directory or regular file: {resolved_dir}")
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
        if single_file:
            report = ingest_corpus_file(raw_receipts, guard, active_ks, audit, monitor)
        else:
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
            except (OSError, ValueError, RuntimeError):
                pass  # unresolvable path (NUL byte / symlink loop): fall through to hash-based exclusion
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


_ABBREV_SPLIT_END_RE = re.compile(r"\b(?:approx|e\.g|i\.e|vs|no)\.$", re.I)


def _all_source_quotes(sources: list[CorpusSource]) -> list[tuple[CorpusSource, VerifiedQuote]]:
    from dataclasses import replace as _dc_replace

    rows: list[tuple[CorpusSource, VerifiedQuote]] = []
    for src in sources:
        is_structured = Path(src.rel_path).suffix.casefold() in _STRUCTURED_SOURCE_EXTS
        for q in src.quotes:
            if not (q.quotable and q.text.strip()):
                continue
            can_merge = False
            if (
                rows
                and rows[-1][0].source_id == src.source_id
                and rows[-1][1].line_end in (q.line_start, q.line_start - 1)
                and _ABBREV_SPLIT_END_RE.search(rows[-1][1].text.rstrip())
            ):
                prev_text = rows[-1][1].text.rstrip()
                next_text = q.text.lstrip()
                merged_space = f"{prev_text} {next_text}"
                if merged_space in src.clean_text:
                    can_merge = True
                elif (
                    not is_structured
                    and rows[-1][1].line_end + 1 == q.line_start
                    and f"{prev_text}\n{next_text}" in src.clean_text
                ):
                    can_merge = True
            if can_merge:
                prev_src, prev_q = rows[-1]
                rows[-1] = (
                    prev_src,
                    _dc_replace(
                        prev_q,
                        text=f"{prev_q.text.rstrip()} {q.text.lstrip()}",
                        line_end=q.line_end,
                    ),
                )
            else:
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
    *,
    drift_candidate: Callable[[str], bool] | None = None,
) -> tuple[str, CorpusSource | None, VerifiedQuote | None, float]:
    """Shared Tier 2 & 3 quote matcher: contiguous token subsequence only (never reverse containment).

    ``drift_candidate`` limits which passages may count as a drifted version of the quote.
    """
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
            if not s_tokens or (drift_candidate is not None and not drift_candidate(vq.text)):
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


_EXPLICIT_MAG_SUFFIX_RE = re.compile(
    r"(?:(?i:(?<![A-Za-z])(?:thousand|million|billion|trillion))|(?<=[\d\s])[kKMBT])$"
)
_INLINE_SUPPRESSION_RE = re.compile(
    r"(?:"
    r"(?P<tok_paren>(?i:\((?:NA|N/A|N\.A\.|D|S)\)))"
    r"|(?P<tok_na>(?i:(?<![A-Za-z0-9/])(?:N/A|N\.A\.)(?![A-Za-z0-9/]))|(?<![A-Za-z0-9/])NA(?![A-Za-z0-9/]))"
    r"|(?:^|[|,:=\t])[ \t]{0,4}(?P<tok_cell>---|--|—|–|−|-|\*\*|\*|\.\.\.|\.\.)[ \t]{0,4}(?:$|[|,;\t.])"
    r"|(?:\b(?:to|with|as|was|were|is|are|at|of)[ \t]+)(?P<tok_prose>---|--|—|–|−|-|\*\*|\*|\.\.\.|\.\.)"
    r"(?:[ \t]+(?:(?i:jobs?|workers?|employees?|dollars?|units?|people|persons?|bps|pp|percent|ms)|%|kWh|MWh|GWh|TWh|mWh|Wh|kW|MW|GW|TW|mW|W))?"
    r"(?:$|[|,;\t.]|[ \t]+(?:in|for|on|during|across|from|per|as|while|whereas|and|but|by)\b)"
    r")"
)


_PRIOR_REPORTED_AS_RE = re.compile(
    r"\b(?:previously|formerly|earlier|originally|initially)\s+"
    r"(?:reported|listed|shown|recorded|estimated|published|stated)\s+as\s*$",
    re.I,
)
_DIRECT_REV_TO_END_RE = re.compile(
    r"\b(?:corrected|revised|amended|restated|updated|changed|adjusted)\s+"
    r"(?:upward\s+|downward\s+|up\s+|down\s+)?to\s+"
    r"(?:(?:approximately|approx\.?|about|roughly|nearly|around|almost|over|under|"
    r"at\s+least|at\s+most|more\s+than|less\s+than)\s+)?$",
    re.I,
)


def _find_suppression_matches(text: str) -> list[tuple[str, int]]:
    """Return all ``(token, start_offset)`` statistical suppression / missing-value hits in ``text``."""
    stripped = text.strip()
    if is_suppressed_value(stripped):
        return [(stripped, len(text) - len(text.lstrip()))]
    hits: list[tuple[str, int]] = []
    for m in _INLINE_SUPPRESSION_RE.finditer(text):
        for g in ("tok_paren", "tok_na", "tok_cell", "tok_prose"):
            tok = m.group(g)
            if tok is not None and is_suppressed_value(tok):
                hits.append((tok, m.start(g)))
                break
    return hits


def _find_suppression_token(text: str) -> str | None:
    """Return the first statistical suppression / missing-value token in ``text``, or ``None``."""
    hits = _find_suppression_matches(text)
    return hits[0][0] if hits else None


def _has_explicit_magnitude_suffix(num: ExtractedNumber) -> bool:
    raw = num.raw.strip().rstrip(")").strip()
    if _EXPLICIT_MAG_SUFFIX_RE.search(raw):
        return True
    if num.unit == "$" and re.search(r"(?<=[\d\s])m$", raw):
        return True
    return False


_TABLE_SECTION_BOUNDARY_RE = re.compile(
    r"^\s*(?:#{1,6}\s+|(?:table|schedule|exhibit)\s+[A-Za-z0-9]|(?:---+|\*\*\*+|___+)\s*$)",
    re.I,
)
_SETEXT_UNDERLINE_RE = re.compile(r"^\s*(?:={2,}|-{2,})\s*$")


def _detect_table_boundaries(text: str) -> list[int]:
    """Return 1-based line numbers where a new section or table starts (ATX, Setext, Table/Schedule, HR)."""
    lines = text.splitlines()
    boundaries: list[int] = []
    for idx, line in enumerate(lines):
        line_no = idx + 1
        if _SETEXT_UNDERLINE_RE.match(line) and idx > 0 and lines[idx - 1].strip():
            # Setext heading underline: the new section starts at the heading title line above it.
            if not boundaries or boundaries[-1] != line_no - 1:
                boundaries.append(line_no - 1)
        elif _TABLE_SECTION_BOUNDARY_RE.match(line):
            if not boundaries or boundaries[-1] != line_no:
                boundaries.append(line_no)
    return boundaries


def _governing_scale_header(
    headers: list[TableScaleHeader],
    line_no: int,
    boundaries: list[int] | None = None,
) -> TableScaleHeader | None:
    """Return the most recent table scale header governing ``line_no`` within the same table/section."""
    governing: TableScaleHeader | None = None
    for hdr in headers:
        if hdr.line_no <= line_no and (governing is None or hdr.line_no >= governing.line_no):
            governing = hdr
    if governing is None:
        return None
    if boundaries:
        for b_line in boundaries:
            if governing.line_no < b_line <= line_no:
                return None
    return governing


def _is_bare_parenthesized_in_text(sn: ExtractedNumber, text: str) -> bool:
    """True in O(1) when unsigned ``sn`` is wrapped in parentheses ``( 42 )`` inside ``text``."""
    if not text or sn.raw.lstrip().startswith(("+", "-", "(")):
        return False
    start, end = sn.span
    if start <= 0 or end >= len(text):
        return False
    left_i = start - 1
    while left_i >= 0 and start - left_i <= 4 and text[left_i] in (" ", "\t"):
        left_i -= 1
    right_i = end
    n_len = len(text)
    while right_i < n_len and right_i - end <= 4 and text[right_i] in (" ", "\t"):
        right_i += 1
    if not (left_i >= 0 and text[left_i] == "(" and right_i < n_len and text[right_i] == ")"):
        return False
    if re.match(r"^\)[ \t]{0,4}\d{3}[-.\s]\d{4}\b", text[right_i : min(n_len, right_i + 20)]):
        return False
    return True


def _apply_governing_table_scale(
    sn: ExtractedNumber,
    target_unit: str,
    header: TableScaleHeader | None,
    *,
    source_text: str = "",
) -> ExtractedNumber | None:
    """Apply a single governing table scale header to an eligible unscaled table cell."""
    if header is None or _has_explicit_magnitude_suffix(sn):
        return None
    if sn.unit not in ("count", "$") or target_unit not in ("count", "job", "$"):
        return None
    eff_src_currency = sn.unit == "$" or header.currency == "$"
    if (target_unit == "$") != eff_src_currency:
        return None
    base_val = sn.value
    if base_val > 0 and source_text and _is_bare_parenthesized_in_text(sn, source_text):
        base_val = -base_val
    scaled = base_val * header.multiplier
    return ExtractedNumber(
        raw=sn.raw,
        value=scaled,
        unit=target_unit,
        sign=-1 if scaled < 0 else (1 if scaled > 0 else 0),
        span=sn.span,
    )


def _scaled_value_for_headers(
    sn: ExtractedNumber,
    target_unit: str,
    target_value: Decimal,
    headers: list[TableScaleHeader],
    *,
    line_no: int | None = None,
) -> Decimal | None:
    """Return exact scaled table value matching ``target_value`` under the governing header, or ``None``."""
    if not headers:
        return None
    hdrs = [_governing_scale_header(headers, line_no)] if line_no is not None else headers
    for hdr in hdrs:
        scaled_num = _apply_governing_table_scale(sn, target_unit, hdr)
        if scaled_num is not None and scaled_num.value == target_value:
            return scaled_num.value
    return None


_LOCAL_SEG_SEP_RE = re.compile(r"(?:,|;|\b(?:and|while|whereas|but|versus|vs\.?)\b)", re.I)


def _local_number_segment(text: str, span: tuple[int, int], all_spans: list[tuple[int, int]]) -> str:
    """Return the local item/clause slice owning ``span`` without bleeding into sibling numbered items."""
    clause = _extract_claim_clause(text, span[0])
    if len(all_spans) < 2:
        return clause
    s, e = span
    prev_end = max((pe for ps, pe in all_spans if pe <= s), default=0)
    next_start = min((ns for ns, ne in all_spans if ns >= e), default=len(text))
    left_chunk = text[prev_end:s]
    if prev_end > 0:
        sep = _LOCAL_SEG_SEP_RE.search(left_chunk)
        if sep is not None:
            left_chunk = left_chunk[sep.end():]
    right_chunk = text[e:next_start]
    if next_start < len(text):
        sep = _LOCAL_SEG_SEP_RE.search(right_chunk)
        if sep is not None:
            right_chunk = right_chunk[: sep.start()]
    return f"{left_chunk} {right_chunk}".strip()


def _source_num_matches_draft_subject(
    sent_subject_words: set[str],
    sent_series_tokens: set[str],
    vq_norm: str,
    sn: ExtractedNumber,
    all_src_spans: list[tuple[int, int]],
) -> bool:
    """True when ``sn`` in a multi-item/multi-clause passage belongs to the draft claim's subject series."""
    sn_clause = _extract_claim_clause(vq_norm, sn.span[0])
    is_multi = len(all_src_spans) >= 2 or sn_clause.strip(" .") != vq_norm.strip(" .")
    if not is_multi:
        return True
    seg = _local_number_segment(vq_norm, sn.span, all_src_spans)
    seg_series = _series_tokens(seg)
    seg_words = _all_normalized_words(seg)
    if not seg_series:
        return True
    if seg_series.issubset(sent_subject_words):
        return True
    if sent_series_tokens and sent_series_tokens.issubset(seg_words):
        return True
    return False


def _check_superseded_in_passage(
    num: ExtractedNumber,
    vq_norm_q: str,
    exact_hits: list[ExtractedNumber],
    all_src_nums: list[ExtractedNumber],
    governing_hdr: TableScaleHeader | None,
    sent_subject_words: set[str],
    num_is_pe: bool,
    sent_clause: str = "",
    require_same_clause_as_exact: bool = True,
) -> tuple[str | None, str | ExtractedNumber | None]:
    """Detect when ``num`` is superseded by an in-scope same-subject explicit revision in ``vq_norm_q``."""
    if (require_same_clause_as_exact and not exact_hits) or not _ANY_REVISION_CUE_RE.search(vq_norm_q):
        return None, None
    vq_q_pieces = _scope_pieces(vq_norm_q)
    ex_clauses = (
        {vq_q_pieces[_piece_at(vq_q_pieces, ex.span[0])][3] for ex in exact_hits}
        if require_same_clause_as_exact
        else {p[3] for p in vq_q_pieces}
    )
    draft_is_fc = bool(
        sent_clause and _FORECAST_TERM_RE.search(_strip_prepositional_forecasts(sent_clause))
    )

    def _fc_mismatch(text: str, pos: int) -> bool:
        if not sent_clause:
            return False
        sub = _extract_subject_subclause(text, pos)
        cand_fc = bool(_FORECAST_TERM_RE.search(_strip_prepositional_forecasts(sub, require_following_verb=True)))
        return cand_fc != draft_is_fc

    for s_tok, s_pos in _find_suppression_matches(vq_norm_q):
        s_piece = vq_q_pieces[_piece_at(vq_q_pieces, s_pos)]
        if s_piece[3] not in ex_clauses:
            continue
        if _is_negated_or_hypothetical(vq_norm_q, s_pos) or _fc_mismatch(vq_norm_q, s_pos):
            continue
        if not _same_subject_series(sent_subject_words, vq_norm_q, s_pos):
            continue
        if sent_clause and not _same_reporting_scope(
            sent_clause, vq_norm_q, matched_num_span=(s_pos, s_pos + len(s_tok)), passage_is_normalized=True
        ):
            continue
        before_s = vq_norm_q[s_piece[0] : s_pos]
        if _PRIOR_REPORTED_AS_RE.search(before_s):
            continue
        if _EXPLICIT_REV_TO_RE.search(before_s) or (
            require_same_clause_as_exact and re.search(r"\b(?:to|with|as)\s*$", before_s, re.I)
        ):
            return "SUPPRESSED", s_tok

    rev_q_text = _strip_stat_method_phrases(vq_norm_q)
    rev_q_pieces = _scope_pieces(rev_q_text)
    for pat in (_REVISION_FROM_TO_RE, _REVISION_TO_FROM_RE):
        for rm in pat.finditer(rev_q_text):
            if _SCOPE_CLAUSE_SPLIT_RE.search(rev_q_text[rm.start() : rm.end()]):
                continue
            if rev_q_pieces[_piece_at(rev_q_pieces, rm.start())][3] not in ex_clauses:
                continue
            if _is_negated_or_hypothetical(rev_q_text, rm.start()) or _fc_mismatch(rev_q_text, rm.start()):
                continue
            if not _same_subject_series(sent_subject_words, rev_q_text, rm.start()):
                continue
            if sent_clause and not _same_reporting_scope(
                sent_clause, rev_q_text, matched_num_span=rm.span(), passage_is_normalized=True
            ):
                continue
            old_ns = extract_numbers(rm.group("old"))
            new_ns = extract_numbers(rm.group("new"))
            if not old_ns or not new_ns:
                continue
            on, nn = old_ns[0], new_ns[0]
            if governing_hdr is not None:
                on = _apply_governing_table_scale(on, num.unit, governing_hdr, source_text=rm.group("old")) or on
                nn = _apply_governing_table_scale(nn, num.unit, governing_hdr, source_text=rm.group("new")) or nn
            on_cmp = _convert_power_energy_to_unit(on, num.unit) if (num_is_pe and on.unit != num.unit) else on
            nn_cmp = _convert_power_energy_to_unit(nn, num.unit) if (num_is_pe and nn.unit != num.unit) else nn
            on_unit_ok = on_cmp is not None and (
                on_cmp.unit == num.unit or (on_cmp.unit == "count" and nn_cmp is not None and nn_cmp.unit == num.unit)
            )
            if not on_unit_ok or on_cmp is None or on_cmp.value != num.value:
                continue
            if nn_cmp is None or not _units_compatible(nn_cmp.unit, num.unit):
                return "UNIT_INCOMPAT", nn
            if nn_cmp.value != num.value:
                return "SAME_UNIT_DRIFT", nn_cmp

    for cand_sn in all_src_nums:
        if vq_q_pieces[_piece_at(vq_q_pieces, cand_sn.span[0])][3] not in ex_clauses:
            continue
        if _is_negated_or_hypothetical(vq_norm_q, cand_sn.span[0]) or _fc_mismatch(vq_norm_q, cand_sn.span[0]):
            continue
        if not _same_subject_series(sent_subject_words, vq_norm_q, cand_sn.span[0]):
            continue
        if sent_clause and not _same_reporting_scope(
            sent_clause, vq_norm_q, matched_num_span=cand_sn.span, passage_is_normalized=True
        ):
            continue
        if not _DIRECT_REV_TO_END_RE.search(vq_norm_q[: cand_sn.span[0]]):
            continue
        eff_u = (
            "$"
            if (governing_hdr is not None and governing_hdr.currency == "$" and cand_sn.unit == "count")
            else cand_sn.unit
        )
        c_scaled = _apply_governing_table_scale(cand_sn, num.unit, governing_hdr, source_text=vq_norm_q)
        c_pe = _convert_power_energy_to_unit(cand_sn, num.unit) if (num_is_pe and cand_sn.unit != num.unit) else None
        cand_cmp = c_scaled or c_pe or (cand_sn if _units_compatible(eff_u, num.unit) else None)
        if cand_cmp is None:
            return "UNIT_INCOMPAT", cand_sn
        if cand_cmp.value != num.value:
            return "SAME_UNIT_DRIFT", cand_cmp
    return None, None


def _convert_power_energy_to_unit(sn: ExtractedNumber, target_unit: str) -> ExtractedNumber | None:
    """Convert same-dimension power/energy ``sn`` to ``target_unit`` via exact ``Decimal``."""
    pa = normalize_power_energy_unit(target_unit)
    pb = normalize_power_energy_unit(sn.unit)
    if pa is None or pb is None or pa[0] != pb[0]:
        return None
    converted = (sn.value * pb[2]) / pa[2]
    return ExtractedNumber(
        raw=sn.raw,
        value=converted,
        unit=target_unit,
        sign=-1 if converted < 0 else (1 if converted > 0 else 0),
        span=sn.span,
    )


def _power_energy_relation(a: ExtractedNumber, b: ExtractedNumber) -> tuple[str, Decimal, Decimal] | None:
    """Compare two power/energy numbers; returns ``(relation, a_base, b_base)`` or ``None``."""
    pa = normalize_power_energy_unit(a.unit)
    pb = normalize_power_energy_unit(b.unit)
    if pa is None or pb is None:
        return None
    a_dim, _, a_fac = pa
    b_dim, _, b_fac = pb
    a_base = a.value * a_fac
    b_base = b.value * b_fac
    if a_dim != b_dim:
        return ("DIMENSION_MISMATCH", a_base, b_base)
    if a_base == b_base:
        return ("MATCH", a_base, b_base)
    return ("SAME_DIM_DRIFT", a_base, b_base)


def detect_quant_unit_defects(sentences: list[DraftSentence]) -> list[Finding]:
    """Tier 1E: Deterministic bps/pp/relative-% conflation and power-vs-energy unit checks."""
    findings: list[Finding] = []
    for sent in sentences:
        for item in lint_quant_units(sent.text):
            if item.code == UNICODE_NUMERIC_HAZARD:
                continue
            if item.code == BPS_PP_RELATIVE_PCT_CONFLATION:
                suggestion = "State basis points (bps), percentage points (pp), and relative percent (%) distinctly."
            else:
                suggestion = "Distinguish instantaneous power (kW/MW/GW) from energy over time (kWh/MWh/GWh)."
            details = item.to_dict()
            details["code"] = item.code
            findings.append(
                Finding(
                    kind="UNIT_MISMATCH",
                    severity="high",
                    line_no=sent.line_no,
                    excerpt=sent.text,
                    message=item.message,
                    suggestion=suggestion,
                    details=details,
                )
            )
    return findings


def _sanitize_preserving_raw_fences(raw_text: str, *, strip_invisible: bool = True) -> str:
    """Return LF-normalized text with per-line invisible-char stripping and raw-text fence tracking.

    Splits ``raw_text`` into lines *before* removing invisible characters so odd line endings
    like ``CR + U+200B + LF`` never shift line counts. Tracks CommonMark code fences strictly
    from raw lines (ignoring a line-1 BOM and using ASCII space/tab indentation only), normalizes
    non-LF Unicode/control line separators to spaces so every detector agrees 1:1 on line numbers,
    and neutralizes any fake fence tokens exposed by sanitization.
    """
    raw_lines = raw_text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    out: list[str] = []
    in_fence = False
    fence_marker = ""
    for idx, raw_line in enumerate(raw_lines):
        probe = raw_line[1:] if idx == 0 and raw_line.startswith("\ufeff") else raw_line
        is_fence, in_fence, fence_marker = _update_fence_state(probe, in_fence, fence_marker)
        if is_fence:
            out.append(probe.translate(_ALT_LINE_SEPARATORS))
            continue
        cleaned = probe if in_fence or not strip_invisible else _without_format_chars(probe)
        cleaned = cleaned.translate(_ALT_LINE_SEPARATORS)
        tokens = ("```", "~~~")
        if cleaned.lstrip(" \t").startswith(tokens) and not probe.lstrip(" \t").startswith(tokens):
            cleaned = cleaned.replace("```", "   ").replace("~~~", "   ")
        out.append(cleaned)
    return "\n".join(out)


def detect_unicode_numeric_hazards(raw_text: str, effective_text: str | None = None) -> list[Finding]:
    """Tier 1F: Physical-line scan for Unicode numeric hazards (includes headings & tables, skips raw fences)."""
    safe_text = (
        effective_text
        if effective_text is not None
        else _sanitize_preserving_raw_fences(raw_text, strip_invisible=True)
    )
    findings: list[Finding] = []
    in_fence = False
    fence_marker = ""
    for line_no, line in enumerate(safe_text.replace("\r\n", "\n").replace("\r", "\n").split("\n"), start=1):
        is_fence, in_fence, fence_marker = _update_fence_state(line, in_fence, fence_marker)
        if is_fence:
            continue
        if in_fence or not line.strip():
            continue
        for item in lint_unicode_numeric_hazards(line):
            details = item.to_dict()
            details["code"] = item.code
            findings.append(
                Finding(
                    kind=UNICODE_NUMERIC_HAZARD,
                    severity="medium",
                    line_no=line_no,
                    excerpt=item.excerpt,
                    message=item.message,
                    suggestion="Spell out scientific notation, ASCII fractions, or separate footnote markers from numeric values.",
                    details=details,
                )
            )
    return findings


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
    source_scale_headers: dict[str, list[TableScaleHeader]] = {
        s.source_id: detect_table_scale_headers(s.clean_text or "") for s in external_sources
    }
    source_table_boundaries: dict[str, list[int]] = {
        s.source_id: _detect_table_boundaries(s.clean_text or "") for s in external_sources
    }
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
                cited_pe_mismatch: list[tuple[float, CorpusSource, VerifiedQuote, ExtractedNumber, set[str]]] = []
                cited_currency_mismatch: list[tuple[float, CorpusSource, VerifiedQuote, ExtractedNumber, str, set[str]]] = []
                cited_suppressed: list[tuple[float, CorpusSource, VerifiedQuote, str, set[str]]] = []
                num_is_pe = normalize_power_energy_unit(num.unit) is not None
                sent_clause = _extract_claim_clause(norm_sent, num.span[0]) or norm_sent
                sent_subject_words = _all_normalized_words(sent_clause)
                sent_series_tokens = _series_tokens(sent_clause)
                for idx, (src, vq) in enumerate(quote_pool):
                    if vq.source_id not in external_cited_ids:
                        continue
                    vq_norm_q = _normalize_quotes(vq.text)
                    all_src_nums = docs_filtered_nums[idx]
                    all_src_spans = [s_num.span for s_num in all_src_nums]
                    shared = _non_digit_context_tokens(set(q_tokens) & set(docs_tokens[idx]))
                    sup_matches = _find_suppression_matches(vq_norm_q) if num.value == 0 and len(shared) >= 2 else []
                    subject_sup = [
                        tok for tok, pos in sup_matches if _same_subject_series(sent_subject_words, vq_norm_q, pos)
                    ]
                    governing_hdr = _governing_scale_header(
                        source_scale_headers.get(src.source_id, []),
                        vq.line_start,
                        source_table_boundaries.get(src.source_id, []),
                    )
                    src_nums: list[ExtractedNumber] = []
                    for sn in all_src_nums:
                        if num.value == 0 and not _same_subject_series(sent_subject_words, vq_norm_q, sn.span[0]):
                            continue
                        is_scale_eligible = (
                            governing_hdr is not None
                            and not _has_explicit_magnitude_suffix(sn)
                            and sn.unit in ("count", "$")
                            and num.unit in ("count", "job", "$")
                            and ((num.unit == "$") == (sn.unit == "$" or governing_hdr.currency == "$"))
                        )
                        if (
                            governing_hdr is not None or num_is_pe or _has_explicit_magnitude_suffix(sn)
                        ) and not _source_num_matches_draft_subject(
                            sent_subject_words, sent_series_tokens, vq_norm_q, sn, all_src_spans
                        ):
                            continue
                        scaled_sn = (
                            _apply_governing_table_scale(sn, num.unit, governing_hdr, source_text=vq_norm_q)
                            if (is_scale_eligible and len(shared) >= 2)
                            else None
                        )
                        eff_sn_unit = (
                            "$"
                            if (governing_hdr is not None and governing_hdr.currency == "$" and sn.unit == "count")
                            else sn.unit
                        )
                        if scaled_sn is not None:
                            src_nums.append(scaled_sn)
                        elif not is_scale_eligible and _units_compatible(eff_sn_unit, num.unit):
                            src_nums.append(sn)
                        elif (
                            governing_hdr is not None
                            and governing_hdr.currency == "$"
                            and sn.unit == "count"
                            and num.unit in ("count", "job")
                            and len(shared) >= 2
                            and _source_num_matches_draft_subject(
                                sent_subject_words, sent_series_tokens, vq_norm_q, sn, all_src_spans
                            )
                        ):
                            cited_currency_mismatch.append((scores[idx], src, vq, sn, governing_hdr.raw, shared))
                    exact_hits = [
                        sn for sn in src_nums
                        if sn.value == num.value
                        or (local_neg_desc and num.sign >= 0 and sn.sign < 0 and abs(sn.value) == abs(num.value))
                    ]
                    if num_is_pe:
                        for sn in all_src_nums:
                            if sn.unit == num.unit:
                                continue
                            if num.value == 0 and not _same_subject_series(sent_subject_words, vq_norm_q, sn.span[0]):
                                continue
                            if not _source_num_matches_draft_subject(
                                sent_subject_words, sent_series_tokens, vq_norm_q, sn, all_src_spans
                            ):
                                continue
                            rel = _power_energy_relation(num, sn)
                            if rel is None:
                                continue
                            if rel[0] == "MATCH":
                                conv = _convert_power_energy_to_unit(sn, num.unit)
                                if conv is not None:
                                    exact_hits.append(conv)
                            elif rel[0] == "SAME_DIM_DRIFT":
                                conv = _convert_power_energy_to_unit(sn, num.unit)
                                if conv is not None:
                                    src_nums.append(conv)
                            elif rel[0] == "DIMENSION_MISMATCH" and len(shared) >= 2:
                                cited_pe_mismatch.append((scores[idx], src, vq, sn, shared))
                    if not exact_hits and len(shared) >= 2 and num.unit == "%":
                        for sn in all_src_nums:
                            if num.value == 0 and not _same_subject_series(sent_subject_words, vq_norm_q, sn.span[0]):
                                continue
                            if governing_hdr is not None and governing_hdr.currency == "$":
                                continue
                            if sn.unit == "count" and sn.value == num.value:
                                exact_hits.append(sn)
                    draft_has_rev_cue = bool(_ANY_REVISION_CUE_RE.search(norm_sent))
                    has_rev_in_vq = (not draft_has_rev_cue) and bool(_ANY_REVISION_CUE_RE.search(vq_norm_q))
                    if has_rev_in_vq and exact_hits:
                        had_exact_before = True
                        exact_hits = [
                            ex
                            for ex in exact_hits
                            if not _is_negated_or_hypothetical(vq_norm_q, ex.span[0])
                            and _same_reporting_scope(
                                sent_clause, vq_norm_q, matched_num_span=ex.span, passage_is_normalized=True
                            )
                        ]
                        if had_exact_before and not exact_hits:
                            src_nums = [
                                sn_keep
                                for sn_keep in src_nums
                                if not _is_negated_or_hypothetical(vq_norm_q, sn_keep.span[0])
                                and _same_reporting_scope(
                                    sent_clause, vq_norm_q, matched_num_span=sn_keep.span, passage_is_normalized=True
                                )
                            ]
                    if exact_hits and len(shared) >= 2 and has_rev_in_vq:
                        sup_kind, sup_payload = _check_superseded_in_passage(
                            num,
                            vq_norm_q,
                            exact_hits,
                            all_src_nums,
                            governing_hdr,
                            sent_subject_words,
                            num_is_pe,
                            sent_clause=sent_clause,
                            require_same_clause_as_exact=True,
                        )
                        if sup_kind == "SUPPRESSED" and isinstance(sup_payload, str):
                            exact_hits = []
                            src_nums = []
                            cited_suppressed.append((scores[idx], src, vq, sup_payload, shared))
                        elif sup_kind == "UNIT_INCOMPAT" and isinstance(sup_payload, ExtractedNumber):
                            exact_hits = []
                            src_nums = []
                            cited_pe_mismatch.append((scores[idx], src, vq, sup_payload, shared))
                        elif sup_kind == "SAME_UNIT_DRIFT" and isinstance(sup_payload, ExtractedNumber):
                            exact_hits = []
                            src_nums = [sup_payload]
                    if not exact_hits and num.value == 0 and len(shared) >= 2 and sup_matches:
                        chosen_tok = subject_sup[0] if subject_sup else sup_matches[0][0]
                        cited_suppressed.append((scores[idx], src, vq, chosen_tok, shared))
                    if exact_hits and (len(shared) >= 1 or scores[idx] > 0.0):
                        cited_exact.append((scores[idx], src, vq, exact_hits[0], shared))
                    elif src_nums and scores[idx] > 0.0 and len(shared) >= 2:
                        cited_qualifying.append((scores[idx], src, vq, src_nums, shared))

                if cited_exact and not _ANY_REVISION_CUE_RE.search(norm_sent):
                    cited_exact.sort(key=lambda item: (item[0], len(item[4])), reverse=True)
                    best_ex_src_id = cited_exact[0][1].source_id
                    for idx_o, (src_o, vq_o) in enumerate(quote_pool):
                        if src_o.source_id != best_ex_src_id:
                            continue
                        shared_o = _non_digit_context_tokens(set(q_tokens) & set(docs_tokens[idx_o]))
                        if len(shared_o) < 2:
                            continue
                        vq_o_norm = _normalize_quotes(vq_o.text)
                        if not _ANY_REVISION_CUE_RE.search(vq_o_norm):
                            continue
                        hdr_o = _governing_scale_header(
                            source_scale_headers.get(src_o.source_id, []),
                            vq_o.line_start,
                            source_table_boundaries.get(src_o.source_id, []),
                        )
                        ov_kind, ov_payload = _check_superseded_in_passage(
                            num,
                            vq_o_norm,
                            [],
                            docs_filtered_nums[idx_o],
                            hdr_o,
                            sent_subject_words,
                            num_is_pe,
                            sent_clause=sent_clause,
                            require_same_clause_as_exact=False,
                        )
                        if ov_kind == "SAME_UNIT_DRIFT" and isinstance(ov_payload, ExtractedNumber):
                            cited_exact = []
                            cited_qualifying.insert(0, (scores[idx_o] + 100.0, src_o, vq_o, [ov_payload], shared_o))
                            break
                        if ov_kind == "UNIT_INCOMPAT" and isinstance(ov_payload, ExtractedNumber):
                            cited_exact = []
                            cited_qualifying = []
                            cited_pe_mismatch.insert(0, (scores[idx_o] + 100.0, src_o, vq_o, ov_payload, shared_o))
                            break
                        if ov_kind == "SUPPRESSED" and isinstance(ov_payload, str):
                            cited_exact = []
                            cited_qualifying = []
                            cited_suppressed.insert(0, (scores[idx_o] + 100.0, src_o, vq_o, ov_payload, shared_o))
                            break

                if cited_exact and cited_qualifying:
                    cited_exact.sort(key=lambda item: (item[0], len(item[4])), reverse=True)
                    cited_qualifying.sort(key=lambda item: (item[0], len(item[4])), reverse=True)
                    best_ex_score, best_ex_src, best_ex_vq, best_ex_sn, _ = cited_exact[0]
                    top_q_score, top_q_src, top_q_vq, top_q_nums, _ = cited_qualifying[0]
                    ex_hdr = _governing_scale_header(
                        source_scale_headers.get(best_ex_src.source_id, []),
                        best_ex_vq.line_start,
                        source_table_boundaries.get(best_ex_src.source_id, []),
                    )
                    q_hdr = _governing_scale_header(
                        source_scale_headers.get(top_q_src.source_id, []),
                        top_q_vq.line_start,
                        source_table_boundaries.get(top_q_src.source_id, []),
                    )
                    if (
                        (ex_hdr is not None or q_hdr is not None)
                        and top_q_score > best_ex_score
                        and not _same_subject_series(
                            sent_subject_words, _normalize_quotes(best_ex_vq.text), best_ex_sn.span[0]
                        )
                        and _same_subject_series(
                            sent_subject_words, _normalize_quotes(top_q_vq.text), top_q_nums[0].span[0]
                        )
                    ):
                        cited_exact = []

                if cited_exact:
                    cited_exact.sort(key=lambda item: (item[0], len(item[4])), reverse=True)
                    _, _, best_vq, best_sn, best_shared = cited_exact[0]
                    locked_val = -abs(num.value) if local_neg_desc and best_sn.sign < 0 else num.value
                    locked_sign = -1 if locked_val < 0 else (1 if locked_val > 0 else 0)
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
                elif cited_pe_mismatch:
                    cited_pe_mismatch.sort(key=lambda item: (item[0], len(item[4])), reverse=True)
                    _, _, top_vq, top_sn, _ = cited_pe_mismatch[0]
                    d_pe_c = normalize_power_energy_unit(num.unit)
                    s_pe_c = normalize_power_energy_unit(top_sn.unit)
                    if d_pe_c is not None and s_pe_c is not None:
                        d_dim, s_dim = d_pe_c[0], s_pe_c[0]
                        c_msg = (
                            f"Power-vs-energy unit mismatch: draft states '{num.raw}' ({d_dim}) "
                            f"against [{top_vq.source_id}:L{top_vq.line_start}] '{top_sn.raw}' ({s_dim})."
                        )
                        c_sugg = (
                            f"Match the source's physical dimension ({s_dim}, {top_sn.unit}) "
                            f'from [{top_vq.source_id}:L{top_vq.line_start}].'
                        )
                        c_det: dict[str, Any] = {
                            "code": POWER_ENERGY_UNIT_MISMATCH,
                            "draft_raw": num.raw,
                            "draft_unit": num.unit,
                            "draft_dimension": d_dim,
                            "source_raw": top_sn.raw,
                            "source_unit": top_sn.unit,
                            "source_dimension": s_dim,
                            "source_id": top_vq.source_id,
                            "source_sha256": top_vq.source_sha256,
                            "line_start": top_vq.line_start,
                        }
                    else:
                        c_msg = (
                            f"Unit mismatch: draft states '{num.raw}' ({num.unit}) "
                            f"against [{top_vq.source_id}:L{top_vq.line_start}] '{top_sn.raw}' ({top_sn.unit})."
                        )
                        c_sugg = (
                            f"Match the source's unit ({top_sn.unit}) "
                            f'from [{top_vq.source_id}:L{top_vq.line_start}].'
                        )
                        c_det = {
                            "draft_raw": num.raw,
                            "draft_unit": num.unit,
                            "source_raw": top_sn.raw,
                            "source_unit": top_sn.unit,
                            "source_id": top_vq.source_id,
                            "source_sha256": top_vq.source_sha256,
                            "line_start": top_vq.line_start,
                        }
                    findings.append(
                        Finding(
                            kind="UNIT_MISMATCH",
                            severity="high",
                            line_no=sent.line_no,
                            excerpt=sent.text,
                            message=c_msg,
                            suggestion=c_sugg,
                            details=c_det,
                        )
                    )
                elif cited_currency_mismatch:
                    cited_currency_mismatch.sort(key=lambda item: (item[0], len(item[5])), reverse=True)
                    _, _, top_vq, top_sn, hdr_raw, _ = cited_currency_mismatch[0]
                    findings.append(
                        Finding(
                            kind="UNIT_MISMATCH",
                            severity="high",
                            line_no=sent.line_no,
                            excerpt=sent.text,
                            message=(
                                f"Table currency unit mismatch: draft states '{num.raw}' ({num.unit}), "
                                f"but [{top_vq.source_id}:L{top_vq.line_start}] '{top_sn.raw}' sits under "
                                f"currency scale header {hdr_raw} ($)."
                            ),
                            suggestion=(
                                f"Match the currency unit ($) governed by {hdr_raw} "
                                f'from [{top_vq.source_id}:L{top_vq.line_start}].'
                            ),
                            details={
                                "draft_raw": num.raw,
                                "draft_unit": num.unit,
                                "source_raw": top_sn.raw,
                                "source_unit": "$",
                                "scale_header": hdr_raw,
                                "source_id": top_vq.source_id,
                                "source_sha256": top_vq.source_sha256,
                                "line_start": top_vq.line_start,
                            },
                        )
                    )
                elif cited_suppressed:
                    cited_suppressed.sort(key=lambda item: (item[0], len(item[4])), reverse=True)
                    _, _, top_vq, sup_tok, _ = cited_suppressed[0]
                    sup_msg = (
                        f"Draft states '{num.raw}' (0), but [{top_vq.source_id}:L{top_vq.line_start}] "
                        f"reports suppressed/missing token '{sup_tok}' (UNVERIFIABLE — never coerce to 0)."
                        if num.value == 0
                        else f"Draft states '{num.raw}', but [{top_vq.source_id}:L{top_vq.line_start}] "
                        f"revised/replaced the figure with suppressed/missing token '{sup_tok}' (UNVERIFIABLE)."
                    )
                    findings.append(
                        Finding(
                            kind="SUPPRESSED_VALUE_AS_ZERO",
                            severity="high",
                            line_no=sent.line_no,
                            excerpt=sent.text,
                            message=sup_msg,
                            suggestion=(
                                f"Report the metric as suppressed/unavailable ({sup_tok}) rather than {num.raw} "
                                f'per [{top_vq.source_id}:L{top_vq.line_start}].'
                            ),
                            details={
                                "classification": "UNVERIFIABLE",
                                "suppression_token": sup_tok,
                                "draft_raw": num.raw,
                                "source_id": top_vq.source_id,
                                "source_sha256": top_vq.source_sha256,
                                "line_start": top_vq.line_start,
                            },
                        )
                    )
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

        norm_sent_uncited = _normalize_quotes(sent.text)
        for num in nums:
            sent_clause_uncited = _extract_claim_clause(norm_sent_uncited, num.span[0]) or norm_sent_uncited
            sent_subject_words_uncited = _all_normalized_words(sent_clause_uncited)
            sent_series_tokens_uncited = _series_tokens(sent_clause_uncited)
            # Uncited sentence: preserve strict top-BM25-quote-only check so lower-ranked coincidences cannot mask conflicts.
            if not ranked_indices or scores[ranked_indices[0]] <= 0.0:
                continue
            qualifying: list[tuple[float, CorpusSource, VerifiedQuote, list[ExtractedNumber], set[str]]] = []
            pe_mismatches: list[tuple[float, CorpusSource, VerifiedQuote, ExtractedNumber, set[str]]] = []
            suppressed_hits: list[tuple[float, CorpusSource, VerifiedQuote, str, set[str]]] = []
            num_is_pe = normalize_power_energy_unit(num.unit) is not None
            for idx in ranked_indices:
                if scores[idx] <= 0.0:
                    continue
                src, vq = quote_pool[idx]
                shared = _non_digit_context_tokens(set(q_tokens) & set(docs_tokens[idx]))
                if len(shared) < 2:
                    continue
                vq_norm_q = _normalize_quotes(vq.text)
                all_src_spans_u = [s_num.span for s_num in docs_filtered_nums[idx]]
                sup_matches = _find_suppression_matches(vq_norm_q) if num.value == 0 else []
                subject_sup = [
                    tok for tok, pos in sup_matches if _same_subject_series(sent_subject_words_uncited, vq_norm_q, pos)
                ]
                governing_hdr = _governing_scale_header(
                    source_scale_headers.get(src.source_id, []),
                    vq.line_start,
                    source_table_boundaries.get(src.source_id, []),
                )
                src_nums: list[ExtractedNumber] = []
                for sn in docs_filtered_nums[idx]:
                    if num.value == 0 and not _same_subject_series(sent_subject_words_uncited, vq_norm_q, sn.span[0]):
                        continue
                    if (
                        governing_hdr is not None or num_is_pe or _has_explicit_magnitude_suffix(sn)
                    ) and not _source_num_matches_draft_subject(
                        sent_subject_words_uncited, sent_series_tokens_uncited, vq_norm_q, sn, all_src_spans_u
                    ):
                        continue
                    is_scale_eligible = (
                        governing_hdr is not None
                        and not _has_explicit_magnitude_suffix(sn)
                        and sn.unit in ("count", "$")
                        and num.unit in ("count", "job", "$")
                        and ((num.unit == "$") == (sn.unit == "$" or governing_hdr.currency == "$"))
                    )
                    scaled_sn = (
                        _apply_governing_table_scale(sn, num.unit, governing_hdr, source_text=vq_norm_q)
                        if is_scale_eligible
                        else None
                    )
                    eff_sn_unit = (
                        "$"
                        if (governing_hdr is not None and governing_hdr.currency == "$" and sn.unit == "count")
                        else sn.unit
                    )
                    if scaled_sn is not None:
                        src_nums.append(scaled_sn)
                    elif not is_scale_eligible and eff_sn_unit == num.unit:
                        src_nums.append(sn)
                if num_is_pe:
                    for sn in docs_filtered_nums[idx]:
                        if sn.unit == num.unit:
                            continue
                        if num.value == 0 and not _same_subject_series(sent_subject_words_uncited, vq_norm_q, sn.span[0]):
                            continue
                        if not _source_num_matches_draft_subject(
                            sent_subject_words_uncited, sent_series_tokens_uncited, vq_norm_q, sn, all_src_spans_u
                        ):
                            continue
                        rel = _power_energy_relation(num, sn)
                        if rel is None:
                            continue
                        if rel[0] in ("MATCH", "SAME_DIM_DRIFT"):
                            conv = _convert_power_energy_to_unit(sn, num.unit)
                            if conv is not None:
                                src_nums.append(conv)
                        elif rel[0] == "DIMENSION_MISMATCH":
                            pe_mismatches.append((scores[idx], src, vq, sn, shared))
                has_rev_u = (not _ANY_REVISION_CUE_RE.search(norm_sent_uncited)) and bool(
                    _ANY_REVISION_CUE_RE.search(vq_norm_q)
                )
                exact_u = [sn for sn in src_nums if sn.value == num.value]
                if has_rev_u and exact_u:
                    exact_u = [
                        ex_u
                        for ex_u in exact_u
                        if not _is_negated_or_hypothetical(vq_norm_q, ex_u.span[0])
                        and _same_reporting_scope(
                            sent_clause_uncited, vq_norm_q, matched_num_span=ex_u.span, passage_is_normalized=True
                        )
                    ]
                    if not exact_u:
                        src_nums = [
                            sn_u
                            for sn_u in src_nums
                            if not _is_negated_or_hypothetical(vq_norm_q, sn_u.span[0])
                            and _same_reporting_scope(
                                sent_clause_uncited, vq_norm_q, matched_num_span=sn_u.span, passage_is_normalized=True
                            )
                        ]
                if exact_u and has_rev_u:
                    sup_kind_u, sup_payload_u = _check_superseded_in_passage(
                        num,
                        vq_norm_q,
                        exact_u,
                        docs_filtered_nums[idx],
                        governing_hdr,
                        sent_subject_words_uncited,
                        num_is_pe,
                        sent_clause=sent_clause_uncited,
                        require_same_clause_as_exact=True,
                    )
                    if sup_kind_u == "SUPPRESSED" and isinstance(sup_payload_u, str):
                        src_nums = []
                        suppressed_hits.append((scores[idx], src, vq, sup_payload_u, shared))
                    elif sup_kind_u == "UNIT_INCOMPAT" and isinstance(sup_payload_u, ExtractedNumber):
                        src_nums = []
                        pe_mismatches.append((scores[idx], src, vq, sup_payload_u, shared))
                    elif sup_kind_u == "SAME_UNIT_DRIFT" and isinstance(sup_payload_u, ExtractedNumber):
                        src_nums = [sup_payload_u]
                if src_nums:
                    qualifying.append((scores[idx], src, vq, src_nums, shared))
                elif num.value == 0 and sup_matches:
                    chosen_tok = subject_sup[0] if subject_sup else sup_matches[0][0]
                    suppressed_hits.append((scores[idx], src, vq, chosen_tok, shared))
            if (
                qualifying
                and any(sn.value == num.value for sn in qualifying[0][3])
                and not _ANY_REVISION_CUE_RE.search(norm_sent_uncited)
            ):
                top_src_id = qualifying[0][1].source_id
                for idx_uo in ranked_indices:
                    if scores[idx_uo] <= 0.0:
                        continue
                    src_uo, vq_uo = quote_pool[idx_uo]
                    if src_uo.source_id != top_src_id:
                        continue
                    shared_uo = _non_digit_context_tokens(set(q_tokens) & set(docs_tokens[idx_uo]))
                    if len(shared_uo) < 2:
                        continue
                    vq_uo_norm = _normalize_quotes(vq_uo.text)
                    if not _ANY_REVISION_CUE_RE.search(vq_uo_norm):
                        continue
                    hdr_uo = _governing_scale_header(
                        source_scale_headers.get(src_uo.source_id, []),
                        vq_uo.line_start,
                        source_table_boundaries.get(src_uo.source_id, []),
                    )
                    ov_u_kind, ov_u_payload = _check_superseded_in_passage(
                        num,
                        vq_uo_norm,
                        [],
                        docs_filtered_nums[idx_uo],
                        hdr_uo,
                        sent_subject_words_uncited,
                        num_is_pe,
                        sent_clause=sent_clause_uncited,
                        require_same_clause_as_exact=False,
                    )
                    if ov_u_kind == "SAME_UNIT_DRIFT" and isinstance(ov_u_payload, ExtractedNumber):
                        qualifying.insert(0, (scores[idx_uo] + 100.0, src_uo, vq_uo, [ov_u_payload], shared_uo))
                        break
                    if ov_u_kind == "UNIT_INCOMPAT" and isinstance(ov_u_payload, ExtractedNumber):
                        qualifying = []
                        pe_mismatches.insert(0, (scores[idx_uo] + 100.0, src_uo, vq_uo, ov_u_payload, shared_uo))
                        break
                    if ov_u_kind == "SUPPRESSED" and isinstance(ov_u_payload, str):
                        qualifying = []
                        suppressed_hits.insert(0, (scores[idx_uo] + 100.0, src_uo, vq_uo, ov_u_payload, shared_uo))
                        break
            if not qualifying:
                if pe_mismatches:
                    _, _, top_vq, top_sn, _ = pe_mismatches[0]
                    d_pe = normalize_power_energy_unit(num.unit)
                    s_pe = normalize_power_energy_unit(top_sn.unit)
                    if d_pe is not None and s_pe is not None:
                        d_dim, s_dim = d_pe[0], s_pe[0]
                        msg = (
                            f"Power-vs-energy unit mismatch: draft states '{num.raw}' ({d_dim}) "
                            f"against [{top_vq.source_id}:L{top_vq.line_start}] '{top_sn.raw}' ({s_dim})."
                        )
                        sugg = (
                            f"Match the source's physical dimension ({s_dim}, {top_sn.unit}) "
                            f'from [{top_vq.source_id}:L{top_vq.line_start}].'
                        )
                        det: dict[str, Any] = {
                            "code": POWER_ENERGY_UNIT_MISMATCH,
                            "draft_raw": num.raw,
                            "draft_unit": num.unit,
                            "draft_dimension": d_dim,
                            "source_raw": top_sn.raw,
                            "source_unit": top_sn.unit,
                            "source_dimension": s_dim,
                            "source_id": top_vq.source_id,
                            "source_sha256": top_vq.source_sha256,
                            "line_start": top_vq.line_start,
                        }
                    else:
                        msg = (
                            f"Unit mismatch: draft states '{num.raw}' ({num.unit}) "
                            f"against [{top_vq.source_id}:L{top_vq.line_start}] '{top_sn.raw}' ({top_sn.unit})."
                        )
                        sugg = (
                            f"Match the source's unit ({top_sn.unit}) "
                            f'from [{top_vq.source_id}:L{top_vq.line_start}].'
                        )
                        det = {
                            "draft_raw": num.raw,
                            "draft_unit": num.unit,
                            "source_raw": top_sn.raw,
                            "source_unit": top_sn.unit,
                            "source_id": top_vq.source_id,
                            "source_sha256": top_vq.source_sha256,
                            "line_start": top_vq.line_start,
                        }
                    findings.append(
                        Finding(
                            kind="UNIT_MISMATCH",
                            severity="high",
                            line_no=sent.line_no,
                            excerpt=sent.text,
                            message=msg,
                            suggestion=sugg,
                            details=det,
                        )
                    )
                elif suppressed_hits:
                    _, _, top_vq, sup_tok, _ = suppressed_hits[0]
                    findings.append(
                        Finding(
                            kind="SUPPRESSED_VALUE_AS_ZERO",
                            severity="high",
                            line_no=sent.line_no,
                            excerpt=sent.text,
                            message=(
                                f"Draft states '{num.raw}' (0), but [{top_vq.source_id}:L{top_vq.line_start}] "
                                f"reports suppressed/missing token '{sup_tok}' (UNVERIFIABLE — never coerce to 0)."
                            ),
                            suggestion=(
                                f"Report the metric as suppressed/unavailable ({sup_tok}) rather than 0 "
                                f'per [{top_vq.source_id}:L{top_vq.line_start}].'
                            ),
                            details={
                                "classification": "UNVERIFIABLE",
                                "suppression_token": sup_tok,
                                "draft_raw": num.raw,
                                "source_id": top_vq.source_id,
                                "source_sha256": top_vq.source_sha256,
                                "line_start": top_vq.line_start,
                            },
                        )
                    )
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


def _is_real_calendar_date(year: int, mon: int, day: int) -> bool:
    """True only for dates that exist (rejects Feb 30, Apr 31, non-leap Feb 29)."""
    try:
        datetime.date(year, mon, day)
    except ValueError:
        return False
    return True


def _extract_calendar_dates(text: str) -> list[tuple[tuple[int, int, int], str]]:
    found: list[tuple[tuple[int, int, int], str]] = []
    seen: set[tuple[int, int, int]] = set()
    for m in _CALENDAR_DATE_MDY_RE.finditer(text):
        mon = _MONTH_NAME_TO_NUM.get(m.group("mon").casefold().rstrip("."))
        day = int(m.group("day"))
        year = int(m.group("year"))
        if mon is not None and _is_real_calendar_date(year, mon, day):
            key = (year, mon, day)
            if key not in seen:
                seen.add(key)
                found.append((key, m.group(0)))
    for m in _CALENDAR_DATE_ISO_RE.finditer(text):
        key = (int(m.group("year")), int(m.group("mon")), int(m.group("day")))
        if not _is_real_calendar_date(*key):
            continue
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
        if src["source_id"] in sources_by_id:
            errors.append(f"source[{idx}] duplicate source_id {src['source_id']!r}")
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

    advisories = [a for a in (report.get("advisories") or []) if isinstance(a, dict)]
    raw_cov = report.get("coverage")
    if isinstance(raw_cov, dict):
        cov = raw_cov
    else:
        src_meta = report.get("sources") if isinstance(report.get("sources"), dict) else {}
        s_total = int(src_meta.get("total", 0))
        s_elig = int(src_meta.get("eligible", 0))
        s_quar = int(src_meta.get("quarantined", 0))
        tier_val = int(report.get("tier", 1))
        cov = {
            "sources_total": s_total,
            "sources_eligible": s_elig,
            "sources_quarantined": s_quar,
            "claims_checked": int(report.get("locked_claims_count", 0)) + len(report.get("findings", [])),
            "unverifiable_count": len(advisories),
            "universal_negative_advisories": sum(
                1 for a in advisories if a.get("kind") == UNIVERSAL_NEGATIVE_UNVERIFIABLE
            ),
            "coverage_complete": (s_quar == 0) and (tier_val == 1 or s_elig > 0),
        }

    s_elig = int(cov.get("sources_eligible", 0))
    s_total = int(cov.get("sources_total", 0))
    s_quar = int(cov.get("sources_quarantined", 0))
    c_checked = int(cov.get("claims_checked", 0))
    unv_count = int(cov.get("unverifiable_count", 0))
    univ_neg_count = int(cov.get("universal_negative_advisories", 0))
    cov_complete = bool(cov.get("coverage_complete", False))
    cov_cls = "coverage-banner complete" if cov_complete else "coverage-banner partial"
    cov_status_label = (
        "COVERAGE: COMPLETE"
        if cov_complete
        else "COVERAGE: PARTIAL — QUARANTINED/MISSING SOURCES"
    )
    adv_rows_html = ""
    if advisories:
        adv_items = []
        for a in advisories:
            akind = html.escape(str(a.get("kind", UNIVERSAL_NEGATIVE_UNVERIFIABLE)), quote=True)
            aln = html.escape(str(a.get("line_no", 0)), quote=True)
            amsg = html.escape(str(a.get("message", "")), quote=True)
            aexc = html.escape(str(a.get("excerpt", "")), quote=True)
            adv_items.append(
                "<div class='advisory-item'>"
                f"<span class='adv-badge'>[{akind}]</span> "
                f"<strong>L{aln}</strong>: {amsg}"
                + (f"<div class='adv-excerpt'>&ldquo;{aexc}&rdquo;</div>" if aexc else "")
                + "</div>"
            )
        adv_rows_html = "<div class='coverage-advisories'>" + "".join(adv_items) + "</div>"

    univ_meta = (
        f" · Universal-negative advisories: {univ_neg_count}"
        if univ_neg_count > 0
        else ""
    )
    coverage_banner_html = (
        f"<section class='{cov_cls}' role='region' aria-label='Verification Coverage'>"
        "<div class='cov-top'>"
        f"<span class='cov-badge'>{html.escape(cov_status_label, quote=True)}</span> "
        f"<span class='cov-metrics'>"
        f"Sources: <strong>{s_elig}/{s_total}</strong> eligible · "
        f"Quarantined: <strong>{s_quar}</strong> · "
        f"Claims checked: <strong>{c_checked}</strong> · "
        f"Unverifiable: <strong>{unv_count}</strong>"
        f"{univ_meta}"
        "</span></div>"
        f"{adv_rows_html}"
        "</section>"
    )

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
        '<meta http-equiv="Content-Security-Policy" '
        "content=\"default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; script-src 'none'\">"
        f"<title>Frontier Redline — {html.escape(str(report.get('draft_name', 'draft')), quote=True)}</title>"
        "<style>"
        "body{font-family:Georgia,serif;background:#faf8f3;color:#1b1a17;margin:2rem auto;max-width:1180px;line-height:1.5;}"
        "header{border-bottom:3px double #1b1a17;padding-bottom:.8rem;margin-bottom:1rem;}"
        "h1{margin:0;font-size:1.6rem;letter-spacing:.02em;}"
        ".meta{font-family:monospace;font-size:.82rem;color:#555;margin-top:.3rem;}"
        ".coverage-banner{margin:0 0 1.2rem;padding:.75rem 1rem;border:2px solid #000;background:#fff;color:#000;font-family:monospace;font-size:.84rem;}"
        ".coverage-banner.partial{border:3px double #000;background:#f2f2f2;}"
        ".cov-top{display:flex;flex-wrap:wrap;align-items:center;gap:.65rem;}"
        ".cov-badge{display:inline-block;padding:.15rem .5rem;font-weight:700;letter-spacing:.03em;border:2px solid #000;background:#000;color:#fff;}"
        ".coverage-banner.partial .cov-badge{background:#fff;color:#000;}"
        ".cov-metrics{color:#000;}"
        ".coverage-advisories{margin-top:.65rem;padding-top:.55rem;border-top:1px dashed #000;}"
        ".advisory-item{margin:.3rem 0;padding:.35rem .55rem;border-left:3px solid #000;background:#fff;color:#000;}"
        ".adv-badge{font-weight:700;color:#000;}"
        ".adv-excerpt{margin-top:.2rem;font-family:Georgia,serif;font-size:.84rem;color:#222;}"
        "table{width:100%;border-collapse:collapse;background:#fff;border:1px solid #d9d4c7;}"
        "td{vertical-align:top;padding:.35rem .55rem;border-bottom:1px solid #efeae0;}"
        ".ln{width:3rem;text-align:right;font-family:monospace;color:#777;background:#f5f2ea;}"
        ".prose{width:58%;white-space:pre-wrap;}"
        ".margin{width:38%;font-family:system-ui,sans-serif;font-size:.84rem;}"
        "tr.flagged td.prose{background:#fff4e6;}"
        ".note{border-left:3px solid #b42318;padding:.3rem .5rem;margin-bottom:.35rem;background:#fffaf5;}"
        ".tag{display:inline-block;padding:.1rem .35rem;font-size:.72rem;font-weight:700;border-radius:2px;color:#fff;background:#b42318;}"
        ".tag.medium{background:#b54708;}"
        ".tag.info{background:#111;color:#fff;}"
        ".sug{color:#344054;margin-top:.2rem;}"
        ".counter{margin-top:1.4rem;padding:1rem;background:#fef3f2;border:1px solid #fecdca;}"
        "code{font-size:.78rem;color:#475467;}"
        "@media print{body{background:#fff;color:#000;}.coverage-banner,.coverage-banner.partial{background:#fff;color:#000;border-color:#000;}}"
        "</style></head><body>"
        f"<header><h1>Frontier Copy-Desk Redline · {html.escape(str(report.get('draft_name', 'draft')), quote=True)}</h1>"
        f"<div class='meta'>Tier {html.escape(str(report.get('tier')), quote=True)} · "
        f"Draft SHA-256 {html.escape(str(report.get('draft_sha256', ''))[:16], quote=True)} · "
        f"Findings: {len(report.get('findings', []))} · Cost: $0.00</div></header>"
        f"{coverage_banner_html}"
        f"<table><tbody>{''.join(line_rows)}</tbody></table>"
        f"{counter_block}"
        "</body></html>\n"
    )


def render_correction_box_html(recheck_report: dict[str, Any], *, frame: str = "editorial") -> str:
    """Render a zero-JS, zero-CDN static correction / revisit-decision HTML box with strict escaping.

    Only ``CONTRADICTED_STATUSES`` rows are struck through. Every other row is listed under
    "Not re-confirmed" with no ``<del>``/``<s>`` markup, so an unrelated filing never retracts a claim.
    """
    if frame not in CORRECTION_FRAMES:
        raise ValueError(f"Unknown correction frame {frame!r}; expected one of {sorted(CORRECTION_FRAMES)}")

    # stale_claims and unverifiable_claims may overlap; render each distinct row exactly once.
    rows: list[dict[str, Any]] = []
    seen_rows: set[str] = set()
    for bucket in ("stale_claims", "unverifiable_claims"):
        for item in recheck_report.get(bucket, []):
            if not isinstance(item, dict):
                continue
            key = json.dumps(item, sort_keys=True, separators=(",", ":"))
            if key not in seen_rows:
                seen_rows.add(key)
                rows.append(item)

    contradicted_html: list[str] = []
    unconfirmed_html: list[str] = []
    for item in rows:
        status = html.escape(str(item.get("status", "")), quote=True)
        cid = html.escape(str(item.get("claim_id", "")), quote=True)
        prior_text = html.escape(str(item.get("sentence", "")), quote=True)
        falsifier = html.escape(str(item.get("falsifier", "")), quote=True)
        if str(item.get("status", "")) in CONTRADICTED_STATUSES:
            updated_quote = html.escape(str(item.get("new_quote", "") or item.get("detail", "")), quote=True)
            new_src = html.escape(str(item.get("new_source_id", "") or item.get("source_id", "")), quote=True)
            new_line = html.escape(str(item.get("new_line_start") or item.get("line_start") or 0), quote=True)
            new_sha = html.escape(
                str(item.get("new_source_sha256", "") or item.get("source_sha256", "")), quote=True
            )
            contradicted_html.append(
                "<article class='item'>"
                f"<div class='badge'>{status} · {cid}</div>"
                f"<p class='prior'><strong>Prior copy:</strong> <del>{prior_text}</del></p>"
                f"<p class='update'><strong>Updated record:</strong> <ins>{updated_quote}</ins> "
                f"<span class='cite'>[{new_src}:L{new_line}]</span></p>"
                f"<p class='falsifier'><strong>Falsifier:</strong> {falsifier}</p>"
                f"<div class='sha'>Edition source SHA-256: <code>{new_sha}</code></div>"
                "</article>"
            )
        else:
            detail = html.escape(str(item.get("detail", "")), quote=True)
            src = html.escape(str(item.get("source_id", "")), quote=True)
            line = html.escape(str(item.get("line_start") or 0), quote=True)
            sha = html.escape(str(item.get("source_sha256", "")), quote=True)
            unconfirmed_html.append(
                "<article class='item open'>"
                f"<div class='badge'>{status} · {cid}</div>"
                f"<p><strong>Locked claim:</strong> {prior_text} "
                f"<span class='cite'>[{src}:L{line}]</span></p>"
                f"<p><strong>Why not re-confirmed:</strong> {detail}</p>"
                f"<p class='falsifier'><strong>Falsifier:</strong> {falsifier}</p>"
                f"<div class='sha'>Locked source SHA-256: <code>{sha}</code></div>"
                "</article>"
            )

    seal_payload = json.dumps(rows, sort_keys=True, separators=(",", ":"))
    correction_seal = _sha256_text(seal_payload)
    if contradicted_html:
        body = "".join(contradicted_html)
    elif unconfirmed_html:
        body = "<p>No locked claim was shown to be contradicted by the checked filing.</p>"
    else:
        body = "<p>All locked claims held under the new filing.</p>"
    if unconfirmed_html:
        body += (
            "<section class='unverifiable'><h2>Not re-confirmed</h2>"
            "<p>The checked filing did not re-confirm these claims and did not establish a contradiction. "
            "They are not retracted.</p>"
            f"{''.join(unconfirmed_html)}</section>"
        )
    if frame == "decision":
        title_html = "REVISIT DECISION"
        header_html = "REVISIT DECISION"
    else:
        title_html = "Editor's Correction &amp; Update Box"
        header_html = "Editor&rsquo;s Correction &amp; Update"
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        '<meta http-equiv="Content-Security-Policy" '
        "content=\"default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; script-src 'none'\">"
        f"<title>{title_html}</title>"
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
        ".unverifiable h2{font-size:1.05rem;text-transform:uppercase;letter-spacing:.04em;margin:1.4rem 0 .3rem;}"
        ".item.open{background:#f9fafb;border-left-color:#667085;}"
        ".item.open .badge{color:#475467;}"
        "</style></head><body><section class='box'>"
        f"<h1>{header_html}</h1>"
        f"<div class='sub'>Draft: {html.escape(str(recheck_report.get('draft_name', '')), quote=True)} · "
        f"Contradicted: {len(contradicted_html)} · "
        f"Not re-confirmed: {len(unconfirmed_html)} · "
        f"Held: {html.escape(str(recheck_report.get('held_count', 0)), quote=True)} · "
        f"Checked: {html.escape(str(recheck_report.get('checked_at_utc', '')), quote=True)}</div>"
        f"{body}"
        f"<div class='footer'>Lock seal SHA-256: <code>{html.escape(str(recheck_report.get('lock_seal_sha256', '')), quote=True)}</code> · "
        f"Correction Seal SHA-256: <code>{correction_seal}</code></div>"
        "</section></body></html>\n"
    )


# --- Optional arithmetic lint bridge ---

_ARITH_EXCERPT_REWRITES = (
    (re.compile(r"\[S\d+[^\]\n]*\]"), " "),
    (re.compile(r"[*`]"), ""),
    (re.compile(r"U\.S\."), "US"),
    (re.compile(r"\b([ap])\.m\."), r"\1m"),
)
_ARITH_EXCERPT_WORD_RE = re.compile(r"[+-]?\d[\d,]*(?:\.\d+)?|[A-Za-z0-9_]+")


def _arith_excerpt_tokens(value: str) -> list[tuple[str, int, int]]:
    """Return ``(token, start, end)`` preserving signs on numbers so opposite-sign sentences never collide."""
    offsets = list(range(len(value)))
    for pattern, replacement in _ARITH_EXCERPT_REWRITES:
        pieces: list[str] = []
        kept: list[int] = []
        last = 0
        for match in pattern.finditer(value):
            new = match.expand(replacement)
            pieces += (value[last:match.start()], new)
            kept += offsets[last:match.start()] + offsets[match.start() : match.start() + len(new)]
            last = match.end()
        pieces.append(value[last:])
        kept += offsets[last:]
        value, offsets = "".join(pieces), kept
    return [
        (match.group(0).rstrip(","), offsets[match.start()], offsets[match.end() - 1] + 1)
        for match in _ARITH_EXCERPT_WORD_RE.finditer(value.replace("−", "-"))
    ]


@functools.lru_cache(maxsize=2)
def _arith_excerpt_index(text: str) -> tuple[list[tuple[str, int, int]], list[int], list[int]]:
    """Index words (skipping fenced code) and 1-based physical line starts in LF-normalized ``text``."""
    stream: list[tuple[str, int, int]] = []
    line_starts: list[int] = []
    offset = 0
    fenced = False
    fence_marker = ""
    for line in text.split("\n"):
        line_starts.append(offset)
        is_fence, fenced, fence_marker = _update_fence_state(line, fenced, fence_marker)
        if not is_fence and not fenced:
            stream += [(word, offset + start, offset + end) for word, start, end in _arith_excerpt_tokens(line)]
        offset += len(line) + 1
    return stream, [start for _, start, _ in stream], line_starts


def _find_arith_excerpt(text: str, excerpt: str, min_pos: int) -> tuple[int, int] | None:
    """Return ``(start, end)`` of the first full occurrence of ``excerpt`` at or after ``min_pos``."""
    wanted_text = excerpt.strip()
    if not wanted_text:
        return None
    spans: list[tuple[int, int]] = []
    position = text.find(wanted_text, min_pos)
    if position >= 0:
        spans.append((position, position + len(wanted_text)))
    flexible = re.compile(r"\s+".join(re.escape(token) for token in wanted_text.split())).search(text, min_pos)
    if flexible is not None:
        spans.append(flexible.span())
    wanted = [word for word, _, _ in _arith_excerpt_tokens(wanted_text)]
    if wanted:
        stream, word_starts, _ = _arith_excerpt_index(text)
        clipped = len(excerpt) >= 600
        last = len(wanted) - 1
        for start in range(bisect_left(word_starts, min_pos), len(stream) - last):
            if all(
                stream[start + offset][0] == word
                or (clipped and offset == last and stream[start + offset][0].startswith(word))
                for offset, word in enumerate(wanted)
            ):
                spans.append((stream[start][1], stream[start + last][2]))
                break
    return min(spans, key=lambda span: (span[0], -span[1])) if spans else None


def _locate_excerpt_lines(raw_text: str, excerpt: str) -> list[int]:
    """Return every 1-based physical draft line where ``excerpt`` occurs (fallback: ``[1]``)."""
    text = raw_text.replace("\r\n", "\n").replace("\r", "\n")
    line_starts = _arith_excerpt_index(text)[2]
    span = _find_arith_excerpt(text, excerpt, 0)
    if span is None:
        return [1]
    lines = [bisect_right(line_starts, span[0])]
    cursor = span[1]
    while True:
        nxt = _find_arith_excerpt(text, excerpt, cursor)
        if nxt is None or nxt[1] <= cursor:
            return list(dict.fromkeys(lines))
        lines.append(bisect_right(line_starts, nxt[0]))
        cursor = nxt[1]


def _arithmetic_finding(item: ArithmeticFinding, raw_text: str, *, line_no: int | None = None) -> Finding:
    """Convert one ``ArithmeticFinding`` into a redline ``Finding``."""
    details = item.to_dict()
    # The linter reads the raw draft, so redact before anything reaches the report or HTML.
    details["excerpt"] = redact_secrets(item.excerpt)
    details["message"] = redact_secrets(item.message)
    required = details.get("required_delta")
    suggestion = "Recompute the signed delta, baseline, threshold, and revised periods before publishing."
    if required is not None:
        suggestion = f"Required signed delta is {required}; correct the figure or the stated consequence."
    return Finding(
        kind="ARITHMETIC_DRIFT",
        severity=item.severity.lower(),
        line_no=line_no if line_no is not None else _locate_excerpt_lines(raw_text, item.excerpt)[0],
        excerpt=details["excerpt"],
        message=f"[{item.code}] {details['message']}",
        suggestion=suggestion,
        details=details,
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
    check_arithmetic: bool = False,
    flag_universal_negatives: bool = False,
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
    # A single-file receipt also needs the inode-collision (hard link) check that inputs get.
    forbidden_inputs = (resolved_draft,)
    if receipts_dir is not None and Path(receipts_dir).is_file():
        forbidden_inputs = (resolved_draft, Path(receipts_dir))
    seen_outputs: set[Path] = set()
    safe_lock: Path | None = None
    safe_html: Path | None = None
    if lock_path is not None:
        safe_lock = _assert_safe_output_path(
            lock_path, forbidden_inputs=forbidden_inputs, forbidden_dirs=forbidden_dirs, seen_outputs=seen_outputs
        )
    if html_path is not None:
        safe_html = _assert_safe_output_path(
            html_path, forbidden_inputs=forbidden_inputs, forbidden_dirs=forbidden_dirs, seen_outputs=seen_outputs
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
                lessons_path, forbidden_inputs=forbidden_inputs, forbidden_dirs=forbidden_dirs, seen_outputs=seen_outputs
            )
            for sc in l_sidecars[1:]:
                _assert_safe_output_path(
                    sc, forbidden_inputs=forbidden_inputs, forbidden_dirs=forbidden_dirs, seen_outputs=seen_outputs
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
    effective_text = _sanitize_preserving_raw_fences(
        raw_text,
        strip_invisible=(draft_inspection.status == "SANITIZED"),
    )

    total_lines = len(effective_text.splitlines())
    if focus_line is not None and total_lines > 0 and focus_line > total_lines:
        raise ValueError(f"--line {focus_line} exceeds draft line count ({total_lines})")

    sentences = _split_draft_sentences(effective_text)
    findings: list[Finding] = []
    findings.extend(detect_math_inversions(sentences))
    findings.extend(detect_quant_unit_defects(sentences))
    findings.extend(detect_unicode_numeric_hazards(raw_text, effective_text))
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

    if check_arithmetic:
        for item in lint_draft_arithmetic(effective_text):
            if item.code in (BPS_PP_RELATIVE_PCT_CONFLATION, POWER_ENERGY_UNIT_MISMATCH, UNICODE_NUMERIC_HAZARD):
                continue
            for line_no in _locate_excerpt_lines(effective_text, item.excerpt):
                findings.append(_arithmetic_finding(item, effective_text, line_no=line_no))

    raw_advisories = detect_universal_negatives(
        sentences,
        sources_checked=sources_summary["eligible"],
        locked_claims=locked_claims,
    )
    if flag_universal_negatives:
        findings.extend(raw_advisories)

    ignore_set = set(ignore_lines)
    filtered: list[Finding] = []
    for f in findings:
        if f.line_no in ignore_set:
            continue
        if focus_line is not None and f.line_no != focus_line:
            continue
        filtered.append(f)
    filtered.sort(key=lambda f: (f.line_no, f.kind))

    filtered_advisories: list[Finding] = []
    for adv in raw_advisories:
        if adv.line_no in ignore_set:
            continue
        if focus_line is not None and adv.line_no != focus_line:
            continue
        filtered_advisories.append(adv)
    filtered_advisories.sort(key=lambda a: (a.line_no, a.kind))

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

    locked_total = len(locked_claims) + len(verified_quotes)
    unverifiable_findings_count = sum(
        1
        for f in filtered
        if f.kind in _UNVERIFIABLE_FINDING_KINDS or f.details.get("classification") == "UNVERIFIABLE"
    )
    flagged_univ_keys = {
        (f.line_no, f.kind) for f in filtered if f.kind == UNIVERSAL_NEGATIVE_UNVERIFIABLE
    }
    unverifiable_advisories_extra = sum(
        1
        for a in filtered_advisories
        if (a.kind in _UNVERIFIABLE_FINDING_KINDS or a.details.get("classification") == "UNVERIFIABLE")
        and (a.line_no, a.kind) not in flagged_univ_keys
    )
    unverifiable_count = unverifiable_findings_count + unverifiable_advisories_extra
    universal_negative_count = sum(
        1 for a in filtered_advisories if a.kind == UNIVERSAL_NEGATIVE_UNVERIFIABLE
    )
    if receipts_dir is not None:
        extra_claim_findings = sum(1 for f in filtered if f.kind in _CLAIM_CHECK_FINDING_KINDS)
        claims_checked = locked_total + extra_claim_findings + len(filtered_advisories)
    else:
        claims_checked = len(sentences)
    coverage_complete = (
        sources_summary["quarantined"] == 0
        and (receipts_dir is None or sources_summary["eligible"] > 0)
    )
    coverage: dict[str, Any] = {
        "sources_total": sources_summary["total"],
        "sources_eligible": sources_summary["eligible"],
        "sources_quarantined": sources_summary["quarantined"],
        "claims_checked": claims_checked,
        "unverifiable_count": unverifiable_count,
        "universal_negative_advisories": universal_negative_count,
        "coverage_complete": coverage_complete,
    }

    report: dict[str, Any] = {
        "ok": (not auto_revision_required) and ((len(filtered) == 0) if strict else True),
        "tier": tier,
        "draft_name": resolved_draft.name,
        "draft_sha256": draft_sha,
        "cost_usd": 0.0,
        "draft_guardrail_status": draft_inspection.status,
        "draft_guardrail_findings": [redact_secrets(x) for x in draft_guardrail_findings],
        "sources": sources_summary,
        "coverage": coverage,
        "verified_quotes": verified_quotes,
        "locked_claims_count": locked_total,
        "lock_path": lock_written,
        "lock_head_sha256": lock_head_sha,
        "lock_seal_sha256": lock_seal_sha,
        "findings": [asdict(f) for f in filtered],
        "finding_counts": dict(Counter(f.kind for f in filtered)),
        "advisories": [asdict(a) for a in filtered_advisories],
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


def _extract_revision_targets_with_spans(
    text: str,
    unit: str,
    *,
    governing_hdr: TableScaleHeader | None = None,
) -> tuple[str, list[tuple[Decimal, Decimal, tuple[int, int], tuple[int, int]]]]:
    """Extract ``(old_val, new_val, full_match_span, new_span)`` from revision phrases in ``norm``."""
    out: list[tuple[Decimal, Decimal, tuple[int, int], tuple[int, int]]] = []
    norm = _strip_stat_method_phrases(_normalize_quotes(text))
    for pat in (_REVISION_FROM_TO_RE, _REVISION_TO_FROM_RE):
        for m in pat.finditer(norm):
            old_nums = extract_numbers(m.group("old"))
            new_nums = extract_numbers(m.group("new"))
            if not old_nums or not new_nums:
                continue
            old_n = old_nums[0]
            new_n = new_nums[0]
            if governing_hdr is not None:
                scaled_old = _apply_governing_table_scale(old_n, unit, governing_hdr, source_text=m.group("old"))
                scaled_new = _apply_governing_table_scale(new_n, unit, governing_hdr, source_text=m.group("new"))
                if scaled_old is not None:
                    old_n = scaled_old
                if scaled_new is not None:
                    new_n = scaled_new
            if normalize_power_energy_unit(unit) is not None:
                conv_old = _convert_power_energy_to_unit(old_n, unit)
                conv_new = _convert_power_energy_to_unit(new_n, unit)
                if conv_old is not None:
                    old_n = conv_old
                if conv_new is not None:
                    new_n = conv_new
            ou, nu = old_n.unit, new_n.unit
            eff_ou = nu if ou == "count" and nu != "count" else ou
            eff_nu = ou if nu == "count" and ou != "count" else nu
            new_start = m.start("new") + new_nums[0].span[0]
            new_end = m.start("new") + new_nums[0].span[1]
            if eff_ou == unit and eff_nu == unit:
                out.append((old_n.value, new_n.value, m.span(), (new_start, new_end)))
            elif unit not in ("%", "$") and ou == "count" and nu == "count":
                out.append((old_n.value, new_n.value, m.span(), (new_start, new_end)))
    return norm, out


def _extract_revision_targets(text: str, unit: str) -> list[tuple[Decimal, Decimal]]:
    """Extract ``(old_val, new_val)`` pairs from both 'revised from X to Y' and 'revised to Y from X'."""
    _, targets = _extract_revision_targets_with_spans(text, unit)
    return [(old_v, new_v) for old_v, new_v, _mspan, _nspan in targets]


# "March", "May", "August", and the abbreviations count only when capitalized (verbs, modals, adjectives).
_PERIOD_MONTH_RE = re.compile(
    r"(?<![A-Za-z])(?:"
    r"(?i:january|february|april|june|july|september|october|november|december)"
    r"|March|MARCH|May|MAY|August|AUGUST"
    r"|Jan|JAN|Feb|FEB|Mar|MAR|Apr|APR|Jun|JUN|Jul|JUL|Aug|AUG|Sept|SEPT|Sep|SEP|Oct|OCT|Nov|NOV|Dec|DEC"
    r")(?![A-Za-z])"
)
_SENTENCE_START_RE = re.compile(r"(?:^|[.!?][\"'”’)]*)\s*[\"'“‘(]*$")
_MODAL_MAY_FOLLOWER_RE = re.compile(
    r"\s+(?:we|i|you|he|she|it|they|the|a|an|this|that|these|those|be|not|have|also|no)\b", re.I
)
_PERIOD_QUARTER_RE = re.compile(r"\bQ([1-4])(?![A-Za-z0-9])|\b(first|second|third|fourth)[\s-]+quarter\b", re.I)
_QUARTER_ORDINALS = {"first": "1", "second": "2", "third": "3", "fourth": "4"}
# A four-digit run is a year unless it is part of a larger number, an amount, or a counted quantity
# (including counts with up to two intervening modifiers like "2025 new full-time jobs").
_UNIT_WORDS = r"(?:percent|jobs?|dollars?|people|units|workers|employees|books|thousand|million|billion)\b"
_ADJ_OPT = r"(?:[A-Za-z-]+\s+)?"
_PERIOD_YEAR_RE = re.compile(
    r"(?<![\w$.,+])(?:FY)?((?:19|20)\d{2})(?![\w%]|[.,]\d)"
    r"(?!\s*" + _ADJ_OPT + _ADJ_OPT + _UNIT_WORDS + r")",
    re.I,
)
# A 4-digit year immediately preceded by a month, quarter (Q1..Q4 or first..fourth quarter),
# fiscal-year tag, or temporal preposition ("in 2025", "during 2025") is always a year
# even when followed by unit nouns ("In the first quarter 2025 nonfarm payroll jobs were corrected...").
_MONTH_OR_Q_YEAR_RE = re.compile(
    r"(?:\b(?:(?:january|february|march|april|may|june|july|august|september|october|november|december"
    r"|jan|feb|mar|apr|jun|jul|aug|sept|sep|oct|nov|dec|q[1-4])\.?"
    r"|(?:first|second|third|fourth)[\s-]+quarter"
    r"|year|in|during|throughout)(?:\s+of)?\s+|\bFY\s*)((?:19|20)\d{2})(?![\w%]|[.,]\d)",
    re.I,
)
_EXCLUSIVE_POPULATIONS = (
    ("men", "women"),
    ("male", "female"),
    ("urban", "rural"),
    ("imports", "exports"),
    ("full-time", "part-time"),
    ("returned", "borrowed"),
    ("household", "nonfarm"),
    ("household", "payroll"),
    ("household", "payrolls"),
    ("household", "establishment"),
    ("private", "government"),
    ("core", "headline"),
    ("nominal", "real"),
    ("goods", "services"),
    ("retail", "wholesale"),
    ("domestic", "foreign"),
)


# Contrastive conjunctions introduce a separate clause with its own subject (just like a semicolon).
_SCOPE_CLAUSE_SPLIT_RE = re.compile(r";|\b(?:but|while|whereas)\b", re.I)
# A period or population named after one of these is the yardstick, not the subject of the clause.
# Numeric ranges like "from 4.1%", "from .9%", "from + 0.9%", "from 2025 jobs", "from 2025 new jobs",
# "from 2025 full-time jobs" stay non-comparative, while years like "from 2025's final estimate" or
# "from 2025 tables" remain comparative attribution phrases.
_SCOPE_CONNECTOR_RE = re.compile(
    r"\b(?:compared\s+(?:with|to)\b|relative\s+to\b|versus\b|vs\b\.?"
    r"|from\b(?!\s*(?:[+\-$]\s*)?(?!(?:19|20)\d{2}(?:['\u2019]s\b|\s+(?!"
    + _ADJ_OPT + _ADJ_OPT + _UNIT_WORDS
    + r")[A-Za-z]))(?:\d|\.\d))"
    r"|following\b|after\b|since\b|against\b|than\b)",
    re.I,
)
_EXPLICIT_YARDSTICK_RE = re.compile(
    r"\b(?:compared\s+(?:with|to)\b|relative\s+to\b|versus\b|vs\b\.?|against\b|than\b)",
    re.I,
)
_EXPLICIT_REV_TO_RE = re.compile(
    r"\b(?:revised|corrected|amended|adjusted|restated)\s+(?:(?:up|down|upward|downward)\s+)?to\s+$",
    re.I,
)
_FORECAST_TERM_RE = re.compile(
    r"\b(?:forecast|forecasts|projected|projection|projections|consensus|expected|expectations)\b",
    re.I,
)
_MOD_OPT = r"(?:[A-Za-z'\u2019-]+\s+)?"
_FORECAST_PREPOSITIONAL_RE = re.compile(
    r"\b(?:alongside|versus|vs\.?|compared\s+(?:with|to)|against|relative\s+to|unlike|beside|above|below|exceeding|beating|missing|trailing)\s+"
    + _MOD_OPT + _MOD_OPT + _MOD_OPT
    + r"(?:forecast|forecasts|projected|projection|projections|consensus|expected|expectations)\b",
    re.I,
)
_SENTENCE_DOT_RE = (
    r"(?<!\b[A-Za-z])"
    r"(?<!\b(?:vs|no|dr|mr|ms|st|co))"
    r"(?<!\b(?:mrs|inc|ltd|jan|feb|mar|apr|jun|jul|aug|sep|oct|nov|dec|fig|est|gov|sec|sen|rep))"
    r"(?<!\b(?:sept|corp|dept|prof|pres))"
    r"\.(?![A-Za-z0-9])(?=$|\s+(?:(?-i:[A-Z])|[0-9\"'\u201c\u2018(\[]))"
)
_HARD_CLAUSE_BREAK_RE = re.compile(
    r";|" + _SENTENCE_DOT_RE + r"|\bbut\b|(?=\b(?:while|whereas)\b)",
    re.I,
)
_SUBORDINATE_LEAD_RE = re.compile(
    r"^\s*(?:although|though|even\s+though|even\s+if|despite|if|when|since|after|before|while|whereas)\b",
    re.I,
)
_RELATIVE_COMMA_OPEN_RE = re.compile(r"^\s*(?:which|who|whom|whose|where)\b", re.I)
_ATTRIBUTIVE_PARTICIPLE_RE = re.compile(
    r"\b(?:the|a|an|this|that|these|those|its|their|our)\s+"
    r"(?:revised|corrected|projected|estimated|expected|anticipated|reported|published|recorded|announced)\b",
    re.I,
)
_FINITE_VERB_RE = re.compile(
    r"\b(?:was|were|is|are|had|have|has|did|does|do|will|would|could|should|might|shall|can|must|cannot"
    r"|(?-i:may)"
    r"|remained|stood|rose|fell|dropped|gained|changed"
    r"|revised|corrected|predicted|projected|estimated|expected|forecasted|anticipated"
    r"|forecast(?=\s+(?:[+\-$]?\d|that\b|a\b|an\b|the\b|no\b|higher\b|lower\b))"
    r"|showed|reported|posted|recorded|published|released|announced|printed|settled|held|stayed)\b",
    re.I,
)


def _has_finite_verb(text: str) -> bool:
    """True when ``text`` contains a finite verb rather than only attributive participles/nouns."""
    return bool(_FINITE_VERB_RE.search(_ATTRIBUTIVE_PARTICIPLE_RE.sub(" ", text)))
_ADV_OPT = r"(?:(?:[a-z]+ly|also|then|later|instead|still|now|yet|soon|already|never|not)\s+)?"
_SHARED_SUBJECT_AND_RE = re.compile(
    r"^\s*" + _ADV_OPT + _ADV_OPT
    + r"(?:was|were|is|are|had|have|has|will|would|could|should|may|might|did|does|do"
    + r"|revised|corrected|amended|adjusted|updated|restated|changed|lowered|raised|cut"
    + r"|dropped|fell|rose|gained|jumped|slipped|remained|stood|became|turned|showed"
    + r"|posted|reported|recorded|moved|shifted|settled|held|stayed|ended|came)\b",
    re.I,
)
_NEGATED_REVISION_RE = re.compile(
    r"(?:\bnot\b(?!\s+only\b)|\b(?:never|no\s+longer|neither|nor|cannot|can't|won't|wouldn't|couldn't"
    r"|shouldn't|didn't|doesn't|don't|wasn't|weren't|isn't|aren't|hasn't|haven't|hadn't"
    r"|without\s+being|fails?\s+to|refused?\s+to|declined?\s+to)\b"
    r"|\bno\s+(?:revisions?|corrections?|changes?|adjustments?|restatements?|updates?)\b)",
    re.I,
)
_HYPOTHETICAL_MODAL_RE = re.compile(
    r"(?:\b(?:will|shall|would|could|might|should|hypothetically|theoretically|potentially)\b"
    r"|(?-i:\bmay\b)"
    r"|\bMay\s+" + _ADV_OPT + _ADV_OPT
    + r"(?:be|have|not|also|yet|still|revise|correct|amend|adjust|update|restate|change|drop|fall|rise|shift|turn|become)\b"
    r"|\b(?:expected|scheduled|slated|projected|estimated|likely|planned|set)\s+to\s+" + _ADV_OPT
    + r"(?:be\s+)?(?:revised|corrected|amended|adjusted|updated|restated|changed)\b)",
    re.I,
)
_CONDITIONAL_LEAD_RE = re.compile(
    r"^\s*(?:if|unless|assuming|supposing|provided\s+that|in\s+the\s+event|were\s+the|had\s+the|should\s+the)\b",
    re.I,
)
_CONCESSIVE_CONDITIONAL_RE = re.compile(r"^\s*(?:even\s+if|only\s+if|what\s+if|whether)\b", re.I)
_CONDITIONAL_TRAIL_RE = re.compile(r"\b(?:if|unless|assuming|supposing)\b", re.I)
_INTRO_PREP_COMMA_RE = re.compile(
    r"^\s*(?:in|on|at|during|under|per|following|after|with|for|according\s+to)\b[^,;]+,(?!\d)",
    re.I,
)
_TAIL_CLAUSE_STOP_RE = re.compile(
    r",(?![\d])|;|" + _SENTENCE_DOT_RE + r"|\b(?:but|while|whereas|compared\s+(?:with|to)|relative\s+to"
    r"|versus|vs\.?|against|than|trailing|beating|exceeding|missing|unlike|alongside|in\s+the|during\s+the|under\s+the|per\s+the)\b",
    re.I,
)
_NON_SERIES_TOKENS = frozenset({
    # Stopwords, determiners, prepositions, conjunctions, pronouns
    "the", "and", "for", "with", "from", "into", "over", "under", "after", "before", "during", "among",
    "between", "through", "per", "across", "about", "around", "while", "whereas", "although", "though",
    "despite", "but", "not", "nor", "neither", "both", "all", "any", "each", "every", "some", "such",
    "than", "versus", "this", "that", "these", "those", "its", "they", "their", "them", "our", "his", "her",
    "who", "whom", "whose", "which", "where", "when", "since", "unless", "until", "without", "within",
    # Months, quarters, temporal/edition modifiers
    "january", "february", "march", "april", "may", "june", "july", "august", "september", "october",
    "november", "december", "jan", "feb", "mar", "apr", "jun", "jul", "aug", "sept", "sep", "oct", "nov", "dec",
    "first", "second", "third", "fourth", "quarter", "year", "annual", "monthly", "weekly", "daily",
    "quarterly", "recent", "prior", "previous", "earlier", "preliminary", "final", "initial", "revised",
    "latest", "current", "updated", "new", "old", "original", "former", "subsequent", "next", "last",
    "monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday",
    # Generic measurement nouns, units, report/revision/agency words
    "figure", "number", "estimate", "reading", "print", "total", "level", "value", "count", "result",
    "data", "series", "metric", "change", "gain", "loss", "growth", "decline", "drop", "rise", "increase",
    "decrease", "shift", "delta", "rate", "share", "ratio", "percent", "percentage", "point", "job", "dollar",
    "day", "hour", "minute", "week", "month", "people", "unit", "worker", "employee", "table", "report",
    "release", "update", "bulletin", "summary", "erratum", "filing", "notice", "record", "revision",
    "correction", "adjustment", "restatement", "edition", "benchmark", "baseline", "average", "median",
    "agency", "bureau", "department", "office", "official", "board", "audit", "audited", "verified",
    "actual", "finalized", "statistical", "calendar", "bls", "review",
    # Verbs, auxiliaries, discourse markers, directional words
    "was", "were", "are", "been", "being", "had", "have", "has", "does", "did", "will", "would", "could",
    "should", "might", "rose", "fell", "dropped", "gained", "stood", "remained", "stayed", "held", "changed",
    "shifted", "moved", "corrected", "amended", "adjusted", "restated", "reported", "showed", "posted",
    "recorded", "published", "printed", "released", "announced", "confirmed", "cut", "lowered", "raised",
    "down", "upward", "downward", "higher", "lower", "instead", "back", "out", "also", "then", "later",
    "now", "still", "yet", "only", "just", "even", "very", "more", "most", "less", "least", "meanwhile",
    "however", "furthermore", "moreover", "therefore", "overall", "unchanged", "unrevised", "reviewed",
    "matching", "beating", "missing", "exceeding", "trailing", "adopted", "alternative",
    "seasonal", "model", "forecast", "projected", "projection", "consensus", "expected", "expectation",
})


def _strip_prepositional_forecasts(text: str, *, require_following_verb: bool = False) -> str:
    """Mask prepositional forecast comparisons with same-length spaces.

    When ``require_following_verb`` is True (used in scope checks), only inline subject modifiers
    like ``published alongside the earlier September forecast was corrected`` are masked — trailing
    comparative phrases like ``, vs. the September forecast of -5,000`` or ``, compared with the
    September forecast corrected to -5,000`` stay intact so their number cannot masquerade as an actual.
    """
    def _repl(m: re.Match[str]) -> str:
        if require_following_verb:
            before = text[: m.start()].rstrip()
            after = text[m.end():]
            if before.endswith(","):
                return m.group(0)
            if not re.match(r"^\s*(?:was|were|is|are|has|have|had|rose|fell|stood|remained)\b", after, re.I):
                return m.group(0)
        return " " * len(m.group(0))

    return _FORECAST_PREPOSITIONAL_RE.sub(_repl, text)


def _extract_subject_subclause(src_text: str, pos: int) -> str:
    """Return the active clause leading up to ``pos`` with subordinate clauses split and appositives stripped."""
    chunk = _HARD_CLAUSE_BREAK_RE.split(src_text[:pos])[-1]
    # 1) Split off an introductory subordinate clause FIRST. Scan non-digit commas left-to-right:
    #    - If the prefix before a comma has NO finite verb yet and the comma opens a paired parenthetical
    #      modifier (relative clause ", which ... ," or non-verbal appositive of any length without ';'),
    #      skip over that parenthetical so its internal verb/comma never prematurely ends the clause.
    #    - Once the prefix (excluding skipped parentheticals) has a finite verb, the comma ends the
    #      subordinate clause and the remainder is the active main clause.
    if _SUBORDINATE_LEAD_RE.match(chunk):
        scan = 0
        clean_prefix = ""
        while True:
            comma = _SCOPE_COMMA_RE.search(chunk, scan)
            if comma is None:
                break
            clean_prefix += chunk[scan : comma.start()]
            if _has_finite_verb(clean_prefix):
                chunk = chunk[comma.end():]
                break
            close = _SCOPE_COMMA_RE.search(chunk, comma.end())
            if close is not None:
                inner = chunk[comma.end() : close.start()]
                if ";" not in inner and (_RELATIVE_COMMA_OPEN_RE.match(inner) or not _has_finite_verb(inner)):
                    clean_prefix += " "
                    scan = close.end()
                    continue
            clean_prefix += chunk[comma.start() : comma.end()]
            scan = comma.end()
    # 2) Strip paired parenthetical modifiers (relative clauses ", which ... ," and non-verbal appositives
    #    of any length without ';') from the active main clause in linear time.
    search_from = 0
    while True:
        open_c = _SCOPE_COMMA_RE.search(chunk, search_from)
        if open_c is None:
            break
        close_c = _SCOPE_COMMA_RE.search(chunk, open_c.end())
        if close_c is None:
            break
        inner = chunk[open_c.end() : close_c.start()]
        if ";" in inner or (_has_finite_verb(inner) and not _RELATIVE_COMMA_OPEN_RE.match(inner)):
            search_from = close_c.start()
            continue
        chunk = chunk[: open_c.start()] + " " + chunk[close_c.end():]
    # 3) Split on coordinating 'and' only when the left side has a finite verb AND the right side
    #    introduces a new subject (preserving compound predicates like "was reviewed and ultimately corrected").
    parts = re.split(r"\band\b", chunk, flags=re.I)
    if len(parts) > 1:
        acc = parts[0]
        for nxt in parts[1:]:
            if _has_finite_verb(acc) and not _SHARED_SUBJECT_AND_RE.match(nxt):
                acc = nxt
            else:
                acc = acc + " and " + nxt
        chunk = acc
    return chunk


def _clause_tail_after(src_text: str, pos: int) -> str:
    """Return the remainder of the active clause after ``pos`` up to the next clause boundary."""
    after = _HARD_CLAUSE_BREAK_RE.split(src_text[pos:])[0]
    for m in re.finditer(r",?\s*\band\b", after, re.I):
        rhs = after[m.end():]
        if _has_finite_verb(rhs) and not _SHARED_SUBJECT_AND_RE.match(rhs):
            after = after[: m.start()]
            break
    return after


def _extract_claim_clause(src_text: str, pos: int) -> str:
    """Return the active clause containing ``pos`` (both subject prefix and clause tail up to next clause)."""
    return f"{_extract_subject_subclause(src_text, pos)}{_clause_tail_after(src_text, pos)}"


def _conditional_tail_after(src_text: str, pos: int) -> str:
    """Return the active clause tail after ``pos`` without bleeding into a later coordinated clause."""
    after = _HARD_CLAUSE_BREAK_RE.split(src_text[pos:])[0]
    for m in re.finditer(r",?\s*\band\b", after, re.I):
        rhs = after[m.end():]
        if _SHARED_SUBJECT_AND_RE.match(rhs):
            continue
        cond_m = _CONDITIONAL_TRAIL_RE.search(rhs)
        has_comma = m.group(0).lstrip().startswith(",")
        if has_comma or _has_finite_verb(rhs) or (cond_m is not None and len(rhs[: cond_m.start()].split()) >= 3):
            after = after[: m.start()]
            break
    return after


def _is_negated_or_hypothetical(src_text: str, pos: int) -> bool:
    """True when the clause governing ``pos`` negates or frames a revision/figure hypothetically or in the future."""
    hard_before = _HARD_CLAUSE_BREAK_RE.split(src_text[:pos])[-1]
    if _CONDITIONAL_LEAD_RE.match(hard_before):
        return True
    # Also detect a conditional opener on a coordinated right-hand clause (", and if ...").
    for m in re.finditer(r",?\s*\band\b", hard_before, re.I):
        if _has_finite_verb(hard_before[: m.start()]) and _CONDITIONAL_LEAD_RE.match(hard_before[m.end():]):
            return True
    sub = _strip_stat_method_phrases(_extract_subject_subclause(src_text, pos))
    if _CONCESSIVE_CONDITIONAL_RE.match(sub):
        return True
    if _NEGATED_REVISION_RE.search(sub) or _HYPOTHETICAL_MODAL_RE.search(sub):
        return True
    hard_after = _conditional_tail_after(src_text, pos)
    if _CONDITIONAL_TRAIL_RE.search(hard_after):
        return True
    return False


def _normalize_series_word(word: str) -> str:
    w = word.casefold().strip("'-")
    if w.endswith("'s"):
        w = w[:-2]
    if len(w) > 3 and w.endswith("s") and not w.endswith("ss"):
        w = w[:-1]
    return w


_DOTTED_ACRONYM_RE = re.compile(r"\b(?:[A-Za-z]\.){2,6}")
_UPPER_CODE_RE = re.compile(r"\b[A-Z]{2}\b")
_NON_SERIES_SHORT_CODES = frozenset({
    "eg", "ie", "am", "pm", "vs", "no", "fy", "in", "on", "at", "to", "of", "by", "or",
    "as", "is", "be", "so", "up", "do", "if", "an", "we", "he", "it", "my", "pp",
})


def _short_code_mentions(text: str) -> list[_Mention]:
    """Return ``(code, start, end)`` for dotted acronyms ('U.S.' -> 'us') and 2-letter uppercase codes."""
    found: dict[tuple[int, int], _Mention] = {}
    for m in _DOTTED_ACRONYM_RE.finditer(text):
        code = m.group(0).replace(".", "").casefold()
        if code not in _NON_SERIES_SHORT_CODES:
            found[m.span()] = (code, m.start(), m.end())
    for m in _UPPER_CODE_RE.finditer(text):
        code = m.group(0).casefold()
        if code not in _NON_SERIES_SHORT_CODES and not any(
            s <= m.start() and m.end() <= e for s, e in found
        ):
            found[m.span()] = (code, m.start(), m.end())
    return [found[k] for k in sorted(found)]


def _short_series_codes(text: str) -> set[str]:
    """Extract dotted acronyms ('U.S.' -> 'us', 'U.K.' -> 'uk') and 2-letter uppercase codes."""
    return {code for code, _s, _e in _short_code_mentions(text)}


def _series_tokens(text: str) -> set[str]:
    tokens = _short_series_codes(text)
    for raw in re.findall(r"[A-Za-z][A-Za-z'-]{2,}", text):
        w = _normalize_series_word(raw)
        if len(w) < 3 or w in _NON_SERIES_TOKENS or w.endswith("ly"):
            continue
        tokens.add(w)
    return tokens


def _all_normalized_words(text: str) -> set[str]:
    words = _short_series_codes(text)
    words.update(
        _normalize_series_word(raw)
        for raw in re.findall(r"[A-Za-z][A-Za-z'-]{2,}", text)
    )
    return words


def _strip_allcaps_header(text: str) -> str:
    """Strip leading multi-word ALL-CAPS masthead tokens ('SEPTEMBER UPDATE July ...') after an em-dash."""
    tokens = text.split()
    idx = 0
    while idx < len(tokens) and len(tokens[idx]) >= 3 and all(
        c.isupper() or c.isdigit() or c in "#&-" for c in tokens[idx]
    ):
        idx += 1
    if idx >= 2 and idx < len(tokens) and tokens[idx][0].isupper():
        return " ".join(tokens[idx:])
    return text


def _same_subject_series(locked_words: set[str], src_text: str, pos: int) -> bool:
    """False when the clause governing ``pos`` names a distinct or sub-sector series outside the locked claim."""
    sub_before = _strip_prepositional_forecasts(
        _strip_stat_method_phrases(_extract_subject_subclause(src_text, pos)),
        require_following_verb=True,
    )
    # Strip masthead/label prefixes ("BUREAU OF LABOR STATISTICS — SEPTEMBER UPDATE ", "Erratum: ")
    # before inspecting the clause subject tokens. Only strip multi-word ALL-CAPS mastheads after '—'.
    had_emdash = "\u2014" in sub_before
    for sep in ("\u2014", ":"):
        if sep in sub_before:
            sub_before = sub_before.rsplit(sep, 1)[-1]
    if had_emdash:
        sub_before = _strip_allcaps_header(sub_before)
    intro_m = _INTRO_PREP_COMMA_RE.match(sub_before)
    if intro_m is not None and not _has_finite_verb(intro_m.group(0)):
        sub_before = sub_before[intro_m.end():]
    before_tokens = _series_tokens(sub_before)
    if before_tokens:
        return before_tokens.issubset(locked_words)
    tail_stop = _TAIL_CLAUSE_STOP_RE.search(src_text, pos)
    sub_after = src_text[pos : tail_stop.start()] if tail_stop is not None else src_text[pos:]
    after_tokens = _series_tokens(sub_after)
    if not after_tokens:
        return True
    return after_tokens.issubset(locked_words)
# A comma that is not a digit-group separator closes a comparative phrase.
_SCOPE_COMMA_RE = re.compile(r",(?!\d)")
# Matched against the whitespace-collapsed gap between a number and the mention that follows it.
_SCOPE_BINDS_RE = re.compile(r"[^.;,]{0,24}\b(?:in|for|during|among) (?:the )?", re.I)
# "in the November report" names where a figure was published, not the period it measures.
_SCOPE_VENUE_RE = re.compile(r"(?:'s)?\s+(?:release|report|update|bulletin|summary)\b", re.I)
_REVISES_BEFORE_RE = re.compile(r"\b(?:revise|revises|revised|revising|revisions? to) (?:the )?$", re.I)
_REVISED_AFTER_RE = re.compile(r"[^;]{0,80}?\brevis(?:ed|ions?)\b", re.I)

# (value, start, end) of one named period or population.
_Mention = tuple[str, int, int]
# (start, end, is_comparative, hard_clause_index) of one stretch of a passage.
_ScopePiece = tuple[int, int, bool, int]


def _month_mentions(text: str) -> list[_Mention]:
    mentions: list[_Mention] = []
    for match in _PERIOD_MONTH_RE.finditer(text):
        if (
            match.group(0) == "May"
            and _SENTENCE_START_RE.search(text[: match.start()])
            and _MODAL_MAY_FOLLOWER_RE.match(text, match.end())
        ):
            continue
        mentions.append((match.group(0)[:3].casefold(), match.start(), match.end()))
    return mentions


def _quarter_mentions(text: str) -> list[_Mention]:
    return [
        (match.group(1) or _QUARTER_ORDINALS[match.group(2).casefold()], match.start(), match.end())
        for match in _PERIOD_QUARTER_RE.finditer(text)
    ]


def _year_mentions(text: str) -> list[_Mention]:
    found: dict[tuple[int, int], _Mention] = {}
    for match in _PERIOD_YEAR_RE.finditer(text):
        found[match.span(1)] = (match.group(1), match.start(1), match.end(1))
    for match in _MONTH_OR_Q_YEAR_RE.finditer(text):
        found[match.span(1)] = (match.group(1), match.start(1), match.end(1))
    return [found[k] for k in sorted(found)]


def _word_mentions(text: str) -> list[_Mention]:
    """Hyphen-aware words with offsets; a double hyphen separates two words."""
    mentions: list[_Mention] = []
    for match in re.finditer(r"[A-Za-z-]+", text):
        offset = match.start()
        for part in match.group(0).split("--"):
            word = part.strip("-")
            if word:
                start = offset + part.index(word)
                mentions.append((word.casefold(), start, start + len(word)))
            offset += len(part) + 2
    return mentions


def _scope_pieces(text: str) -> list[_ScopePiece]:
    """Split at semicolons/contrastive clauses and comparative connectors, marking each comparative phrase."""
    pieces: list[_ScopePiece] = []
    clause_bounds = [0, *(m.start() for m in _SCOPE_CLAUSE_SPLIT_RE.finditer(text)), len(text)]
    for clause_index, (clause_start, clause_end) in enumerate(zip(clause_bounds, clause_bounds[1:])):
        if clause_start >= clause_end:
            continue
        clause = text[clause_start:clause_end]
        cuts = [clause_start + m.start() for m in _SCOPE_CONNECTOR_RE.finditer(clause)]
        if cuts[:1] != [clause_start]:
            head_end = cuts[0] if cuts else clause_end
            pieces.append((clause_start, head_end, False, clause_index))
        for cut, next_cut in zip(cuts, [*cuts[1:], clause_end]):
            # Only close a comparative phrase at a non-digit comma when the text after that comma
            # carries a finite verb (so comma lists like "compared with the Canadian, Australian,
            # and U.S. outlooks" stay comparative end-to-end).
            closing_comma: re.Match[str] | None = None
            for cand_comma in _SCOPE_COMMA_RE.finditer(text, cut, next_cut):
                if _has_finite_verb(text[cand_comma.end() : next_cut]):
                    closing_comma = cand_comma
            if closing_comma is None:
                pieces.append((cut, next_cut, True, clause_index))
            else:
                pieces.append((cut, closing_comma.start(), True, clause_index))
                pieces.append((closing_comma.start(), next_cut, False, clause_index))
    return pieces


def _piece_at(pieces: list[_ScopePiece], position: int) -> int:
    return next((i for i, piece in enumerate(pieces) if piece[0] <= position < piece[1]), 0)


def _revision_targets_locked(
    text: str,
    pieces: list[_ScopePiece],
    mentions: list[_Mention],
    locked: set[str],
    number_start: int,
) -> bool:
    """True when revision wording ties the number to a locked period ("August payrolls were revised from")."""
    clause = pieces[_piece_at(pieces, number_start)][3]
    clause_start = min(piece[0] for piece in pieces if piece[3] == clause)
    others = [start for value, start, _end in mentions if value not in locked]
    for value, start, end in mentions:
        piece_start, piece_end, comparative, piece_clause = pieces[_piece_at(pieces, start)]
        if value not in locked or comparative or piece_clause != clause:
            continue
        after = _REVISED_AFTER_RE.match(text, end, piece_end)
        revised_after = after is not None and not any(end <= other < after.end() for other in others)
        before = " ".join(text[piece_start:start].split()) + " "
        if not revised_after and not _REVISES_BEFORE_RE.search(before):
            continue
        # No other period may sit between the revised one and the number, or lead into the number.
        low, high = min(start, number_start), max(end, number_start)
        if number_start < start:
            low = clause_start
        if not any(low <= other < high for other in others):
            return True
    return False


def _governing_value(text: str, mentions: list[_Mention], span: tuple[int, int]) -> str:
    """Which of several mentions in one stretch the number at ``span`` belongs to."""
    number_start, number_end = span
    following = [m for m in mentions if m[1] >= number_end]
    if following:
        value, start, end = following[0]
        gap = " ".join(text[number_end:start].split()) + " "
        if _SCOPE_BINDS_RE.fullmatch(gap) and not _SCOPE_VENUE_RE.match(text, end):
            return value
    preceding = [m for m in mentions if m[2] <= number_start]
    if preceding:
        return preceding[-1][0]
    return (following or mentions)[0][0]


def _locked_scope_governs(
    text: str,
    pieces: list[_ScopePiece],
    mentions: list[_Mention],
    locked: set[str],
    span: tuple[int, int] | None,
) -> bool:
    """For a passage naming both a locked and another scope: does the locked one govern ``span``?

    The number's own stretch decides. If that names none, the nearest earlier then later main-clause
    stretch does. Without a number the passage's first main-clause mention is its subject. A locked scope
    that appears only in comparative phrases never governs.
    """
    primary = [m for m in mentions if not pieces[_piece_at(pieces, m[1])][2]]
    if not any(m[0] in locked for m in primary):
        return False
    if span is None:
        return primary[0][0] in locked
    own = _piece_at(pieces, span[0])
    own_clause = pieces[own][3]
    main = [i for i, piece in enumerate(pieces) if piece[3] == own_clause and not piece[2]]
    same_clause_other = [i for i, piece in enumerate(pieces) if piece[3] == own_clause and piece[2] and i != own]
    for index in [own, *(i for i in reversed(main) if i < own), *(i for i in main if i > own), *same_clause_other]:
        inside = [m for m in mentions if pieces[index][0] <= m[1] < pieces[index][1]]
        if inside:
            # A comparative phrase in the same clause can narrow away to another scope ("from November"),
            # but never promotes a yardstick ("compared with October") into the subject.
            governs = _governing_value(text, inside, span) in locked
            if pieces[index][2] and governs:
                continue
            return governs
    return _governing_value(text, primary, span) in locked


def _same_reporting_scope(
    locked_text: str,
    passage: str,
    *,
    fallback_locked_text: str = "",
    matched_num_span: tuple[int, int] | None = None,
    passage_is_normalized: bool = False,
    is_quote_claim: bool = False,
) -> bool:
    """False when ``passage`` clearly reports on another period or population than the locked claim.

    Months, quarters, and years are compared separately: a conflict needs both sides to name that kind of
    period and to share none. A passage that is silent on a kind of period stays comparable. A passage
    naming both a locked and another period or exclusive population is judged by the one governing the
    compared number, unless revision wording ties that number to the locked period.

    ``fallback_locked_text`` (e.g. the locked ``source_quote``) supplies period dimensions absent from
    ``locked_text`` without overriding periods already named by the locked claim's own clause.
    ``matched_num_span`` is that number's ``extract_numbers`` span in ``passage``. Without it, the first
    main-clause number stands in.
    """
    locked_norm = _normalize_quotes(locked_text)
    fallback_norm = _normalize_quotes(fallback_locked_text) if fallback_locked_text else ""
    locked_pieces = _scope_pieces(locked_norm)
    raw_text = passage if passage_is_normalized else _normalize_quotes(passage)
    # Mask inline subject-modifier forecast comparisons ("published alongside the earlier September forecast
    # was corrected") while leaving trailing comparative forecast phrases intact.
    text = _strip_prepositional_forecasts(raw_text, require_following_verb=True)
    pieces = _scope_pieces(text)
    span = matched_num_span
    if span is None:
        span = next((n.span for n in extract_numbers(text) if not pieces[_piece_at(pieces, n.span[0])][2]), None)

    for find in (_month_mentions, _quarter_mentions, _year_mentions):
        locked_mentions = find(locked_norm)
        primary_locked = [m for m in locked_mentions if not locked_pieces[_piece_at(locked_pieces, m[1])][2]]
        locked = {value for value, _start, _end in (primary_locked or locked_mentions)}
        if not locked and fallback_norm:
            fb_pieces = _scope_pieces(fallback_norm)
            fb_mentions = find(fallback_norm)
            fb_primary = [m for m in fb_mentions if not fb_pieces[_piece_at(fb_pieces, m[1])][2]]
            locked = {value for value, _start, _end in (fb_primary or fb_mentions)}
        mentions = find(text)
        found = {value for value, _start, _end in mentions}
        if not locked or not found:
            continue
        if locked.isdisjoint(found):
            return False
        primary_mentions = [m for m in mentions if not pieces[_piece_at(pieces, m[1])][2]]
        if not any(m[0] in locked for m in primary_mentions):
            return False
        if span is not None:
            own_clause = pieces[_piece_at(pieces, span[0])][3]

            def _in_yardstick_run(pos: int) -> bool:
                idx = _piece_at(pieces, pos)
                if not pieces[idx][2]:
                    return False
                # Walk back across contiguous comparative pieces in the same clause so nested connectors
                # ("compared with figures from October") still see their enclosing yardstick opener.
                while idx >= 0 and pieces[idx][3] == own_clause and pieces[idx][2]:
                    if _EXPLICIT_YARDSTICK_RE.match(text, pieces[idx][0]):
                        return True
                    idx -= 1
                return False

            own_clause_locked = [
                m for m in mentions
                if m[0] in locked and pieces[_piece_at(pieces, m[1])][3] == own_clause
            ]
            if own_clause_locked and all(_in_yardstick_run(m[1]) for m in own_clause_locked):
                return False
        if (
            found - locked
            and not (span is not None and _revision_targets_locked(text, pieces, mentions, locked, span[0]))
            and not _locked_scope_governs(text, pieces, mentions, locked, span)
        ):
            return False
    locked_words = {value for value, _start, _end in _word_mentions(locked_norm)}
    fallback_words = {value for value, _start, _end in _word_mentions(fallback_norm)} if fallback_norm else set()
    passage_mentions = _word_mentions(text)
    passage_words = {value for value, _start, _end in passage_mentions}
    for first, second in _EXCLUSIVE_POPULATIONS:
        for ours, other in ((first, second), (second, first)):
            in_locked = ours in locked_words and other not in locked_words
            in_fallback = (
                ours not in locked_words
                and other not in locked_words
                and ours in fallback_words
                and other not in fallback_words
            )
            if not (in_locked or in_fallback) or other not in passage_words:
                continue
            if ours not in passage_words:
                return False
            named = [m for m in passage_mentions if m[0] in (ours, other)]
            if not _locked_scope_governs(text, pieces, named, {ours}, span):
                return False
    locked_code_mentions = _short_code_mentions(locked_norm)
    primary_locked_codes = [m for m in locked_code_mentions if not locked_pieces[_piece_at(locked_pieces, m[1])][2]]
    locked_codes = {value for value, _start, _end in (primary_locked_codes or locked_code_mentions)}
    if not locked_codes and fallback_norm:
        fb_pieces = _scope_pieces(fallback_norm)
        fb_code_mentions = _short_code_mentions(fallback_norm)
        fb_primary_codes = [m for m in fb_code_mentions if not fb_pieces[_piece_at(fb_pieces, m[1])][2]]
        locked_codes = {value for value, _start, _end in (fb_primary_codes or fb_code_mentions)}
    if locked_codes:
        code_mentions = _short_code_mentions(text)
        primary_code_mentions = [m for m in code_mentions if not pieces[_piece_at(pieces, m[1])][2]]
        primary_codes = {m[0] for m in primary_code_mentions}
        all_codes = {m[0] for m in code_mentions}
        if is_quote_claim or span is None:
            if primary_codes != locked_codes:
                return False
        else:
            if (locked_codes - primary_codes) & all_codes:
                return False
            if (locked_codes - primary_codes) and (primary_codes - locked_codes):
                return False
            if (primary_codes - locked_codes) and not _locked_scope_governs(
                text, pieces, code_mentions, locked_codes, span
            ):
                return False
    return True


def run_recheck(
    lock_path: Path,
    new_filings_dir: Path,
    *,
    correction_html_path: Path | None = None,
    expect_seal: str = "",
    killswitch: KillSwitch | None = None,
    frame: str = "editorial",
) -> dict[str, Any]:
    """Tier 3: Fail-closed recheck of ``draft.claims.lock`` against a filings directory or single file.

    ``stale_claims`` stays the fail-closed list of every claim not positively HELD. It is split into
    ``contradicted_claims`` (``CONTRADICTED_STATUSES``) and ``unverifiable_claims`` (everything else).
    """
    if killswitch is not None:
        killswitch.assert_alive("redline-recheck", "start")
    if frame not in CORRECTION_FRAMES:
        raise ValueError(f"Unknown correction frame {frame!r}; expected one of {sorted(CORRECTION_FRAMES)}")

    raw_lock_p = Path(lock_path)
    if ".." in raw_lock_p.parts or raw_lock_p.is_symlink():
        raise ValueError(f"Unsafe claims lockfile path: {lock_path}")
    resolved_lock = resolve_trusted_root(raw_lock_p)
    if not resolved_lock.is_file():
        raise ValueError(f"Claims lockfile does not exist: {resolved_lock}")

    safe_corr_html: Path | None = None
    if correction_html_path is not None:
        corr_inputs = (resolved_lock,)
        if Path(new_filings_dir).is_file():
            corr_inputs = (resolved_lock, Path(new_filings_dir))
        safe_corr_html = _assert_safe_output_path(
            correction_html_path,
            forbidden_inputs=corr_inputs,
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

    recheck_scale_headers: dict[str, list[TableScaleHeader]] = {
        s.source_id: detect_table_scale_headers(s.clean_text or "") for s in eligible_sources
    }
    recheck_table_boundaries: dict[str, list[int]] = {
        s.source_id: _detect_table_boundaries(s.clean_text or "") for s in eligible_sources
    }
    quote_pool = _all_source_quotes(eligible_sources)
    docs_tokens = [_bm25_tokens(q.text) for _, q in quote_pool]

    results: list[dict[str, Any]] = []
    stale_claims: list[dict[str, Any]] = []
    held_count = 0

    claims_list = lock_data.get("claims", [])
    claim_occ_totals: dict[tuple[int, str, str, str], int] = {}
    for c in claims_list:
        if str(c.get("claim_type", "")) == "numeric":
            ck = (
                int(c.get("line_no", 0)),
                str(c.get("sentence_sha256", "")),
                str(c.get("signed_value", "")),
                str(c.get("unit", "")),
            )
            claim_occ_totals[ck] = claim_occ_totals.get(ck, 0) + 1
    claim_occ_seen: dict[tuple[int, str, str, str], int] = {}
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
        locked_scope = f"{claim['sentence']}\n{claim.get('source_quote', '')}"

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
                    locked_src_q = str(claim.get("source_quote", ""))
                    locked_src_q_toks = _quote_tokens(locked_src_q)

                    occ_key = (
                        int(claim.get("line_no", 0)),
                        str(claim.get("sentence_sha256", "")),
                        str(claim.get("signed_value", "")),
                        old_unit,
                    )
                    occ_idx = claim_occ_seen.get(occ_key, 0)
                    claim_occ_seen[occ_key] = occ_idx + 1
                    locked_sent_norm = _normalize_quotes(str(claim.get("sentence") or ""))
                    locked_nums = extract_numbers(locked_sent_norm)
                    matching_locked = [
                        sn.span[0] for sn in locked_nums if sn.value == old_val and sn.unit == old_unit
                    ]
                    if len(matching_locked) > 1 and claim_occ_totals.get(occ_key, 0) == 1:
                        sq_norm = _normalize_quotes(locked_src_q)
                        sq_nums = extract_numbers(sq_norm)
                        sq_pos = next(
                            (sn.span[0] for sn in sq_nums if sn.value == old_val and sn.unit == old_unit),
                            len(sq_norm),
                        )
                        sq_is_fc = bool(
                            _FORECAST_TERM_RE.search(
                                _strip_prepositional_forecasts(_extract_subject_subclause(sq_norm, sq_pos))
                            )
                        )
                        locked_pos = next(
                            (
                                pos
                                for pos in matching_locked
                                if bool(
                                    _FORECAST_TERM_RE.search(
                                        _strip_prepositional_forecasts(
                                            _extract_subject_subclause(locked_sent_norm, pos)
                                        )
                                    )
                                )
                                == sq_is_fc
                            ),
                            matching_locked[0],
                        )
                    elif matching_locked:
                        locked_pos = matching_locked[min(occ_idx, len(matching_locked) - 1)]
                    else:
                        locked_pos = locked_nums[0].span[0] if locked_nums else len(locked_sent_norm)
                    locked_claim_clause = (
                        _extract_claim_clause(locked_sent_norm, locked_pos) if locked_sent_norm else ""
                    )
                    locked_subject = (
                        _extract_subject_subclause(locked_sent_norm, locked_pos) if locked_sent_norm else ""
                    )
                    locked_is_forecast = bool(
                        _FORECAST_TERM_RE.search(_strip_prepositional_forecasts(locked_subject))
                    )
                    # Scope reporting period and series words to this claim's own clause first, falling back
                    # to source_quote only for absent period dimensions or when source_quote shares scope.
                    locked_scope_primary = locked_claim_clause or locked_sent_norm
                    locked_scope_fallback = locked_src_q
                    locked_scope_words = _all_normalized_words(locked_scope_primary)
                    if locked_src_q and _same_reporting_scope(locked_scope_primary, locked_src_q):
                        locked_scope_words |= _all_normalized_words(_normalize_quotes(locked_src_q))

                    def _is_forecast_mismatch(src_text: str, pos: int) -> bool:
                        sub = _extract_subject_subclause(src_text, pos)
                        cand_is_forecast = bool(
                            _FORECAST_TERM_RE.search(
                                _strip_prepositional_forecasts(sub, require_following_verb=True)
                            )
                        )
                        return cand_is_forecast != locked_is_forecast

                    found_verbatim_exact: tuple[VerifiedQuote, str] | None = None
                    found_exact: tuple[VerifiedQuote, str] | None = None
                    found_rev_conflict: tuple[str, str, VerifiedQuote] | None = None
                    found_conflict: tuple[str, str, VerifiedQuote] | None = None
                    found_suppressed: tuple[VerifiedQuote, str] | None = None
                    old_pe = normalize_power_energy_unit(old_unit)

                    for idx in ranked:
                        if scores[idx] <= 0.0:
                            continue
                        src, vq = quote_pool[idx]
                        shared = _non_digit_context_tokens(q_ctx_set & set(docs_tokens[idx]))
                        if len(shared) < 2:
                            continue
                        # Another period's figure can neither confirm nor contradict this claim, so scope
                        # is judged number by number. extract_numbers(vq.text) returns spans in vq_norm directly.
                        vq_norm = _normalize_quotes(vq.text)
                        passage_nums = extract_numbers(vq.text)
                        in_scope = {
                            span
                            for span in ([sn.span for sn in passage_nums] or [None])
                            if _same_reporting_scope(
                                locked_scope_primary,
                                vq_norm,
                                fallback_locked_text=locked_scope_fallback,
                                matched_num_span=span,
                                passage_is_normalized=True,
                            )
                        }
                        if not in_scope:
                            continue
                        is_verbatim_locked = bool(
                            locked_src_q_toks and _is_contiguous_subseq(locked_src_q_toks, _quote_tokens(vq.text))
                        )
                        governing_hdr = _governing_scale_header(
                            recheck_scale_headers.get(src.source_id, []),
                            vq.line_start,
                            recheck_table_boundaries.get(src.source_id, []),
                        )
                        rev_text, rev_pairs = _extract_revision_targets_with_spans(
                            vq.text, old_unit, governing_hdr=governing_hdr
                        )
                        vq_pieces = _scope_pieces(vq_norm)
                        rev_pieces = _scope_pieces(rev_text)
                        in_scope_rev_clauses = {
                            rev_pieces[_piece_at(rev_pieces, m.start())][3]
                            for m in _ANY_REVISION_CUE_RE.finditer(rev_text)
                            if _same_reporting_scope(
                                locked_scope_primary,
                                rev_text,
                                fallback_locked_text=locked_scope_fallback,
                                matched_num_span=m.span(),
                                passage_is_normalized=True,
                            )
                            and not _is_forecast_mismatch(rev_text, m.start())
                            and not _is_negated_or_hypothetical(rev_text, m.start())
                            and _same_subject_series(locked_scope_words, rev_text, m.start())
                        }
                        has_rev_cue = bool(in_scope_rev_clauses)

                        # 1) Check explicit revision ("revised from -23,000 to +21,000" / "revised up to +21,000 from -23,000").
                        confirmed_as_new_target = False
                        rev_mentions_old = False
                        if rev_pairs:
                            for rev_old, rev_new, match_span, rev_new_span in rev_pairs:
                                # Reject matches whose cue and target sit across a clause boundary (while/whereas/;).
                                if _SCOPE_CLAUSE_SPLIT_RE.search(rev_text[match_span[0]:match_span[1]]):
                                    continue
                                if _is_forecast_mismatch(rev_text, match_span[0]):
                                    continue
                                if _is_negated_or_hypothetical(rev_text, match_span[0]):
                                    continue
                                if not _same_subject_series(locked_scope_words, rev_text, match_span[0]):
                                    continue
                                cue_span = (match_span[0], min(match_span[0] + 1, match_span[1]))
                                if not _same_reporting_scope(
                                    locked_scope_primary,
                                    rev_text,
                                    fallback_locked_text=locked_scope_fallback,
                                    matched_num_span=cue_span,
                                    passage_is_normalized=True,
                                ):
                                    continue
                                if not _same_reporting_scope(
                                    locked_scope_primary,
                                    rev_text,
                                    fallback_locked_text=locked_scope_fallback,
                                    matched_num_span=rev_new_span,
                                    passage_is_normalized=True,
                                ):
                                    continue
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

                        if has_rev_cue and not confirmed_as_new_target:
                            for sup_tok, sup_pos in _find_suppression_matches(vq_norm):
                                sup_piece = vq_pieces[_piece_at(vq_pieces, sup_pos)]
                                if sup_piece[3] not in in_scope_rev_clauses:
                                    continue
                                if not _same_subject_series(locked_scope_words, vq_norm, sup_pos):
                                    continue
                                if not _same_reporting_scope(
                                    locked_scope_primary,
                                    vq_norm,
                                    fallback_locked_text=locked_scope_fallback,
                                    matched_num_span=(sup_pos, sup_pos + len(sup_tok)),
                                    passage_is_normalized=True,
                                ):
                                    continue
                                before_sup = vq_norm[sup_piece[0] : sup_pos]
                                if _PRIOR_REPORTED_AS_RE.search(before_sup):
                                    continue
                                if _EXPLICIT_REV_TO_RE.search(before_sup) or re.search(
                                    r"\b(?:to|with|as)\s*$", before_sup, re.I
                                ):
                                    found_rev_conflict = (
                                        "UNVERIFIABLE",
                                        f"Revision replaced figure with statistical suppression/missing token '{sup_tok}'; "
                                        "classified as UNVERIFIABLE and never coerced to 0.",
                                        vq,
                                    )
                                    break
                            if found_rev_conflict is not None:
                                break
                            for pat in (_REVISION_FROM_TO_RE, _REVISION_TO_FROM_RE):
                                for m in pat.finditer(rev_text):
                                    if _SCOPE_CLAUSE_SPLIT_RE.search(rev_text[m.start() : m.end()]):
                                        continue
                                    if _is_forecast_mismatch(rev_text, m.start()) or _is_negated_or_hypothetical(
                                        rev_text, m.start()
                                    ):
                                        continue
                                    if not _same_subject_series(locked_scope_words, rev_text, m.start()):
                                        continue
                                    old_ns = extract_numbers(m.group("old"))
                                    new_ns = extract_numbers(m.group("new"))
                                    if not old_ns or not new_ns:
                                        continue
                                    on, nn = old_ns[0], new_ns[0]
                                    if governing_hdr is not None:
                                        on = (
                                            _apply_governing_table_scale(
                                                on, old_unit, governing_hdr, source_text=m.group("old")
                                            )
                                            or on
                                        )
                                        nn = (
                                            _apply_governing_table_scale(
                                                nn, old_unit, governing_hdr, source_text=m.group("new")
                                            )
                                            or nn
                                        )
                                    on_cmp = (
                                        _convert_power_energy_to_unit(on, old_unit)
                                        if (old_pe is not None and on.unit != old_unit)
                                        else on
                                    )
                                    nn_cmp = (
                                        _convert_power_energy_to_unit(nn, old_unit)
                                        if (old_pe is not None and nn.unit != old_unit)
                                        else nn
                                    )
                                    on_matches_old = (
                                        on_cmp is not None
                                        and on_cmp.unit == old_unit
                                        and (
                                            on_cmp.value == old_val
                                            or _relative_delta(old_val, on_cmp.value) < Decimal("0.01")
                                        )
                                    )
                                    nn_incompat = nn_cmp is None or (
                                        nn_cmp.unit != old_unit
                                        and not (old_unit not in ("%", "$") and nn_cmp.unit == "count")
                                    )
                                    if on_matches_old and nn_incompat:
                                        cue_span = (m.start(), min(m.start() + 1, m.end()))
                                        new_span = (
                                            m.start("new") + new_ns[0].span[0],
                                            m.start("new") + new_ns[0].span[1],
                                        )
                                        if _same_reporting_scope(
                                            locked_scope_primary,
                                            rev_text,
                                            fallback_locked_text=locked_scope_fallback,
                                            matched_num_span=cue_span,
                                            passage_is_normalized=True,
                                        ) and _same_reporting_scope(
                                            locked_scope_primary,
                                            rev_text,
                                            fallback_locked_text=locked_scope_fallback,
                                            matched_num_span=new_span,
                                            passage_is_normalized=True,
                                        ):
                                            found_rev_conflict = (
                                                "MAGNITUDE_DRIFT",
                                                f"Revision changed unit from {on.unit} to incompatible unit "
                                                f"{nn.unit}: {on.raw} -> {nn.raw}.",
                                                vq,
                                            )
                                            break
                                if found_rev_conflict is not None:
                                    break
                            if found_rev_conflict is not None:
                                break

                        locked_primary_words = _all_normalized_words(locked_scope_primary)
                        locked_primary_series = _series_tokens(locked_scope_primary)
                        all_passage_spans = [p.span for p in passage_nums]
                        in_scope_passage_nums = [
                            sn for sn in passage_nums
                            if sn.span in in_scope
                            and not _is_forecast_mismatch(vq_norm, sn.span[0])
                            and not _is_negated_or_hypothetical(vq_norm, sn.span[0])
                            and _same_subject_series(locked_scope_words, vq_norm, sn.span[0])
                        ]
                        src_nums: list[ExtractedNumber] = []
                        for sn in in_scope_passage_nums:
                            if (
                                governing_hdr is not None or old_pe is not None or _has_explicit_magnitude_suffix(sn)
                            ) and not _source_num_matches_draft_subject(
                                locked_primary_words, locked_primary_series, vq_norm, sn, all_passage_spans
                            ):
                                continue
                            eff_sn_unit = (
                                "$"
                                if (governing_hdr is not None and governing_hdr.currency == "$" and sn.unit == "count")
                                else sn.unit
                            )
                            scaled_sn = _apply_governing_table_scale(
                                sn, old_unit, governing_hdr, source_text=vq_norm
                            )
                            if scaled_sn is not None:
                                src_nums.append(scaled_sn)
                            elif eff_sn_unit == old_unit:
                                src_nums.append(sn)
                            elif old_pe is not None:
                                conv = _convert_power_energy_to_unit(sn, old_unit)
                                if conv is not None:
                                    src_nums.append(conv)
                        if not src_nums:
                            sup_hits = _find_suppression_matches(vq_norm)
                            subj_sup = [
                                tok for tok, pos in sup_hits if _same_subject_series(locked_scope_words, vq_norm, pos)
                            ]
                            if sup_hits and found_suppressed is None:
                                found_suppressed = (vq, subj_sup[0] if subj_sup else sup_hits[0][0])
                            continue
                        # 2) Check explicit in-scope single-target revisions ("corrected to -5,000") first so a
                        # forecast number in the same or another clause never masks an explicit correction target.
                        explicit_rev_targets = [
                            sn for sn in src_nums
                            if sn.value != old_val
                            and vq_pieces[_piece_at(vq_pieces, sn.span[0])][3] in in_scope_rev_clauses
                            and _EXPLICIT_REV_TO_RE.search(vq_norm[: sn.span[0]])
                        ]
                        if explicit_rev_targets and not confirmed_as_new_target:
                            cand = explicit_rev_targets[0]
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
                        if not confirmed_as_new_target and in_scope_rev_clauses:
                            for sn in in_scope_passage_nums:
                                if vq_pieces[_piece_at(vq_pieces, sn.span[0])][3] not in in_scope_rev_clauses:
                                    continue
                                if not _DIRECT_REV_TO_END_RE.search(vq_norm[: sn.span[0]]):
                                    continue
                                eff_u = (
                                    "$"
                                    if (governing_hdr is not None and governing_hdr.currency == "$" and sn.unit == "count")
                                    else sn.unit
                                )
                                sn_scaled = _apply_governing_table_scale(sn, old_unit, governing_hdr, source_text=vq_norm)
                                sn_pe_conv = (
                                    _convert_power_energy_to_unit(sn, old_unit)
                                    if (old_pe is not None and sn.unit != old_unit)
                                    else None
                                )
                                if sn_scaled is None and eff_u != old_unit and sn_pe_conv is None:
                                    found_rev_conflict = (
                                        "MAGNITUDE_DRIFT",
                                        f"Explicit correction changed unit from {old_unit} to incompatible unit "
                                        f"{eff_u}: {sn.raw}.",
                                        vq,
                                    )
                                    break
                            if found_rev_conflict is not None:
                                break

                        # 3) Fail closed on ANY in-clause revision cue + old_val + different same-unit value
                        # unless proven new target (never joining a revision cue in one clause with numbers in another).
                        has_old = any(sn.value == old_val for sn in src_nums)
                        old_clauses = {vq_pieces[_piece_at(vq_pieces, sn.span[0])][3] for sn in src_nums if sn.value == old_val}
                        other_vals = [
                            sn for sn in src_nums
                            if sn.value != old_val
                            and vq_pieces[_piece_at(vq_pieces, sn.span[0])][3] in (old_clauses & in_scope_rev_clauses)
                        ]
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
                            rev_cands = [
                                sn for sn in src_nums
                                if vq_pieces[_piece_at(vq_pieces, sn.span[0])][3] in in_scope_rev_clauses
                            ]
                            cand = min(rev_cands or src_nums, key=lambda sn: abs(sn.value - old_val))
                            cand_clause = vq_pieces[_piece_at(vq_pieces, cand.span[0])][3]
                            # P2-1 / R4 P2-3: Unrelated sibling revision pair does not override verbatim locked row,
                            # UNLESS a separate same-clause in-scope residual revision cue remains outside it.
                            residual = _REVISION_TO_FROM_RE.sub(
                                lambda m: " " * len(m.group(0)),
                                _REVISION_FROM_TO_RE.sub(lambda m: " " * len(m.group(0)), rev_text),
                            )
                            has_residual_rev = any(
                                rev_pieces[_piece_at(rev_pieces, m.start())][3] == cand_clause
                                and _same_reporting_scope(
                                    locked_scope_primary,
                                    rev_text,
                                    fallback_locked_text=locked_scope_fallback,
                                    matched_num_span=m.span(),
                                    passage_is_normalized=True,
                                )
                                and not _is_forecast_mismatch(rev_text, m.start())
                                and not _is_negated_or_hypothetical(rev_text, m.start())
                                and _same_subject_series(locked_scope_words, rev_text, m.start())
                                for m in _ANY_REVISION_CUE_RE.finditer(residual)
                            )
                            is_relevant_rev = (cand_clause in in_scope_rev_clauses) and (
                                not rev_pairs or rev_mentions_old or has_residual_rev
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
                    elif found_suppressed is not None:
                        vq, sup_tok = found_suppressed
                        status = "UNVERIFIABLE"
                        detail = (
                            f"Matched passage reports statistical suppression/missing token '{sup_tok}'; "
                            "classified as UNVERIFIABLE and never coerced to 0."
                        )
                        new_quote, new_src_id, new_src_sha, new_line = vq.text, vq.source_id, vq.source_sha256, vq.line_start
                    elif quarantined_sources:
                        status = "SOURCE_QUARANTINED"
                        detail = "Claim unsupported in eligible filings and >=1 filing was quarantined by guardrail."

            elif claim_type == "quote":
                q_status, _, vq, _ = _match_quote_against_sources(
                    claim["sentence"],
                    eligible_sources,
                    drift_candidate=lambda passage: _same_reporting_scope(
                        locked_scope, passage, is_quote_claim=True
                    ),
                )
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
            "line_no": claim.get("line_no"),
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

    contradicted_claims = [r for r in stale_claims if r["status"] in CONTRADICTED_STATUSES]
    unverifiable_claims = [r for r in stale_claims if r["status"] not in CONTRADICTED_STATUSES]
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
        "contradicted_count": len(contradicted_claims),
        "contradicted_claims": contradicted_claims,
        "unverifiable_count": len(unverifiable_claims),
        "unverifiable_claims": unverifiable_claims,
        "coverage": {
            "sources_total": len(eligible_sources) + len(quarantined_sources),
            "sources_eligible": len(eligible_sources),
            "sources_quarantined": len(quarantined_sources),
            "claims_checked": len(results),
            "unverifiable_count": len(unverifiable_claims),
            "coverage_complete": (len(quarantined_sources) == 0 and len(eligible_sources) > 0),
        },
        "correction_html_path": "",
    }
    if safe_corr_html is not None:
        html_doc = render_correction_box_html(report, frame=frame)
        atomic_write(safe_corr_html, html_doc.encode("utf-8"))
        report["correction_html_path"] = str(safe_corr_html)
    return report
