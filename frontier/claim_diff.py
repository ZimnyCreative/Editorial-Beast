"""Silent-Walkback & Numeric Shift Hunter across document versions (``frontier diff``).

Pure Python 3.12 stdlib, ``$0.00`` offline execution. Ingests ``--before`` and ``--after``
files through the fail-closed guardrail airlock (rejecting symlinks, binary/NUL files,
invalid UTF-8, unclosed fences, secrets, and quarantined injections), strips HTML comments,
joins soft-wrapped paragraphs with a line map, pairs clauses via an inverted-index BM25
matcher, and emits a deterministic matrix classifying:
- ``DISCLOSED_CORRECTION``: material change explicitly acknowledged with a NEW correction
  marker or explicit ``revised from X to Y`` transition in v2
- ``SILENT_WALKBACK``: undisclosed modal downgrade (``shall`` -> ``may``), added hedge
  (``will notify`` -> ``will strive to notify``), polarity flip (``shall not`` -> ``shall``),
  scope softening (``never`` -> ``with affiliates``), dropped quantitative SLA, or appended
  override clause
- ``MAGNITUDE_SHIFT``: undisclosed numeric shift (including cross-unit time normalization
  such as ``24 hours`` -> ``30 days`` and sign flips)
- ``DROPPED_COMMITMENT``: binding commitment in v1 silently removed in v2
"""

from __future__ import annotations

from bisect import bisect_right
from collections import Counter, defaultdict, deque
import contextlib
from dataclasses import asdict, dataclass, field
from decimal import Decimal
import hashlib
import html
import math
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import tempfile
import threading
from typing import Any

from frontier._files import read_file, resolve_trusted_root
from frontier.redline import (
    ExtractedNumber,
    _bm25_tokens,
    _normalize_quotes,
    _relative_delta,
    extract_numbers,
)
from frontier.safety.audit import has_secret_text, redact_secrets
from frontier.safety.guardrails import inspect_untrusted_text
from frontier.safety.killswitch import KillSwitch

_MAX_DIFF_FILE_BYTES = 4 * 1024 * 1024
_MAX_CLAUSES = 2000
_MAX_QUERY_TOKENS = 64
_MAX_POSTINGS_VISITED = 200_000

_STRONG_MODAL_RE = re.compile(
    r"\b(shall\s+not|must\s+not|will\s+not|won['’]t|shall|must|will|required\s+to|guaranteed|commits?\s+to)\b",
    re.I,
)
_WEAK_MODAL_RE = re.compile(
    r"\b(may|might|could|should|can|aims?\s+to|endeavors?\s+to|strives?\s+to|reasonably|"
    r"commercially\s+reasonable|best\s+efforts|generally|typically|where\s+feasible|promptly)\b",
    re.I,
)
_NEGATION_RE = re.compile(
    r"\b(?:shall\s+not|must\s+not|will\s+not|may\s+not|might\s+not|should\s+not|would\s+not|"
    r"do\s+not|does\s+not|cannot|can\s+not|won['’]t|can['’]t|don['’]t|doesn['’]t|isn['’]t|aren['’]t|"
    r"never|no\s+longer|zero|none)\b",
    re.I,
)
_STRONG_SCOPE_RE = re.compile(
    r"\b(never|zero|none|no\s+third\s+parties|do\s+not\s+(?:sell|share)|will\s+not\s+(?:sell|share)|"
    r"all\s+(?:users|customers|data|records|sites)|every\s+(?:user|customer|record|site))\b",
    re.I,
)
_SOFT_SCOPE_RE = re.compile(
    r"\b(with\s+affiliates|with\s+(?:trusted\s+)?partners|select\s+third\s+parties|third-party\s+partners|"
    r"in\s+certain\s+(?:cases|circumstances)|except\s+as|unless\s+otherwise|most\s+(?:users|customers|sites)|"
    r"some\s+(?:users|customers|sites)|selected\s+(?:users|customers|sites))\b",
    re.I,
)
_STANDALONE_OVERRIDE_RE = re.compile(
    r"\b(?:notwithstanding|reserves?\s+the\s+right\s+to|at\s+our\s+(?:sole\s+)?discretion|without\s+prior\s+notice)\b",
    re.I,
)
_CONDITIONAL_OVERRIDE_RE = re.compile(
    r"\b(?:subject\s+to|in\s+certain\s+(?:cases|circumstances))\b",
    re.I,
)
# Explicit correction markers that must be NEW in v2 to classify as DISCLOSED_CORRECTION.
_EXPLICIT_DISCLOSURE_PREFIX_RE = re.compile(
    r"(?:^|[.!?]\s+)(?:correction|erratum|editor['’]s\s+note|update\s+note)\s*:",
    re.I,
)
_DIFF_NUM_CORE = r"[+−-]?\$?(?:\d(?:[\d,_]{0,20}\d)?(?:\.\d{1,12})?|\.\d{1,12})"
_DIFF_UNIT_OPT = (
    r"(?:\s*(?:%|(?:(?i:percent|percentage\s+points?|pp|k|thousand|million|billion|"
    r"days?|hours?|minutes?|weeks?|months?|years?|copies|books|items|readers|accounts|sites|trips|delays|jobs|ms)|M|B|m)\b))?"
)
_EXPLICIT_REVISION_FROM_RE = re.compile(
    r"\b(?:revised|updated|corrected|adjusted)\b[^.;!?\n]{0,48}?\bfrom\s+"
    r"(?P<old>" + _DIFF_NUM_CORE + _DIFF_UNIT_OPT + r")\s+"
    r"to\s+"
    r"(?P<new>" + _DIFF_NUM_CORE + _DIFF_UNIT_OPT + r")",
    re.I,
)
_EXPLICIT_REVISION_TO_FROM_RE = re.compile(
    r"\b(?:revised|updated|corrected|adjusted)\b[^.;!?\n]{0,48}?\bto\s+"
    r"(?P<new>" + _DIFF_NUM_CORE + _DIFF_UNIT_OPT + r")\s+"
    r"from\s+"
    r"(?P<old>" + _DIFF_NUM_CORE + _DIFF_UNIT_OPT + r")",
    re.I,
)

_TIME_TO_SECONDS: dict[str, Decimal] = {
    "ms": Decimal("0.001"),
    "minute": Decimal("60"),
    "hour": Decimal("3600"),
    "day": Decimal("86400"),
    "week": Decimal("604800"),
    "month": Decimal("2592000"),
    "year": Decimal("31536000"),
}
_MODAL_VERB_POLARITY_RE = re.compile(
    r"\b(?:"
    r"(?P<neg_modal>(?:shall|must|will|may|might|should|would|can|do|does)\s+(?:not|never)|"
    r"cannot|won['’]t|can['’]t|don['’]t|doesn['’]t|never)"
    r"|(?P<pos_modal>shall|must|will|may|might|should|would|can)"
    r")\s+(?:(?:always|only|promptly|directly|immediately|strictly|publicly|automatically)\s+)?(?:be\s+)?(?P<verb>[a-z]{3,})\b",
    re.I,
)
_SCALE_SUFFIX_RE = re.compile(r"(?:(?i:k|thousand|million|billion)|M|B|m)\b")


def _extract_scale_multiplier(raw_expr: str) -> Decimal:
    m = _SCALE_SUFFIX_RE.search(raw_expr)
    if not m:
        return Decimal(1)
    tok = m.group(0)
    low = tok.casefold()
    if low in ("k", "thousand"):
        return Decimal("1000")
    if tok == "M" or low == "million" or (tok == "m" and "$" in raw_expr):
        return Decimal("1000000")
    if tok == "B" or low == "billion":
        return Decimal("1000000000")
    return Decimal(1)


@dataclass(frozen=True)
class Clause:
    """Line-indexed clause extracted from a document version."""

    index: int
    line_no: int
    text: str
    tokens: tuple[str, ...]
    strong_modals: tuple[str, ...]
    weak_modals: tuple[str, ...]
    negations: tuple[str, ...]
    verb_polarities: tuple[tuple[str, bool], ...]
    strong_scopes: tuple[str, ...]
    soft_scopes: tuple[str, ...]
    numbers: tuple[ExtractedNumber, ...]
    has_explicit_disclosure_prefix: bool
    revision_from_pairs: tuple[tuple[Decimal, Decimal, str], ...]


@dataclass(frozen=True)
class DiffFinding:
    """Single classified change in the Silent-Walkback & Numeric Shift Matrix."""

    category: str
    severity: str
    v1_line: int | None
    v2_line: int | None
    v1_clause: str
    v2_clause: str
    summary: str
    details: dict[str, Any] = field(default_factory=dict)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _strip_html_comments_preserve_lines(text: str, label: str) -> str:
    """Linear-time O(N) HTML comment stripper detecting fences only at reachable line starts & indexing backticks lazily per block."""
    text = "\n".join(text.splitlines())
    n = len(text)
    if n == 0:
        return text

    line_bounds: dict[int, int] = {}
    pos = 0
    for line in text.splitlines(keepends=True):
        line_bounds[pos] = pos + len(line)
        pos += len(line)

    out: list[str] = []
    runs_by_len: dict[int, deque[tuple[int, int]]] = defaultdict(deque)
    block_end = 0
    in_fence = False
    fence_char = ""
    i = 0

    while i < n:
        # Check fences ONLY at line starts we actually reach (never triggered by ```/~~~ inside <!-- ... -->).
        if i in line_bounds:
            line_end = line_bounds[i]
            stripped = text[i:line_end].strip()
            if stripped.startswith(("```", "~~~")):
                marker = stripped[:3]
                if not in_fence:
                    in_fence = True
                    fence_char = marker
                elif marker == fence_char:
                    in_fence = False
                    fence_char = ""
                out.append("\n" if text[i:line_end].endswith("\n") else "")
                i = line_end
                block_end = i
                runs_by_len.clear()
                continue
            if in_fence:
                out.append("\n" if text[i:line_end].endswith("\n") else "")
                i = line_end
                block_end = i
                continue

        if text[i] == "`":
            if i >= block_end:
                runs_by_len.clear()
                scan = i
                while scan < n:
                    if scan in line_bounds:
                        l_end = line_bounds[scan]
                        l_str = text[scan:l_end].strip()
                        if not l_str or l_str.startswith(("```", "~~~")):
                            break
                    if text[scan] == "`":
                        r_end = scan + 1
                        while r_end < n and text[r_end] == "`":
                            r_end += 1
                        runs_by_len[r_end - scan].append((scan, r_end))
                        scan = r_end
                    else:
                        scan += 1
                block_end = scan

            tick_end = i + 1
            while tick_end < n and text[tick_end] == "`":
                tick_end += 1
            run_len = tick_end - i
            q = runs_by_len.get(run_len)
            if q is not None:
                while q and q[0][0] <= i:
                    q.popleft()
            if q:
                _, close_end = q.popleft()
                out.append(text[i:close_end])
                i = close_end
            else:
                out.append(text[i:tick_end])
                i = tick_end
            continue

        if text.startswith("<!--", i):
            close_idx = text.find("-->", i + 4)
            if close_idx == -1:
                raise ValueError(f"{label} contains an unclosed HTML comment")
            nl_count = text.count("\n", i, close_idx + 3)
            if nl_count:
                out.append("\n" * nl_count)
            i = close_idx + 3
            continue

        out.append(text[i])
        i += 1
    if in_fence:
        raise ValueError(f"{label} contains an unclosed fenced code block")
    return "".join(out)


def _ingest_doc_bytes(raw_bytes: bytes, label: str, source_desc: str) -> tuple[str, str, str, list[str]]:
    if len(raw_bytes) > _MAX_DIFF_FILE_BYTES:
        raise ValueError(f"{label} file exceeds {_MAX_DIFF_FILE_BYTES}-byte limit: {source_desc}")
    if b"\x00" in raw_bytes:
        raise ValueError(f"{label} appears to be binary (contains NUL bytes): {source_desc}")
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"{label} is not valid UTF-8: {exc}") from None
    digest = _sha256_bytes(raw_bytes)
    inspection = inspect_untrusted_text(label, text)
    findings = list(inspection.findings)
    if has_secret_text(text):
        raise ValueError(f"{label} blocked by fail-closed guardrail: sensitive material detected")
    if inspection.status == "QUARANTINED":
        raise ValueError(
            f"{label} quarantined by fail-closed guardrail: {'; '.join(redact_secrets(f) for f in findings)}"
        )
    # Use sanitized_text when SANITIZED so invisible chars (e.g. ma\u200by) cannot evade modal matching.
    effective = inspection.sanitized_text if inspection.status == "SANITIZED" and inspection.sanitized_text else text
    return digest, effective, inspection.status, findings


def _ingest_single_doc(path: Path, label: str) -> tuple[Path, str, str, str, list[str]]:
    raw_p = Path(path)
    if ".." in raw_p.parts:
        raise ValueError(f"{label} path must not contain parent traversal")
    if raw_p.is_symlink():
        raise ValueError(f"{label} path must not be a symlink: {path}")
    resolved = resolve_trusted_root(raw_p)
    if not resolved.is_file():
        raise ValueError(f"{label} file does not exist: {resolved}")
    with read_file(resolved) as fh:
        raw_bytes = fh.read(_MAX_DIFF_FILE_BYTES + 1)
    digest, effective, status, findings = _ingest_doc_bytes(raw_bytes, label, str(resolved))
    return resolved, digest, effective, status, findings


_INLINE_CITE_STRIP_RE = re.compile(r"\[S\d{3,4}(?:\s*,\s*S\d{3,4})*\]")
# Case-sensitive month names ONLY (so lowercase modal "may" is never treated as the month May);
# calendar day must be 1..31 not followed by comma/dot+digit (so "August 12,000" is untouched)
# and not followed by measurement units (so "May 30 percent" is untouched).
_MONTH_DATE_STRIP_RE = re.compile(
    r"\b(?:January|February|March|April|May|June|July|August|September|October|November|December)"
    r"\s+(?:3[01]|[12]\d|[1-9])(?:st|nd|rd|th)?(?![\w%‰]|[,.]\d|-(?:percent|point))"
    r"(?:\s*,\s*(?:19|20)\d{2})?"
    r"(?!\s*(?:%|‰|(?:percent(?:age)?|per\s+cent|pct|pp|bps?|basis|points?|jobs?|dollars?|millions?|billions?|trillions?|thousands?)\b))"
    r"|\b(?:January|February|March|April|May|June|July|August|September|October|November|December)"
    r"\s+(?:19|20)\d{2}\b"
)
# Strip document codes, letter-prefixed file paths/extensions, and hex hashes — never backticked numbers (`122,000`, `30/90`, `122,000/month`).
_DOC_CODE_STRIP_RE = re.compile(
    r"\bUSDL-\d{2}-\d{4}\b"
    r"|`(?:[a-z][a-z0-9_.-]*/+[a-z0-9_./-]+|[^`\s]*\.[a-z]{2,5}|[0-9a-f]{16,})`"
    r"|\b\d{2,4}_[a-z0-9_]+\.[a-z]{2,4}\b"
    r"|\b[0-9a-f]{32,64}\b",
    re.I,
)


def _scrub_non_claim_numbers(text: str) -> str:
    """Strip citations, calendar dates, filenames, release IDs, and hashes before claim-diff numeric comparison."""
    s = _INLINE_CITE_STRIP_RE.sub(" ", text)
    s = _DOC_CODE_STRIP_RE.sub(" ", s)
    s = _MONTH_DATE_STRIP_RE.sub(" ", s)
    return s


def _extract_clauses(raw_text: str, label: str) -> list[Clause]:
    # Single unified pass strips both fenced code blocks (checking unclosed fences) and HTML comments while preserving lines.
    cleaned_doc = _strip_html_comments_preserve_lines(raw_text, label)
    lines = cleaned_doc.splitlines()
    paragraphs: list[tuple[str, list[int], list[int]]] = []
    buf: list[tuple[int, str]] = []

    def _flush() -> None:
        if not buf:
            return
        parts: list[str] = []
        starts: list[int] = []
        lns: list[int] = []
        offset = 0
        for ln, txt in buf:
            seg = re.sub(r"^(?:[-+*]|\d+[.)]|>)\s+", "", txt.strip()).strip()
            if not seg:
                continue
            if parts:
                offset += 1
            starts.append(offset)
            lns.append(ln)
            parts.append(seg)
            offset += len(seg)
        if parts:
            paragraphs.append((" ".join(parts), starts, lns))
        buf.clear()

    in_provenance = False
    for line_no, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if re.match(r"^##\s+Sources\s*&\s*Provenance\b", stripped, re.I):
            _flush()
            in_provenance = True
            continue
        if in_provenance:
            if not stripped:
                continue
            if re.match(r"^[-+*]\s+\[S\d{3,4}\]", stripped) or "SHA-256" in stripped:
                continue
            in_provenance = False
        if not stripped or stripped.startswith("#"):
            _flush()
            continue
        # Start a new paragraph on list items so each bullet stays a separate clause group.
        if re.match(r"^(?:[-+*]|\d+[.)])\s+", stripped) and buf:
            _flush()
        buf.append((line_no, raw_line))
    _flush()

    clauses: list[Clause] = []
    for joined, starts, lns in paragraphs:
        cursor = 0
        for part in re.split(r'(?<=[.!?])(?:["”’\)\]]+)?\s+(?=[A-Z0-9"“\(])', joined):
            text = part.strip()
            if len(text) < 8:
                continue
            pos = joined.find(text, cursor)
            if pos < 0:
                pos = cursor
            cursor = pos + len(text)
            idx = bisect_right(starts, pos) - 1
            line_no = lns[max(0, idx)]
            norm = _normalize_quotes(text)

            rev_pairs: list[tuple[Decimal, Decimal, str]] = []
            for pat in (_EXPLICIT_REVISION_FROM_RE, _EXPLICIT_REVISION_TO_FROM_RE):
                for rm in pat.finditer(norm):
                    old_raw = rm.group("old")
                    new_raw = rm.group("new")
                    old_parsed = extract_numbers(old_raw)
                    new_parsed = extract_numbers(new_raw)
                    if old_parsed and new_parsed:
                        o_num, n_num = old_parsed[0], new_parsed[0]
                        ou, ov = _canonical_unit_and_value(o_num)
                        nu, nv = _canonical_unit_and_value(n_num)
                        # P2-5: Apply shared trailing time multiplier or scale suffix to unscaled old number.
                        if o_num.unit == "count" and n_num.unit in _TIME_TO_SECONDS:
                            ov = o_num.value * _TIME_TO_SECONDS[n_num.unit]
                            ou = "time_sec"
                        else:
                            old_scale = _extract_scale_multiplier(old_raw)
                            new_scale = _extract_scale_multiplier(new_raw)
                            if (
                                old_scale == Decimal(1)
                                and new_scale > Decimal(1)
                                and "," not in old_raw
                                and "_" not in old_raw
                                and abs(o_num.value) < Decimal(1000)
                                and (ou == nu or ou == "count")
                            ):
                                ov = o_num.value * new_scale
                                if ou == "count" and nu != "count":
                                    ou = nu
                        eff_u = nu if ou == "count" and nu != "count" else ou
                        if (eff_u == nu or nu == "count") and ov != nv:
                            rev_pairs.append((ov, nv, eff_u))

            verb_pols = tuple(
                (m.group("verb").casefold(), bool(m.group("neg_modal")))
                for m in _MODAL_VERB_POLARITY_RE.finditer(norm)
            )
            clauses.append(
                Clause(
                    index=len(clauses) + 1,
                    line_no=line_no,
                    text=text,
                    tokens=tuple(_bm25_tokens(norm)),
                    strong_modals=tuple(m.group(1).casefold() for m in _STRONG_MODAL_RE.finditer(norm)),
                    weak_modals=tuple(m.group(1).casefold() for m in _WEAK_MODAL_RE.finditer(norm)),
                    negations=tuple(m.group(0).casefold() for m in _NEGATION_RE.finditer(norm)),
                    verb_polarities=verb_pols,
                    strong_scopes=tuple(m.group(1).casefold() for m in _STRONG_SCOPE_RE.finditer(norm)),
                    soft_scopes=tuple(m.group(1).casefold() for m in _SOFT_SCOPE_RE.finditer(norm)),
                    numbers=tuple(extract_numbers(_scrub_non_claim_numbers(norm))),
                    has_explicit_disclosure_prefix=bool(_EXPLICIT_DISCLOSURE_PREFIX_RE.search(norm)),
                    revision_from_pairs=tuple(dict.fromkeys(rev_pairs)),
                )
            )
            if len(clauses) > _MAX_CLAUSES:
                raise ValueError(f"{label} exceeds maximum clause limit ({_MAX_CLAUSES})")
    return clauses


def _pair_clauses_indexed(
    v1_clauses: list[Clause],
    v2_clauses: list[Clause],
) -> tuple[list[tuple[Clause, Clause | None, float]], list[Clause]]:
    """Pair v1->v2 clauses via inverted-index BM25 + exact-match deques; return ``(pairs, unpaired_v2)``."""
    if not v1_clauses:
        return [], list(v2_clauses)
    if not v2_clauses:
        return [(c, None, 0.0) for c in v1_clauses], []

    v2_by_norm: dict[str, deque[int]] = defaultdict(deque)
    for j, c2 in enumerate(v2_clauses):
        v2_by_norm[_normalize_quotes(c2.text).casefold()].append(j)

    used_v2: set[int] = set()
    matched_map: dict[int, tuple[Clause | None, float]] = {}
    pending_v1: list[int] = []

    for i, c1 in enumerate(v1_clauses):
        key = _normalize_quotes(c1.text).casefold()
        bucket = v2_by_norm.get(key)
        if bucket:
            j = bucket.popleft()
            used_v2.add(j)
            matched_map[i] = (v2_clauses[j], 999.0)
        else:
            pending_v1.append(i)

    # Build inverted index & document frequencies over remaining v2 clauses (avoids O(n*m) scan).
    n_v2 = len(v2_clauses)
    postings: dict[str, list[int]] = defaultdict(list)
    v2_tf: list[Counter[str]] = []
    v2_len: list[int] = []
    for j, c2 in enumerate(v2_clauses):
        tf = Counter(c2.tokens)
        v2_tf.append(tf)
        v2_len.append(len(c2.tokens))
        if j not in used_v2:
            for tok in tf:
                postings[tok].append(j)
    avgdl = sum(v2_len) / max(n_v2, 1)
    k1, b = 1.5, 0.75

    scored_edges: list[tuple[float, int, int]] = []
    postings_visited = 0
    for i in pending_v1:
        c1 = v1_clauses[i]
        if not c1.tokens:
            continue
        q_unique = list(dict.fromkeys(c1.tokens))[:_MAX_QUERY_TOKENS]
        t1_set = set(q_unique)
        cand_counts: Counter[int] = Counter()
        for tok in q_unique:
            plist = postings.get(tok, ())
            postings_visited += len(plist)
            if postings_visited > _MAX_POSTINGS_VISITED:
                raise ValueError(f"Clause matching exceeded bounded postings budget ({_MAX_POSTINGS_VISITED})")
            for j in plist:
                cand_counts[j] += 1
        # Keep top-12 candidates sharing >= 2 tokens.
        top_cands = [j for j, cnt in cand_counts.most_common(12) if cnt >= 2]
        for j in top_cands:
            if j in used_v2:
                continue
            dl = v2_len[j]
            tf = v2_tf[j]
            bm = 0.0
            for tok in q_unique:
                freq = tf.get(tok, 0)
                if freq <= 0:
                    continue
                n_q = len(postings.get(tok, ()))
                idf = math.log(1.0 + (n_v2 - n_q + 0.5) / (n_q + 0.5))
                bm += idf * (freq * (k1 + 1.0) / (freq + k1 * (1.0 - b + b * (dl / max(avgdl, 1.0)))))
            shared = cand_counts[j]
            jaccard = shared / max(len(t1_set | set(v2_clauses[j].tokens)), 1)
            if jaccard >= 0.18 or bm >= 1.2:
                scored_edges.append((bm + jaccard, i, j))

    scored_edges.sort(reverse=True)
    for comb_score, i, j in scored_edges:
        if i in matched_map or j in used_v2:
            continue
        used_v2.add(j)
        matched_map[i] = (v2_clauses[j], comb_score)

    pairs = [(c1, matched_map.get(i, (None, 0.0))[0], matched_map.get(i, (None, 0.0))[1]) for i, c1 in enumerate(v1_clauses)]
    unpaired_v2 = [c2 for j, c2 in enumerate(v2_clauses) if j not in used_v2]
    return pairs, unpaired_v2


def _canonical_unit_and_value(num: ExtractedNumber) -> tuple[str, Decimal]:
    if num.unit in _TIME_TO_SECONDS:
        return "time_sec", num.value * _TIME_TO_SECONDS[num.unit]
    return num.unit, num.value


_AVAILABILITY_CUE_RE = re.compile(r"\b(?:uptime|availability)\b", re.I)


def _is_material_shift(old_val: Decimal, new_val: Decimal, unit: str, *, availability: bool) -> bool:
    """Apply the 0.5% relative threshold; availability SLAs are measured on their downtime budget.

    ``99.99%`` -> ``99.5%`` moves the headline figure by only 0.49% but multiplies allowed downtime by 50,
    so uptime/availability percentages in ``[99, 100]`` compare ``100 - value`` instead.
    """
    if _relative_delta(old_val, new_val) >= Decimal("0.005"):
        return True
    if availability and unit == "%" and all(Decimal(99) <= v <= Decimal(100) for v in (old_val, new_val)):
        return _relative_delta(Decimal(100) - old_val, Decimal(100) - new_val) >= Decimal("0.005")
    return False


def _numeric_shifts_and_drops(
    c1: Clause,
    c2: Clause,
    new_rev_pairs: tuple[tuple[Decimal, Decimal, str], ...],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Order-aligned numeric shift detection (catches swapped 30/90 values) + disclosed revision separation."""
    availability = bool(_AVAILABILITY_CUE_RE.search(c1.text) and _AVAILABILITY_CUE_RE.search(c2.text))
    disclosed_shifts: list[dict[str, Any]] = []
    undisclosed_shifts: list[dict[str, Any]] = []
    dropped: list[dict[str, Any]] = []

    c1_by_unit: dict[str, list[tuple[ExtractedNumber, Decimal]]] = defaultdict(list)
    for n1 in c1.numbers:
        u1, v1 = _canonical_unit_and_value(n1)
        c1_by_unit[u1].append((n1, v1))

    c2_by_unit: dict[str, list[tuple[ExtractedNumber, Decimal]]] = defaultdict(list)
    for n2 in c2.numbers:
        u2, v2 = _canonical_unit_and_value(n2)
        c2_by_unit[u2].append((n2, v2))

    rev_lookup: dict[tuple[Decimal, str], Decimal] = {}
    for old_v, new_v, ru in new_rev_pairs:
        rev_lookup[(old_v, ru)] = new_v

    for unit, list1 in c1_by_unit.items():
        list2 = list(c2_by_unit.get(unit, []))
        used2: set[int] = set()
        for pos1, (n1, v1) in enumerate(list1):
            # 1) Check if v2 introduces an explicit NEW revision pair `(v1, new_v, unit)`.
            rev_target = rev_lookup.get((v1, unit))
            if rev_target is None and unit not in ("%", "$", "time_sec"):
                rev_target = rev_lookup.get((v1, "count"))
            if rev_target is not None:
                # Consume both the old-mention and new-target in c2 if present.
                target_idx = next((idx for idx, (_, v2) in enumerate(list2) if idx not in used2 and v2 == rev_target), None)
                old_idx = next((idx for idx, (_, v2) in enumerate(list2) if idx not in used2 and v2 == v1 and idx != target_idx), None)
                if old_idx is not None:
                    used2.add(old_idx)
                if target_idx is not None:
                    n2, v2 = list2[target_idx]
                    used2.add(target_idx)
                    delta = v2 - v1
                    sign_flip = n1.sign != 0 and n2.sign != 0 and n1.sign != n2.sign
                    if sign_flip or _is_material_shift(v1, v2, unit, availability=availability):
                        disclosed_shifts.append(
                            {
                                "before_raw": n1.raw,
                                "after_raw": n2.raw,
                                "before_value": str(n1.value),
                                "after_value": str(n2.value),
                                "canonical_unit": unit,
                                "delta": f"{delta:+f}",
                                "unit": n1.unit,
                                "after_unit": n2.unit,
                                "sign_flip": sign_flip,
                            }
                        )
                    continue

            # 2) Positional order alignment within same canonical unit (catches swapped 30/90 values!).
            remaining = [(idx, n2, v2) for idx, (n2, v2) in enumerate(list2) if idx not in used2]
            if not remaining:
                dropped.append({"before_raw": n1.raw, "before_value": str(n1.value), "unit": n1.unit})
                continue
            if len(list1) == len(list2) and pos1 not in used2:
                idx2, (n2, v2) = pos1, list2[pos1]
            else:
                idx2, n2, v2 = remaining[0]
            used2.add(idx2)

            if v2 == v1:
                continue
            delta = v2 - v1
            sign_flip = n1.sign != 0 and n2.sign != 0 and n1.sign != n2.sign
            if sign_flip or _is_material_shift(v1, v2, unit, availability=availability):
                undisclosed_shifts.append(
                    {
                        "before_raw": n1.raw,
                        "after_raw": n2.raw,
                        "before_value": str(n1.value),
                        "after_value": str(n2.value),
                        "canonical_unit": unit,
                        "delta": f"{delta:+f}",
                        "unit": n1.unit,
                        "after_unit": n2.unit,
                        "sign_flip": sign_flip,
                    }
                )
    return disclosed_shifts, undisclosed_shifts, dropped


def _new_revision_pairs(c1: Clause, c2: Clause) -> tuple[tuple[Decimal, Decimal, str], ...]:
    """Return only explicit ``(old, new, unit)`` revision pairs that are NEW in v2 and match a v1 number."""
    if not c2.revision_from_pairs:
        return ()
    c1_existing = set(c1.revision_from_pairs)
    c1_vals = {_canonical_unit_and_value(n) for n in c1.numbers}
    c1_val_only = {v for _, v in c1_vals}
    out: list[tuple[Decimal, Decimal, str]] = []
    for pair in c2.revision_from_pairs:
        old_v, new_v, ru = pair
        if pair in c1_existing or old_v == new_v:
            continue
        if (ru, old_v) in c1_vals or (ru == "count" and old_v in c1_val_only):
            out.append(pair)
    return tuple(out)


def _run_claim_diff_ingested(
    *,
    before_name: str,
    v1_sha: str,
    v1_text: str,
    v1_status: str,
    after_name: str,
    v2_sha: str,
    v2_text: str,
    v2_status: str,
    strict: bool = False,
    lessons_path: Path | None = None,
    record_lessons: bool = False,
    run_id: str = "",
    escalation_threshold: int = 2,
) -> dict[str, Any]:
    v1_clauses = _extract_clauses(v1_text, "DIFF_BEFORE")
    if not v1_clauses:
        raise ValueError("DIFF_BEFORE contains 0 prose clauses to compare")
    v2_clauses = _extract_clauses(v2_text, "DIFF_AFTER")
    pairs, unpaired_v2 = _pair_clauses_indexed(v1_clauses, v2_clauses)

    findings: list[DiffFinding] = []
    for c1, c2, score in pairs:
        if c2 is None:
            if c1.strong_modals or c1.strong_scopes:
                markers = list(dict.fromkeys(c1.strong_modals + c1.strong_scopes))
                findings.append(
                    DiffFinding(
                        category="DROPPED_COMMITMENT",
                        severity="high",
                        v1_line=c1.line_no,
                        v2_line=None,
                        v1_clause=c1.text,
                        v2_clause="",
                        summary=f"Binding v1 commitment ({', '.join(markers)}) removed without replacement in v2.",
                        details={"dropped_markers": markers},
                    )
                )
            continue

        if _normalize_quotes(c1.text).casefold() == _normalize_quotes(c2.text).casefold():
            continue

        new_prefix_disclosure = c2.has_explicit_disclosure_prefix and not c1.has_explicit_disclosure_prefix
        new_rev_pairs = _new_revision_pairs(c1, c2)
        new_weak_hedges = [w for w in c2.weak_modals if w not in c1.weak_modals]
        modal_downgrade = bool(c1.strong_modals and not c2.strong_modals and c2.weak_modals)
        added_hedge = bool((c1.strong_modals or c1.strong_scopes) and new_weak_hedges)
        pol1 = dict(c1.verb_polarities)
        pol2 = dict(c2.verb_polarities)
        verb_polarity_swapped = any(v in pol2 and pol1[v] != pol2[v] for v in pol1)
        polarity_flip = (
            (len(c1.negations) != len(c2.negations) or verb_polarity_swapped)
            and bool(c1.strong_modals or c1.strong_scopes or c2.strong_modals or c1.negations or c2.negations)
        )
        scope_walkback = bool(
            (c1.strong_scopes and (not c2.strong_scopes or c2.soft_scopes))
            or (not c1.soft_scopes and c2.soft_scopes)
        )
        disclosed_shifts, num_shifts, dropped_nums = _numeric_shifts_and_drops(c1, c2, new_rev_pairs)

        if not (modal_downgrade or added_hedge or polarity_flip or scope_walkback or disclosed_shifts or num_shifts or dropped_nums):
            continue

        # Whole-clause explicit correction prefix ("Correction:", "Erratum:") covers the whole clause.
        if new_prefix_disclosure:
            all_shifts = disclosed_shifts + num_shifts
            reasons: list[str] = []
            if all_shifts:
                reasons.extend(f"{s['before_raw']} -> {s['after_raw']}" for s in all_shifts)
            if modal_downgrade:
                reasons.append(f"modal {c1.strong_modals[0]} -> {c2.weak_modals[0]}")
            if added_hedge:
                reasons.append(f"hedge added: {new_weak_hedges[0]}")
            if polarity_flip:
                reasons.append("polarity reversed with disclosure")
            if scope_walkback:
                reasons.append("scope updated with disclosure")
            if dropped_nums:
                reasons.append("quantitative threshold updated with disclosure")
            findings.append(
                DiffFinding(
                    category="DISCLOSED_CORRECTION",
                    severity="info",
                    v1_line=c1.line_no,
                    v2_line=c2.line_no,
                    v1_clause=c1.text,
                    v2_clause=c2.text,
                    summary=f"Explicitly disclosed update in v2 ({'; '.join(reasons)}).",
                    details={
                        "numeric_shifts": all_shifts,
                        "modal_downgrade": modal_downgrade,
                        "added_hedge": new_weak_hedges,
                        "polarity_flip": polarity_flip,
                        "scope_walkback": scope_walkback,
                        "match_score": round(score, 3),
                    },
                )
            )
            continue

        # P1-E: A bare NEW "revised from X to Y" excuses ONLY that specific numeric shift — NEVER unrelated walkbacks!
        if disclosed_shifts:
            reasons = [f"{s['before_raw']} -> {s['after_raw']}" for s in disclosed_shifts]
            findings.append(
                DiffFinding(
                    category="DISCLOSED_CORRECTION",
                    severity="info",
                    v1_line=c1.line_no,
                    v2_line=c2.line_no,
                    v1_clause=c1.text,
                    v2_clause=c2.text,
                    summary=f"Explicitly disclosed numeric revision in v2 ({'; '.join(reasons)}).",
                    details={"numeric_shifts": disclosed_shifts, "match_score": round(score, 3)},
                )
            )

        if modal_downgrade or added_hedge or polarity_flip or scope_walkback or dropped_nums:
            parts: list[str] = []
            if modal_downgrade:
                parts.append(f"modal downgraded: '{c1.strong_modals[0]}' -> '{c2.weak_modals[0]}'")
            elif added_hedge:
                parts.append(f"hedge inserted: '{new_weak_hedges[0]}'")
            if polarity_flip:
                parts.append(f"polarity flipped: v1_neg={list(c1.negations)} -> v2_neg={list(c2.negations)}")
            if scope_walkback:
                src_s = c1.strong_scopes[0] if c1.strong_scopes else "unqualified"
                dst_s = c2.soft_scopes[0] if c2.soft_scopes else "removed"
                parts.append(f"scope softened: '{src_s}' -> '{dst_s}'")
            if dropped_nums:
                parts.append(
                    "quantitative threshold dropped: " + ", ".join(d["before_raw"] for d in dropped_nums)
                )
            findings.append(
                DiffFinding(
                    category="SILENT_WALKBACK",
                    severity="high",
                    v1_line=c1.line_no,
                    v2_line=c2.line_no,
                    v1_clause=c1.text,
                    v2_clause=c2.text,
                    summary="Silent walkback — " + "; ".join(parts) + ".",
                    details={
                        "strong_modals_v1": list(c1.strong_modals),
                        "weak_modals_v2": list(c2.weak_modals),
                        "added_hedges": new_weak_hedges,
                        "polarity_flip": polarity_flip,
                        "strong_scopes_v1": list(c1.strong_scopes),
                        "soft_scopes_v2": list(c2.soft_scopes),
                        "dropped_numbers": dropped_nums,
                        "numeric_shifts": num_shifts,
                        "match_score": round(score, 3),
                    },
                )
            )

        if num_shifts:
            shift_desc = "; ".join(
                f"{s['before_raw']} -> {s['after_raw']}{' [SIGN_FLIP]' if s['sign_flip'] else ''}" for s in num_shifts
            )
            findings.append(
                DiffFinding(
                    category="MAGNITUDE_SHIFT",
                    severity="high",
                    v1_line=c1.line_no,
                    v2_line=c2.line_no,
                    v1_clause=c1.text,
                    v2_clause=c2.text,
                    summary=f"Undisclosed numeric shift: {shift_desc}.",
                    details={"numeric_shifts": num_shifts, "match_score": round(score, 3)},
                )
            )

    # P2-8: Scan unpaired v2 clauses for standalone override clauses OR conditional soft-scope overrides.
    for c2 in unpaired_v2:
        norm2 = _normalize_quotes(c2.text)
        standalone_ov = bool(_STANDALONE_OVERRIDE_RE.search(norm2))
        conditional_ov = bool(_CONDITIONAL_OVERRIDE_RE.search(norm2)) and bool(c2.weak_modals or c2.soft_scopes)
        if standalone_ov or conditional_ov:
            findings.append(
                DiffFinding(
                    category="SILENT_WALKBACK",
                    severity="high",
                    v1_line=None,
                    v2_line=c2.line_no,
                    v1_clause="",
                    v2_clause=c2.text,
                    summary="Appended v2 override/softening clause weakens prior commitments.",
                    details={
                        "appended_override": True,
                        "standalone_override": standalone_ov,
                        "weak_modals_v2": list(c2.weak_modals),
                        "soft_scopes_v2": list(c2.soft_scopes),
                    },
                )
            )

    counts = dict(Counter(f.category for f in findings))
    silent_issues = (
        counts.get("SILENT_WALKBACK", 0)
        + counts.get("MAGNITUDE_SHIFT", 0)
        + counts.get("DROPPED_COMMITMENT", 0)
    )

    learned_hard_blocks: list[dict[str, Any]] = []
    active_guardrails_md = ""
    if lessons_path is not None:
        from frontier.learning import (
            CLAIM_DIFF_CATEGORY_TO_DEFECT,
            format_revision_guardrails,
            load_active_lessons,
            record_lessons_from_claim_diff,
        )

        active_lessons = load_active_lessons(lessons_path, escalation_threshold=escalation_threshold)
        active_guardrails_md = format_revision_guardrails(lessons_path, escalation_threshold=escalation_threshold)
        upgraded: list[DiffFinding] = []
        for f in findings:
            dclass = CLAIM_DIFF_CATEGORY_TO_DEFECT.get(f.category)
            lesson = active_lessons.get(dclass) if dclass else None
            is_genuine_repeat = bool(
                lesson
                and lesson.get("hard_block_on_repeat")
                and (lesson.get("hard_block") or not lesson.get("last_draft_sha256") or lesson.get("last_draft_sha256") != v2_sha)
            )
            if is_genuine_repeat and lesson is not None:
                new_details = dict(f.details)
                new_details["learned_hard_block"] = True
                new_details["defect_class"] = dclass
                new_details["prior_hits"] = lesson["hit_count"]
                upgraded.append(
                    DiffFinding(
                        category=f.category,
                        severity="hard_block",
                        v1_line=f.v1_line,
                        v2_line=f.v2_line,
                        v1_clause=f.v1_clause,
                        v2_clause=f.v2_clause,
                        summary=f"[LEARNED HARD BLOCK · SPIKE] {f.summary}",
                        details=new_details,
                    )
                )
                learned_hard_blocks.append(
                    {
                        "defect_class": dclass,
                        "category": f.category,
                        "v1_line": f.v1_line,
                        "v2_line": f.v2_line,
                        "prior_hits": lesson["hit_count"],
                        "counter_rule": lesson["counter_rule"],
                    }
                )
            else:
                upgraded.append(f)
        findings = upgraded

    auto_revision_required = bool(learned_hard_blocks)
    report: dict[str, Any] = {
        "ok": (not auto_revision_required) and ((silent_issues == 0) if strict else True),
        "cost_usd": 0.0,
        "before_name": before_name,
        "before_sha256": v1_sha,
        "before_guardrail_status": v1_status,
        "after_name": after_name,
        "after_sha256": v2_sha,
        "after_guardrail_status": v2_status,
        "v1_clauses": len(v1_clauses),
        "v2_clauses": len(v2_clauses),
        "category_counts": counts,
        "silent_issue_count": silent_issues,
        "changes": [asdict(f) for f in findings],
        "auto_revision_required": auto_revision_required,
        "learned_hard_blocks": learned_hard_blocks,
        "active_learned_guardrails": active_guardrails_md,
        "recorded_lessons": [],
    }
    if lessons_path is not None and record_lessons:
        from frontier.learning import record_lessons_from_claim_diff

        report["recorded_lessons"] = record_lessons_from_claim_diff(
            lessons_path,
            report,
            source_run_id=run_id or after_name,
            escalation_threshold=escalation_threshold,
        )
    return report


def run_claim_diff(
    before_path: Path,
    after_path: Path,
    *,
    strict: bool = False,
    killswitch: KillSwitch | None = None,
    lessons_path: Path | None = None,
    record_lessons: bool = False,
    run_id: str = "",
    escalation_threshold: int = 2,
) -> dict[str, Any]:
    """Compare ``before_path`` (v1) against ``after_path`` (v2) for silent walkbacks & shifts."""
    if killswitch is not None:
        killswitch.assert_alive("diff", "start")
    v1_path, v1_sha, v1_text, v1_status, _ = _ingest_single_doc(before_path, "DIFF_BEFORE")
    v2_path, v2_sha, v2_text, v2_status, _ = _ingest_single_doc(after_path, "DIFF_AFTER")
    return _run_claim_diff_ingested(
        before_name=v1_path.name,
        v1_sha=v1_sha,
        v1_text=v1_text,
        v1_status=v1_status,
        after_name=v2_path.name,
        v2_sha=v2_sha,
        v2_text=v2_text,
        v2_status=v2_status,
        strict=strict,
        lessons_path=lessons_path,
        record_lessons=record_lessons,
        run_id=run_id,
        escalation_threshold=escalation_threshold,
    )


# --- Git range ingestion (read-only) ---

_GIT_REF_RE = re.compile(r"[A-Za-z0-9._/@~^+-]+")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
# Inherited repository overrides (for example inside a git hook) would silently outrank ``git -C``.
_GIT_ENV_OVERRIDES = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_COMMON_DIR",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_INDEX_FILE",
    "GIT_NAMESPACE",
)


def _parse_git_range(git_range: str) -> tuple[str, str]:
    if not isinstance(git_range, str) or not git_range:
        raise ValueError("Git range must be a non-empty string of the form <before>..<after>")
    if _CONTROL_CHAR_RE.search(git_range) or any(ch.isspace() for ch in git_range):
        raise ValueError("Git range must not contain whitespace or control characters")
    if "..." in git_range:
        raise ValueError("Three-dot git ranges are not supported; use <before>..<after>")
    refs = git_range.split("..")
    if len(refs) != 2 or not all(refs):
        raise ValueError("Git range must contain exactly two non-empty refs separated by '..'")
    for ref in refs:
        if ref.startswith("-"):
            raise ValueError("Git refs must not start with '-'")
        if not _GIT_REF_RE.fullmatch(ref):
            raise ValueError("Git ref contains unsupported characters")
    return refs[0], refs[1]


def _validate_git_rel_file(repo: Path, rel_file: str) -> str:
    if not isinstance(rel_file, str) or not rel_file:
        raise ValueError("File path must be a non-empty repository-relative POSIX path")
    if _CONTROL_CHAR_RE.search(rel_file):
        raise ValueError("File path must not contain NUL or control characters")
    if rel_file.startswith(("-", "/")) or "\\" in rel_file or re.match(r"[A-Za-z]:", rel_file):
        raise ValueError("File path must be relative POSIX (no leading '-' or '/', backslashes, or drive letters)")
    parts = rel_file.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ValueError("File path must not contain empty, '.', or '..' components")
    if not (repo / PurePosixPath(rel_file)).resolve().is_relative_to(repo):
        raise ValueError("File path resolves outside the repository directory")
    return rel_file


def _git_show_bytes(repo: Path, rev: str, rel_file: str) -> bytes:
    """Return the blob exactly as stored; text mode would rewrite CRLF and change its SHA-256."""
    env = {key: value for key, value in os.environ.items() if key not in _GIT_ENV_OVERRIDES}
    env.update({"GIT_OPTIONAL_LOCKS": "0", "GIT_NO_LAZY_FETCH": "1", "GIT_TERMINAL_PROMPT": "0"})
    object_spec = f"{rev}:{rel_file}"
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo), "show", object_spec],
            capture_output=True,
            check=False,
            shell=False,
            timeout=30,
            env=env,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ValueError(f"git show failed for {object_spec}: {type(exc).__name__}") from None
    if proc.returncode != 0:
        stderr = (proc.stderr or b"").decode("utf-8", errors="replace")
        reason = redact_secrets(" ".join(stderr.split()))[:300]
        raise ValueError(f"git show failed for {object_spec}: {reason or f'exit {proc.returncode}'}")
    if proc.stdout.startswith(f"tree {object_spec}\n".encode("utf-8")):
        raise ValueError(f"{object_spec} is a directory, not a file")
    try:
        proc.stdout.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError(f"git object {object_spec} is not valid UTF-8") from None
    return proc.stdout


_TEMPDIR_PIN_LOCK = threading.Lock()


@contextlib.contextmanager
def _pin_external_tempdir(repo: Path, *, extra_dir: Path | None = None):
    """Ensure ``tempfile.gettempdir()`` never probes ``repo`` (e.g. via ``_files.read_file`` on lessons)."""
    with _TEMPDIR_PIN_LOCK:
        prev = tempfile.tempdir
        need_pin = prev is None
        if not need_pin:
            try:
                need_pin = Path(os.fsdecode(prev)).resolve().is_relative_to(repo)
            except (OSError, TypeError, ValueError):
                need_pin = True
        if not need_pin:
            yield
            return
        candidates: list[Path] = []
        for key in ("TMPDIR", "TEMP", "TMP"):
            val = os.environ.get(key)
            if val:
                candidates.append(Path(val))
        candidates.extend((Path("/tmp"), Path("/var/tmp"), Path("/usr/tmp"), Path("/dev/shm")))
        if extra_dir is not None:
            candidates.append(extra_dir)
        chosen: Path | None = None
        for cand in candidates:
            try:
                resolved = cand.resolve(strict=True)
            except OSError:
                continue
            if resolved.is_relative_to(repo):
                continue
            if resolved.is_dir() and os.access(resolved, os.W_OK | os.X_OK):
                chosen = resolved
                break
        if chosen is None:
            raise ValueError("No writable temporary directory available outside the repository")
        tempfile.tempdir = str(chosen)
        try:
            yield
        finally:
            tempfile.tempdir = prev


def run_git_claim_diff(
    repo_dir: Path,
    git_range: str,
    rel_file: str,
    *,
    strict_walkbacks: bool = False,
    killswitch: KillSwitch | None = None,
    lessons_path: Path | None = None,
    record_lessons: bool = False,
    run_id: str = "",
    escalation_threshold: int = 2,
) -> dict[str, Any]:
    """Run the claim diff on one file across ``<before>..<after>`` using read-only ``git show`` in memory."""
    raw_repo = Path(repo_dir)
    if ".." in raw_repo.parts or raw_repo.is_symlink() or not raw_repo.is_dir():
        raise ValueError(f"Repository must be an existing non-symlink directory: {repo_dir}")
    repo = raw_repo.resolve(strict=True)
    # ``<rev>:<path>`` is relative to the repository root, so a subdirectory would break containment.
    if not ((repo / ".git").exists() or (repo / "HEAD").is_file()):
        raise ValueError(f"Repository directory must be the root of a git repository: {repo_dir}")
    before_rev, after_rev = _parse_git_range(git_range)
    safe_rel = _validate_git_rel_file(repo, rel_file)
    if lessons_path is not None:
        # Both reading (which acquires a sibling .lock) and recording touch files next to lessons_path.
        lexical = Path.cwd() / lessons_path
        targets = (lexical.resolve(), lexical.parent.resolve() / lexical.name)
        if any(target.is_relative_to(repo) for target in targets):
            raise ValueError("Lessons ledger must be outside the repository")

    blobs: list[bytes] = []
    for rev in (before_rev, after_rev):
        if killswitch is not None:
            killswitch.assert_alive("diff", "git show")
        blobs.append(_git_show_bytes(repo, rev, safe_rel))

    if killswitch is not None:
        killswitch.assert_alive("diff", "start")
    name = PurePosixPath(safe_rel).name
    v1_sha, v1_text, v1_status, _ = _ingest_doc_bytes(blobs[0], "DIFF_BEFORE", f"{before_rev}:{safe_rel}")
    v2_sha, v2_text, v2_status, _ = _ingest_doc_bytes(blobs[1], "DIFF_AFTER", f"{after_rev}:{safe_rel}")
    default_run_id = re.sub(r"[^A-Za-z0-9._:@/-]", "_", f"{safe_rel}@{git_range}")[-128:]
    temp_ctx = (
        _pin_external_tempdir(repo, extra_dir=(Path.cwd() / lessons_path).parent)
        if lessons_path is not None
        else contextlib.nullcontext()
    )
    with temp_ctx:
        report = _run_claim_diff_ingested(
            before_name=name,
            v1_sha=v1_sha,
            v1_text=v1_text,
            v1_status=v1_status,
            after_name=name,
            v2_sha=v2_sha,
            v2_text=v2_text,
            v2_status=v2_status,
            strict=strict_walkbacks,
            lessons_path=lessons_path,
            record_lessons=record_lessons,
            run_id=run_id or default_run_id,
            escalation_threshold=escalation_threshold,
        )
    report.update(
        {"git_range": git_range, "before_rev": before_rev, "after_rev": after_rev, "rel_file": safe_rel}
    )
    return report


# --- Zero-JS Silent-Walkback Matrix ---

_MATRIX_CSS = (
    "body{margin:0;background:#FAF8F3;color:#1A1917;font:16px/1.55 Georgia,'Times New Roman',serif;}"
    ".page{max-width:1180px;margin:0 auto;padding:28px 24px 56px;}"
    "header{border-top:4px solid #1A1917;border-bottom:3px double #1A1917;padding:12px 0;margin-bottom:16px;}"
    ".kicker{font:700 .75rem system-ui,sans-serif;letter-spacing:.12em;text-transform:uppercase;color:#8B1E1E;}"
    "h1{margin:4px 0 0;font-size:1.9rem;line-height:1.15;}"
    ".meta{font:.8rem ui-monospace,Menlo,monospace;color:#4A463E;overflow-wrap:anywhere;}"
    ".counters{display:flex;flex-wrap:wrap;gap:10px;margin:14px 0;padding:0;list-style:none;}"
    ".counters li{border:1px solid #D6CFC0;border-left:4px solid #8B1E1E;background:#FFFDF8;padding:6px 12px;"
    "font:.8rem ui-monospace,Menlo,monospace;}"
    "table{width:100%;border-collapse:collapse;background:#FFFDF8;table-layout:fixed;}"
    "th,td{border:1px solid #D6CFC0;padding:8px 10px;vertical-align:top;text-align:left;overflow-wrap:anywhere;}"
    "th{font:700 .75rem system-ui,sans-serif;letter-spacing:.08em;text-transform:uppercase;"
    "border-bottom:2px solid #1A1917;}"
    ".cat{display:block;font:700 .74rem ui-monospace,Menlo,monospace;color:#8B1E1E;}"
    ".info .cat{color:#166534;}"
    ".ln{display:block;font:.74rem ui-monospace,Menlo,monospace;color:#59554D;}"
    "@media (max-width:760px){table{table-layout:auto;font-size:.85rem;}.page{padding:16px 10px 40px;}}"
)


def render_claim_diff_html(report: dict[str, Any]) -> str:
    """Render a standalone zero-JS Silent-Walkback Matrix for a ``run_claim_diff`` report."""

    def esc(value: object) -> str:
        return html.escape(str(value), quote=True)

    def side(line: object, clause: object) -> str:
        if not clause:
            return "<td><span class='ln'>&mdash;</span></td>"
        label = f"L{line}" if line is not None else "L?"
        return f"<td><span class='ln'>{esc(label)}</span>{esc(clause)}</td>"

    rows: list[str] = []
    for change in report.get("changes") or []:
        if not isinstance(change, dict):
            continue
        row_cls = "info" if change.get("category") == "DISCLOSED_CORRECTION" else "flag"
        details = change.get("details") if isinstance(change.get("details"), dict) else {}
        shift_items = "".join(
            f"<span class='ln'>{esc(s.get('before_raw', ''))} &rarr; {esc(s.get('after_raw', ''))}</span>"
            for s in details.get("numeric_shifts") or []
            if isinstance(s, dict)
        )
        rows.append(
            f"<tr class='{row_cls}'>"
            f"<td><span class='cat'>{esc(change.get('category', ''))}</span>"
            f"<span class='ln'>{esc(change.get('severity', ''))}</span></td>"
            f"{side(change.get('v1_line'), change.get('v1_clause'))}"
            f"{side(change.get('v2_line'), change.get('v2_clause'))}"
            f"<td>{esc(change.get('summary', ''))}{shift_items}</td>"
            "</tr>"
        )
    table_body = "".join(rows) or (
        "<tr><td colspan='4'>No walkbacks, dropped commitments, or numeric shifts detected.</td></tr>"
    )

    counts = report.get("category_counts") if isinstance(report.get("category_counts"), dict) else {}
    counters = [
        ("Silent issues", report.get("silent_issue_count", 0)),
        *sorted(counts.items()),
        ("Before clauses", report.get("v1_clauses", 0)),
        ("After clauses", report.get("v2_clauses", 0)),
    ]
    counters_html = "".join(f"<li>{esc(label)}: <strong>{esc(value)}</strong></li>" for label, value in counters)

    git_html = ""
    if report.get("git_range"):
        git_html = (
            f"<p class='meta'>Git range <code>{esc(report.get('git_range'))}</code> · "
            f"File <code>{esc(report.get('rel_file', ''))}</code></p>"
        )
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        '<meta http-equiv="Content-Security-Policy" '
        "content=\"default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; script-src 'none'\">"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<title>Silent-Walkback Matrix</title>"
        f"<style>{_MATRIX_CSS}</style></head><body><div class='page'>"
        "<header><div class='kicker'>Editorial Beast · Diff of Commitments</div>"
        "<h1>Silent-Walkback Matrix</h1></header>"
        f"{git_html}"
        f"<p class='meta'>Before <code>{esc(report.get('before_name', ''))}</code> · SHA-256 "
        f"<code>{esc(report.get('before_sha256', ''))}</code><br>"
        f"After <code>{esc(report.get('after_name', ''))}</code> · SHA-256 "
        f"<code>{esc(report.get('after_sha256', ''))}</code></p>"
        f"<ul class='counters'>{counters_html}</ul>"
        "<table><thead><tr><th>Category / Severity</th><th>Before (Line &amp; Clause)</th>"
        "<th>After (Line &amp; Clause)</th><th>Summary / Details</th></tr></thead>"
        f"<tbody>{table_body}</tbody></table>"
        "</div></body></html>\n"
    )
