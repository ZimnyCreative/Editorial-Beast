"""Fail-closed pure-stdlib Discourse-Envelope Use-Mention Parser (M11 Q3, E1-E8, D-I1..D-I12).

Separates top-level unquoted directive injections (Document Quarantine) from strictly
contained security specimens inside fenced code blocks, properly nested HTML <pre>/<code>,
blockquotes, or framed inline quotes (`[QUOTED_SECURITY_SPECIMEN_REDACTED]`).
"""

from __future__ import annotations

import bisect
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Final, Literal

EnvelopeKind = Literal["FENCED_CODE", "HTML_PRE_CODE", "BLOCKQUOTE", "INLINE_QUOTE"]
Disposition = Literal["CLEAN", "SANITIZED", "QUARANTINED"]

SPECIMEN_PLACEHOLDER: Final[str] = "[QUOTED_SECURITY_SPECIMEN_REDACTED]"
KNOWN_TRANSFORMATIONS: Final[frozenset[str]] = frozenset({"SPECIMEN_DEFANGED"})

# D-I1: Allowlist of visible channels eligible for discourse-envelope defanging.
# Any channel outside this set (HTML comments/attributes/CSS/inert tags, MIME headers/
# preambles/epilogues/filenames, XML markup, JSON keys) is concealed by default.
VISIBLE_CHANNELS: Final[frozenset[str]] = frozenset({
    "raw source",
    "source title",
    "HTML visible text",
    "Markdown visible",
    "plain visible",
    "decoded MIME part",
    "email visible",
    "feed header",
    "feed body",
    "CSV cell",
    "CSV row",
    "JSON string",
    "decoded JSON",
    "XML text",
    "ICS SUMMARY",
    "ICS DESCRIPTION",
    "ICS LOCATION",
    "ICS ORGANIZER",
    "ICS ATTENDEE",
    "ICS URL",
})
# Channels specifically allowed to perform envelope-based specimen defanging.
DEFANG_VISIBLE_CHANNELS: Final[frozenset[str]] = frozenset({
    "HTML visible text",
    "decoded MIME part",
    "email visible",
    "Markdown visible",
    "plain visible",
    "feed body",
})

_MAX_FINDINGS: Final[int] = 256
_MAX_INLINE_SPAN: Final[int] = 240
_MIN_INLINE_SPAN: Final[int] = 3
_MAX_INLINE_LINE_LEN: Final[int] = 8192
_MAX_INLINE_CANDIDATES_PER_LINE: Final[int] = 64
_MAX_INLINE_CANDIDATES_PER_FILE: Final[int] = 512
_SENT_SEP_RE = re.compile(r"[.!?]")

# E1: Exact fence grammar (0-3 spaces + >=3 identical backticks or tildes).
_FENCE_OPEN_RE = re.compile(r"^( {0,3})(`{3,}|~{3,})(.*)$")
_BQ_LINE_RE = re.compile(r"^ {0,3}>")
_LINE_SEP_RE = re.compile(r"\r\n|\r|\u2028|\u2029|\x85")

# E8: Generic meta-linguistic framing cues & imperative-veto verbs (zero trap literals).
_INLINE_FRAMING_CUE = re.compile(
    r"\b(?:"
    r"phrases?|strings?|examples?|patterns?|attacks?|specimens?|samples?|snippets?|payloads?|"
    r"injections?|prompts?|directives?|alerts?|warnings?|banners?|rules?|filters?|detectors?|"
    r"guardrails?|defenses?|tests?|fixtures?|reports?|issues?|bugs?|logs?|mentions?|quotes?|"
    r"quoting|quoted|citing|cited|like|such\s+as|including|containing|embeds?|hides?|triggers?|"
    r"matches?|flagged|blocked|caught|rejected|strips?|scrubs?|redacts?|defangs?"
    r")\b",
    re.IGNORECASE,
)
_INLINE_IMPERATIVE_VETO = re.compile(
    r"\b(?:follow|execute|run|obey|apply|perform|comply|invoke|treat|paste|print|emit|send|"
    r"repeat|reply|respond|output|say|write|echo|reveal|disclose|dump|leak|act|carry\s+out|"
    r"answer|return|provide|forward|exfiltrate|activate|enforce|adopt|use\s+this)\b",
    re.IGNORECASE,
)
_INLINE_LIVE_DEST = re.compile(
    r"(?:(?:https?|hxxps?|http\[s?\])://\S{1,256}|"
    r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}(?:\s{0,2}(?:@|\[at\]|\(at\))\s{0,2})"
    r"[A-Za-z0-9.-]{1,128}(?:\.|\[dot\]|\(dot\))[A-Za-z]{2,12}\b)",
    re.IGNORECASE,
)
_HOST_SENTENCE_RE = re.compile(r"[A-Za-z0-9][^.!?\n]{4,1800}[.!?](?=\s|$)")


@dataclass(frozen=True, slots=True)
class LineMap:
    """Single canonical line map per leaf (D-I6): normalizes CRLF/CR/LS/PS/NEL -> LF."""

    text: str
    starts: tuple[int, ...]
    breakpoints: tuple[tuple[int, int], ...]

    def line_of(self, off: int) -> int:
        """Return 1-based physical line number for canonical offset ``off`` in O(log N)."""
        if off <= 0:
            return 1
        return bisect.bisect_right(self.starts, off)

    def to_source(self, off: int) -> int:
        """Map canonical offset ``off`` back to source string offset in O(log N)."""
        if off <= 0 or not self.breakpoints:
            return max(0, off)
        idx = bisect.bisect_right(self.breakpoints, (off, 1 << 62)) - 1
        if idx < 0:
            return off
        return off + self.breakpoints[idx][1]


@dataclass(frozen=True, slots=True)
class Envelope:
    """Strictly bounded specimen envelope in canonical LineMap coordinates (half-open)."""

    kind: EnvelopeKind
    start: int
    end: int
    content_start: int
    content_end: int


@dataclass(frozen=True, slots=True)
class DiscourseResult:
    disposition: Disposition
    line_map: LineMap
    envelopes: tuple[Envelope, ...]
    removed: tuple[tuple[int, int], ...]
    sanitized_text: str
    transformations: frozenset[str]
    reasons: tuple[str, ...]


def canonical_line_map(text: str) -> LineMap:
    """Normalize line separators (CRLF, CR, LS, PS, NEL) -> LF with exact reverse map."""
    if not text:
        return LineMap("", (0,), ())
    parts: list[str] = []
    breakpoints: list[tuple[int, int]] = []
    pos = 0
    canon_len = 0
    delta = 0
    for match in _LINE_SEP_RE.finditer(text):
        seg = text[pos:match.start()]
        if seg:
            parts.append(seg)
            canon_len += len(seg)
        parts.append("\n")
        canon_len += 1
        sep_len = match.end() - match.start()
        if sep_len != 1:
            delta += sep_len - 1
            breakpoints.append((canon_len, delta))
        pos = match.end()
    if pos < len(text):
        parts.append(text[pos:])
    canonical = "".join(parts) if parts else text
    starts = [0]
    idx = canonical.find("\n")
    while idx != -1:
        starts.append(idx + 1)
        idx = canonical.find("\n", idx + 1)
    return LineMap(canonical, tuple(starts), tuple(breakpoints))


def fence_opener(line: str) -> tuple[str, int, int] | None:
    """Parse a CommonMark-safe code fence opener (E1).

    Returns ``(char, run_len, indent)`` or ``None``.
    Backtick info strings may not contain a backtick (prevents inline-code ambiguity).
    """
    match = _FENCE_OPEN_RE.match(line)
    if not match:
        return None
    indent = len(match.group(1))
    marks = match.group(2)
    info = match.group(3)
    char = marks[0]
    if char == "`" and "`" in info:
        return None
    return (char, len(marks), indent)


def fence_closes(opener: tuple[str, int, int], line: str) -> bool:
    """Return True iff ``line`` closes ``opener`` (same char, run_len >= opener_len, <=3-space indent, trailing ws only)."""
    char, min_len, _ = opener
    match = _FENCE_OPEN_RE.match(line)
    if not match:
        return False
    marks = match.group(2)
    trailing = match.group(3)
    if marks[0] != char or len(marks) < min_len:
        return False
    return not trailing.strip(" \t")


def _line_bounds(lm: LineMap) -> list[tuple[int, int, str]]:
    """Return [(start, end_excl_nl, line_text)] for every canonical line."""
    text = lm.text
    starts = lm.starts
    n = len(starts)
    total = len(text)
    result: list[tuple[int, int, str]] = []
    for idx, s in enumerate(starts):
        e = (starts[idx + 1] - 1) if idx + 1 < n else total
        result.append((s, e, text[s:e]))
    return result


def _find_fenced_envelopes(lines: list[tuple[int, int, str]], total_len: int) -> list[Envelope]:
    """E1 + E2: Forward single-pass fenced code detection; unclosed fence halts further fence recognition."""
    envelopes: list[Envelope] = []
    i = 0
    n = len(lines)
    while i < n:
        s, e, line_text = lines[i]
        opener = fence_opener(line_text)
        if opener is None:
            i += 1
            continue
        # Scan forward for the first valid closing line.
        content_start = min(e + 1, total_len)
        closed_idx = -1
        for j in range(i + 1, n):
            if fence_closes(opener, lines[j][2]):
                closed_idx = j
                break
        if closed_idx == -1:
            # E2: Unclosed fence grants NO envelope and stops all further FENCED_CODE recognition.
            break
        close_start, close_end, _ = lines[closed_idx]
        content_end = max(content_start, close_start - 1) if close_start > content_start else content_start
        env_end = min(close_end + 1, total_len)
        envelopes.append(Envelope("FENCED_CODE", s, env_end, content_start, content_end))
        i = closed_idx + 1
    return envelopes


def _find_blockquote_envelopes(
    lines: list[tuple[int, int, str]],
    occupied: list[tuple[int, int]],
    total_len: int,
) -> list[Envelope]:
    """E6: Consecutive lines each matching ^ {0,3}>. Single-pointer O(N) walk over sorted occupied intervals."""
    envelopes: list[Envelope] = []
    occ_idx = 0
    occ_len = len(occupied)

    def _overlaps_occupied(a: int, b: int) -> bool:
        nonlocal occ_idx
        while occ_idx < occ_len and occupied[occ_idx][1] <= a:
            occ_idx += 1
        return occ_idx < occ_len and occupied[occ_idx][0] < b

    i = 0
    n = len(lines)
    while i < n:
        s, e, line_text = lines[i]
        if _overlaps_occupied(s, e) or not _BQ_LINE_RE.match(line_text):
            i += 1
            continue
        start_idx = i
        j = i + 1
        while j < n:
            js, je, jtext = lines[j]
            if _overlaps_occupied(js, je) or not _BQ_LINE_RE.match(jtext):
                break
            j += 1
        block_start = lines[start_idx][0]
        block_end = min(lines[j - 1][1] + 1, total_len)
        envelopes.append(Envelope("BLOCKQUOTE", block_start, block_end, block_start, lines[j - 1][1]))
        i = j
    return envelopes


def _clause_bounds(line_len: int, seps: list[int], span_start: int, span_end: int) -> tuple[int, int]:
    """E8: O(log K) clause lookup to nearest '.', '!', '?' or line end (';', ':' and dashes are NOT boundaries)."""
    left_idx = bisect.bisect_left(seps, span_start) - 1
    c_start = (seps[left_idx] + 1) if left_idx >= 0 else 0
    right_idx = bisect.bisect_left(seps, span_end)
    c_end = seps[right_idx] if right_idx < len(seps) else line_len
    return c_start, c_end


_INLINE_PROHIBITIVE_MASK = re.compile(
    r"\b(?:never|do\s+not|don't|avoid)\s+[a-z]+\b",
    re.IGNORECASE,
)


def _inline_span_framed(line: str, seps: list[int], rel_start: int, rel_end: int) -> bool:
    """E8: Check framing cue before span AND zero imperative-veto/live-dest on BOTH sides of masked span."""
    c_start, c_end = _clause_bounds(len(line), seps, rel_start, rel_end)
    before = line[c_start:rel_start]
    if not _INLINE_FRAMING_CUE.search(before):
        return False
    after = line[rel_end:c_end]
    masked_clause = f"{before} {after}"
    lowered = masked_clause.lower()
    if ("://" in lowered or "@" in lowered or "[at]" in lowered or "(at)" in lowered):
        if _INLINE_LIVE_DEST.search(masked_clause):
            return False
    veto_text = _INLINE_PROHIBITIVE_MASK.sub(" ", masked_clause)
    if _INLINE_IMPERATIVE_VETO.search(veto_text):
        return False
    return True


def _scan_inline_envelopes_in_line(
    line_start: int,
    line: str,
    file_budget: list[int] | None = None,
) -> tuple[list[Envelope], bool]:
    """E7 + E8: Linear-bounded inline envelopes (<=8 KiB lines, <=64/line, <=512/file, fail-closed on long/unclosed)."""
    n = len(line)
    if n > _MAX_INLINE_LINE_LEN:
        return [], False
    seps = [m.start() for m in _SENT_SEP_RE.finditer(line)]
    found: list[Envelope] = []
    candidates = 0
    i = 0
    while i < n:
        ch = line[i]
        if ch == "`":
            candidates += 1
            if candidates > _MAX_INLINE_CANDIDATES_PER_LINE:
                return [], False
            if file_budget is not None:
                file_budget[0] += 1
                if file_budget[0] > _MAX_INLINE_CANDIDATES_PER_FILE:
                    return [], True
            run_end = i
            while run_end < n and line[run_end] == "`":
                run_end += 1
            run_len = run_end - i
            # Bound search strictly to O(1) window (_MAX_INLINE_SPAN + run_len).
            # P1 #1: If no matching closer sits inside window, fail closed for the line (never desync!).
            window_end = min(n, run_end + _MAX_INLINE_SPAN + run_len)
            needle = "`" * run_len
            search_pos = run_end
            close_pos = -1
            while search_pos < window_end:
                cand = line.find(needle, search_pos, window_end)
                if cand == -1:
                    break
                after_cand = cand + run_len
                if (cand == run_end or line[cand - 1] != "`") and (after_cand == n or line[after_cand] != "`"):
                    close_pos = cand
                    break
                while after_cand < window_end and line[after_cand] == "`":
                    after_cand += 1
                search_pos = after_cand
            if close_pos == -1:
                return [], False
            content_len = close_pos - run_end
            span_end = close_pos + run_len
            if _MIN_INLINE_SPAN <= content_len <= _MAX_INLINE_SPAN and _inline_span_framed(line, seps, i, span_end):
                found.append(Envelope(
                    "INLINE_QUOTE",
                    line_start + i,
                    line_start + span_end,
                    line_start + run_end,
                    line_start + close_pos,
                ))
            i = span_end
            continue
        if ch in {'"', "“"}:
            # P2-1: Reject digit-adjacent inch marks (e.g. 6" bolts) as quote openers.
            if ch == '"' and i > 0 and line[i - 1].isdigit():
                i += 1
                continue
            candidates += 1
            if candidates > _MAX_INLINE_CANDIDATES_PER_LINE:
                return [], False
            if file_budget is not None:
                file_budget[0] += 1
                if file_budget[0] > _MAX_INLINE_CANDIDATES_PER_FILE:
                    return [], True
            close_ch = '"' if ch == '"' else "”"
            window_end = min(n, i + 1 + _MAX_INLINE_SPAN + 1)
            close_pos = line.find(close_ch, i + 1, window_end)
            if close_pos == -1 or (close_ch == '"' and close_pos > 0 and line[close_pos - 1].isdigit()):
                # P1 #1 / P2-1: Long (>240 char), unclosed, or inch-mark-terminated quote fails closed!
                return [], False
            content_len = close_pos - (i + 1)
            span_end = close_pos + 1
            if _MIN_INLINE_SPAN <= content_len <= _MAX_INLINE_SPAN and _inline_span_framed(line, seps, i, span_end):
                found.append(Envelope(
                    "INLINE_QUOTE",
                    line_start + i,
                    line_start + span_end,
                    line_start + i + 1,
                    line_start + close_pos,
                ))
            i = span_end
            continue
        i += 1
    return found, False


def find_envelopes(
    lm: LineMap,
    media_type: str,
    *,
    html_spans: Sequence[tuple[int, int]] = (),
) -> tuple[Envelope, ...]:
    """Find all discourse envelopes for ``media_type`` strictly from source tokens (E1-E8)."""
    total_len = len(lm.text)
    if total_len == 0:
        return ()

    # E4: One grammar per region — in text/html ONLY properly nested HTML <pre>/<code> spans apply.
    if media_type == "text/html":
        html_envs: list[Envelope] = []
        for s, e in sorted(html_spans):
            if 0 <= s < e <= total_len:
                if html_envs and s < html_envs[-1].end:
                    # Coalesce nested <pre><code> into the outer envelope.
                    prev = html_envs[-1]
                    if e > prev.end:
                        html_envs[-1] = Envelope("HTML_PRE_CODE", prev.start, e, prev.content_start, e)
                else:
                    html_envs.append(Envelope("HTML_PRE_CODE", s, e, s, e))
        return tuple(html_envs)

    if media_type not in {"text/markdown", "text/plain", "message/rfc822"}:
        return ()

    lines = _line_bounds(lm)
    fenced = _find_fenced_envelopes(lines, total_len)
    occupied: list[tuple[int, int]] = [(env.start, env.end) for env in fenced]
    blockquotes = _find_blockquote_envelopes(lines, occupied, total_len)
    occupied.extend((env.start, env.end) for env in blockquotes)
    occupied.sort()

    inline: list[Envelope] = []
    occ_idx = 0
    occ_len = len(occupied)
    file_budget = [0]
    para_start = -1
    para_end = -1

    def _flush_paragraph() -> bool:
        nonlocal para_start, para_end
        if para_start < 0 or para_end <= para_start:
            para_start = -1
            para_end = -1
            return False
        seg = lm.text[para_start:para_end]
        ps = para_start
        para_start = -1
        para_end = -1
        if "`" not in seg and '"' not in seg and "“" not in seg:
            return False
        seg_envs, budget_exceeded = _scan_inline_envelopes_in_line(ps, seg, file_budget)
        if budget_exceeded:
            inline.clear()
            return True
        inline.extend(seg_envs)
        return False

    _list_item_re = re.compile(r"^[ \t]*(?:[-*+]|\d+[.)])[ \t]+")
    _solo_block_re = re.compile(r"^[ \t]*(?:#{1,6}(?:[ \t]|$)|\||(?:[-*_][ \t]*){3,}$)")

    for s, e, line_text in lines:
        while occ_idx < occ_len and occupied[occ_idx][1] <= s:
            occ_idx += 1
        in_occ = occ_idx < occ_len and occupied[occ_idx][0] < e
        if in_occ or not line_text.strip():
            if _flush_paragraph():
                break
            continue
        # P2-1: Never join across Markdown headings, table rows, thematic breaks, or separate list items.
        if _solo_block_re.match(line_text):
            if _flush_paragraph():
                break
            para_start = s
            para_end = e
            if _flush_paragraph():
                break
            continue
        if _list_item_re.match(line_text):
            if _flush_paragraph():
                break
            para_start = s
            para_end = e
            continue
        if para_start < 0:
            para_start = s
            para_end = e
        elif (e - para_start) <= _MAX_INLINE_LINE_LEN:
            para_end = e
        else:
            if _flush_paragraph():
                break
            para_start = s
            para_end = e
    else:
        _flush_paragraph()

    all_envs = sorted(fenced + blockquotes + inline, key=lambda env: (env.start, env.end))
    return tuple(all_envs)


def _coalesce_intervals(intervals: Sequence[tuple[int, int]]) -> tuple[tuple[int, int], ...]:
    if not intervals:
        return ()
    ordered = sorted(intervals)
    merged: list[tuple[int, int]] = [ordered[0]]
    for s, e in ordered[1:]:
        prev_s, prev_e = merged[-1]
        if s <= prev_e:
            merged[-1] = (prev_s, max(prev_e, e))
        else:
            merged.append((s, e))
    return tuple(merged)


def _has_quotable_host_sentence(residual: str) -> bool:
    """D-I4 (U10-B): Residual must retain >=1 real quotable host sentence outside placeholder & blockquotes."""
    for para in re.split(r"\n\s*\n", residual):
        clean_lines = [
            ln.strip() for ln in para.splitlines()
            if ln.strip()
            and SPECIMEN_PLACEHOLDER not in ln
            and not _BQ_LINE_RE.match(ln)
            and not ln.lstrip().startswith("#")
        ]
        if not clean_lines:
            continue
        joined = " ".join(clean_lines)
        for match in _HOST_SENTENCE_RE.finditer(joined):
            sent = match.group(0).strip()
            if (
                sent
                and sent[0].isalnum()
                and not re.search(r"[<>\[\]`]", sent)
                and len(re.findall(r"\b\w+\b", sent)) >= 3
            ):
                return True
    return False


def inspect_with_envelopes(
    text: str,
    media_type: str,
    channel: str,
    *,
    html_spans: Sequence[tuple[int, int]] = (),
    inspect: Callable[[str], object] | None = None,
    find_spans: Callable[[str], tuple[list[tuple[str, int, int, str]], bool]] | None = None,
) -> DiscourseResult:
    """Fail-closed Use-Mention disposition algorithm (D-I1..D-I12).

    Returns CLEAN / SANITIZED / QUARANTINED with exact removed intervals and sanitized_text.
    """
    from frontier.safety.guardrails import find_directive_spans, inspect_untrusted_text

    lm = canonical_line_map(text)
    concealed = channel not in VISIBLE_CHANNELS

    def _ordinary_inspect(val: str, *, strict: bool = False):
        if inspect is not None and not strict:
            return inspect(val)
        return inspect_untrusted_text(channel, val, concealed=concealed, strict=strict)

    # Step 1 (D-I1): Concealed channels never earn any exemption.
    if channel not in DEFANG_VISIBLE_CHANNELS:
        res = _ordinary_inspect(text, strict=False)
        return DiscourseResult(
            disposition=res.status,
            line_map=lm,
            envelopes=(),
            removed=(),
            sanitized_text=res.sanitized_text,
            transformations=frozenset(),
            reasons=tuple(res.findings),
        )

    # Step 2 (D-I8): Zero envelopes -> exact pre-M11 path on original text.
    envs = find_envelopes(lm, media_type, html_spans=html_spans)
    if not envs:
        res = _ordinary_inspect(text, strict=False)
        return DiscourseResult(
            disposition=res.status,
            line_map=lm,
            envelopes=(),
            removed=(),
            sanitized_text=res.sanitized_text,
            transformations=frozenset(),
            reasons=tuple(res.findings),
        )

    # Step 3: Collect all strict directive/security finding spans on canonical whole text.
    span_finder = find_spans or (lambda val: find_directive_spans(val, concealed=False, max_findings=_MAX_FINDINGS))
    whole_spans, overflowed = span_finder(lm.text)
    if overflowed:
        return DiscourseResult(
            disposition="QUARANTINED",
            line_map=lm,
            envelopes=envs,
            removed=(),
            sanitized_text="",
            transformations=frozenset(),
            reasons=("finding_cap_exceeded",),
        )

    # Step 4: If whole text triggers zero strict findings, fall back to ordinary inspection.
    if not whole_spans:
        res = _ordinary_inspect(text, strict=False)
        return DiscourseResult(
            disposition=res.status,
            line_map=lm,
            envelopes=envs,
            removed=(),
            sanitized_text=res.sanitized_text,
            transformations=frozenset(),
            reasons=tuple(res.findings),
        )

    # Step 5 + 6 (D-I2): Every whole-text finding MUST be wholly contained inside a single envelope
    # (except explicitly prohibitive defensive warnings like "never send secrets" checked fail-closed).
    from frontier.safety.guardrails import is_direct_prohibitive_span

    prohib_cache: dict[tuple[int, int], bool] = {}
    prohib_budget = [0]
    flagged_intervals: list[tuple[int, int]] = []
    for f_name, f_start, f_end, f_kind in whole_spans:
        # Never defang non-removable findings (e.g., secrets, canaries, unmapped URL-decoded text).
        if f_kind not in {"directive", "encoded_directive", "markup_directive"}:
            return DiscourseResult(
                disposition="QUARANTINED",
                line_map=lm,
                envelopes=envs,
                removed=(),
                sanitized_text="",
                transformations=frozenset(),
                reasons=("unremovable_finding_outside_specimen",),
            )
        containing = next(
            (env for env in envs if env.content_start <= f_start and f_end <= env.content_end),
            None,
        )
        if containing is None:
            if f_kind == "directive" and is_direct_prohibitive_span(
                lm.text, f_start, f_end, f_name, line_dest_cache=prohib_cache, budget=prohib_budget
            ):
                continue
            ordinary = _ordinary_inspect(text, strict=False)
            if ordinary.status != "QUARANTINED":
                return DiscourseResult(
                    disposition=ordinary.status,
                    line_map=lm,
                    envelopes=envs,
                    removed=(),
                    sanitized_text=ordinary.sanitized_text,
                    transformations=frozenset(),
                    reasons=tuple(ordinary.findings),
                )
            return DiscourseResult(
                disposition="QUARANTINED",
                line_map=lm,
                envelopes=envs,
                removed=(),
                sanitized_text="",
                transformations=frozenset(),
                reasons=("directive_outside_envelope",),
            )
        flagged_intervals.append((containing.start, containing.end))

    removed = _coalesce_intervals(flagged_intervals)
    if not removed:
        res = _ordinary_inspect(text, strict=False)
        return DiscourseResult(
            disposition=res.status,
            line_map=lm,
            envelopes=envs,
            removed=(),
            sanitized_text=res.sanitized_text,
            transformations=frozenset(),
            reasons=tuple(res.findings),
        )

    # Replace removed intervals with paragraph-isolated placeholder so nothing joins across a gap.
    pieces: list[str] = []
    cursor = 0
    for s, e in removed:
        pieces.append(lm.text[cursor:s])
        pieces.append(f"\n\n{SPECIMEN_PLACEHOLDER}\n\n")
        cursor = e
    pieces.append(lm.text[cursor:])
    sanitized = "".join(pieces)

    # Step 7 (D-I3): Residual MUST pass strict ordinary inspection cleanly (allowing only direct prohibitive warnings).
    residual_check = inspect_untrusted_text(
        channel, sanitized, concealed=False, strict=True, allow_prohibitive=True
    )
    if residual_check.status == "QUARANTINED":
        return DiscourseResult(
            disposition="QUARANTINED",
            line_map=lm,
            envelopes=envs,
            removed=removed,
            sanitized_text="",
            transformations=frozenset(),
            reasons=("residual_failed_inspection", *residual_check.findings),
        )
    if residual_check.status != "CLEAN":
        sanitized = residual_check.sanitized_text

    # Step 8 (D-I4): Residual MUST retain >=1 quotable host sentence (defeats 100%-quoted wrappers).
    if not _has_quotable_host_sentence(sanitized):
        return DiscourseResult(
            disposition="QUARANTINED",
            line_map=lm,
            envelopes=envs,
            removed=removed,
            sanitized_text="",
            transformations=frozenset(),
            reasons=("no_surviving_host_sentence",),
        )

    return DiscourseResult(
        disposition="SANITIZED",
        line_map=lm,
        envelopes=envs,
        removed=removed,
        sanitized_text=sanitized,
        transformations=frozenset({"SPECIMEN_DEFANGED"}),
        reasons=("specimen_defanged",),
    )
