"""Human-ear prose desk: deterministic tells of machine prose posing as great writing.

A veteran copy desk strikes certain moves on sight. None of them is wrong once.
Together they are the sound of a model imitating a magazine writer: the staged
contrast ("isn't X, it's Y"), the participle that tacks significance onto a
sentence that already ended (", underscoring ..."), the throat-clearing opener,
the self-praise, and above all a cadence that never changes gear. Reporters who
have done the legwork vary sentence length because the material forces it: a
long sentence carries the qualifications, a short one carries the number.

This module is pure stdlib and has two halves.

1. Phrase tells: high-precision patterns, each with a desk note.
2. Cadence and texture: sentence-length spread (burstiness), the share of
   sentences parked in the 18-22 word band, the longest run of same-gear
   sentences, em-dash density, and abstraction versus concrete anchors.

``lint_prose_craft`` returns a ``CraftReport`` with findings, metrics, a
0-100 score and a verdict. ``phrase_tells`` exposes the phrase half for the
existing editorial audit. Run ``python3 -m frontier.craft FILE ...`` for a
plain-text desk report (exit 1 when any file fails).
"""

from __future__ import annotations

import math
import re
import sys
from dataclasses import dataclass, field

__all__ = [
    "CraftFinding",
    "CraftReport",
    "cadence_metrics",
    "lint_prose_craft",
    "phrase_tells",
    "prose_paragraphs",
    "split_sentences",
]

_WORD = re.compile(r"[A-Za-z0-9$£€%](?:[’'.,-]?[A-Za-z0-9$£€%])*")
_DASH = re.compile(r"—|–(?=\s)|(?<=\s)–|(?<=\w)--(?=\w)|\s--\s")
_FENCE_OPEN = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
_LIST_OR_TABLE = re.compile(r"^\s*(?:[-+*]\s|\d+[.)]\s|>\s?|\|)")
_HEADING = re.compile(r"^\s*#{1,6}\s")
_BLOCKQUOTE = re.compile(r"^\s*>")
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_HTML_LINE = re.compile(r"^\s*<[^>]+>\s*$")
_HSPACE = re.compile(r"[ \t\f\v\r\u00a0]+")
_LINK = re.compile(r"!?\[([^\[\]\n]{0,300})\]\([^()\n]{0,500}\)")
_INLINE_CODE = re.compile(r"`[^`\n]+`")
_EMPHASIS_PATTERNS = (
    re.compile(r"\*\*(?=\S)([^*\n]*?\S)\*\*"),
    re.compile(r"__(?=\S)([^_\n]*?\S)__"),
    re.compile(r"\*(?=\S)([^*\n]*?\S)\*"),
    re.compile(r"(?<!\w)_(?=\S)([^_\n]*?\S)_(?!\w)"),
)
_QUOTED = re.compile(
    r"“[^“”]{0,2500}”|\"[^\"]{0,2500}\"|"
    r"(?<!\w)‘(?:[^‘’\n]|(?<=\w)’(?=\w)|"
    r"(?<=[sS])’(?=\s+(?!(?:at|in|on|to|for|with|by|from|of|and|or|but|as|is|was|were|are|has|had|said|wrote|noted|added|asked|told|called)\b)[a-z])){0,600}’(?!\w)|"
    r"(?<![\w'])'(?:[^'\n]|(?<=\w)'(?=\w)|"
    r"(?<=[sS])'(?=\s+(?!(?:at|in|on|to|for|with|by|from|of|and|or|but|as|is|was|were|are|has|had|said|wrote|noted|added|asked|told|called)\b)[a-z])){3,400}'(?![\w'])"
)
_ABBREV = re.compile(
    r"\b(?:Mr|Mrs|Ms|Dr|St|Mt|Gen|Gov|Sen|Rep|Rev|Capt|Col|Lt|Jr|Sr|Inc|Co|Corp|Ltd|No|vs|etc|"
    r"Jan|Feb|Mar|Apr|Jun|Jul|Aug|Sept?|Oct|Nov|Dec|e\.g|i\.e|U\.S|a\.m|p\.m)\.",
)
_SENTENCE_SPLIT = re.compile(r"(?<=[.!?])[\"”’)\]]*\s+(?=[\"“‘(\[]*[A-Z0-9$£€])")


@dataclass(frozen=True)
class CraftFinding:
    category: str
    excerpt: str
    note: str


@dataclass(frozen=True)
class CraftReport:
    findings: tuple[CraftFinding, ...]
    metrics: dict[str, float]
    score: int
    verdict: str
    notes: tuple[str, ...] = field(default=())

    @property
    def passed(self) -> bool:
        return self.verdict == "HUMAN_EAR_PASS"

    @property
    def categories(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys(item.category for item in self.findings))


# --- Phrase tells -------------------------------------------------------------------------------
# Each rule: (category, pattern, desk note). Patterns run over author prose with quotations masked,
# so a source's own words are never charged to the writer.

_PHRASE_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "negative_parallelism",
        re.compile(
            r"\b(?:is|are|was|were|does|do|did)n['’]t[ \n](?:just[ \n]|merely[ \n]|only[ \n]|simply[ \n]|really[ \n])?"
            r"(?:about[ \n])?[^.;:!?\n—–]{1,60}?(?:[—–]|--|[;:,])[ \n]?(?:it|they|this|that|he|she)"
            r"(?:['’]s|['’]re| is| are| was| were)\b"
            r"|\b(?:it|this|that)(?:['’]s| is| was)[ \n]not[ \n](?:just[ \n]|merely[ \n]|only[ \n])?(?:about[ \n])?"
            r"[^.!?\n]{1,60}[.!?][ \n](?:it|this|that)(?:['’]s| is| was)\b"
            r"|\bnot[ \n](?:just|only|merely|simply)[ \n][^.;!?\n]{1,60}?,?[ \n]but[ \n](?:also[ \n])?",
            re.I,
        ),
        "Say what the thing is. The staged 'not X, but Y' reveal is the commonest machine flourish.",
    ),
    (
        "participial_tail",
        re.compile(
            r",\s+(?:thereby\s+|further\s+|effectively\s+)?(?:underscoring|highlighting|cementing|showcasing|"
            r"signal(?:l)?ing|reinforcing|emphasi[sz]ing|illustrating|solidifying|ensuring|demonstrating|"
            r"paving\s+the\s+way|setting\s+the\s+stage|marking\s+a|making\s+it\s+(?:a|an|the)\s+"
            r"(?:clear|powerful|compelling|essential|vital|key))\b[^.!?\n]{0,120}[.!?]",
            re.I,
        ),
        "The sentence already ended. Cut the trailing participle or give its claim its own sentence and evidence.",
    ),
    (
        "throat_clearing",
        re.compile(
            r"\b(?:in\s+a\s+world\s+(?:where|of)|at\s+its\s+(?:core|heart)\b|when\s+it\s+comes\s+to|"
            r"in\s+today['’]s\s+(?:\w+[-\s])?(?:\w+[-\s])?(?:world|age|era|landscape|climate)|"
            r"in\s+an\s+(?:era|age)\s+(?:of|where|when)|in\s+the\s+ever[-\s](?:evolving|changing)|"
            r"it['’]s\s+worth\s+noting|it\s+is\s+(?:worth\s+noting|important\s+to\s+(?:note|remember))|"
            r"now\s+more\s+than\s+ever|let['’]s\s+(?:dive|unpack|break\s+(?:it|this)\s+down)|"
            r"picture\s+this|imagine\s+a\s+world|the\s+reality\s+is|needless\s+to\s+say)\b",
            re.I,
        ),
        "Open on the specimen: the clause, the number, the person who decided. Cut the run-up.",
    ),
    (
        "self_praise",
        re.compile(
            r"\b(?:battle[-\s]tested(?!\s+(?:\w+\s+)?(?:troops|units?|soldiers|veterans|infantry|marines|sailors|pilots|crews?|brigades?|divisions?|battalions?|regiments?|commanders?|officers?|forces|armies|fighters)\b)|"
            r"groundbreaking(?!\s+(?:ceremon\w*|of|for|on|at|in|was|is|will|took|scheduled|held|began)\b)|"
            r"game[-\s]chang(?:er|ers|ing)|"
            r"cutting[-\s]edge(?!\s+of\s+(?:a|the|his|her|its)\s+(?:blade|knife|tool|plow|plough|chisel|saw|ax|axe)\b)|"
            r"state[-\s]of[-\s]the[-\s]art|world[-\s]class|best[-\s]in[-\s]class|industry[-\s]leading|"
            r"revolutioni[sz](?:e|es|ed|ing)|unparalleled|"
            r"next[-\s]generation\s+(?:ai|platform|solution|tool|agent|workflow|framework|architecture|capabilit(?:y|ies)|experience|engine|product|software|stack)s?\b|"
            r"supercharg(?:e|es|ed|ing)(?!\s+(?:\w+\s+)?(?:engines?|motors?|v6|v8|compressors?|turbines?)\b)|"
            r"blazing(?:ly)?[-\s]fast|lightning[-\s]fast|"
            r"effortlessly\s+(?:integrat|scal|deploy|automat|connect|orchestrat|handl|manag|streamlin)\w*|"
            r"effortless\s+(?:workflow|integration|scaling|onboarding|automation|deployment|setup|experience)s?\b|"
            r"seamlessly\b|"
            r"seamless\s+(?:integration|workflow|experience|transition|transformation|upgrade|platform|product|solution|tool|handoff|onboarding|collaboration|automation|orchestration|connectivity|deployment|migration|execution|ux)s?\b|"
            r"mission[-\s]critical|transformative|paradigm[-\s]shift(?:ing)?|"
            r"(?:unlock|unleash|harness)(?:es|ed|ing|s)?\s+the\s+(?:full\s+)?(?:power|potential)|"
            r"empowering|empowerment|elevat(?:e|es|ing)\s+(?:your|the|our)|next[-\s]level|"
            r"rock[-\s]solid|second\s+to\s+none)\b",
            re.I,
        ),
        "Praise is the reader's job. Replace the adjective with the measurement that earned it.",
    ),
    (
        "canned_transition",
        re.compile(
            r"(?:^|(?<=[.!?]\s)|(?<=\n))(?:Moreover|Furthermore|Additionally|In\s+essence|Ultimately|Notably|"
            r"Importantly|Crucially|Interestingly|In\s+summary|To\s+sum\s+up|All\s+in\s+all|"
            r"That\s+being\s+said|With\s+that\s+in\s+mind)\s*,",
        ),
        "Let the logic carry the turn. If two sentences need 'Moreover' to touch, one of them is filler.",
    ),
    (
        "staged_reveal",
        re.compile(
            r"\b(?:the\s+(?:result|answer|catch|kicker|twist|takeaway|bottom\s+line|upshot|punchline)\?|"
            r"here['’]s\s+(?:why|how|what|the\s+kicker|the\s+catch) ?[:.]|spoiler ?:|"
            r"(?:and\s+)?that['’]s\s+(?:exactly\s+)?the\s+point\b|enter ?:|"
            r"the\s+(?:short|simple)\s+answer ?\?? ?:)",
            re.I,
        ),
        "No drumroll. Put the answer where the question was.",
    ),
    (
        "canned_figure",
        re.compile(
            r"\b(?:a\s+stark\s+reminder|sends?\s+a\s+(?:clear|strong|powerful)\s+message|"
            r"raises?\s+(?:important|serious|profound)\s+questions|double[-\s]edged\s+sword|"
            r"the\s+stakes\s+(?:have\s+never\s+been|could\s+not\s+be)\s+higher|in\s+the\s+grand\s+scheme|"
            r"a\s+masterclass\s+in|speaks\s+volumes|a\s+wake[-\s]up\s+call|tip\s+of\s+the\s+iceberg|"
            r"perfect\s+storm|uncharted\s+(?:waters|territory)|a\s+new\s+era\s+of|the\s+elephant\s+in\s+the\s+room|"
            r"move\s+the\s+needle|north\s+star|secret\s+sauce|deep\s+dive)\b",
            re.I,
        ),
        "A stock figure tells the reader you stopped looking. Describe what you actually saw.",
    ),
)

# Words that end in an abstraction suffix; the desk wants things and actors, not nominalizations.
_ABSTRACT = re.compile(r"^[a-z]{4,}(?:tion|sion|ment|ness|ity|ance|ence|ism|ship|ization|isation)s?$")
_STOP_CAPS = frozenset({
    "The", "A", "An", "And", "But", "Or", "If", "In", "On", "At", "It", "This", "That", "These", "Those",
    "We", "I", "You", "They", "He", "She", "Our", "Its", "Their", "His", "Her", "When", "Then", "So",
})


def _mask_quotes(text: str) -> str:
    return _QUOTED.sub(lambda m: " " * len(m.group(0)), text)


def _clean_inline(text: str) -> str:
    text = _LINK.sub(r"\1", text)
    text = _INLINE_CODE.sub("code", text)
    for pattern in _EMPHASIS_PATTERNS:
        text = pattern.sub(r"\1", text)
    return text


def _advance_fence(line: str, fence: tuple[str, int] | None) -> tuple[tuple[str, int] | None, bool]:
    """Track CommonMark fenced code blocks by marker char and minimum length."""
    if fence is None:
        m = _FENCE_OPEN.match(line)
        if m and not (m.group(1)[0] == "`" and "`" in m.group(2)):
            marker = m.group(1)
            return (marker[0], len(marker)), True
        return None, False
    ch, min_len = fence
    stripped = line.lstrip(" ")
    if len(line) - len(stripped) <= 3 and stripped.startswith(ch):
        rest = stripped.lstrip(ch)
        if len(stripped) - len(rest) >= min_len and not rest.strip():
            return None, True
    return fence, False


def prose_paragraphs(markdown: str) -> list[str]:
    """Return running-prose paragraphs: no headings, lists, tables, blockquotes, code fences, or HTML lines."""
    paragraphs: list[str] = []
    current: list[str] = []
    fence: tuple[str, int] | None = None
    in_quote = False
    for line in markdown.splitlines():
        fence, is_delim = _advance_fence(line, fence)
        if is_delim:
            in_quote = False
            if current:
                paragraphs.append(" ".join(current))
                current = []
            continue
        if fence is not None:
            continue
        if not line.strip():
            in_quote = False
            if current:
                paragraphs.append(" ".join(current))
                current = []
            continue
        if _BLOCKQUOTE.match(line):
            in_quote = True
        if in_quote or _HEADING.match(line) or _LIST_OR_TABLE.match(line) or _HTML_LINE.match(line):
            if current:
                paragraphs.append(" ".join(current))
                current = []
            continue
        current.append(_HSPACE.sub(" ", line.strip()))
    if current:
        paragraphs.append(" ".join(current))
    return [_clean_inline(p) for p in paragraphs if len(_WORD.findall(p)) >= 3]


def _author_text(markdown: str) -> str:
    """All non-code text (prose, list items, headings) with inline markup removed and quotes masked."""
    kept: list[str] = []
    fence: tuple[str, int] | None = None
    in_quote = False
    for line in markdown.splitlines():
        fence, is_delim = _advance_fence(line, fence)
        if is_delim:
            in_quote = False
            kept.append("")
            continue
        if fence is not None:
            kept.append("")
            continue
        if not line.strip():
            in_quote = False
        elif _BLOCKQUOTE.match(line):
            in_quote = True
        if in_quote or _HTML_LINE.match(line):
            # Blockquotes (including lazy continuation lines) carry someone else's words.
            kept.append("")
            continue
        line = re.sub(r"^\s*(?:#{1,6}\s+|[-+*]\s+|\d+[.)]\s+)", "", line)
        kept.append(_clean_inline(line))
    # Collapse whitespace runs so no rule can rescan a long run of blanks (keeps matching linear).
    text = re.sub(r"[ \t\f\v\r\u00a0]+", " ", _mask_quotes("\n".join(kept)))
    return re.sub(r"\n[ \n]*", "\n", text)


def split_sentences(paragraph: str) -> list[str]:
    protected = _ABBREV.sub(lambda m: m.group(0).replace(".", "\u2024"), paragraph)
    parts = _SENTENCE_SPLIT.split(protected)
    return [p.replace("\u2024", ".").strip() for p in parts if _WORD.search(p)]


def phrase_tells(text: str) -> list[CraftFinding]:
    """High-precision phrase tells over author prose (quotations masked)."""
    author = _author_text(text)
    findings: list[CraftFinding] = []
    seen: set[tuple[str, str]] = set()
    for category, pattern, note in _PHRASE_RULES:
        for match in pattern.finditer(author):
            excerpt = " ".join(match.group(0).split())[:90]
            key = (category, excerpt.casefold())
            if key in seen:
                continue
            seen.add(key)
            findings.append(CraftFinding(category, excerpt, note))
    for paragraph in prose_paragraphs(text):
        for sentence in split_sentences(_mask_quotes(paragraph)):
            if len(_DASH.findall(sentence)) >= 3:
                excerpt = " ".join(sentence.split())[:90]
                key = ("em_dash_chain", excerpt.casefold())
                if key not in seen:
                    seen.add(key)
                    findings.append(CraftFinding(
                        "em_dash_chain", excerpt,
                        "Three dashes in one sentence is a chain, not punctuation. Use a period.",
                    ))
    return findings


def cadence_metrics(text: str) -> dict[str, float]:
    """Sentence-length spread and texture over running prose only."""
    paragraphs = prose_paragraphs(text)
    lengths: list[int] = []
    words_all: list[str] = []
    dash_count = 0
    anchors = 0
    for paragraph in paragraphs:
        author_para = _HSPACE.sub(" ", _mask_quotes(paragraph)).strip()
        if not author_para:
            continue
        dash_count += len(_DASH.findall(author_para))
        for sentence in split_sentences(author_para):
            words = _WORD.findall(sentence)
            if not words:
                continue
            lengths.append(len(words))
            words_all.extend(words)
            for index, word in enumerate(words):
                if any(ch.isdigit() for ch in word):
                    anchors += 1
                elif index and word[:1].isupper() and word not in _STOP_CAPS:
                    anchors += 1
    n = len(lengths)
    total_words = len(words_all)
    mean = sum(lengths) / n if n else 0.0
    stdev = math.sqrt(sum((x - mean) ** 2 for x in lengths) / n) if n else 0.0
    band = sum(18 <= x <= 22 for x in lengths) / n if n else 0.0
    longest_run = run = 0
    for x in lengths:
        run = run + 1 if 14 <= x <= 26 else 0
        longest_run = max(longest_run, run)
    abstract = sum(bool(_ABSTRACT.match(w.casefold())) for w in words_all)
    return {
        "sentences": float(n),
        "words": float(total_words),
        "mean_sentence_words": round(mean, 2),
        "sentence_stdev": round(stdev, 2),
        "burstiness": round(stdev / mean, 3) if mean else 0.0,
        "band_18_22_share": round(band, 3),
        "longest_same_gear_run": float(longest_run),
        "short_share": round(sum(x <= 8 for x in lengths) / n, 3) if n else 0.0,
        "long_share": round(sum(x >= 30 for x in lengths) / n, 3) if n else 0.0,
        "em_dashes_per_100_words": round(100 * dash_count / total_words, 2) if total_words else 0.0,
        "abstract_noun_ratio": round(abstract / total_words, 3) if total_words else 0.0,
        "anchors_per_100_words": round(100 * anchors / total_words, 2) if total_words else 0.0,
    }


# Calibrated against public-domain investigative reporting (Riis 1890, Bly 1887, Tarbell 1904,
# Steffens 1904) and a deliberately machine-styled control; see tests/test_editorial_craft.py.
MIN_SENTENCES_FOR_CADENCE = 8
BURSTINESS_FLOOR = 0.38
BAND_SHARE_CEILING = 0.34
SAME_GEAR_RUN_CEILING = 6
EM_DASH_CEILING = 1.6
ABSTRACT_CEILING = 0.075
ANCHOR_FLOOR = 2.0
PASS_SCORE = 80
POSEUR_SCORE = 55
_PHRASE_PENALTY = 7
_CATEGORY_CAP = 21


def lint_prose_craft(text: str) -> CraftReport:
    """Score prose with a veteran desk's ear. 100 is clean; below 55 reads as machine pastiche."""
    findings = phrase_tells(text)
    metrics = cadence_metrics(text)
    notes: list[str] = []
    penalty = 0
    per_category: dict[str, int] = {}
    for item in findings:
        per_category[item.category] = per_category.get(item.category, 0) + _PHRASE_PENALTY
    penalty += sum(min(_CATEGORY_CAP, value) for value in per_category.values())

    cadence_findings: list[CraftFinding] = []
    if metrics["sentences"] >= MIN_SENTENCES_FOR_CADENCE:
        flat = metrics["burstiness"] < BURSTINESS_FLOOR
        banded = metrics["band_18_22_share"] > BAND_SHARE_CEILING
        geared = metrics["longest_same_gear_run"] > SAME_GEAR_RUN_CEILING
        if flat or banded or geared:
            reasons = []
            if flat:
                reasons.append(f"burstiness {metrics['burstiness']} < {BURSTINESS_FLOOR}")
            if banded:
                reasons.append(f"{round(100 * metrics['band_18_22_share'])}% of sentences sit at 18-22 words")
            if geared:
                reasons.append(f"{int(metrics['longest_same_gear_run'])} same-gear sentences in a row")
            cadence_findings.append(CraftFinding(
                "monotone_cadence", "; ".join(reasons),
                "Change gears. Let one sentence run long with its qualifications, then land the number in five words.",
            ))
            penalty += 12 * (int(flat) + int(banded) + int(geared))
        if metrics["abstract_noun_ratio"] > ABSTRACT_CEILING and metrics["anchors_per_100_words"] < ANCHOR_FLOOR:
            cadence_findings.append(CraftFinding(
                "abstraction_fog",
                f"abstract nouns {metrics['abstract_noun_ratio']}, anchors {metrics['anchors_per_100_words']}/100w",
                "Trade nominalizations for an actor, a verb and a number someone could check.",
            ))
            penalty += 10
    else:
        notes.append(f"cadence not scored: {int(metrics['sentences'])} prose sentences (< {MIN_SENTENCES_FOR_CADENCE})")
    if metrics["words"] >= 120 and metrics["em_dashes_per_100_words"] > EM_DASH_CEILING:
        cadence_findings.append(CraftFinding(
            "em_dash_density",
            f"{metrics['em_dashes_per_100_words']} dashes per 100 words",
            "Dashes have become the default joint. Most of them want a period or a comma.",
        ))
        penalty += 8

    all_findings = tuple(findings + cadence_findings)
    score = max(0, 100 - penalty)
    verdict = "HUMAN_EAR_PASS" if score >= PASS_SCORE else ("REVISE" if score >= POSEUR_SCORE else "AI_POSEUR")
    return CraftReport(findings=all_findings, metrics=metrics, score=score, verdict=verdict, notes=tuple(notes))


def _safe(text: str) -> str:
    """Neutralize terminal control characters from untrusted file names and excerpts."""
    return _CONTROL.sub("?", text)


def format_report(path: str, report: CraftReport) -> str:
    lines = [f"{_safe(path)}: {report.verdict} score={report.score}/100"]
    m = report.metrics
    lines.append(
        f"  cadence: {int(m['sentences'])} sentences, mean {m['mean_sentence_words']}w, "
        f"stdev {m['sentence_stdev']}, burstiness {m['burstiness']}, 18-22 band {m['band_18_22_share']}, "
        f"longest same-gear run {int(m['longest_same_gear_run'])}, dashes/100w {m['em_dashes_per_100_words']}"
    )
    for note in report.notes:
        lines.append(f"  note: {note}")
    for item in report.findings:
        lines.append(f"  [{item.category}] {_safe(item.excerpt)}  -> {item.note}")
    return "\n".join(lines)


MAX_INPUT_BYTES = 2 * 1024 * 1024


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] in {"-h", "--help"}:
        print("usage: python3 -m frontier.craft FILE [FILE ...]  (use - for stdin)")
        return 0 if args else 2
    failed = False
    for path in args:
        if path == "-":
            raw = sys.stdin.buffer.read(MAX_INPUT_BYTES + 1)
            if len(raw) > MAX_INPUT_BYTES:
                print(f"stdin: input exceeds {MAX_INPUT_BYTES} byte limit", file=sys.stderr)
                return 2
            text = raw.decode("utf-8", errors="replace")
        else:
            try:
                with open(path, "rb") as handle:
                    raw = handle.read(MAX_INPUT_BYTES + 1)
            except OSError as exc:
                print(f"{_safe(path)}: unable to read input ({exc.strerror or type(exc).__name__})", file=sys.stderr)
                return 2
            if len(raw) > MAX_INPUT_BYTES:
                print(f"{_safe(path)}: input exceeds {MAX_INPUT_BYTES} byte limit", file=sys.stderr)
                return 2
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError:
                print(f"{_safe(path)}: invalid UTF-8 input", file=sys.stderr)
                return 2
        report = lint_prose_craft(text)
        failed = failed or not report.passed
        print(format_report(path, report))
    return 1 if failed else 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
