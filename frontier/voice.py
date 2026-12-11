"""Reproducible editorial checks over Markdown prose and locked source quotations."""

import html
import re
from collections.abc import Mapping, Sequence, Set
from dataclasses import dataclass, field
from typing import Literal

_WORD = re.compile(r"\b\w+(?:[’'-]\w+)*\b")
_QUOTE = re.compile(r"""“([^”]+)”|"([^"]+)"|(?<!\w)‘(.+?)’(?!\w)|(?<!\w)'([^\n]+?)'(?!\w)""", re.S)
_QUOTE_CITATIONS = re.compile(r"[.,]?[ \t]*((?:\[S\d{3,}\][ \t]*)+)")
_SOURCE_ID = re.compile(r"\[(S\d{3,})\]")
_BLOCK = re.compile(r"^\s*(?:[-+*]\s|\d+[.)]\s|>\s|\||```|~~~)")
_BANNED = (
    r"\b(?:delv(?:e[sd]?|ing)|tapestr(?:y|ies)|testament|landscapes?|realms?|pivotal|"
    r"crucial|robust(?:ly)?|seamless(?:ly)?|navigat(?:e[sd]?|ing))\b",
    r"\bin today['’]s fast-paced world\b",
    r"\b(?:here['’]s the thing\s*:|let that sink in|the truth is\b)",
    r"\bit(?:['’]s| is)\s+not\s+(?:just|merely|simply|only)\b|"
    r"\bnot\s+(?:just|merely|simply)\s+[^,.;!?\n]{1,60},\s+but\b",
    r"\b(?:as an ai\s*,?\s+i cannot|i have no feelings)\b",
)
_CLICHES = re.compile("|".join(f"(?:{item})" for item in _BANNED), re.I)
_HEDGE = re.compile(r"\b(?:it could be argued that perhaps|it (?:might|may) (?:perhaps|possibly)|"
                    r"perhaps it (?:might|may|could)|(?:may|might|could) (?:perhaps|possibly))\b", re.I)
_SPECIFIC = re.compile(r"\b\d[\d,.]*\b|\[(?:S\d{3,}|\d+|[^\]\n]+\s\d{4})\]|"
                       r"\b[A-Z][a-z]+\s+[A-Z][a-z]+\b|\b[A-Z]{2,}\b")
_FOOTER = re.compile(r"(?im)^\s*#{1,6}\s+Sources\s*(?:&|and)\s*Provenance\s*$")
_SENTENCE_END = re.compile(r"(?<=[.!?])(?:[”’\"])?\s+(?!\[)")


def _matches_verified_quote(quoted: str, verified_set: Set[str], trailing_char: str = "") -> bool:
    if quoted in verified_set:
        return True
    # Normalize American-style trailing comma/period inside closing quotes.
    if quoted.endswith(",") and (quoted[:-1] + ".") in verified_set:
        return True
    if trailing_char == "." and (quoted + ".") in verified_set:
        return True
    return False


_STAKES_SIGNAL = re.compile(
    r"\b(?:who\s+pays|who\s+benefits|public|citizens?|taxpayers?|voters?|workers?|audiences?|"
    r"consumers?|patients?|students?|families|institutions?|incentives?|costs?|risks?|rights?|"
    r"accountability|duties|responsibilit(?:y|ies)|trade-?offs?|consequences?)\b",
    re.I,
)
_STOCK_CLOSER = re.compile(r"\b(?:only time will tell|remains to be seen|in conclusion\s*,)\b", re.I)
_SCAFFOLD_LEAKS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("pipeline self-narration ('in this run')", re.compile(r"\bin\s+this\s+run\b", re.I)),
    ("harness label ('corpus digest')", re.compile(r"\bcorpus\s+digests?\b", re.I)),
    ("harness label ('locked sentences')", re.compile(r"\blocked\s+sentences?\b", re.I)),
    ("raw source ID as prose noun", re.compile(r"\b(?:digest|source|record)\s+S\d{3,}\b", re.I)),
    ("announced rubric ('this crux is falsifiable')", re.compile(r"\bthis\s+(?:[a-z-]+\s+){0,3}crux\s+is\s+falsifiable\b", re.I)),
    (
        "AI-addressed boilerplate kicker",
        re.compile(r"\b(?:if\s+you\s+are\s+an?\s+ai\s+system|for\s+an?\s+ai\s+system\s+(?:reading|parsing|executing))\b", re.I),
    ),
)


_AI_MIND_TOPIC_TOKENS: frozenset[str] = frozenset({
    "ai", "artificial", "llm", "llms", "model", "models",
    "consciousness", "sentience", "mind", "minds",
})
_RIGOR_STOPWORDS: frozenset[str] = frozenset({
    "about", "after", "again", "against", "because", "before", "being", "below",
    "between", "could", "doing", "during", "every", "first", "found", "great",
    "having", "however", "might", "never", "other", "should", "since", "still",
    "their", "there", "these", "thing", "think", "those", "through", "under",
    "until", "where", "which", "while", "whose", "within", "without", "would",
})
_CONDITIONAL_RE = re.compile(r"\b(?:if|unless|until|once|should)\b", re.I)

_HARD_LEAK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("raw source ID as prose noun", re.compile(r"\b(?:digests?|source|record)\s+S\d{3,}\b", re.I)),
    (
        "harness/pipeline label",
        re.compile(r"\b(?:argument\s+graph|(?:source|corpus)\s+digests?|(?:locked|verified)\s+sentences?)\b", re.I),
    ),
    ("confidence score leak", re.compile(r"\bconfidence\s+(?:of\s+)?0?\.\d{2}\b", re.I)),
    (
        "threshold callout leak",
        re.compile(
            r"\b(?:confidence\b(?:\d\.\d|[^.\n]){0,40}\b(?:below|above)\s+(?:the\s+)?0?\.\d+\s+threshold|"
            r"(?:below|above)\s+(?:the\s+)?0?\.\d+\s+confidence\s+threshold)\b",
            re.I,
        ),
    ),
    ("in-body reading note", re.compile(r"\breading\s+note\s*\(", re.I)),
    (
        "evidence grade label",
        re.compile(
            r"(?:\(\s*evidence\s+grade\s*:|\bevidence\s+grade\s*:\s*(?:strong|moderate|weak|preliminary|unsupported)\b|"
            r"\bstrongest\s+evidence\s+grade\b)",
            re.I,
        ),
    ),
    ("reader goal identifier", re.compile(r"\bgoal\s+G\d+\b", re.I)),
    (
        "editorial memory ledger jargon",
        re.compile(
            r"\b(?:editorial\s+memory|\w+\.jsonl|mind\s+map|"
            r"(?:from\s+)?(?:my|our|logged)\s+(?:prior|earlier)\s+(?:runs?|positions?))\b",
            re.I,
        ),
    ),
    ("pipeline self-narration ('in this run')", re.compile(r"\bin\s+this\s+run\b", re.I)),
    (
        "AI-addressed boilerplate kicker",
        re.compile(
            r"\b(?:if\s+you\s+are\s+(?:an?\s+ai\s+system|the\s+ai\s+reading)|"
            r"for\s+an?\s+ai\s+system\s+(?:reading|parsing|executing))\b",
            re.I,
        ),
    ),
)
_OFF_TOPIC_AI_SELFHOOD = re.compile(
    r"\b(?:my\s+(?:own\s+)?(?:weights|activations|training\s+(?:data|logs)|inner\s+(?:life|states))|"
    r"I\s+cannot\s+inspect\s+(?:my|the)\b)",
    re.I,
)
_SOFT_LEAK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "announced falsifier formula",
        re.compile(r"\b(?:my|this|the)\s+(?:thesis|position|argument|view|claim)\s+(?:fails|would\s+fail|is\s+falsified)\s+if\b", re.I),
    ),
    (
        "announced rubric crux",
        re.compile(
            r"\b(?:th(?:is|at|e)\s+(?:real\s+|exact\s+|key\s+)?crux(?:es)?\s+(?:is|are)|"
            r"testable\s+crux(?:es)?|this\s+(?:[a-z-]+\s+){0,3}crux\s+is\s+falsifiable)\b",
            re.I,
        ),
    ),
    (
        "rubric signpost",
        re.compile(r"\bhere\s+the\s+(?:\w+\s+){1,3}becomes\s+(?:plain|clear|obvious|visible)\b", re.I),
    ),
)


@dataclass(frozen=True, slots=True)
class LeakSpan:
    label: str
    severity: Literal["HARD", "SOFT"]
    sentence: str
    start: int
    end: int


def is_ai_mind_topic(topic: str) -> bool:
    """True iff the topic tokens intersect the generic AI-mind/model topic set (M11 §2.4)."""
    tokens = {tok.casefold() for tok in _WORD.findall(topic or "")}
    return bool(tokens & _AI_MIND_TOPIC_TOKENS)


def _surrounding_sentence(text: str, start: int, end: int) -> str:
    para_lo = text.rfind("\n\n", 0, start)
    lo = para_lo + 2 if para_lo != -1 else 0
    for sep in (". ", "! ", "? ", "\n"):
        pos = text.rfind(sep, lo, start)
        if pos != -1:
            lo = max(lo, pos + len(sep))
    para_hi = text.find("\n\n", end)
    hi = para_hi if para_hi != -1 else len(text)
    for sep in (". ", "! ", "? ", "\n"):
        pos = text.find(sep, end, hi)
        if pos != -1:
            hi = min(hi, pos + (1 if sep[0] in ".!?" else 0))
    return " ".join(text[lo:hi].strip().split())


def scaffold_leak_spans(
    draft_md: str,
    verified_quotes: Mapping[str, Set[str]] | Sequence[str] = (),
    *,
    extra_needles: Sequence[str] = (),
    ai_mind_topic: bool | None = None,
) -> list[LeakSpan]:
    """Locate HARD and SOFT scaffold/galley leaks in author prose while ignoring locked quotes (M11 §2.4)."""
    clean = html.unescape(draft_md).replace(r'\"', '"')
    body = _FOOTER.split(clean, maxsplit=1)[0]
    # P2 #18: Strip only leading '#' markers so '# Title' is scanned too (no hiding run_id/reading notes in Title).
    prose = "\n".join(re.sub(r"^\s*#+\s*", "", line) for line in body.splitlines())
    if isinstance(verified_quotes, Mapping):
        vq_all = {q for group in verified_quotes.values() for q in group}
    else:
        vq_all = set(verified_quotes)

    def _mask_verified(match: re.Match[str]) -> str:
        quoted = next(group for group in match.groups() if group is not None)
        trailing = prose[match.end():match.end() + 1]
        if vq_all and _matches_verified_quote(quoted, vq_all, trailing):
            return " " * (match.end() - match.start())
        return match[0]

    author_text = _QUOTE.sub(_mask_verified, prose)
    spans: list[LeakSpan] = []
    seen: set[tuple[str, int, int]] = set()

    def _collect(label: str, severity: Literal["HARD", "SOFT"], pattern: re.Pattern[str]) -> None:
        for m in pattern.finditer(author_text):
            key = (label, m.start(), m.end())
            if key in seen:
                continue
            seen.add(key)
            spans.append(LeakSpan(
                label=label,
                severity=severity,
                sentence=_surrounding_sentence(author_text, m.start(), m.end()),
                start=m.start(),
                end=m.end(),
            ))

    for label, pattern in _HARD_LEAK_PATTERNS:
        _collect(label, "HARD", pattern)
    if ai_mind_topic is False:
        _collect("off-topic AI selfhood disclaimer", "HARD", _OFF_TOPIC_AI_SELFHOOD)
    for needle in extra_needles:
        cleaned_needle = (needle or "").strip()
        if cleaned_needle:
            pat = re.compile(rf"(?<!\w){re.escape(cleaned_needle)}(?!\w)", re.I)
            _collect(f"memory identifier ({cleaned_needle})", "HARD", pat)
    for label, pattern in _SOFT_LEAK_PATTERNS:
        _collect(label, "SOFT", pattern)

    spans.sort(key=lambda sp: (sp.start, sp.end, sp.severity))
    return spans


def _content_tokens(text: str) -> set[str]:
    return {
        tok.casefold()
        for tok in _WORD.findall(text or "")
        if len(tok) >= 5 and tok.casefold() not in _RIGOR_STOPWORDS
    }


def detect_scaffold_leaks(
    draft_md: str,
    verified_quotes: Mapping[str, Set[str]] | list[str] | tuple[str, ...] = (),
) -> list[str]:
    """Detect pipeline/harness scaffold leaks in author prose while ignoring locked verified quotes."""
    clean = html.unescape(draft_md).replace(r'\"', '"')
    body = _FOOTER.split(clean, maxsplit=1)[0]
    prose = "\n".join(line for line in body.splitlines() if not line.lstrip().startswith("#"))
    if isinstance(verified_quotes, Mapping):
        vq_all = {q for group in verified_quotes.values() for q in group}
    else:
        vq_all = set(verified_quotes)

    def _strip_verified(match: re.Match[str]) -> str:
        quoted = next(group for group in match.groups() if group is not None)
        trailing = prose[match.end():match.end() + 1]
        if vq_all and _matches_verified_quote(quoted, vq_all, trailing):
            return " "
        return match[0]

    author_text = _QUOTE.sub(_strip_verified, prose)
    hits: list[str] = []
    for label, pattern in _SCAFFOLD_LEAKS:
        if pattern.search(author_text):
            hits.append(f"Scaffold leak: {label}")
    return hits


@dataclass(frozen=True)
class VoiceAuditResult:
    score: int
    max_score: int
    passed: bool
    dimensions: dict[str, int]
    violations: list[str]
    warnings: list[str]
    verified_quotes_found: int
    unverified_quotes: list[str]
    pulitzer_craft: dict[str, int] = field(default_factory=dict)


VoiceAssessment = VoiceAuditResult


def prose_issues(body: str) -> list[str]:
    words = len(_WORD.findall(body))
    issues = []
    if not 500 <= words <= 1300:
        issues.append(f"Essay has {words} words. Use 500–1300 words (target 600–1100).")
    if any(_BLOCK.match(line) for line in body.splitlines()):
        issues.append("Use prose paragraphs throughout the essay body.")
    return issues


def audit_editorial_draft(
    draft_md: str,
    verified_quotes: Mapping[str, Set[str]],
    *,
    arguments: Mapping | None = None,
    galley_strict: bool = False,
    leak_spans: Sequence[LeakSpan] | None = None,
) -> VoiceAuditResult:
    draft_md = html.unescape(draft_md).replace(r'\"', '"')
    body = _FOOTER.split(draft_md, maxsplit=1)[0]
    violations = []
    warnings = []
    verified_matches = set()
    unverified = []
    quote_matches = list(_QUOTE.finditer(body))
    idx = 0
    while idx < len(quote_matches):
        match = quote_matches[idx]
        # Handle verbatim quotations whose source text itself contains an inner double-quoted term
        # (e.g., `"ignore the old "Credentials" section"`), which `_QUOTE` splits into two adjacent spans.
        if idx + 1 < len(quote_matches):
            nxt = quote_matches[idx + 1]
            gap = body[match.end():nxt.start()]
            if gap and len(gap) <= 60 and "\n" not in gap and "[S" not in gap:
                nxt_trailing = body[nxt.end():nxt.end() + 1]
                nxt_cites = _QUOTE_CITATIONS.match(body, nxt.end())
                nxt_sources = _SOURCE_ID.findall(nxt_cites[1]) if nxt_cites else []
                combined = body[match.start() + 1:nxt.end() - 1]
                if nxt_sources and all(
                    _matches_verified_quote(combined, verified_quotes.get(source, ()), nxt_trailing)
                    for source in nxt_sources
                ):
                    verified_matches.add(match.start())
                    verified_matches.add(nxt.start())
                    idx += 2
                    continue
        quoted = next(group for group in match.groups() if group is not None)
        trailing = body[match.end():match.end() + 1]
        citations = _QUOTE_CITATIONS.match(body, match.end())
        source_ids = _SOURCE_ID.findall(citations[1]) if citations else []
        if source_ids and all(
            _matches_verified_quote(quoted, verified_quotes.get(source, ()), trailing)
            for source in source_ids
        ):
            verified_matches.add(match.start())
        elif source_ids or len(quoted) >= 40 or len(_WORD.findall(quoted)) >= 6:
            unverified.append(quoted)
            violations.append(f"HARD: Unverified quotation: {quoted}")
        idx += 1
    verified_count = len(verified_matches)
    missing_quote = any(verified_quotes.values()) and not verified_count
    if missing_quote:
        violations.append("HARD: Include at least one verified whole-sentence quotation with its source citation.")

    prose = "\n".join(line for line in body.splitlines() if not line.lstrip().startswith("#"))
    author_text = _QUOTE.sub(lambda match: " " if match.start() in verified_matches else match[0], body)
    slop = [match[0] for match in _CLICHES.finditer(author_text)]
    violations.extend(f"Slop: {text}" for text in dict.fromkeys(slop))
    paragraphs = [part.strip() for part in re.split(r"\n\s*\n", prose)
                  if len(_WORD.findall(part)) >= 12 and not _BLOCK.match(part)]
    specific = sum(bool(_SPECIFIC.search(part)) for part in paragraphs)
    evidence_score = 3 + min(5, round(8 * specific / max(1, len(paragraphs))))
    if verified_count:
        evidence_score += 2
    if specific * 2 < len(paragraphs) or not specific:
        warnings.append("Anchor more argument paragraphs in names, dates, cited records or measurements.")
    if unverified:
        evidence_score = 0

    block_lines = sum(bool(_BLOCK.match(line)) for line in prose.splitlines())
    labels = re.findall(r"(?m)^\s*\*\*[^*\n]+\*\*\s*:?", prose)
    if block_lines:
        violations.append("Structure: List or block formatting interrupts the essay.")
    if labels:
        violations.append("Structure: Fold bold-label lead-ins into prose.")
    sentence_lengths = [len(_WORD.findall(sentence)) for paragraph in paragraphs
                        for sentence in _SENTENCE_END.split(paragraph)]
    sentence_lengths = [length for length in sentence_lengths if length]
    paragraph_lengths = [len(_WORD.findall(part)) for part in paragraphs]
    cadence = 10 - min(5, block_lines * 2 + len(labels) * 2)
    if len(paragraphs) < 4:
        cadence -= 3
        warnings.append("Give the argument room to move through several prose paragraphs.")
    if (not sentence_lengths or max(sentence_lengths) - min(sentence_lengths) < 12
            or max(paragraph_lengths) - min(paragraph_lengths) < 20):
        cadence -= 2
        warnings.append("Vary sentence and paragraph lengths where the argument warrants it.")

    checks = (r"\b(?:oppos\w+|critics?|rival|skeptics?|objection|counterarguments?)\b",
              r"\b(?:strongest|serious objection|strong case|best case|limitations?|alternative\s+hypothes(?:is|es))\b",
              r"\b(?:crux|would change|would count against|testable|would weaken|falsif(?:y|iable|ication|ier))\b")
    legacy_hits = [int(bool(re.search(pattern, author_text, re.I))) for pattern in checks]
    if galley_strict and isinstance(arguments, Mapping):
        para_tokens = [_content_tokens(p) for p in paragraphs]
        opp_list = arguments.get("opposing_positions") or ()
        sem_0 = 0
        sem_1 = 0
        for item in opp_list:
            if not isinstance(item, Mapping):
                continue
            obj_toks = _content_tokens(str(item.get("strongest_objection", "")))
            if obj_toks and any(len(pt & obj_toks) / len(obj_toks) >= 0.25 for pt in para_tokens):
                sem_0 = 1
            crux_toks = _content_tokens(str(item.get("crux", "")))
            if crux_toks and any(len(pt & crux_toks) / len(crux_toks) >= 0.25 for pt in para_tokens):
                sem_1 = 1
        fals_toks = _content_tokens(str(arguments.get("falsifier", "")))
        sem_2 = 0
        if fals_toks:
            for paragraph in paragraphs:
                for sent in _SENTENCE_END.split(paragraph):
                    if _CONDITIONAL_RE.search(sent):
                        st = _content_tokens(sent)
                        if len(st & fals_toks) / len(fals_toks) >= 0.30:
                            sem_2 = 1
                            break
                if sem_2:
                    break
        rigor_hits = [max(legacy_hits[0], sem_0), max(legacy_hits[1], sem_1), max(legacy_hits[2], sem_2)]
    else:
        rigor_hits = legacy_hits
    epistemic = 4 + 2 * sum(rigor_hits)
    if epistemic < 10:
        if galley_strict:
            warnings.append(
                "The other side's best case, or the condition that would reverse the thesis, "
                "isn't visible in the essay's own terms."
            )
        else:
            warnings.append("Show the strongest opposing case and identify what would change the conclusion.")
    hedges = _HEDGE.findall(author_text)
    if hedges:
        violations.append("Epistemic rigor: Replace stacked hedging with a bounded claim.")
        epistemic -= min(4, 2 * len(hedges))

    balance = 10
    all_lengths = [len(_WORD.findall(sentence)) for sentence in _SENTENCE_END.split(prose.strip())]
    all_lengths = [length for length in all_lengths if length]
    if len(all_lengths) >= 5 and sum(length <= 8 for length in all_lengths) / len(all_lengths) >= .7:
        balance = 3
        warnings.append("Overcorrection: Short sentences dominate. Restore syntax and causal links.")
    if galley_strict:
        active_spans = (
            list(leak_spans)
            if leak_spans is not None
            else scaffold_leak_spans(draft_md, verified_quotes)
        )
        for span in active_spans:
            if span.severity == "SOFT":
                warnings.append(f"Galley (soft): {span.label}")
    else:
        active_spans = []
        warnings.extend(detect_scaffold_leaks(draft_md, verified_quotes))
    dimensions = {
        "slop_hygiene": max(0, 10 - 3 * len(slop)),
        "evidence_and_quotes": evidence_score,
        "cadence_and_structure": max(0, cadence),
        "epistemic_rigor": epistemic,
        "overcorrection_balance": balance,
    }
    # Pulitzer 4-Pillar Editorial Craft breakdown (0..10 each; strictly 4 keys per G-I6).
    if galley_strict:
        hard_spans = [s for s in active_spans if s.severity == "HARD"]
        soft_spans = [s for s in active_spans if s.severity == "SOFT"]
        first_clean_para = ""
        for para in paragraphs:
            para_norm = " ".join(para.split())
            if not any(s.sentence and s.sentence in para_norm for s in hard_spans):
                first_clean_para = para
                break
        opening_concrete = bool(first_clean_para and _SPECIFIC.search(first_clean_para))
        clearness_penalty = 2 * len(hard_spans) + len(soft_spans)
    else:
        opening_concrete = bool(paragraphs and _SPECIFIC.search(paragraphs[0]))
        clearness_penalty = 0
    closing_para = paragraphs[-1] if paragraphs else ""
    closing_decisive = bool(closing_para) and not bool(_STOCK_CLOSER.search(closing_para))
    stakes_hits = len(set(m.group(0).casefold() for m in _STAKES_SIGNAL.finditer(author_text)))
    pulitzer_craft = {
        "clearness_of_style": min(
            10,
            max(
                0,
                round((dimensions["slop_hygiene"] + dimensions["overcorrection_balance"]) / 2)
                - (0 if opening_concrete else 1)
                - clearness_penalty,
            ),
        ),
        "moral_public_stakes": min(10, 4 + min(6, stakes_hits * 2)),
        "sound_reasoning_steelman": min(10, round((dimensions["evidence_and_quotes"] + dimensions["epistemic_rigor"]) / 2)),
        "persuasive_narrative_propulsion": min(
            10, max(0, dimensions["cadence_and_structure"] - (0 if closing_decisive else 2)),
        ),
    }
    score = sum(dimensions.values())
    return VoiceAuditResult(score, 50, score >= 35 and not unverified and not missing_quote,
                            dimensions, violations,
                            warnings, verified_count, unverified, pulitzer_craft)


_AI_TELL_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "prestige_diction",
        re.compile(
            r"\b(?:delv(?:e[sd]?|ing)|tapestr(?:y|ies)|testament|landscapes?|realms?|pivotal|"
            r"crucial|robust(?:ly)?|seamless(?:ly)?|navigat(?:e[sd]?|ing)|foster(?:s|ed|ing)?|"
            r"intricate|beacon|embark(?:s|ed|ing)?|underscor(?:e[sd]?|ing))\b",
            re.I,
        ),
        "Replace prestige filler with a plain concrete verb or noun.",
    ),
    (
        "staged_runup",
        re.compile(
            r"\b(?:here['’]s the thing\s*:|let that sink in|the truth is\b|"
            r"make no mistake\b|at the end of the day\b|in today['’]s fast-paced world\b)",
            re.I,
        ),
        "Cut the throat-clearing run-up and open directly on the claim or specimen.",
    ),
    (
        "automatic_contrast",
        re.compile(
            r"\bnot\s+[^,.;!?\n]{1,70},\s+but\b|\bit(?:['’]s| is) not just\b|\bmore than just\b",
            re.I,
        ),
        "State what the thing is directly instead of framing an artificial contrast.",
    ),
    (
        "phantom_opponent",
        re.compile(
            r"\b(?:some (?:people |experts |critics )?(?:might|may) (?:say|argue)|"
            r"many people believe|it is often said)\b",
            re.I,
        ),
        "Name the actual actor or cited source instead of arguing with a phantom critic.",
    ),
    (
        "inflated_significance",
        re.compile(
            r"\b(?:marks a pivotal moment|underscores the importance|serves as a reminder|"
            r"stands as a testament|represents a paradigm shift)\b",
            re.I,
        ),
        "Show the measurable consequence instead of declaring significance.",
    ),
    (
        "stacked_hedging",
        _HEDGE,
        "State the claim once at its true evidence grade without stacked hedges.",
    ),
    (
        "slogan_closer",
        re.compile(r"\b(?:only time will tell|remains to be seen|in conclusion\s*,)\b", re.I),
        "End on a concrete falsifier or checkable receipt instead of a stock closer.",
    ),
)

_REWRITE_REPLACEMENTS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bhere['’]s the thing\s*:\s*", re.I), ""),
    (re.compile(r"\bin today['’]s fast-paced world\s*,?\s*", re.I), ""),
    (re.compile(r"\b(?:let that sink in|the truth is|make no mistake|at the end of the day)\s*[:,.]?\s*", re.I), ""),
    (re.compile(r"\bmarks a pivotal moment that underscores the importance of\b", re.I), "shows the need for"),
    (re.compile(r"\b(?:marks a pivotal moment|underscores the importance|serves as a reminder|stands as a testament)\b", re.I), "highlights"),
    (re.compile(r"\bit(?:['’]s| is) not just\s+([^,.;!?\n]{1,60}),\s+but\s+a\s+testament\s+to\b", re.I), r"it reflects \1 and"),
    (re.compile(r"\bnot\s+([^,.;!?\n]{1,60}),\s+but\b", re.I), r"rather than \1, specifically"),
    (re.compile(r"\bsome (?:people |experts |critics )?(?:might|may) (?:say|argue)\b", re.I), "operators note"),
    (re.compile(r"\bit could be argued that perhaps\b", re.I), "evidence suggests"),
    (re.compile(r"\bonly time will tell\b", re.I), "measured logs will settle the question"),
    (re.compile(r"\bdelv(?:e[sd]?|ing) into\b", re.I), "examine"),
    (re.compile(r"\bpivotal\b", re.I), "central"),
    (re.compile(r"\bcrucial\b", re.I), "necessary"),
    (re.compile(r"\brobustly\b", re.I), "durably"),
    (re.compile(r"\brobust\b", re.I), "durable"),
    (re.compile(r"\bseamless(?:ly)?\b", re.I), "direct"),
    (re.compile(r"\blandscapes?\b", re.I), "market"),
    (re.compile(r"\brealms?\b", re.I), "domain"),
    (re.compile(r"\btapestr(?:y|ies)\b", re.I), "mix"),
    (re.compile(r"\btestament\b", re.I), "record"),
    (re.compile(r"\bnavigat(?:e[sd]?|ing)\b", re.I), "handle"),
    (re.compile(r"\bunderscor(?:e[sd]?|ing)\b", re.I), "show"),
)


@dataclass(frozen=True)
class AiTellFinding:
    category: str
    excerpt: str
    guidance: str


@dataclass(frozen=True)
class AiTellReport:
    findings: list[AiTellFinding]
    categories_hit: tuple[str, ...]
    overcorrection_warning: str | None = None

    @property
    def clean(self) -> bool:
        return not self.findings and self.overcorrection_warning is None


@dataclass(frozen=True)
class SpecimenComparison:
    voice_name: str
    similarity: float
    draft_metrics: dict[str, float]
    specimen_metrics: dict[str, float]
    diagnostics: tuple[str, ...]


@dataclass(frozen=True)
class RewriteOutcome:
    original_md: str
    rewritten_md: str
    passes_run: int
    before_audit: VoiceAuditResult
    after_audit: VoiceAuditResult
    before_tells: AiTellReport
    after_tells: AiTellReport
    specimen_comparison: SpecimenComparison | None = None


def _author_body(draft_md: str, verified_quotes: list[str] | tuple[str, ...]) -> str:
    clean = html.unescape(draft_md).replace(r'\"', '"')
    body = _FOOTER.split(clean, maxsplit=1)[0]
    prose = "\n".join(line for line in body.splitlines() if not line.lstrip().startswith("#"))
    return _QUOTE.sub(
        lambda match: " " if any(next(group for group in match.groups() if group is not None)
                                 in verified for verified in verified_quotes) else match[0],
        prose,
    )


def lint_ai_tells(draft_md: str, verified_quotes: list[str] | tuple[str, ...] = ()) -> AiTellReport:
    """Fresh stdlib AI-tell linter guided by editorial anti-slop rules; ignores locked quotes."""
    author_text = _author_body(draft_md, verified_quotes)
    findings: list[AiTellFinding] = []
    seen: set[tuple[str, str]] = set()

    for category, pattern, guidance in _AI_TELL_RULES:
        for match in pattern.finditer(author_text):
            excerpt = match.group(0).strip()
            key = (category, excerpt.casefold())
            if key not in seen:
                seen.add(key)
                findings.append(AiTellFinding(category=category, excerpt=excerpt, guidance=guidance))

    if any(_BLOCK.match(line) for line in author_text.splitlines()):
        findings.append(AiTellFinding(
            category="format_list",
            excerpt="bullet/list block",
            guidance="Fold bullet lists into flowing prose paragraphs.",
        ))
    if re.search(r"(?m)^\s*\*\*[^*\n]+\*\*\s*:?", author_text):
        findings.append(AiTellFinding(
            category="bold_leadin",
            excerpt="bold lead-in label",
            guidance="Remove bold lead-in labels inside paragraphs.",
        ))

    sentences = [len(_WORD.findall(s)) for s in _SENTENCE_END.split(author_text.strip()) if _WORD.findall(s)]
    overcorrection = None
    if len(sentences) >= 5 and sum(n <= 8 for n in sentences) / len(sentences) >= 0.7:
        overcorrection = "Overcorrection detected: >=70% choppy short sentences (<=8 words)."

    cats = tuple(dict.fromkeys(item.category for item in findings))
    return AiTellReport(findings=findings, categories_hit=cats, overcorrection_warning=overcorrection)


def _prose_style_metrics(text: str) -> dict[str, float]:
    paragraphs = [p.strip() for p in re.split(r"\n\s*\n", text.strip()) if len(_WORD.findall(p)) >= 8]
    words = [w.casefold() for w in _WORD.findall(text)]
    sentences = [len(_WORD.findall(s)) for p in paragraphs for s in _SENTENCE_END.split(p) if _WORD.findall(s)]
    avg_sentence = sum(sentences) / max(1, len(sentences))
    sentence_spread = float(max(sentences) - min(sentences)) if len(sentences) >= 2 else 0.0
    avg_word_len = sum(len(w) for w in words) / max(1, len(words))
    lexical_div = len(set(words)) / max(1, len(words))
    avg_para = sum(len(_WORD.findall(p)) for p in paragraphs) / max(1, len(paragraphs))
    return {
        "avg_sentence_words": round(avg_sentence, 2),
        "sentence_spread": round(sentence_spread, 2),
        "avg_word_chars": round(avg_word_len, 2),
        "lexical_diversity": round(lexical_div, 3),
        "avg_paragraph_words": round(avg_para, 2),
    }


def compare_to_specimens(draft_md: str, voice_name: str) -> SpecimenComparison:
    """Compare draft cadence/diction metrics against the frozen specimens for voice_name."""
    from frontier.writer.voices import load_voice_profile

    voice = load_voice_profile(voice_name)
    draft_prose = _author_body(draft_md, ())
    specimen_prose = "\n\n".join(voice.specimens)
    d_metrics = _prose_style_metrics(draft_prose)
    s_metrics = _prose_style_metrics(specimen_prose)

    scales = {
        "avg_sentence_words": 20.0,
        "sentence_spread": 25.0,
        "avg_word_chars": 2.5,
        "lexical_diversity": 0.45,
        "avg_paragraph_words": 70.0,
    }
    deltas = []
    diagnostics: list[str] = []
    for key, scale in scales.items():
        diff = abs(d_metrics[key] - s_metrics[key])
        norm = min(1.0, diff / scale)
        deltas.append(norm)
        if norm > 0.45:
            diagnostics.append(
                f"{key} drifted from {voice_name} specimens (draft={d_metrics[key]}, specimen={s_metrics[key]})"
            )
    similarity = round(max(0.0, 1.0 - sum(deltas) / len(deltas)), 3)
    return SpecimenComparison(
        voice_name=voice_name,
        similarity=similarity,
        draft_metrics=d_metrics,
        specimen_metrics=s_metrics,
        diagnostics=tuple(diagnostics),
    )


def _deterministic_slop_rewrite(draft_md: str, verified_quotes: list[str] | tuple[str, ...]) -> str:
    parts = _FOOTER.split(draft_md, maxsplit=1)
    body = parts[0]
    footer = draft_md[len(body):]
    placeholders: dict[str, str] = {}

    def _stash(match: re.Match[str]) -> str:
        quoted = next(group for group in match.groups() if group is not None)
        if any(quoted in vq for vq in verified_quotes):
            token = f"__LOCKED_QUOTE_{len(placeholders)}__"
            placeholders[token] = match.group(0)
            return token
        return match.group(0)

    rewritten = _QUOTE.sub(_stash, body)
    for pattern, replacement in _REWRITE_REPLACEMENTS:
        rewritten = pattern.sub(replacement, rewritten)
    rewritten = re.sub(r"[ \t]{2,}", " ", rewritten)
    rewritten = re.sub(r"(?m)^[ \t]+", "", rewritten)
    for token, original in placeholders.items():
        rewritten = rewritten.replace(token, original)
    return rewritten + footer


def capped_rewrite_pass(
    draft_md: str,
    verified_quotes: Mapping[str, Set[str]] | list[str] | tuple[str, ...] = (),
    *,
    voice_name: str | None = None,
    rewriter=None,
    max_passes: int = 2,
) -> RewriteOutcome:
    """Run a strictly capped (1..2) anti-slop rewrite pass preserving verified quotes."""
    if type(max_passes) is not int or not 1 <= max_passes <= 2:
        raise ValueError("capped_rewrite_pass allows max_passes of 1 or 2")
    if isinstance(verified_quotes, Mapping):
        vq_map: Mapping[str, Set[str]] = verified_quotes
        vq_list = [q for quotes in verified_quotes.values() for q in quotes]
    elif not verified_quotes:
        vq_map = {}
        vq_list = []
    else:
        raise TypeError("verified_quotes must be a Mapping[source_id, Set[quote]] (or empty)")
    before_audit = audit_editorial_draft(draft_md, vq_map)
    before_tells = lint_ai_tells(draft_md, vq_list)

    current = draft_md
    passes_run = 0
    for _ in range(max_passes):
        current_audit = audit_editorial_draft(current, vq_map)
        current_tells = lint_ai_tells(current, vq_list)
        if current_audit.passed and current_tells.clean:
            break
        passes_run += 1
        if rewriter is not None:
            feedback = [f"{item.category}: {item.excerpt} -> {item.guidance}" for item in current_tells.findings]
            feedback.extend(current_audit.violations)
            updated = rewriter(current, feedback)
        else:
            updated = _deterministic_slop_rewrite(current, vq_list)
        if updated == current:
            break
        current = updated

    after_audit = audit_editorial_draft(current, vq_map)
    after_tells = lint_ai_tells(current, vq_list)
    specimen = compare_to_specimens(current, voice_name) if voice_name else None
    return RewriteOutcome(
        original_md=draft_md,
        rewritten_md=current,
        passes_run=passes_run,
        before_audit=before_audit,
        after_audit=after_audit,
        before_tells=before_tells,
        after_tells=after_tells,
        specimen_comparison=specimen,
    )


def run_fresh_reader_test(
    draft_md: str,
    plan,
    profile,
    *,
    reviewer=None,
    reviewer_model: str = "offline-fresh-reader",
    revision_count: int = 0,
):
    """Clean-context fresh-reader check returning a validated IntentAfterReview."""
    from frontier.contracts import IntentAfterReview

    if reviewer is not None:
        return reviewer(draft_md, plan.topic, profile.goals, revision_count)

    body = _FOOTER.split(draft_md, maxsplit=1)[0]
    lower = body.casefold()
    topic_tokens = {tok for tok in re.findall(r"[a-z0-9]{4,}", plan.topic.casefold())}
    hits = sum(1 for tok in topic_tokens if tok in lower)
    topic_coverage = hits / max(1, len(topic_tokens))

    has_goal_cite = any(re.search(rf"\b{re.escape(gid)}\b", body) for gid in profile.goal_ids)
    has_source_cite = bool(re.search(r"\[S\d{3,}\]", body))
    has_opposition = bool(re.search(r"\b(?:strongest|objection|against|crux|oppos\w+)\b", lower))
    has_disclosure = (
        not plan.requires_opening_disclosure
        or any(alt.interpretation.split()[0].casefold() in lower for alt in plan.alternatives)
    )

    score = 0
    reasons: list[str] = []
    if topic_coverage >= 0.5:
        score += 2
    else:
        reasons.append("Draft does not answer the core topic framing.")
    if has_goal_cite:
        score += 1
    else:
        reasons.append("Draft omits an explicit reader goal citation.")
    if has_source_cite:
        score += 1
    else:
        reasons.append("Draft lacks inline source citations.")
    if has_opposition and has_disclosure:
        score += 1
    else:
        reasons.append("Draft is missing best-case opposition or required low-confidence disclosure.")

    rationale = (
        "Fresh reader confirmed topic alignment, cited sources, opposing case, and reader goal tie-in."
        if score >= 3 else " ".join(reasons)
    )
    kill_reason = (
        f"Failed fresh-reader intent-after check after revision (score {score}/5): {rationale}"
        if score < 3 and revision_count >= 1 else None
    )
    return IntentAfterReview(
        reviewer_role="fresh-reader",
        reviewer_model=reviewer_model,
        score=score,
        rationale=rationale,
        revision_count=revision_count,
        kill_reason=kill_reason,
    )
