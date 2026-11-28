"""Reproducible editorial checks over Markdown prose and locked source quotations."""

import html
import re
from collections.abc import Mapping, Set
from dataclasses import dataclass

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


def prose_issues(body: str) -> list[str]:
    words = len(_WORD.findall(body))
    issues = []
    if not 500 <= words <= 1300:
        issues.append(f"Essay has {words} words. Use 500–1300 words (target 600–1100).")
    if any(_BLOCK.match(line) for line in body.splitlines()):
        issues.append("Use prose paragraphs throughout the essay body.")
    return issues


def audit_editorial_draft(draft_md: str,
                          verified_quotes: Mapping[str, Set[str]]) -> VoiceAuditResult:
    draft_md = html.unescape(draft_md).replace(r'\"', '"')
    body = _FOOTER.split(draft_md, maxsplit=1)[0]
    violations = []
    warnings = []
    verified_matches = set()
    unverified = []
    for match in _QUOTE.finditer(body):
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
    epistemic = 4 + 2 * sum(bool(re.search(pattern, author_text, re.I)) for pattern in checks)
    if epistemic < 10:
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
    dimensions = {
        "slop_hygiene": max(0, 10 - 3 * len(slop)),
        "evidence_and_quotes": evidence_score,
        "cadence_and_structure": max(0, cadence),
        "epistemic_rigor": epistemic,
        "overcorrection_balance": balance,
    }
    score = sum(dimensions.values())
    return VoiceAuditResult(score, 50, score >= 35 and not unverified and not missing_quote,
                            dimensions, violations,
                            warnings, verified_count, unverified)
