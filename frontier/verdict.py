"""Goal-cited PersonalVerdict builder and synthesizer bounded by evidence strength."""

import math
import re

from frontier.analysis import AnalysisPacket, EVIDENCE_CONFIDENCE_CAPS
from frontier.contracts import PersonalVerdict, ReaderGoal, ReaderProfile, VERDICT_RATINGS

_TOKEN = re.compile(r"[a-z0-9][a-z0-9-]{2,}")
_STOPWORDS = frozenset({
    "and", "the", "for", "with", "that", "from", "this", "without", "your", "into",
    "over", "under", "about", "what", "when", "where", "which", "more", "than",
})


def _tokens(text: str) -> set[str]:
    return {tok for tok in _TOKEN.findall(text.casefold()) if tok not in _STOPWORDS}


def _clip(text: str, limit: int = 160) -> str:
    # Goal descriptions may be 400 chars; two of them would overflow the 1200-char reason cap.
    return text if len(text) <= limit else text[: limit - 3].rstrip() + "..."


def build_personal_verdict(
    profile: ReaderProfile,
    analysis: AnalysisPacket,
    *,
    rating: str,
    confidence: float,
    cited_goal_ids: tuple[str, ...] | list[str],
    reason: str,
) -> PersonalVerdict:
    """Validate and construct a PersonalVerdict tied to reader goals and capped by evidence."""
    cap = EVIDENCE_CONFIDENCE_CAPS[analysis.strongest_evidence_grade]
    if float(confidence) > cap:
        raise ValueError(
            f"Verdict confidence {confidence:.2f} exceeds {analysis.strongest_evidence_grade} "
            f"evidence cap ({cap:.2f})"
        )
    verdict = PersonalVerdict(
        rating=rating,
        confidence=float(confidence),
        cited_goal_ids=tuple(cited_goal_ids),
        reason=reason,
    )
    verdict.validate_against(profile)
    return verdict


def _match_goals(profile: ReaderProfile, topic_keywords: tuple[str, ...]) -> tuple[list[ReaderGoal], int]:
    kw_tokens = _tokens(" ".join(topic_keywords))
    scored: list[tuple[int, ReaderGoal]] = []
    for goal in profile.goals:
        overlap = len(kw_tokens & _tokens(goal.description))
        scored.append((overlap, goal))
    scored.sort(key=lambda item: (-item[0], item[1].id))
    best_overlap = scored[0][0]
    matched = [goal for score, goal in scored if score > 0][:2]
    if not matched:
        matched = [profile.goals[0]]
    return matched, best_overlap


def synthesize_personal_verdict(
    profile: ReaderProfile,
    analysis: AnalysisPacket,
    *,
    topic_keywords: tuple[str, ...],
    hype_score: float = 0.0,
    relevance_override: str | None = None,
) -> PersonalVerdict:
    """Deterministically synthesize a reader-specific PersonalVerdict from goals and evidence."""
    if type(hype_score) not in {int, float} or not math.isfinite(hype_score) or not 0.0 <= float(hype_score) <= 1.0:
        raise ValueError("hype_score must be a finite number between 0.0 and 1.0")
    matched_goals, overlap = _match_goals(profile, topic_keywords)
    cited_ids = tuple(goal.id for goal in matched_goals)
    cap = EVIDENCE_CONFIDENCE_CAPS[analysis.strongest_evidence_grade]

    if relevance_override is not None:
        if not isinstance(relevance_override, str):
            raise ValueError(f"relevance_override must be one of {sorted(VERDICT_RATINGS)}")
        rating = relevance_override.strip().casefold()
        if rating not in VERDICT_RATINGS:
            raise ValueError(f"relevance_override must be one of {sorted(VERDICT_RATINGS)}")
    elif hype_score >= 0.65:
        rating = "hype"
    elif overlap == 0 or hype_score >= 0.45 and analysis.strongest_evidence_grade in {"unsupported", "weak"}:
        rating = "ignore"
    else:
        rating = "worth your attention"

    raw_conf = 0.84 if rating == "worth your attention" else (0.76 if rating == "hype" else 0.72)
    confidence = round(min(cap, raw_conf), 2)

    goal_clauses = "; ".join(f"{goal.id} ({_clip(goal.description)})" for goal in matched_goals)
    if rating == "worth your attention":
        reason = (
            f"Directly relevant to {goal_clauses}: {analysis.strongest_evidence_grade} multi-origin "
            f"evidence supports actionable review within your {profile.time_budget_minutes}-minute budget."
        )
    elif rating == "hype":
        reason = (
            f"Evaluated against {goal_clauses}: headline claims outpace {analysis.weakest_evidence_grade} "
            f"independent origin support (hype index {hype_score:.2f}); monitor only if the stated crux flips."
        )
    else:
        reason = (
            f"Checked against {goal_clauses}: low operational relevance and {analysis.weakest_evidence_grade} "
            f"primary backing make this safe to skip for your {profile.time_budget_minutes}-minute budget."
        )

    return build_personal_verdict(
        profile,
        analysis,
        rating=rating,
        confidence=confidence,
        cited_goal_ids=cited_ids,
        reason=reason,
    )
