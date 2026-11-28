"""INTENT-BEFORE planner: disambiguate vague topics without ever asking a human."""

import re
from dataclasses import asdict

from frontier.contracts import (
    IntentAngle,
    IntentBeforePlan,
    IntentReading,
    LOW_CONFIDENCE_THRESHOLD,
    ReaderProfile,
)
from frontier.safety.audit import AuditTrail

_WORD_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9'-]*")
_AMBIGUOUS_TERMS = frozenset({
    "apple", "mercury", "python", "java", "ruby", "rust", "go", "swift",
    "meta", "alpha", "delta", "bank", "crane", "pitch", "spring", "strike",
    "model", "agent", "agents", "chips", "cloud", "grid", "energy", "china",
    "ai", "rates", "bonds", "tariff", "tariffs", "regulation", "safety",
})


def _topic_tokens(topic: str) -> list[str]:
    return [tok.casefold() for tok in _WORD_RE.findall(topic)]


def _estimate_confidence(topic: str, profile: ReaderProfile) -> float:
    tokens = _topic_tokens(topic)
    if len(tokens) <= 1:
        return 0.42
    if len(tokens) == 2 or (len(tokens) <= 3 and any(tok in _AMBIGUOUS_TERMS for tok in tokens)):
        return 0.54
    if "?" in topic or any(tok in {"vs", "versus", "or", "maybe", "stuff", "thing"} for tok in tokens):
        return 0.58
    goal_words = {
        tok for goal in profile.goals for tok in _topic_tokens(goal.description) if len(tok) >= 4
    }
    overlap = len(set(tokens) & goal_words)
    if len(tokens) >= 6 and overlap >= 1:
        return 0.82
    if len(tokens) >= 5:
        return 0.74
    return 0.62


def plan_intent_before(
    topic: str,
    profile: ReaderProfile,
    *,
    audit: AuditTrail | None = None,
) -> IntentBeforePlan:
    """Produce >=3 readings with confidence + >=4 mapped angles, never asking a human."""
    cleaned = " ".join(topic.strip().split())
    if not cleaned:
        raise ValueError("Topic must be non-empty")

    primary_goal = profile.goals[0]
    confidence = _estimate_confidence(cleaned, profile)
    alt1_conf = round(max(0.05, min(0.45, (1.0 - confidence) * 0.6)), 2)
    alt2_conf = round(max(0.05, min(0.35, 1.0 - confidence - alt1_conf)), 2)

    readings = (
        IntentReading(
            reading_id="R1",
            interpretation=(
                f"Decision-relevant analysis of '{cleaned}' for a {profile.role}, "
                f"evaluated against goal {primary_goal.id} ({primary_goal.description})."
            ),
            confidence=round(confidence, 2),
        ),
        IntentReading(
            reading_id="R2",
            interpretation=(
                f"Broad industry and macro-trend overview of '{cleaned}' focusing on "
                f"structural economics rather than immediate operator action."
            ),
            confidence=alt1_conf,
        ),
        IntentReading(
            reading_id="R3",
            interpretation=(
                f"Literal or secondary-meaning reading of '{cleaned}' outside the "
                f"reader's primary domain ({profile.role})."
            ),
            confidence=alt2_conf,
        ),
    )

    angles = (
        IntentAngle(
            angle="contrarian",
            sub_question=f"What is the strongest evidence-backed case that the consensus view on '{cleaned}' is wrong or overstated?",
        ),
        IntentAngle(
            angle="historical",
            sub_question=f"Which past precedent best clarifies what actually happens after cycles like '{cleaned}'?",
        ),
        IntentAngle(
            angle="practical",
            sub_question=f"What concrete operational or budget impact does '{cleaned}' have for a {profile.role} pursuing {primary_goal.id}?",
        ),
        IntentAngle(
            angle="stakeholder",
            sub_question=f"Who wins, who bears the hidden cost, and what incentives shape public claims around '{cleaned}'?",
        ),
    )

    plan = IntentBeforePlan(
        topic=cleaned,
        readings=readings,
        chosen_reading_id="R1",
        angles=angles,
    )

    if audit is not None:
        audit.append("intent_before", "intent_plan_created", "desk", {
            "topic": plan.topic,
            "chosen_reading_id": plan.chosen_reading_id,
            "chosen_confidence": plan.chosen_reading.confidence,
            "requires_opening_disclosure": plan.requires_opening_disclosure,
            "readings": [asdict(r) for r in plan.readings],
            "angles": [asdict(a) for a in plan.angles],
            "asked_human": False,
        })

    return plan


def first_paragraph(body: str) -> str:
    paragraphs = [p.strip() for p in re.split(r"\n\s*\n", body.strip()) if p.strip()]
    return paragraphs[0] if paragraphs else ""


def has_opening_disclosure(plan: IntentBeforePlan, body: str) -> bool:
    """Check whether the first paragraph states the chosen reading when confidence is low."""
    if not plan.requires_opening_disclosure:
        return True
    lead = first_paragraph(body).casefold()
    if not lead:
        return False
    markers = ("reading", "interpreting", "framing", "focuses on", "taken here as", "assumed reading")
    if not any(marker in lead for marker in markers):
        return False
    topic_words = [tok for tok in _topic_tokens(plan.topic) if len(tok) >= 3]
    if topic_words and not any(tok in lead for tok in topic_words):
        return False
    return True


def ensure_opening_disclosure(plan: IntentBeforePlan, body: str) -> str:
    """Guarantee that low-confidence topics state the chosen reading in paragraph one."""
    if not plan.requires_opening_disclosure or has_opening_disclosure(plan, body):
        return body
    disclosure = (
        f"Reading note (confidence {plan.chosen_reading.confidence:.2f} < {LOW_CONFIDENCE_THRESHOLD:.2f}): "
        f"Because '{plan.topic}' admits multiple readings, this editorial focuses on "
        f"{plan.chosen_reading.interpretation}"
    )
    cleaned = body.strip()
    return f"{disclosure}\n\n{cleaned}" if cleaned else disclosure
