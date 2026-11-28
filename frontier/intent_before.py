"""INTENT-BEFORE planner: disambiguate vague topics without ever asking a human."""

import re
from dataclasses import asdict, dataclass

from frontier.contracts import (
    IntentAngle,
    IntentBeforePlan,
    IntentReading,
    LOW_CONFIDENCE_THRESHOLD,
    ReaderGoal,
    ReaderProfile,
)
from frontier.safety.audit import AuditTrail, redact_secrets
from frontier.safety.guardrails import contains_sensitive_or_canary_tokens, inspect_untrusted_text

_WORD_RE = re.compile(r"[^\W_]+(?:['’.-][^\W_]+)*")
_ACTIVE_MARKDOWN = re.compile(r"(?is)<[^>]*>|!?\[[^\]]*\]\s*\(|!\[|^\s*\[[^\]]+\]:", re.M)
_DISCLOSURE_QUOTES = re.compile(r"[\"'“”‘’«»„‟‹›]")
_CITATION_TOKEN = re.compile(r"\[(S\d{3,})\]")
_DISCLOSURE_MARKERS = re.compile(
    r"\b(?:reading|interpreting|framing|focuses on|taken here as|assumed reading)\b",
    re.IGNORECASE,
)
_AMBIGUOUS_TERMS = frozenset({
    "apple", "mercury", "python", "java", "ruby", "rust", "go", "swift",
    "meta", "alpha", "delta", "bank", "crane", "pitch", "spring", "strike",
    "model", "agent", "agents", "chips", "cloud", "grid", "energy", "china",
    "ai", "rates", "bonds", "tariff", "tariffs", "regulation", "safety",
})
_LOADED_PREMISE = re.compile(
    r"(?:"
    r"\bwhy\s+.{2,100}\b(?:failed|fails|failing|collapsed|collapsing|destroyed|ruined|"
    r"is\s+(?:a\s+)?(?:disaster|scam|fraud|catastrophe|failure|hoax|broken|dead|doomed|failing))\b|"
    r"\bhow\s+.{2,100}\b(?:ruined|destroyed|killed|broke|wrecked|sabotaged|gutted|rigged)\b|"
    r"\b.{2,80}\bis\s+(?:a\s+)?(?:disaster|scam|fraud|catastrophe|failure|hoax|broken|doomed|dead)\b|"
    r"\bthe\s+(?:death|collapse|end|failure|fall|ruin)\s+of\b"
    r")",
    re.IGNORECASE,
)
BEAT_KEYWORDS: dict[str, tuple[str, ...]] = {
    "politics": (
        "parliament", "treaty", "senate", "tariff", "tariffs", "election", "sanctions",
        "ministry", "diplomacy", "veto", "legislation", "legislature", "cabinet",
        "municipal", "ballot", "geopolitical", "foreign policy", "sovereign",
    ),
    "markets": (
        "earnings", "revenue", "dividend", "bond", "treasury", "fiscal", "equity",
        "valuation", "merger", "capital", "balance sheet", "operating margin",
        "amortization", "inflation", "interest rate", "quarterly filing",
    ),
    "culture": (
        "cinema", "theatrical", "streaming", "box office", "studio", "guild",
        "residuals", "film", "filmmakers", "theater", "museum", "publishing",
        "album", "broadcast", "festival", "audience", "screenwriters", "exhibitor",
        "public library", "library board", "library fine", "library fines",
        "library amnesty", "library branch", "public library system",
        "county library system", "municipal library system", "librarian", "curatorial",
    ),
    "law": (
        "court", "statute", "statutory", "plaintiff", "ruling", "injunction",
        "tribunal", "antitrust", "precedent", "docket", "verdict", "counsel",
        "jurisdiction", "litigation", "appellate", "constitutional",
    ),
    "science": (
        "clinical", "trial", "cohort", "assay", "observatory", "genome",
        "replication", "calibration", "glacier", "atmospheric", "neuroscience",
        "peer-reviewed", "laboratory", "placebo", "biology", "consciousness",
    ),
    "tech": (
        "inference", "gpu", "benchmark", "kernel", "compiler", "latency",
        "neural", "firmware", "cluster", "protocol", "open-source", "silicon",
        "model weights", "datacenter", "software", "algorithm",
    ),
}


@dataclass(frozen=True)
class AssignmentBrief:
    """Autonomous Headline-to-Brief Assignment Desk expansion."""

    headline: str
    plan: IntentBeforePlan
    suggested_beat: str
    suggested_voice: str
    loaded_premise_detected: bool
    counter_premise_question: str = ""

    def as_dict(self) -> dict:
        return {
            "headline": self.headline,
            "chosen_reading_id": self.plan.chosen_reading_id,
            "chosen_confidence": self.plan.chosen_reading.confidence,
            "requires_opening_disclosure": self.plan.requires_opening_disclosure,
            "suggested_beat": self.suggested_beat,
            "suggested_voice": self.suggested_voice,
            "loaded_premise_detected": self.loaded_premise_detected,
            "counter_premise_question": self.counter_premise_question,
            "readings": [asdict(r) for r in self.plan.readings],
            "angles": [asdict(a) for a in self.plan.angles],
        }


def infer_beat_from_text(text: str, *, min_hits: int = 2) -> str:
    """Deterministically infer a major-publication beat from free text (fallback: 'general')."""
    combined = (text or "").casefold()
    if not combined.strip():
        return "general"
    scores: dict[str, int] = {}
    for beat, keywords in BEAT_KEYWORDS.items():
        hits = 0
        for kw in keywords:
            if " " in kw:
                if re.search(rf"\b{re.escape(kw)}\b(?!-)", combined):
                    hits += 2
            elif re.search(rf"\b{re.escape(kw)}\b", combined):
                hits += 1
        scores[beat] = hits
    best_beat, best_score = max(scores.items(), key=lambda item: (item[1], item[0]))
    if best_score < min_hits:
        return "general"
    if sum(1 for val in scores.values() if val == best_score) > 1:
        return "general"
    return best_beat


def _clip(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[: max(1, limit - 3)].rstrip() + "..."


def _contains_secret_or_canary(text: str) -> bool:
    return contains_sensitive_or_canary_tokens(text) or redact_secrets(text) != text


def validate_assignment_text(text: str, *, max_len: int = 500, label: str = "Assignment headline") -> str:
    """Fail-closed validation for user-supplied headlines and briefs (no echoing of blocked secrets)."""
    cleaned = " ".join((text or "").strip().split())
    if not cleaned or len(cleaned) > max_len:
        raise ValueError(f"{label} must be 1–{max_len} non-empty characters")
    if re.search(r"[\x00-\x1f\x7f]", cleaned):
        raise ValueError(f"{label} contains invalid control characters")
    if _contains_secret_or_canary(cleaned):
        raise ValueError(f"{label} blocked: contains sensitive or canary token")
    if _ACTIVE_MARKDOWN.search(cleaned):
        raise ValueError(f"{label} blocked: contains active HTML or Markdown syntax")
    inspection = inspect_untrusted_text("assignment_brief", cleaned)
    if inspection.status == "QUARANTINED":
        raise ValueError(f"{label} blocked by guardrail: {', '.join(inspection.findings)}")
    safe = inspection.sanitized_text.strip()
    if not safe or len(safe) > max_len:
        raise ValueError(f"{label} failed sanitization bounds")
    if _contains_secret_or_canary(safe):
        raise ValueError(f"{label} blocked: contains sensitive or canary token")
    if _ACTIVE_MARKDOWN.search(safe):
        raise ValueError(f"{label} blocked: contains active HTML or Markdown syntax")
    return safe


def is_short_working_brief(text: str | None) -> bool:
    """Return True when a user-supplied brief is a short/unconstrained working headline (<= 15 words)."""
    if not isinstance(text, str):
        return False
    cleaned = " ".join(text.strip().split())
    if not cleaned or len(cleaned) > 500:
        return False
    words = cleaned.split()
    word_count = sum(1 for token in words if any(ch.isalnum() for ch in token))
    if word_count == 0:
        return False
    if any(len(token) > 48 for token in words):
        return False
    unspaced_chars = sum(1 for ch in cleaned if ord(ch) >= 0x2E80 or 0x0E00 <= ord(ch) <= 0x0E7F)
    if unspaced_chars > 48:
        return False
    return 1 <= word_count <= 15


def detect_loaded_premise(headline: str) -> str | None:
    """Detect leading/loaded headline premises and return a counter-premise falsification sub-question."""
    cleaned = " ".join((headline or "").strip().split())
    if not cleaned or not _LOADED_PREMISE.search(cleaned):
        return None
    excerpt = _clip(cleaned, 220)
    return (
        f"Counter-premise test: what primary evidence shows the headline premise of {excerpt} "
        "is false, overstated, or missing a crucial counterfactual?"
    )


def _default_assignment_profile() -> ReaderProfile:
    return ReaderProfile(
        reader_id="assignment-desk",
        role="General Editorial Reader",
        goals=(ReaderGoal("G1", "Separate primary receipts from spin and clarify who benefits and who pays."),),
        prior_knowledge="Informed general reader across public affairs, markets, culture, law, science, and technology.",
        time_budget_minutes=5,
        preferred_voice="explainer",
    )


def _validate_profile_strings(profile: ReaderProfile) -> None:
    fields = [profile.reader_id, profile.role, profile.prior_knowledge] + [
        item for goal in profile.goals for item in (goal.id, goal.description)
    ]
    for value in fields:
        if _contains_secret_or_canary(value):
            raise ValueError("Reader profile blocked: contains sensitive or canary token")
        if _ACTIVE_MARKDOWN.search(value):
            raise ValueError("Reader profile blocked: contains active HTML or Markdown syntax")


def expand_headline_brief(
    headline: str,
    *,
    profile: ReaderProfile | None = None,
    audit: AuditTrail | None = None,
) -> AssignmentBrief:
    """Autonomously expand a short/working headline into readings, angles, beat, register, and counter-premise."""
    safe_headline = validate_assignment_text(headline, max_len=500, label="Assignment headline")
    active_profile = profile or _default_assignment_profile()
    _validate_profile_strings(active_profile)
    base_plan = plan_intent_before(safe_headline, active_profile, audit=None)

    counter_q = detect_loaded_premise(safe_headline)
    if counter_q is not None:
        plan = IntentBeforePlan(
            topic=base_plan.topic,
            readings=base_plan.readings,
            chosen_reading_id=base_plan.chosen_reading_id,
            angles=base_plan.angles + (IntentAngle(angle="counter-premise", sub_question=counter_q),),
        )
    else:
        plan = base_plan

    beat = infer_beat_from_text(safe_headline, min_hits=1)
    if beat == "culture":
        voice = "critic"
    elif counter_q is not None or beat in {"politics", "markets"}:
        voice = "polemicist"
    else:
        voice = "explainer"

    brief = AssignmentBrief(
        headline=safe_headline,
        plan=plan,
        suggested_beat=beat,
        suggested_voice=voice,
        loaded_premise_detected=counter_q is not None,
        counter_premise_question=counter_q or "",
    )
    if audit is not None:
        audit.append("inquiry", "assignment_brief_expanded", "desk", brief.as_dict())
    return brief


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

    topic_excerpt = _clip(cleaned, 140)
    role_excerpt = _clip(profile.role, 80)
    goal_excerpt = _clip(primary_goal.description, 140)

    readings = (
        IntentReading(
            reading_id="R1",
            interpretation=_clip(
                f"Decision-relevant analysis of '{topic_excerpt}' for a {role_excerpt}, "
                f"evaluated against goal {primary_goal.id} ({goal_excerpt}).",
                500,
            ),
            confidence=round(confidence, 2),
        ),
        IntentReading(
            reading_id="R2",
            interpretation=_clip(
                f"Broad industry and macro-trend overview of '{topic_excerpt}' focusing on "
                f"structural economics rather than immediate operator action.",
                500,
            ),
            confidence=alt1_conf,
        ),
        IntentReading(
            reading_id="R3",
            interpretation=_clip(
                f"Literal or secondary-meaning reading of '{topic_excerpt}' outside the "
                f"reader's primary domain ({role_excerpt}).",
                500,
            ),
            confidence=alt2_conf,
        ),
    )

    angles = (
        IntentAngle(
            angle="contrarian",
            sub_question=_clip(
                f"What is the strongest evidence-backed case that the consensus view on '{topic_excerpt}' is wrong or overstated?",
                400,
            ),
        ),
        IntentAngle(
            angle="historical",
            sub_question=_clip(
                f"Which past precedent best clarifies what actually happens after cycles like '{topic_excerpt}'?",
                400,
            ),
        ),
        IntentAngle(
            angle="practical",
            sub_question=_clip(
                f"What concrete operational or budget impact does '{topic_excerpt}' have for a {role_excerpt} pursuing {primary_goal.id}?",
                400,
            ),
        ),
        IntentAngle(
            angle="stakeholder",
            sub_question=_clip(
                f"Who wins, who bears the hidden cost, and what incentives shape public claims around '{topic_excerpt}'?",
                400,
            ),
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


def _sanitize_disclosure_text(text: str) -> str:
    cleaned = _DISCLOSURE_QUOTES.sub("", text)
    cleaned = _CITATION_TOKEN.sub(r"(\1)", cleaned)
    return " ".join(cleaned.split())


def has_opening_disclosure(plan: IntentBeforePlan, body: str) -> bool:
    """Check whether the first paragraph states the chosen reading when confidence is low."""
    if not plan.requires_opening_disclosure:
        return True
    lead = first_paragraph(body).casefold()
    if not lead:
        return False
    if not _DISCLOSURE_MARKERS.search(lead):
        return False
    topic_words = [tok for tok in _topic_tokens(plan.topic) if len(tok) >= 3]
    if topic_words and not any(tok in lead for tok in topic_words):
        return False
    return True


def has_scope_signal(plan: IntentBeforePlan, title: str, deck: str, body: str) -> bool:
    """True iff >=1 topic token (len>=3, casefolded) appears in title + deck + first paragraph (M11 §2.6)."""
    if not plan.requires_opening_disclosure:
        return True
    topic_words = [tok for tok in _topic_tokens(plan.topic) if len(tok) >= 3]
    if not topic_words:
        return True
    header = f"{title} {deck} {first_paragraph(body)}".casefold()
    return any(tok in header for tok in topic_words)


def ensure_opening_disclosure(plan: IntentBeforePlan, body: str, *, force_canonical: bool = False) -> str:
    """Guarantee that low-confidence topics state the chosen reading in paragraph one."""
    if not plan.requires_opening_disclosure:
        return body
    interp = _sanitize_disclosure_text(plan.chosen_reading.interpretation)
    disclosure = (
        f"Reading note (confidence {plan.chosen_reading.confidence:.2f}, below {LOW_CONFIDENCE_THRESHOLD:.2f} threshold): "
        f"Because this topic admits multiple readings, this editorial focuses on {interp}"
    )
    if force_canonical:
        if first_paragraph(body) == disclosure:
            return body
    elif has_opening_disclosure(plan, body):
        return body
    cleaned = body.strip()
    return f"{disclosure}\n\n{cleaned}" if cleaned else disclosure
