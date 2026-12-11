"""Strict stdlib contracts for Frontier Desk (Editorial Beast) unattended runs."""

import math
import re
from dataclasses import dataclass, field
from pathlib import Path

from frontier._files import read_file, strict_json
from frontier.safety.guardrails import inspect_untrusted_text

VOICES = ("polemicist", "explainer", "critic")
REQUIRED_ANGLES = frozenset({"contrarian", "historical", "practical", "stakeholder"})
SOURCE_ROLES = frozenset({"primary", "critical", "supporting"})
CLAIM_GRADES = ("unsupported", "weak", "moderate", "strong")
VERDICT_RATINGS = frozenset({"worth your attention", "hype", "ignore"})
INTENT_AFTER_ACTIONS = frozenset({"publish", "revise", "kill"})

LOW_CONFIDENCE_THRESHOLD = 0.65
MIN_INTENT_READINGS = 3
MIN_INDEPENDENT_ORIGINS_PER_SUBQUESTION = 3
INTENT_AFTER_PASS_SCORE = 3

_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_GOAL_ID = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,31}\Z")
_MAX_PROFILE_BYTES = 64 * 1024
_MAX_TOPICS_BYTES = 128 * 1024


def _clean_text(value: str, name: str, *, limit: int = 2000, multiline: bool = False) -> str:
    if (not isinstance(value, str) or not value.strip() or len(value) > limit
            or _CONTROL.search(value) or (not multiline and len(value.splitlines()) != 1)):
        raise ValueError(f"{name} must be valid non-empty text")
    return value.strip()


def _unit_float(value: float, name: str) -> float:
    if type(value) not in {int, float} or not math.isfinite(value) or not 0.0 <= float(value) <= 1.0:
        raise ValueError(f"{name} must be a finite number between 0.0 and 1.0")
    return float(value)


@dataclass(frozen=True)
class ReaderGoal:
    id: str
    description: str

    def __post_init__(self):
        gid = _clean_text(self.id, "goal.id", limit=32)
        if not _GOAL_ID.fullmatch(gid):
            raise ValueError("goal.id must be alphanumeric/dash/underscore starting with a letter")
        object.__setattr__(self, "id", gid)
        object.__setattr__(self, "description", _clean_text(self.description, "goal.description", limit=400))


@dataclass(frozen=True)
class ReaderProfile:
    reader_id: str
    role: str
    goals: tuple[ReaderGoal, ...]
    prior_knowledge: str
    time_budget_minutes: int
    preferred_voice: str = "polemicist"

    def __post_init__(self):
        object.__setattr__(self, "reader_id", _clean_text(self.reader_id, "reader_id", limit=64))
        object.__setattr__(self, "role", _clean_text(self.role, "role", limit=240))
        object.__setattr__(self, "prior_knowledge", _clean_text(self.prior_knowledge, "prior_knowledge", limit=600))
        if type(self.time_budget_minutes) is not int or not 1 <= self.time_budget_minutes <= 120:
            raise ValueError("time_budget_minutes must be an integer between 1 and 120")
        if self.preferred_voice not in VOICES:
            raise ValueError(f"preferred_voice must be one of {VOICES}")
        goals = tuple(self.goals)
        if not goals or not all(isinstance(item, ReaderGoal) for item in goals):
            raise ValueError("ReaderProfile requires at least one ReaderGoal")
        ids = [goal.id for goal in goals]
        if len(ids) != len(set(ids)):
            raise ValueError("ReaderProfile goal IDs must be unique")
        object.__setattr__(self, "goals", goals)

    @property
    def goal_ids(self) -> frozenset[str]:
        return frozenset(goal.id for goal in self.goals)

    @classmethod
    def from_dict(cls, raw: dict) -> "ReaderProfile":
        if not isinstance(raw, dict):
            raise ValueError("Reader profile JSON must be an object")
        expected = {"reader_id", "role", "goals", "prior_knowledge", "time_budget_minutes", "preferred_voice"}
        if set(raw.keys()) != expected:
            raise ValueError("Reader profile JSON has missing or unexpected fields")
        raw_goals = raw["goals"]
        if not isinstance(raw_goals, list) or not raw_goals:
            raise ValueError("Reader profile goals must be a non-empty list")
        goals = []
        for entry in raw_goals:
            if not isinstance(entry, dict) or set(entry.keys()) != {"id", "description"}:
                raise ValueError("Each reader goal must contain id and description")
            goals.append(ReaderGoal(id=entry["id"], description=entry["description"]))
        return cls(
            reader_id=raw["reader_id"],
            role=raw["role"],
            goals=tuple(goals),
            prior_knowledge=raw["prior_knowledge"],
            time_budget_minutes=raw["time_budget_minutes"],
            preferred_voice=raw["preferred_voice"],
        )


def load_reader_profile(path: Path) -> ReaderProfile:
    with read_file(path) as handle:
        raw = handle.read(_MAX_PROFILE_BYTES + 1)
    if len(raw) > _MAX_PROFILE_BYTES:
        raise ValueError("Reader profile exceeds 64 KiB")
    try:
        parsed = strict_json(raw)
    except RecursionError:
        raise ValueError("Reader profile JSON is nested too deeply") from None
    return ReaderProfile.from_dict(parsed)


@dataclass(frozen=True)
class TopicEntry:
    line_no: int
    topic: str
    status: str = "CLEAN"
    guardrail_findings: tuple[str, ...] = ()


def load_topic_queue(path: Path) -> list[TopicEntry]:
    with read_file(path) as handle:
        raw = handle.read(_MAX_TOPICS_BYTES + 1)
    if len(raw) > _MAX_TOPICS_BYTES:
        raise ValueError("Topic queue exceeds 128 KiB")
    entries: list[TopicEntry] = []
    for line_no, raw_line in enumerate(raw.decode("utf-8").splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        inspection = inspect_untrusted_text(f"topic-L{line_no}", line)
        findings = tuple(inspection.findings)
        if _CONTROL.search(line) or len(line) > 500:
            findings = findings + ("Topic line failed structural bounds",)
            status = "QUARANTINED"
        else:
            status = inspection.status
        topic_text = inspection.sanitized_text if status in {"CLEAN", "SANITIZED"} else line
        entries.append(TopicEntry(line_no=line_no, topic=topic_text, status=status, guardrail_findings=findings))
    return entries


@dataclass(frozen=True)
class IntentReading:
    reading_id: str
    interpretation: str
    confidence: float

    def __post_init__(self):
        object.__setattr__(self, "reading_id", _clean_text(self.reading_id, "reading_id", limit=32))
        object.__setattr__(self, "interpretation", _clean_text(self.interpretation, "interpretation", limit=500))
        object.__setattr__(self, "confidence", _unit_float(self.confidence, "confidence"))


@dataclass(frozen=True)
class IntentAngle:
    angle: str
    sub_question: str

    def __post_init__(self):
        angle = _clean_text(self.angle, "angle", limit=48).casefold()
        object.__setattr__(self, "angle", angle)
        object.__setattr__(self, "sub_question", _clean_text(self.sub_question, "sub_question", limit=400))


@dataclass(frozen=True)
class IntentBeforePlan:
    topic: str
    readings: tuple[IntentReading, ...]
    chosen_reading_id: str
    angles: tuple[IntentAngle, ...]

    def __post_init__(self):
        object.__setattr__(self, "topic", _clean_text(self.topic, "topic", limit=500))
        readings = tuple(self.readings)
        if len(readings) < MIN_INTENT_READINGS:
            raise ValueError(f"INTENT-BEFORE requires at least {MIN_INTENT_READINGS} readings")
        reading_ids = [item.reading_id for item in readings]
        if len(reading_ids) != len(set(reading_ids)):
            raise ValueError("INTENT-BEFORE reading_ids must be unique")
        if self.chosen_reading_id not in reading_ids:
            raise ValueError("chosen_reading_id must match one of the logged readings")
        angles = tuple(self.angles)
        present_angles = {item.angle for item in angles}
        if not REQUIRED_ANGLES.issubset(present_angles):
            missing = sorted(REQUIRED_ANGLES - present_angles)
            raise ValueError(f"INTENT-BEFORE missing required angles: {', '.join(missing)}")
        object.__setattr__(self, "readings", readings)
        object.__setattr__(self, "angles", angles)

    @property
    def chosen_reading(self) -> IntentReading:
        return next(item for item in self.readings if item.reading_id == self.chosen_reading_id)

    @property
    def alternatives(self) -> tuple[IntentReading, ...]:
        return tuple(item for item in self.readings if item.reading_id != self.chosen_reading_id)

    @property
    def requires_opening_disclosure(self) -> bool:
        return self.chosen_reading.confidence < LOW_CONFIDENCE_THRESHOLD


@dataclass(frozen=True)
class ResearchSource:
    source_id: str
    sub_question: str
    origin_id: str
    url: str
    role: str
    published_date: str | None = None

    def __post_init__(self):
        object.__setattr__(self, "source_id", _clean_text(self.source_id, "source_id", limit=32))
        object.__setattr__(self, "sub_question", _clean_text(self.sub_question, "sub_question", limit=400))
        object.__setattr__(self, "origin_id", _clean_text(self.origin_id, "origin_id", limit=200).casefold())
        object.__setattr__(self, "url", _clean_text(self.url, "url", limit=1000))
        if self.role not in SOURCE_ROLES:
            raise ValueError(f"source role must be one of {sorted(SOURCE_ROLES)}")
        if self.published_date is not None:
            object.__setattr__(self, "published_date", _clean_text(self.published_date, "published_date", limit=32))


@dataclass(frozen=True)
class EvidenceTable:
    sources: tuple[ResearchSource, ...] = field(default_factory=tuple)

    def independent_origins(self, sub_question: str) -> dict[str, set[str]]:
        """Map unique origin_id -> set of source roles for one sub-question (copies count once)."""
        origins: dict[str, set[str]] = {}
        for source in self.sources:
            if source.sub_question == sub_question:
                origins.setdefault(source.origin_id, set()).add(source.role)
        return origins

    def subquestion_gaps(self, sub_questions: tuple[str, ...] | list[str]) -> dict[str, list[str]]:
        gaps: dict[str, list[str]] = {}
        for question in sub_questions:
            origins = self.independent_origins(question)
            reasons: list[str] = []
            if len(origins) < MIN_INDEPENDENT_ORIGINS_PER_SUBQUESTION:
                reasons.append(
                    f"need >= {MIN_INDEPENDENT_ORIGINS_PER_SUBQUESTION} independent origins (have {len(origins)})"
                )
            roles = {role for role_set in origins.values() for role in role_set}
            if "primary" not in roles:
                reasons.append("missing primary source")
            if "critical" not in roles:
                reasons.append("missing critical source")
            if reasons:
                gaps[question] = reasons
        return gaps


@dataclass(frozen=True)
class ClaimGrade:
    claim: str
    origin_ids: tuple[str, ...]
    evidence_grade: str
    verdict_strength: str

    def __post_init__(self):
        object.__setattr__(self, "claim", _clean_text(self.claim, "claim", limit=600))
        unique_origins = tuple(dict.fromkeys(_clean_text(oid, "origin_id", limit=200).casefold()
                                             for oid in self.origin_ids))
        if self.evidence_grade not in CLAIM_GRADES:
            raise ValueError(f"evidence_grade must be one of {CLAIM_GRADES}")
        if self.verdict_strength not in CLAIM_GRADES:
            raise ValueError(f"verdict_strength must be one of {CLAIM_GRADES}")
        if self.evidence_grade == "strong" and len(unique_origins) < 3:
            raise ValueError("strong evidence_grade requires at least 3 independent origins")
        if self.evidence_grade == "moderate" and len(unique_origins) < 2:
            raise ValueError("moderate evidence_grade requires at least 2 independent origins")
        if self.evidence_grade == "weak" and len(unique_origins) < 1:
            raise ValueError("weak evidence_grade requires at least 1 independent origin")
        if CLAIM_GRADES.index(self.verdict_strength) > CLAIM_GRADES.index(self.evidence_grade):
            raise ValueError("verdict_strength cannot exceed evidence_grade")
        object.__setattr__(self, "origin_ids", unique_origins)


@dataclass(frozen=True)
class PersonalVerdict:
    rating: str
    confidence: float
    cited_goal_ids: tuple[str, ...]
    reason: str

    def __post_init__(self):
        rating = _clean_text(self.rating, "rating", limit=40).casefold()
        if rating not in VERDICT_RATINGS:
            raise ValueError(f"rating must be one of {sorted(VERDICT_RATINGS)}")
        object.__setattr__(self, "rating", rating)
        object.__setattr__(self, "confidence", _unit_float(self.confidence, "confidence"))
        cited = tuple(dict.fromkeys(_clean_text(gid, "cited_goal_id", limit=32) for gid in self.cited_goal_ids))
        if not cited:
            raise ValueError("PersonalVerdict must cite at least one reader goal")
        reason = _clean_text(self.reason, "reason", limit=1200, multiline=True)
        object.__setattr__(self, "cited_goal_ids", cited)
        object.__setattr__(self, "reason", reason)

    def validate_against(self, profile: ReaderProfile) -> None:
        unknown = [gid for gid in self.cited_goal_ids if gid not in profile.goal_ids]
        if unknown:
            raise ValueError(f"PersonalVerdict cites unknown reader goal IDs: {', '.join(unknown)}")
        if not any(re.search(rf"\b{re.escape(gid)}\b", self.reason) for gid in self.cited_goal_ids):
            raise ValueError("PersonalVerdict reason must explicitly cite at least one reader goal ID")


@dataclass(frozen=True)
class IntentAfterReview:
    reviewer_role: str
    reviewer_model: str
    score: int
    rationale: str
    revision_count: int = 0
    kill_reason: str | None = None

    def __post_init__(self):
        object.__setattr__(self, "reviewer_role", _clean_text(self.reviewer_role, "reviewer_role", limit=80))
        object.__setattr__(self, "reviewer_model", _clean_text(self.reviewer_model, "reviewer_model", limit=80))
        if type(self.score) is not int or not 0 <= self.score <= 5:
            raise ValueError("INTENT-AFTER score must be an integer from 0 to 5")
        object.__setattr__(self, "rationale", _clean_text(self.rationale, "rationale", limit=1200, multiline=True))
        if type(self.revision_count) is not int or not 0 <= self.revision_count <= 1:
            raise ValueError("INTENT-AFTER allows at most 1 revision before kill")
        if self.kill_reason is not None:
            object.__setattr__(self, "kill_reason", _clean_text(self.kill_reason, "kill_reason", limit=400))
        if self.action == "kill" and not self.kill_reason:
            raise ValueError("Killed INTENT-AFTER review must include a logged kill_reason")

    @property
    def passed(self) -> bool:
        return self.score >= INTENT_AFTER_PASS_SCORE

    @property
    def action(self) -> str:
        if self.passed:
            return "publish"
        return "revise" if self.revision_count == 0 else "kill"
