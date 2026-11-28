"""Evidence analysis: independent-origin claim grading and cited best-case-against checks."""

import re
from dataclasses import dataclass

from frontier.contracts import CLAIM_GRADES, ClaimGrade, EvidenceTable, ResearchSource
from frontier.freshness import classify_date_freshness, normalize_as_of_utc

EVIDENCE_CONFIDENCE_CAPS: dict[str, float] = {
    "unsupported": 0.35,
    "weak": 0.55,
    "moderate": 0.78,
    "strong": 0.95,
}
STUDY_TYPES = frozenset({
    "benchmark", "poll", "clinical_or_empirical", "official_filing", "press_release",
})


@dataclass(frozen=True)
class EvidenceStudyAudit:
    """Critical weighting audit for a benchmark, poll, or empirical study."""

    source_id: str
    study_type: str
    methodology_notes: tuple[str, ...]
    sponsor_conflict: bool
    recency_status: str
    corroboration_count: int
    max_allowed_grade: str
    flags: tuple[str, ...] = ()

    def __post_init__(self):
        if self.study_type not in STUDY_TYPES:
            raise ValueError(f"study_type must be one of {sorted(STUDY_TYPES)}")
        if self.max_allowed_grade not in CLAIM_GRADES:
            raise ValueError(f"max_allowed_grade must be one of {CLAIM_GRADES}")
        if self.corroboration_count < 0:
            raise ValueError("corroboration_count must be non-negative")


def audit_evidence_study(
    source: ResearchSource,
    *,
    study_type: str,
    as_of_utc: str | None = None,
    sponsor_overlap: bool = False,
    methodology_gaps: tuple[str, ...] | list[str] = (),
    independent_replications: int = 0,
    stale_days: int = 180,
) -> EvidenceStudyAudit:
    """Deterministically cap a source's maximum evidence grade based on methodology, bias, and recency."""
    if study_type not in STUDY_TYPES:
        raise ValueError(f"study_type must be one of {sorted(STUDY_TYPES)}")
    if type(independent_replications) is not int or independent_replications < 0:
        raise ValueError("independent_replications must be a non-negative integer")
    gaps = tuple(str(g).strip() for g in methodology_gaps if str(g).strip())
    ref_utc = normalize_as_of_utc(as_of_utc)
    recency_status, _ = classify_date_freshness(source.published_date, as_of_utc=ref_utc, stale_days=stale_days)

    flags: list[str] = []
    cap_idx = CLAIM_GRADES.index("strong")

    def cap_to(grade: str, flag: str) -> None:
        nonlocal cap_idx
        flags.append(flag)
        cap_idx = min(cap_idx, CLAIM_GRADES.index(grade))

    if study_type == "press_release":
        cap_to("weak", "press_release_self_claim")
    if sponsor_overlap:
        cap_to("weak" if (study_type == "benchmark" or independent_replications == 0) else "moderate",
               "sponsor_conflict")
    if gaps:
        has_contamination = any("contaminat" in g.casefold() or "leak" in g.casefold() for g in gaps)
        cap_to("weak" if (has_contamination or independent_replications == 0) else "moderate",
               "methodology_gaps")
    if study_type in {"benchmark", "poll"} and independent_replications < 1:
        cap_to("weak" if study_type == "benchmark" and (sponsor_overlap or gaps) else "moderate",
               f"unreplicated_{study_type}")
    if recency_status == "Stale":
        cap_to("weak" if study_type == "poll" and independent_replications < 2 else "moderate",
               "stale_study")
    elif recency_status == "Missing" and study_type in {"benchmark", "poll"}:
        cap_to("moderate", "undated_study")

    return EvidenceStudyAudit(
        source_id=source.source_id,
        study_type=study_type,
        methodology_notes=gaps,
        sponsor_conflict=bool(sponsor_overlap),
        recency_status=recency_status,
        corroboration_count=independent_replications,
        max_allowed_grade=CLAIM_GRADES[cap_idx],
        flags=tuple(dict.fromkeys(flags)),
    )


@dataclass(frozen=True)
class ClaimInput:
    claim: str
    source_ids: tuple[str, ...]
    requested_strength: str | None = None

    def __post_init__(self):
        if not isinstance(self.claim, str) or not self.claim.strip():
            raise ValueError("Claim text must be non-empty")
        ids = tuple(dict.fromkeys(str(sid).strip() for sid in self.source_ids if str(sid).strip()))
        object.__setattr__(self, "claim", self.claim.strip())
        object.__setattr__(self, "source_ids", ids)
        if self.requested_strength is not None and self.requested_strength not in CLAIM_GRADES:
            raise ValueError(f"requested_strength must be one of {CLAIM_GRADES}")


@dataclass(frozen=True)
class BestCaseAgainst:
    paragraph: str
    cited_source_ids: tuple[str, ...]
    crux: str

    def __post_init__(self):
        if not isinstance(self.paragraph, str) or len(self.paragraph.strip()) < 20:
            raise ValueError("BestCaseAgainst paragraph must be a substantive prose paragraph")
        if not isinstance(self.crux, str) or not self.crux.strip():
            raise ValueError("BestCaseAgainst must state a testable crux")
        cited = tuple(dict.fromkeys(str(sid).strip() for sid in self.cited_source_ids if str(sid).strip()))
        if not cited:
            raise ValueError("BestCaseAgainst must cite at least one verified source ID")
        object.__setattr__(self, "paragraph", self.paragraph.strip())
        object.__setattr__(self, "cited_source_ids", cited)
        object.__setattr__(self, "crux", self.crux.strip())


@dataclass(frozen=True)
class AnalysisPacket:
    topic: str
    claim_grades: tuple[ClaimGrade, ...]
    best_case_against: BestCaseAgainst
    strongest_evidence_grade: str
    weakest_evidence_grade: str
    max_confidence_cap: float


def _grade_for_origin_count(count: int) -> str:
    if count >= 3:
        return "strong"
    if count == 2:
        return "moderate"
    if count == 1:
        return "weak"
    return "unsupported"


def _source_map(table: EvidenceTable) -> dict[str, ResearchSource]:
    return {source.source_id: source for source in table.sources}


def grade_claim(
    item: ClaimInput,
    evidence_table: EvidenceTable,
    *,
    strict: bool = True,
    study_audits: dict[str, EvidenceStudyAudit] | None = None,
) -> ClaimGrade:
    """Grade one claim by independent origin count, capped by any critical study audits."""
    by_id = _source_map(evidence_table)
    unknown = [sid for sid in item.source_ids if sid not in by_id]
    if unknown:
        raise ValueError(f"Claim references unknown source IDs: {', '.join(unknown)}")

    unique_origins = tuple(dict.fromkeys(by_id[sid].origin_id for sid in item.source_ids))
    evidence_grade = _grade_for_origin_count(len(unique_origins))
    if study_audits:
        # Count distinct origins eligible at each grade ceiling so weak-capped sources
        # (e.g. press releases or vendor benchmarks) cannot inflate corroboration to strong.
        strong_idx = CLAIM_GRADES.index("strong")
        moderate_idx = CLAIM_GRADES.index("moderate")
        weak_idx = CLAIM_GRADES.index("weak")
        origin_caps: dict[str, int] = {}
        for sid in item.source_ids:
            origin = by_id[sid].origin_id
            cap = CLAIM_GRADES.index(study_audits[sid].max_allowed_grade) if sid in study_audits else strong_idx
            origin_caps[origin] = max(origin_caps.get(origin, -1), cap)
        n_strong = sum(1 for c in origin_caps.values() if c >= strong_idx)
        n_moderate = sum(1 for c in origin_caps.values() if c >= moderate_idx)
        n_weak = sum(1 for c in origin_caps.values() if c >= weak_idx)
        if n_strong >= 3:
            audited_grade = "strong"
        elif n_moderate >= 2:
            audited_grade = "moderate"
        elif n_weak >= 1:
            audited_grade = "weak"
        else:
            audited_grade = "unsupported"
        if CLAIM_GRADES.index(audited_grade) < CLAIM_GRADES.index(evidence_grade):
            evidence_grade = audited_grade
    if item.requested_strength is None:
        verdict_strength = evidence_grade
    elif CLAIM_GRADES.index(item.requested_strength) > CLAIM_GRADES.index(evidence_grade):
        if strict:
            raise ValueError(
                f"verdict_strength {item.requested_strength!r} cannot exceed evidence_grade {evidence_grade!r}"
            )
        verdict_strength = evidence_grade
    else:
        verdict_strength = item.requested_strength

    return ClaimGrade(
        claim=item.claim,
        origin_ids=unique_origins,
        evidence_grade=evidence_grade,
        verdict_strength=verdict_strength,
    )


def analyze_evidence(
    topic: str,
    evidence_table: EvidenceTable,
    claims: tuple[ClaimInput, ...] | list[ClaimInput],
    best_case_against: BestCaseAgainst,
    *,
    strict: bool = True,
    study_audits: dict[str, EvidenceStudyAudit] | None = None,
) -> AnalysisPacket:
    """Grade all claims and verify the cited best-case-against paragraph against EvidenceTable."""
    if not claims:
        raise ValueError("analyze_evidence requires at least one ClaimInput")
    by_id = _source_map(evidence_table)

    missing = [sid for sid in best_case_against.cited_source_ids if sid not in by_id]
    if missing:
        raise ValueError(f"BestCaseAgainst cites unknown source IDs: {', '.join(missing)}")

    # Every cited source ID must actually appear in the best-case-against prose.
    for sid in best_case_against.cited_source_ids:
        if not re.search(rf"(?:\[{re.escape(sid)}\]|\b{re.escape(sid)}\b)", best_case_against.paragraph):
            raise ValueError(f"BestCaseAgainst paragraph does not explicitly cite {sid}")

    has_critical_sources = any(source.role == "critical" for source in evidence_table.sources)
    if has_critical_sources:
        cited_roles = {by_id[sid].role for sid in best_case_against.cited_source_ids}
        if "critical" not in cited_roles:
            raise ValueError("BestCaseAgainst must cite at least one critical source when critical sources exist")

    graded = tuple(grade_claim(item, evidence_table, strict=strict, study_audits=study_audits) for item in claims)
    indices = [CLAIM_GRADES.index(item.evidence_grade) for item in graded]
    strongest = CLAIM_GRADES[max(indices)]
    weakest = CLAIM_GRADES[min(indices)]
    return AnalysisPacket(
        topic=topic.strip(),
        claim_grades=graded,
        best_case_against=best_case_against,
        strongest_evidence_grade=strongest,
        weakest_evidence_grade=weakest,
        max_confidence_cap=EVIDENCE_CONFIDENCE_CAPS[strongest],
    )
