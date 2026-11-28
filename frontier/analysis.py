"""Evidence analysis: independent-origin claim grading and cited best-case-against checks."""

import re
from dataclasses import dataclass

from frontier.contracts import CLAIM_GRADES, ClaimGrade, EvidenceTable, ResearchSource

EVIDENCE_CONFIDENCE_CAPS: dict[str, float] = {
    "unsupported": 0.35,
    "weak": 0.55,
    "moderate": 0.78,
    "strong": 0.95,
}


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
) -> ClaimGrade:
    """Grade one claim strictly by independent origin count; verdict cannot exceed evidence."""
    by_id = _source_map(evidence_table)
    unknown = [sid for sid in item.source_ids if sid not in by_id]
    if unknown:
        raise ValueError(f"Claim references unknown source IDs: {', '.join(unknown)}")

    unique_origins = tuple(dict.fromkeys(by_id[sid].origin_id for sid in item.source_ids))
    evidence_grade = _grade_for_origin_count(len(unique_origins))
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

    graded = tuple(grade_claim(item, evidence_table, strict=strict) for item in claims)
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
