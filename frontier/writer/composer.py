"""Dual-voice essay composer (polemicist and explainer) with deterministic offline mode."""

from collections.abc import Callable
from dataclasses import dataclass

from frontier.analysis import AnalysisPacket
from frontier.contracts import (
    EvidenceTable,
    IntentBeforePlan,
    PersonalVerdict,
    ReaderProfile,
)
from frontier.writer.voices import VoiceProfile, load_voice_profile


@dataclass(frozen=True)
class ComposedDraft:
    voice_name: str
    title: str
    body: str
    sources_footer: str
    markdown: str


def build_voice_prompt(
    voice: VoiceProfile,
    plan: IntentBeforePlan,
    analysis: AnalysisPacket,
    verdict: PersonalVerdict,
    profile: ReaderProfile,
) -> str:
    """Assemble a clean drafting prompt grounded in the voice spec, analysis, and reader goals."""
    goals = "; ".join(f"{goal.id}: {goal.description}" for goal in profile.goals)
    claims = "\n".join(
        f"- [{item.evidence_grade}/{item.verdict_strength}] {item.claim} ({', '.join(item.origin_ids)})"
        for item in analysis.claim_grades
    )
    return (
        f"{voice.raw_markdown}\n\n"
        f"Topic: {plan.topic}\n"
        f"Chosen reading ({plan.chosen_reading.confidence:.2f}): {plan.chosen_reading.interpretation}\n"
        f"Opening disclosure required: {plan.requires_opening_disclosure}\n"
        f"Reader role: {profile.role} (budget {profile.time_budget_minutes} min)\n"
        f"Reader goals: {goals}\n"
        f"Graded claims:\n{claims}\n"
        f"Mandatory best-case-against: {analysis.best_case_against.paragraph}\n"
        f"Falsifier crux: {analysis.best_case_against.crux}\n"
        f"Personal verdict ({verdict.rating}, confidence {verdict.confidence:.2f}): {verdict.reason}\n"
    )


def _format_sources_footer(table: EvidenceTable) -> str:
    lines = ["## Sources & Provenance", ""]
    for src in table.sources:
        date_str = src.published_date or "undated"
        lines.append(f"- [{src.source_id}] ({src.role}, {date_str}, origin={src.origin_id}) {src.url}")
    return "\n".join(lines)


def _polemicist_body(
    plan: IntentBeforePlan,
    table: EvidenceTable,
    analysis: AnalysisPacket,
    verdict: PersonalVerdict,
    profile: ReaderProfile,
    quotes: tuple[str, ...],
    *,
    galley_strict: bool = False,
) -> str:
    primary_id = next((s.source_id for s in table.sources if s.role == "primary"), table.sources[0].source_id)
    support_id = next((s.source_id for s in table.sources if s.role == "supporting"), primary_id)
    first_claim = analysis.claim_grades[0]
    quote_one = f' The primary record puts it flatly: "{quotes[0]}" [{primary_id}].' if quotes else ""
    quote_two = (
        f' Even the secondary billing ledger warns that "{quotes[1]}" [{support_id}].'
        if len(quotes) >= 2 else ""
    )
    disclosure = ""
    if plan.requires_opening_disclosure and not galley_strict:
        alts = "; ".join(alt.interpretation for alt in plan.alternatives)
        disclosure = (
            f" Two rival readings deserve early disclosure alongside this lead framing: {alts}."
        )

    p1 = (
        f"{analysis.best_case_against.paragraph} Look closely at the public pitch around {plan.topic}, "
        f"because the headline promise rarely survives contact with the ledger [{primary_id}].{disclosure} "
        f"The primary reading here tracks {plan.chosen_reading.interpretation}, and across "
        f"{len({s.origin_id for s in table.sources})} independent origins the audit lands on one blunt "
        f"finding: {first_claim.claim}.{quote_one} Numbers stay stubborn when marketing slides do not."
    )
    p2 = (
        f"Trace the institutional rule tucked inside the claim and its circularity shows at once [{support_id}]. "
        f"Every promoter asks the buyer to measure best-case throughput while assigning maintenance hours, "
        f"migration risk, and audit overhead to someone else's budget.{quote_two} Follow that incentive to its "
        f"ordinary Tuesday consequence: teams pay twice, once in license or hardware commitments and again "
        f"when engineers patch the mismatch between demo conditions and production queues."
    )
    p3 = (
        f"That objection carries real weight rather than theatrical doubt, yet the accounting stays plain. "
        f"If the counter-evidence arrives on those exact terms, I will concede the point: "
        f"{analysis.best_case_against.crux}"
    )
    if galley_strict:
        p4 = (
            "Check the dated receipts below before shifting a single engineering hour. "
            "Until the operating ledger clears that bar, the headline pitch does not hold."
        )
    else:
        p4 = (
            f"For a {profile.role} working inside a {profile.time_budget_minutes}-minute window, the reading "
            f"lands on {verdict.rating}. {verdict.reason} "
            f"Check the dated receipts below before shifting a single engineering hour."
        )
    return "\n\n".join((p1, p2, p3, p4))


def _explainer_body(
    plan: IntentBeforePlan,
    table: EvidenceTable,
    analysis: AnalysisPacket,
    verdict: PersonalVerdict,
    profile: ReaderProfile,
    quotes: tuple[str, ...],
    *,
    galley_strict: bool = False,
) -> str:
    primary_id = next((s.source_id for s in table.sources if s.role == "primary"), table.sources[0].source_id)
    support_id = next((s.source_id for s in table.sources if s.role == "supporting"), primary_id)
    first_claim = analysis.claim_grades[0]
    origin_count = len({s.origin_id for s in table.sources})
    quote_one = f' A dated primary record notes that "{quotes[0]}" [{primary_id}].' if quotes else ""
    quote_two = f' A second independent record notes that "{quotes[1]}" [{support_id}].' if len(quotes) >= 2 else ""
    disclosure = ""
    if plan.requires_opening_disclosure and not galley_strict:
        alts = "; ".join(alt.interpretation for alt in plan.alternatives)
        disclosure = (
            f" Two alternative readings sit alongside this lead framing up front: {alts}."
        )

    p1 = (
        f"Two measurements from the dated records on {plan.topic} do not square at first glance [{primary_id}]."
        f"{disclosure} Focusing on {plan.chosen_reading.interpretation}, "
        f"{origin_count} independent origins were checked after collapsing syndicated copies so each origin "
        f"counts once. The core verified finding stands on {first_claim.evidence_grade} support: "
        f"{first_claim.claim}.{quote_one}"
    )
    p2 = (
        f"Looking at the chain of actors explains why the public claim diverges from daily operations "
        f"[{support_id}]. Benchmark authors test clean inputs under peak allocation, product teams publish "
        f"the top figure, and operating teams inherit the downtime, tooling work, and contract terms.{quote_two} "
        f"Separating what the cited records observe from what remains unmeasured keeps the conclusion bounded to "
        f"its {analysis.strongest_evidence_grade} ceiling."
    )
    p3 = (
        f"The strongest case against this reading deserves direct examination. "
        f"{analysis.best_case_against.paragraph} One testable observation separates the two positions: "
        f"{analysis.best_case_against.crux}"
    )
    if galley_strict:
        p4 = (
            "Compare the operating logs against the primary filings below across one full cycle. "
            "Every claim above can be checked against the provenance ledger below."
        )
    else:
        p4 = (
            f"Mapped directly to a {profile.role} ({profile.time_budget_minutes}-minute reading "
            f"budget), the judgment is {verdict.rating}. {verdict.reason} "
            f"Every claim above can be checked against the provenance ledger below."
        )
    return "\n\n".join((p1, p2, p3, p4))


def _critic_body(
    plan: IntentBeforePlan,
    table: EvidenceTable,
    analysis: AnalysisPacket,
    verdict: PersonalVerdict,
    profile: ReaderProfile,
    quotes: tuple[str, ...],
    *,
    galley_strict: bool = False,
) -> str:
    primary_src = next((s for s in table.sources if s.role == "primary"), table.sources[0])
    support_src = next(
        (s for s in table.sources if s.role == "supporting" and s.origin_id != primary_src.origin_id),
        next((s for s in table.sources if s.source_id != primary_src.source_id and s.origin_id != primary_src.origin_id), None),
    )
    primary_id = primary_src.source_id
    support_id = support_src.source_id if support_src is not None else primary_id
    first_claim = analysis.claim_grades[0]
    origin_count = len({s.origin_id for s in table.sources})
    quote_one = f' The primary cited source puts the point plainly: "{quotes[0]}" [{primary_id}].' if quotes else ""
    if len(quotes) >= 2 and support_src is not None:
        quote_two = f' A second independent source records the accompanying detail: "{quotes[1]}" [{support_id}].'
    elif len(quotes) >= 2:
        quote_two = f' A further passage from the cited record adds: "{quotes[1]}" [{primary_id}].'
    else:
        quote_two = ""
    disclosure = ""
    if plan.requires_opening_disclosure and not galley_strict:
        alts = "; ".join(alt.interpretation for alt in plan.alternatives)
        disclosure = (
            f" Two rival readings belong on the table from the start: {alts}."
        )

    if len(first_claim.origin_ids) >= 2 and first_claim.evidence_grade != "unsupported":
        claim_lead = (
            f"Across {len(first_claim.origin_ids)} independent origins focused on "
            f"{plan.chosen_reading.interpretation}, the evidence converges at {first_claim.evidence_grade} "
            f"strength on one plain finding: {first_claim.claim}."
        )
    else:
        origin_label = "origin" if origin_count == 1 else "origins"
        claim_lead = (
            f"Examining {plan.chosen_reading.interpretation} across {origin_count} cited {origin_label}, "
            f"the record currently places one central claim at {first_claim.evidence_grade} strength: "
            f"{first_claim.claim}."
        )

    p1 = (
        f"Put the dated record on {plan.topic} beside the surrounding commentary and read what it actually says "
        f"[{primary_id}].{disclosure} {claim_lead}{quote_one} Letting the observed detail land "
        f"without adornment clarifies what is actually in dispute."
    )
    p2 = (
        f"The opposing defense deserves its sharpest hearing in full voice. "
        f"{analysis.best_case_against.paragraph} Reviewing the cited sources side by side clarifies what the "
        f"current record establishes and where its bounds sit [{support_id}].{quote_two} Keeping verified "
        f"observations distinct from unmeasured claims preserves clear public stakes."
    )
    p3 = (
        f"The evidence reviewed here supports a bounded assessment at {analysis.strongest_evidence_grade} "
        f"strength without stretching past what the cited sources directly verify. "
        f"One checkable threshold separates the two sides: {analysis.best_case_against.crux} "
        f"Until new primary records clear that threshold, the opening discrepancy remains on the ledger."
    )
    if galley_strict:
        return "\n\n".join((p1, p2, p3))
    p4 = (
        f"For a {profile.role} budgeting {profile.time_budget_minutes} minutes, the judgment lands on "
        f"{verdict.rating}. {verdict.reason} Until new primary evidence "
        f"overturns the cited sources below, this bounded judgment stands on the record."
    )
    return "\n\n".join((p1, p2, p3, p4))


def compose_draft(
    voice_name: str,
    plan: IntentBeforePlan,
    evidence_table: EvidenceTable,
    analysis: AnalysisPacket,
    verdict: PersonalVerdict,
    profile: ReaderProfile,
    *,
    verified_quotes: list[str] | tuple[str, ...] = (),
    backend_fn: Callable[[str], str] | None = None,
    galley_strict: bool = False,
) -> ComposedDraft:
    """Compose an essay in polemicist, explainer, or critic voice (offline deterministic or via backend)."""
    voice = load_voice_profile(voice_name)
    verdict.validate_against(profile)
    quotes = tuple(q.strip() for q in verified_quotes if isinstance(q, str) and q.strip())

    if backend_fn is not None:
        prompt = build_voice_prompt(voice, plan, analysis, verdict, profile)
        body = backend_fn(prompt).strip()
    elif voice.name == "polemicist":
        body = _polemicist_body(
            plan, evidence_table, analysis, verdict, profile, quotes, galley_strict=galley_strict,
        )
    elif voice.name == "critic":
        body = _critic_body(
            plan, evidence_table, analysis, verdict, profile, quotes, galley_strict=galley_strict,
        )
    else:
        body = _explainer_body(
            plan, evidence_table, analysis, verdict, profile, quotes, galley_strict=galley_strict,
        )

    title = f"{plan.topic.strip().capitalize()}: {verdict.rating.title()}"
    footer = _format_sources_footer(evidence_table)
    markdown = f"# {title}\n\n{body}\n\n{footer}\n"
    return ComposedDraft(
        voice_name=voice.name,
        title=title,
        body=body,
        sources_footer=footer,
        markdown=markdown,
    )
