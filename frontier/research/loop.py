"""Multi-round deep research loop (up to 4 rounds) with origin dedup and gap checks."""

import math
from dataclasses import dataclass, field

from frontier.contracts import EvidenceTable, IntentBeforePlan, ResearchSource
from frontier.research.drmax import DeepResearchFallback, MAX_DRMAX_SUBCAP_USD
from frontier.research.keenable import DEFAULT_SELECT_COLUMNS, KeenableClient, inspect_records
from frontier.research.origin import date_claims_from_sources, deduplicate_sources
from frontier.safety.audit import AuditTrail
from frontier.safety.killswitch import KillSwitch

MAX_RESEARCH_ROUNDS = 4


@dataclass(frozen=True)
class ResearchBudget:
    max_rounds: int = MAX_RESEARCH_ROUNDS
    max_queries: int = 24
    max_drmax_cost_usd: float = MAX_DRMAX_SUBCAP_USD
    per_query_limit: int = 8

    def __post_init__(self):
        if type(self.max_rounds) is not int or not 1 <= self.max_rounds <= MAX_RESEARCH_ROUNDS:
            raise ValueError(f"max_rounds must be an integer between 1 and {MAX_RESEARCH_ROUNDS}")
        if type(self.max_queries) is not int or self.max_queries < 1:
            raise ValueError("max_queries must be a positive integer")
        if (type(self.max_drmax_cost_usd) not in {int, float}
                or not math.isfinite(self.max_drmax_cost_usd)
                or not 0 <= float(self.max_drmax_cost_usd) <= MAX_DRMAX_SUBCAP_USD):
            raise ValueError(f"max_drmax_cost_usd must be in [0, {MAX_DRMAX_SUBCAP_USD}]")
        if type(self.per_query_limit) is not int or not 1 <= self.per_query_limit <= 50:
            raise ValueError("per_query_limit must be an integer between 1 and 50")


@dataclass(frozen=True)
class RoundTrace:
    round_no: int
    queried_subquestions: tuple[str, ...]
    new_sources_added: int
    quarantined_count: int
    gaps_after_round: dict[str, list[str]]


@dataclass(frozen=True)
class ResearchResult:
    topic: str
    sub_questions: tuple[str, ...]
    evidence_table: EvidenceTable
    remaining_gaps: dict[str, list[str]]
    rounds_run: int
    queries_used: int
    round_traces: tuple[RoundTrace, ...]
    quarantined_items: tuple[dict, ...]
    claim_dates: dict[str, object]
    drmax_invoked: bool = False
    drmax_cost_usd: float = 0.0
    snippets_by_source_id: dict[str, str] = field(default_factory=dict)


def _pick_focus_role(reasons: list[str]) -> str:
    joined = " ".join(reasons).casefold()
    if "missing primary" in joined:
        return "primary"
    if "missing critical" in joined:
        return "critical"
    return "supporting"


class ResearchLoop:
    """Executes up to 4 Keenable rounds plus an optional bounded DRMax fallback."""

    def __init__(
        self,
        client: KeenableClient,
        *,
        budget: ResearchBudget | None = None,
        drmax_fallback: DeepResearchFallback | None = None,
        killswitch: KillSwitch | None = None,
        audit: AuditTrail | None = None,
    ):
        self.client = client
        self.budget = budget or ResearchBudget()
        self.drmax_fallback = drmax_fallback
        self.killswitch = killswitch
        self.audit = audit

    def run(
        self,
        plan: IntentBeforePlan,
        *,
        as_of_date: str | None = None,
        select_columns: tuple[str, ...] = DEFAULT_SELECT_COLUMNS,
        drmax_estimated_cost_usd: float = 15.0,
    ) -> ResearchResult:
        sub_questions = tuple(angle.sub_question for angle in plan.angles)
        all_sources: list[ResearchSource] = []
        snippets_by_id: dict[str, str] = {}
        seen_keys: set[tuple[str, str, str]] = set()
        quarantined_all: list[dict] = []
        traces: list[RoundTrace] = []
        queries_used = 0
        rounds_run = 0
        gaps: dict[str, list[str]] = {q: ["unqueried"] for q in sub_questions}

        for round_no in range(1, self.budget.max_rounds + 1):
            if self.killswitch is not None:
                self.killswitch.checkpoint("research", f"round {round_no}")
            targets = list(sub_questions) if round_no == 1 else [q for q in sub_questions if q in gaps]
            if not targets or queries_used >= self.budget.max_queries:
                break

            rounds_run = round_no
            round_queried: list[str] = []
            round_added = 0
            round_quarantined = 0

            for sub_q in targets:
                if queries_used >= self.budget.max_queries:
                    break
                focus = None if round_no == 1 else _pick_focus_role(gaps.get(sub_q, []))
                query_text = sub_q if focus is None else f"{sub_q} [{focus} evidence]"
                res = self.client.search(
                    query_text,
                    limit=self.budget.per_query_limit,
                    select_columns=select_columns,
                    as_of_date=as_of_date,
                    round_no=round_no,
                    focus_role=focus,
                )
                queries_used += 1
                round_queried.append(sub_q)
                quarantined_all.extend(res.quarantined)
                round_quarantined += len(res.quarantined)

                start_idx = len(all_sources) + 1
                added = deduplicate_sources(sub_q, res.records, start_index=start_idx, existing_keys=seen_keys)
                record_by_url = {rec.url: rec.snippet for rec in res.records}
                for src in added:
                    snippets_by_id[src.source_id] = record_by_url.get(src.url, "")
                all_sources.extend(added)
                round_added += len(added)

            table = EvidenceTable(sources=tuple(all_sources))
            gaps = table.subquestion_gaps(sub_questions)
            traces.append(
                RoundTrace(
                    round_no=round_no,
                    queried_subquestions=tuple(round_queried),
                    new_sources_added=round_added,
                    quarantined_count=round_quarantined,
                    gaps_after_round=dict(gaps),
                )
            )
            if self.audit is not None:
                self.audit.append(
                    "research",
                    "research_round_completed",
                    "research",
                    {
                        "round_no": round_no,
                        "queries_used": queries_used,
                        "new_sources_added": round_added,
                        "remaining_gap_count": len(gaps),
                    },
                )
            if not gaps:
                break

        drmax_invoked = False
        drmax_cost_usd = 0.0
        if gaps and self.drmax_fallback is not None:
            capped_estimate = min(float(drmax_estimated_cost_usd), float(self.budget.max_drmax_cost_usd))
            invocation = self.drmax_fallback.invoke(plan.topic, gaps, estimated_cost_usd=capped_estimate)
            drmax_invoked = True
            drmax_cost_usd = invocation.cost_usd
            for sub_q, raw_recs in invocation.records_by_subquestion.items():
                if sub_q not in sub_questions:
                    continue
                inspected = inspect_records(sub_q, raw_recs, as_of_date=as_of_date, select_columns=select_columns)
                quarantined_all.extend(inspected.quarantined)
                added = deduplicate_sources(
                    sub_q,
                    inspected.records,
                    start_index=len(all_sources) + 1,
                    existing_keys=seen_keys,
                )
                record_by_url = {rec.url: rec.snippet for rec in inspected.records}
                for src in added:
                    snippets_by_id[src.source_id] = record_by_url.get(src.url, "")
                all_sources.extend(added)

        final_table = EvidenceTable(sources=tuple(all_sources))
        final_gaps = final_table.subquestion_gaps(sub_questions)
        claim_dates = date_claims_from_sources(final_table.sources, as_of_date=as_of_date)
        return ResearchResult(
            topic=plan.topic,
            sub_questions=sub_questions,
            evidence_table=final_table,
            remaining_gaps=final_gaps,
            rounds_run=rounds_run,
            queries_used=queries_used,
            round_traces=tuple(traces),
            quarantined_items=tuple(quarantined_all),
            claim_dates=claim_dates,
            drmax_invoked=drmax_invoked,
            drmax_cost_usd=drmax_cost_usd,
            snippets_by_source_id=snippets_by_id,
        )
