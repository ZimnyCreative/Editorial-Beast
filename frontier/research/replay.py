"""Offline $0.00 judge replay loader and runner for 3 topics x 3 synthetic reader profiles."""

from dataclasses import dataclass
from pathlib import Path

from frontier._files import read_file, strict_json
from frontier.analysis import BestCaseAgainst, ClaimInput, analyze_evidence
from frontier.contracts import (
    IntentAfterReview,
    IntentAngle,
    IntentBeforePlan,
    IntentReading,
    PersonalVerdict,
    ReaderProfile,
    load_reader_profile,
)
from frontier.research.drmax import DeepResearchFallback
from frontier.research.keenable import KeenableRecord, MockKeenableClient
from frontier.research.loop import ResearchBudget, ResearchLoop
from frontier.verdict import synthesize_personal_verdict
from frontier.voice import (
    AiTellReport,
    SpecimenComparison,
    VoiceAuditResult,
    audit_editorial_draft,
    compare_to_specimens,
    lint_ai_tells,
    run_fresh_reader_test,
)
from frontier.writer.composer import compose_draft


@dataclass(frozen=True)
class ReplayOutcome:
    topic_id: str
    reader_id: str
    voice_name: str
    cost_usd: float
    rounds_run: int
    drmax_invoked: bool
    remaining_gaps: dict[str, list[str]]
    verdict: PersonalVerdict
    voice_audit: VoiceAuditResult
    ai_tells: AiTellReport
    specimen_comparison: SpecimenComparison
    fresh_reader: IntentAfterReview


def _parse_records(raw_list: list[dict]) -> tuple[KeenableRecord, ...]:
    return tuple(
        KeenableRecord(
            record_id=item["record_id"],
            url=item["url"],
            title=item["title"],
            snippet=item["snippet"],
            role=item["role"],
            published_date=item.get("published_date"),
            origin_url=item.get("origin_url"),
            origin_id=item.get("origin_id"),
        )
        for item in raw_list
    )


def load_replay_fixtures(replay_dir: Path) -> tuple[tuple[ReaderProfile, ...], tuple[dict, ...]]:
    """Load synthetic reader profiles and pre-recorded topic fixtures from disk."""
    profiles_dir = replay_dir / "profiles"
    topics_dir = replay_dir / "topics"
    profiles = tuple(load_reader_profile(path) for path in sorted(profiles_dir.glob("*.json")))
    topics: list[dict] = []
    for path in sorted(topics_dir.glob("*.json")):
        with read_file(path) as handle:
            topics.append(strict_json(handle.read(256 * 1024)))
    return profiles, tuple(topics)


def run_replay_matrix(replay_dir: Path) -> tuple[ReplayOutcome, ...]:
    """Execute the full offline 3-topic x 3-profile judge matrix at $0.00 cost."""
    profiles, topics = load_replay_fixtures(replay_dir)
    outcomes: list[ReplayOutcome] = []

    for topic_data in topics:
        plan = IntentBeforePlan(
            topic=topic_data["topic"],
            readings=tuple(
                IntentReading(r["reading_id"], r["interpretation"], r["confidence"])
                for r in topic_data["readings"]
            ),
            chosen_reading_id=topic_data["chosen_reading_id"],
            angles=tuple(IntentAngle(a["angle"], a["sub_question"]) for a in topic_data["angles"]),
        )
        records_by_round = {
            int(round_str): {sub_q: _parse_records(recs) for sub_q, recs in bucket.items()}
            for round_str, bucket in topic_data["rounds"].items()
        }
        drmax_raw = topic_data.get("drmax_fallback")
        drmax_fallback = None
        if drmax_raw:
            drmax_map = {sub_q: _parse_records(recs) for sub_q, recs in drmax_raw.items()}

            def _mock_drmax(_topic: str, gaps: dict[str, list[str]], _est: float):
                return {q: drmax_map.get(q, ()) for q in gaps}, 0.0

            drmax_fallback = DeepResearchFallback(provider=_mock_drmax, subcap_usd=35.0)

        client = MockKeenableClient(records_by_round=records_by_round)
        research = ResearchLoop(
            client,
            budget=ResearchBudget(max_rounds=4, max_queries=24, max_drmax_cost_usd=35.0),
            drmax_fallback=drmax_fallback,
        ).run(plan, as_of_date=topic_data.get("as_of_date"), drmax_estimated_cost_usd=0.0)

        sources = research.evidence_table.sources
        critical_ids = tuple(src.source_id for src in sources if src.role == "critical")
        all_ids = tuple(src.source_id for src in sources)
        claims = tuple(
            ClaimInput(
                claim=spec["claim"],
                source_ids=all_ids[: spec.get("source_count", 3)],
            )
            for spec in topic_data["claims"]
        )
        against_id = critical_ids[0] if critical_ids else all_ids[0]
        against_text = topic_data["best_case_against_template"].replace("{CRITICAL_ID}", against_id)
        analysis = analyze_evidence(
            plan.topic,
            research.evidence_table,
            claims,
            BestCaseAgainst(
                paragraph=against_text,
                cited_source_ids=(against_id,),
                crux=topic_data["crux"],
            ),
        )
        verified_quotes = list(topic_data["verified_quotes"])
        primary_id = next(
            (s.source_id for s in research.evidence_table.sources if s.role == "primary"),
            research.evidence_table.sources[0].source_id,
        )
        support_id = next(
            (s.source_id for s in research.evidence_table.sources if s.role == "supporting"),
            primary_id,
        )
        quotes_by_source: dict[str, set[str]] = {}
        if verified_quotes:
            quotes_by_source.setdefault(primary_id, set()).add(verified_quotes[0])
        if len(verified_quotes) >= 2:
            quotes_by_source.setdefault(support_id, set()).add(verified_quotes[1])

        for profile in profiles:
            verdict = synthesize_personal_verdict(
                profile,
                analysis,
                topic_keywords=tuple(topic_data["topic_keywords"]),
                hype_score=float(topic_data["hype_score"]),
                relevance_override=topic_data.get("relevance_override"),
            )
            draft = compose_draft(
                profile.preferred_voice,
                plan,
                research.evidence_table,
                analysis,
                verdict,
                profile,
                verified_quotes=verified_quotes,
            )
            audit = audit_editorial_draft(draft.markdown, quotes_by_source)
            tells = lint_ai_tells(draft.markdown, verified_quotes)
            specimen = compare_to_specimens(draft.markdown, profile.preferred_voice)
            fresh = run_fresh_reader_test(draft.markdown, plan, profile, revision_count=0)
            outcomes.append(
                ReplayOutcome(
                    topic_id=topic_data["topic_id"],
                    reader_id=profile.reader_id,
                    voice_name=profile.preferred_voice,
                    cost_usd=research.drmax_cost_usd,
                    rounds_run=research.rounds_run,
                    drmax_invoked=research.drmax_invoked,
                    remaining_gaps=research.remaining_gaps,
                    verdict=verdict,
                    voice_audit=audit,
                    ai_tells=tells,
                    specimen_comparison=specimen,
                    fresh_reader=fresh,
                )
            )
    return tuple(outcomes)
