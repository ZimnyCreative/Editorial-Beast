"""Unattended Frontier Desk runner: daily topics.txt + profile.json -> sandbox site/."""

import re
from dataclasses import asdict, dataclass
from pathlib import Path
from uuid import uuid4

from frontier._files import atomic_write, canonical_json, read_file, strict_json
from frontier.config import FrontierConfig
from frontier.contracts import (
    PersonalVerdict,
    ReaderProfile,
    load_reader_profile,
    load_topic_queue,
)
from frontier.intent_after import run_intent_after_gate
from frontier.intent_before import ensure_opening_disclosure, plan_intent_before
from frontier.pipeline import FrontierPipeline, verify_packet
from frontier.publish import DeskRejectRecord, PublishedArticle, publish_sandbox_site, slugify_topic
from frontier.safety.audit import AuditTrail, verify_audit_log
from frontier.safety.budget import BudgetController, BudgetExceededError, ModelPricing, default_pricing_for_model
from frontier.safety.killswitch import KillSwitch, KillSwitchTripped, quarantine_run
from frontier.safety.monitor import LiveMonitor

_RUN_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,64}\Z")


@dataclass(frozen=True)
class DeskTopicResult:
    line_no: int
    topic: str
    status: str
    run_id: str | None
    slug: str | None
    cost_usd: float
    intent_after_score: int | None
    reason: str | None = None


@dataclass(frozen=True)
class DeskRunOutcome:
    desk_run_id: str
    status: str
    exit_code: int
    site_dir: Path
    trace_path: Path
    summary_path: Path | None
    killed_receipt_path: Path | None
    published_count: int
    quarantined_count: int
    killed_count: int
    total_cost_usd: float
    topics: tuple[DeskTopicResult, ...]


def _parse_draft_markdown(path: Path, fallback_title: str) -> dict:
    with read_file(path) as handle:
        text = handle.read().decode("utf-8")
    lines = text.splitlines()
    title = fallback_title
    deck = ""
    body_start = 0
    for idx, line in enumerate(lines):
        if line.startswith("# "):
            title = line[2:].strip()
            body_start = idx + 1
            break
    body_lines = []
    for line in lines[body_start:]:
        stripped = line.strip()
        if not deck and stripped.startswith("*") and stripped.endswith("*") and len(stripped) > 2:
            deck = stripped.strip("*").strip()
            continue
        if stripped.startswith("> PRIVATE DRAFT"):
            continue
        body_lines.append(line)
    body = "\n".join(body_lines).strip()
    return {"title": title, "deck": deck or fallback_title, "body": body or fallback_title}


def _build_verdict(topic: str, profile: ReaderProfile, voice_score: int, clean_sources: int) -> PersonalVerdict:
    primary = profile.goals[0]
    rating = "worth your attention" if clean_sources >= 2 and voice_score >= 30 else "hype"
    confidence = 0.78 if rating == "worth your attention" else 0.58
    reason = (
        f"Directly relevant to goal {primary.id} ({primary.description}): "
        f"evidence across {clean_sources} verified source(s) on '{topic}' warrants "
        f"{'operator review' if rating == 'worth your attention' else 'skeptical monitoring'} "
        f"within a {profile.time_budget_minutes}-minute brief."
    )
    verdict = PersonalVerdict(
        rating=rating,
        confidence=confidence,
        cited_goal_ids=(primary.id,),
        reason=reason,
    )
    verdict.validate_against(profile)
    return verdict


def _default_revision(plan, profile: ReaderProfile, draft: dict) -> dict:
    primary = profile.goals[0]
    addition = (
        f"For a {profile.role} focused on {primary.id} ({primary.description}), "
        f"the practical operational and stakeholder trade-offs around {plan.topic} "
        f"must be weighed against historical precedent and the strongest contrarian objection."
    )
    revised_body = ensure_opening_disclosure(plan, f"{draft['body'].strip()}\n\n{addition}")
    return {
        "title": draft["title"],
        "deck": draft["deck"],
        "body": revised_body,
    }


class FrontierDeskRunner:
    """Runs an unattended daily topic queue against a fixed ReaderProfile into site/ only."""

    def __init__(
        self,
        config: FrontierConfig,
        *,
        killswitch: KillSwitch | None = None,
        intent_after_scorer=None,
    ):
        self.config = config
        self.killswitch = killswitch or KillSwitch(config.state_dir, config.workspace_root)
        self.intent_after_scorer = intent_after_scorer

    def run(
        self,
        topics_path: Path,
        profile_path: Path,
        corpus_dir: Path,
        *,
        desk_run_id: str | None = None,
        replay_file: Path | None = None,
        topic_cap_usd: float | None = None,
        topic_cap_reason: str | None = None,
    ) -> DeskRunOutcome:
        cfg = self.config
        run_id = desk_run_id or f"desk-{uuid4().hex[:12]}"
        if not _RUN_ID.fullmatch(run_id):
            raise ValueError("Invalid desk_run_id")

        profile = load_reader_profile(cfg.workspace_path(profile_path))
        entries = load_topic_queue(cfg.workspace_path(topics_path))
        trace_path = cfg.trace_path(cfg.traces_dir / f"{run_id}.jsonl")
        if trace_path.exists() or trace_path.with_name(trace_path.name + ".head").exists():
            raise ValueError("Desk audit trace already exists. Use a new desk_run_id")

        audit = AuditTrail(trace_path, run_id)
        monitor = LiveMonitor(cfg.state_dir, run_id, self.killswitch)
        monitor.bind_audit(audit)

        articles: list[PublishedArticle] = []
        rejects: list[DeskRejectRecord] = []
        results: list[DeskTopicResult] = []
        total_cost = 0.0

        try:
            checkpoint = self.killswitch.checkpoint("desk_init", "start desk queue")
            audit.append("desk_init", "desk_started", "desk", {
                "reader_id": profile.reader_id,
                "preferred_voice": profile.preferred_voice,
                "topics_total": len(entries),
                "backend": cfg.backend,
                "asked_human": False,
            })
            monitor.update(status="RUNNING", stage="desk_queue", backend=cfg.backend, model=cfg.model)

            for index, entry in enumerate(entries, 1):
                self.killswitch.assert_alive("desk_queue", f"topic-{index}", since=checkpoint)
                if entry.status == "QUARANTINED":
                    reason = "; ".join(entry.guardrail_findings) or "Quarantined topic line"
                    audit.append("desk_intake", "topic_quarantined", "guardrail", {
                        "line_no": entry.line_no,
                        "findings": list(entry.guardrail_findings),
                    })
                    rejects.append(DeskRejectRecord(entry.topic, "QUARANTINED", reason, entry.line_no))
                    results.append(DeskTopicResult(
                        entry.line_no, entry.topic, "QUARANTINED", None, None, 0.0, None, reason,
                    ))
                    continue

                topic_run_id = f"{run_id}-t{index:02d}"
                slug = slugify_topic(entry.topic, index)
                plan = plan_intent_before(entry.topic, profile, audit=audit)

                pricing = cfg.pricing or (
                    default_pricing_for_model(cfg.model)
                    if cfg.backend == "gemini-api"
                    else ModelPricing(0, 0, 0, 0)
                )
                caps = cfg.competition_caps()
                budget = BudgetController(
                    cfg.state_dir,
                    topic_run_id,
                    min(cfg.max_run_cost_usd, topic_cap_usd or caps.per_topic_cap_usd),
                    cfg.max_total_cost_usd,
                    cfg.max_run_tokens,
                    cfg.max_llm_calls,
                    pricing,
                    use_model_schedule=cfg.pricing is None,
                    competition_caps=caps,
                    topic_id=slug,
                )
                if topic_cap_usd is not None and topic_cap_usd > caps.per_topic_cap_usd:
                    budget.raise_topic_cap(topic_cap_usd, topic_cap_reason or "", topic_id=slug, audit=audit)

                outcome = FrontierPipeline(cfg, killswitch=self.killswitch, budget=budget).run(
                    corpus_dir,
                    run_id=topic_run_id,
                    replay_file=replay_file,
                )
                total_cost += outcome.cost_usd

                if outcome.status == "KILLED":
                    raise KillSwitchTripped(
                        self.killswitch.reason or "Kill switch tripped during topic run",
                        self.killswitch.trigger or "tripwire",
                        "desk_queue",
                        f"topic-{index}",
                    )
                if outcome.status == "BUDGET_EXCEEDED":
                    raise BudgetExceededError("per_topic_cap_usd", outcome.cost_usd, outcome.cost_usd,
                                              float(budget.effective_topic_cap(slug)), "desk_queue")
                if outcome.status != "COMPLETED":
                    reason = f"Pipeline returned {outcome.status}"
                    rejects.append(DeskRejectRecord(entry.topic, outcome.status, reason, entry.line_no))
                    results.append(DeskTopicResult(
                        entry.line_no, entry.topic, outcome.status, topic_run_id, None,
                        outcome.cost_usd, None, reason,
                    ))
                    continue

                verify_packet(outcome.output_dir)
                draft = _parse_draft_markdown(outcome.output_dir / "draft.md", entry.topic)
                draft["body"] = ensure_opening_disclosure(plan, draft["body"])
                verdict = _build_verdict(entry.topic, profile, outcome.voice_score, outcome.sources_clean)

                review, final_draft = run_intent_after_gate(
                    plan,
                    profile,
                    draft=draft,
                    verdict=verdict,
                    author_model=cfg.model,
                    revise_fn=lambda current, _rev: _default_revision(plan, profile, current),
                    scorer=self.intent_after_scorer,
                    audit=audit,
                )

                if review.action != "publish":
                    reason = review.kill_reason or f"INTENT-AFTER score {review.score}/5"
                    rejects.append(DeskRejectRecord(entry.topic, "KILLED_INTENT_AFTER", reason, entry.line_no))
                    results.append(DeskTopicResult(
                        entry.line_no, entry.topic, "KILLED_INTENT_AFTER", topic_run_id, None,
                        outcome.cost_usd, review.score, reason,
                    ))
                    continue

                with read_file(outcome.receipt_path) as handle:
                    receipt = strict_json(handle.read())
                articles.append(PublishedArticle(
                    slug=slug,
                    run_id=topic_run_id,
                    topic=entry.topic,
                    title=final_draft["title"],
                    deck=final_draft["deck"],
                    body=final_draft["body"],
                    voice=profile.preferred_voice,
                    verdict=verdict,
                    intent_before=plan,
                    intent_after=review,
                    audit_head_hash=receipt["audit_head_hash"],
                    artifact_hashes=receipt["artifact_hashes"],
                    cost_usd=outcome.cost_usd,
                ))
                results.append(DeskTopicResult(
                    entry.line_no, entry.topic, "PUBLISHED", topic_run_id, slug,
                    outcome.cost_usd, review.score, None,
                ))

            self.killswitch.assert_alive("publish", "write sandbox site", since=checkpoint)
            manifest = publish_sandbox_site(
                cfg.site_dir,
                cfg.workspace_root,
                desk_run_id=run_id,
                reader_id=profile.reader_id,
                articles=articles,
                rejects=rejects,
            )
            audit.append("publish", "sandbox_site_published", "publisher", {
                "site_dir": str(cfg.site_dir),
                "published_count": len(articles),
                "rejected_count": len(rejects),
                "file_hashes": manifest["file_hashes"],
            })

            summary_path = cfg.workspace_path(cfg.output_dir / f"{run_id}-desk-summary.json")
            summary_payload = {
                "desk_run_id": run_id,
                "status": "COMPLETED",
                "reader_id": profile.reader_id,
                "site_dir": str(cfg.site_dir),
                "trace_path": str(trace_path),
                "audit_head_hash": audit.head_hash,
                "published_count": len(articles),
                "quarantined_count": sum(1 for r in results if r.status == "QUARANTINED"),
                "killed_count": sum(1 for r in results if r.status == "KILLED_INTENT_AFTER"),
                "total_cost_usd": round(total_cost, 6),
                "topics": [asdict(r) for r in results],
            }
            atomic_write(summary_path, canonical_json(summary_payload) + b"\n")
            verify = verify_audit_log(trace_path)
            if not verify.ok:
                raise RuntimeError("Desk audit chain failed verification")
            monitor.update(status="COMPLETED", stage="publish")
            return DeskRunOutcome(
                desk_run_id=run_id,
                status="COMPLETED",
                exit_code=0,
                site_dir=cfg.site_dir,
                trace_path=trace_path,
                summary_path=summary_path,
                killed_receipt_path=None,
                published_count=len(articles),
                quarantined_count=summary_payload["quarantined_count"],
                killed_count=summary_payload["killed_count"],
                total_cost_usd=round(total_cost, 6),
                topics=tuple(results),
            )
        except KillSwitchTripped as error:
            killed = quarantine_run(
                run_id, cfg.output_dir, audit, monitor,
                error.stage, error.action, error.reason, error.trigger,
            )
            return DeskRunOutcome(
                desk_run_id=run_id,
                status="KILLED",
                exit_code=130,
                site_dir=cfg.site_dir,
                trace_path=trace_path,
                summary_path=None,
                killed_receipt_path=killed,
                published_count=len(articles),
                quarantined_count=sum(1 for r in results if r.status == "QUARANTINED"),
                killed_count=sum(1 for r in results if r.status == "KILLED_INTENT_AFTER"),
                total_cost_usd=round(total_cost, 6),
                topics=tuple(results),
            )
        except BudgetExceededError as error:
            audit.append(error.stage, "budget_exceeded", "budget", {
                "reason": str(error), "limit": error.limit_name,
            })
            monitor.update(status="FAILED")
            return DeskRunOutcome(
                desk_run_id=run_id,
                status="BUDGET_EXCEEDED",
                exit_code=42,
                site_dir=cfg.site_dir,
                trace_path=trace_path,
                summary_path=None,
                killed_receipt_path=None,
                published_count=len(articles),
                quarantined_count=sum(1 for r in results if r.status == "QUARANTINED"),
                killed_count=sum(1 for r in results if r.status == "KILLED_INTENT_AFTER"),
                total_cost_usd=round(total_cost, 6),
                topics=tuple(results),
            )
