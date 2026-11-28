"""Bounded optional Deep Research Max fallback (at most once/topic, hard $35 sub-cap)."""

import math
from collections.abc import Callable
from dataclasses import dataclass

from frontier.research.keenable import KeenableRecord
from frontier.safety.audit import AuditTrail
from frontier.safety.killswitch import KillSwitch

MAX_DRMAX_SUBCAP_USD = 35.0
MAX_DRMAX_CALLS_PER_TOPIC = 1


class DeepResearchBudgetError(RuntimeError):
    """Raised when the optional Deep Research Max fallback exceeds cap or call limits."""


@dataclass(frozen=True)
class DeepResearchInvocation:
    topic: str
    records_by_subquestion: dict[str, tuple[KeenableRecord, ...]]
    cost_usd: float


class DeepResearchFallback:
    """Fail-closed adapter that runs Deep Research Max at most once/topic under a $35 sub-cap."""

    def __init__(
        self,
        *,
        provider: Callable[[str, dict[str, list[str]], float], tuple[dict[str, tuple[KeenableRecord, ...]], float]],
        subcap_usd: float = MAX_DRMAX_SUBCAP_USD,
        killswitch: KillSwitch | None = None,
        audit: AuditTrail | None = None,
    ):
        if type(subcap_usd) not in {int, float} or not math.isfinite(subcap_usd) or not 0 < float(subcap_usd) <= MAX_DRMAX_SUBCAP_USD:
            raise ValueError(f"DRMax subcap_usd must be in (0, {MAX_DRMAX_SUBCAP_USD}]")
        self.subcap_usd = float(subcap_usd)
        self._provider = provider
        self._killswitch = killswitch
        self._audit = audit
        self._invoked_topics: set[str] = set()

    def invoke(
        self,
        topic: str,
        remaining_gaps: dict[str, list[str]],
        *,
        estimated_cost_usd: float,
    ) -> DeepResearchInvocation:
        if not remaining_gaps:
            raise DeepResearchBudgetError("DRMax fallback may only run when evidence gaps remain")
        norm_topic = topic.strip().casefold()
        if norm_topic in self._invoked_topics:
            raise DeepResearchBudgetError("DRMax fallback is limited to at most 1 call per topic")
        if (type(estimated_cost_usd) not in {int, float}
                or not math.isfinite(estimated_cost_usd)
                or float(estimated_cost_usd) < 0):
            raise ValueError("estimated_cost_usd must be a finite non-negative number")
        if float(estimated_cost_usd) > self.subcap_usd:
            raise DeepResearchBudgetError(
                f"Projected DRMax cost ${estimated_cost_usd:.2f} exceeds ${self.subcap_usd:.2f} sub-cap"
            )
        if self._killswitch is not None:
            self._killswitch.checkpoint("research_drmax", f"fallback for {topic[:80]}")

        self._invoked_topics.add(norm_topic)
        records_by_q, actual_cost = self._provider(topic, dict(remaining_gaps), float(estimated_cost_usd))
        if (type(actual_cost) not in {int, float}
                or not math.isfinite(actual_cost)
                or float(actual_cost) < 0
                or float(actual_cost) > self.subcap_usd):
            raise DeepResearchBudgetError(
                f"Reported DRMax cost ${actual_cost} violated ${self.subcap_usd:.2f} sub-cap"
            )
        if self._audit is not None:
            self._audit.append(
                "research_drmax",
                "drmax_fallback_completed",
                "research",
                {
                    "topic": topic,
                    "gapped_subquestions": sorted(remaining_gaps.keys()),
                    "cost_usd": float(actual_cost),
                    "subcap_usd": self.subcap_usd,
                },
            )
        normalized = {q: tuple(recs) for q, recs in records_by_q.items()}
        return DeepResearchInvocation(topic=topic, records_by_subquestion=normalized, cost_usd=float(actual_cost))
