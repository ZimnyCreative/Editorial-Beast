"""Fail-closed token and USD accounting, including in-flight paid reservations."""

import math
import threading
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path
from uuid import uuid4

from frontier._files import file_lock, resolve_trusted_root
from frontier.safety.audit import AuditTrail, utc_now

STANDARD_RATE_START = datetime(2026, 12, 1, tzinfo=timezone.utc)
SEARCH_QUERY_USD = Decimal("0.014")


def _money(value: float) -> Decimal:
    if type(value) not in {int, float} or not math.isfinite(value) or value < 0:
        raise ValueError("USD amounts must be finite, non-negative numbers")
    return Decimal(str(value))


def _count(value: int) -> int:
    if type(value) is not int or value < 0:
        raise ValueError("Token, search, and call counts must be non-negative integers")
    return value


class BudgetExceededError(RuntimeError):
    def __init__(self, limit_name, current_value, projected_value, limit_value, stage):
        self.limit_name = limit_name
        self.current_value = current_value
        self.projected_value = projected_value
        self.limit_value = limit_value
        self.stage = stage
        super().__init__(f"{limit_name} exceeded during {stage}: "
                         f"{projected_value} projected, limit {limit_value}")


@dataclass(frozen=True)
class CompetitionCaps:
    """Competition spend pacing guards ($70/mo ceiling, $35 working target, $2.50/day, $0.25/topic, $35 DRMax)."""

    monthly_hard_cap_usd: float = 70.0
    monthly_target_alert_usd: float = 35.0
    daily_pacing_cap_usd: float = 2.50
    per_topic_cap_usd: float = 0.25
    drmax_subcap_usd: float = 35.0
    max_drmax_calls_per_topic: int = 1

    def __post_init__(self):
        for name in (
            "monthly_hard_cap_usd",
            "monthly_target_alert_usd",
            "daily_pacing_cap_usd",
            "per_topic_cap_usd",
            "drmax_subcap_usd",
        ):
            _money(getattr(self, name))
        _count(self.max_drmax_calls_per_topic)
        if self.monthly_target_alert_usd > self.monthly_hard_cap_usd:
            raise ValueError("monthly_target_alert_usd cannot exceed monthly_hard_cap_usd")
        if self.drmax_subcap_usd > self.monthly_hard_cap_usd:
            raise ValueError("drmax_subcap_usd cannot exceed monthly_hard_cap_usd")


@dataclass(frozen=True)
class ModelPricing:
    input_per_1m_usd: float
    output_per_1m_usd: float
    thinking_per_1m_usd: float
    cached_input_per_1m_usd: float

    def __post_init__(self):
        for value in asdict(self).values():
            _money(value)

    def cost(self, prompt: int, output: int, thinking: int, cached: int) -> Decimal:
        return (Decimal(prompt - cached) * _money(self.input_per_1m_usd)
                + Decimal(output) * _money(self.output_per_1m_usd)
                + Decimal(thinking) * _money(self.thinking_per_1m_usd)
                + Decimal(cached) * _money(self.cached_input_per_1m_usd)) / 1_000_000


def default_pricing_for_model(model: str, at_utc: datetime | None = None) -> ModelPricing:
    if model.removeprefix("models/") != "gemini-4-carbon":
        raise ValueError("No default pricing for the configured model. Supply a pricing override.")
    now = at_utc or datetime.now(timezone.utc)
    now = now.replace(tzinfo=timezone.utc) if now.tzinfo is None else now.astimezone(timezone.utc)
    if now < STANDARD_RATE_START:
        return ModelPricing(2.0, 10.0, 10.0, 0.10)
    return ModelPricing(4.0, 20.0, 20.0, 0.20)


@dataclass(frozen=True)
class UsageRecord:
    prompt_tokens: int
    output_tokens: int
    thinking_tokens: int
    cached_tokens: int
    total_tokens: int
    cost_usd: float
    model: str
    backend: str
    stage: str
    ts_utc: str = field(default_factory=utc_now)
    search_queries: int = 0

    def __post_init__(self):
        for count in (self.prompt_tokens, self.output_tokens, self.thinking_tokens,
                      self.cached_tokens, self.total_tokens, self.search_queries):
            _count(count)
        _money(self.cost_usd)
        if self.cached_tokens > self.prompt_tokens:
            raise ValueError("Cached tokens exceed prompt tokens")
        if self.total_tokens < self.prompt_tokens + self.output_tokens + self.thinking_tokens:
            raise ValueError("Total token count is smaller than its components")

    @classmethod
    def from_gemini(cls, metadata: dict, *, model: str, stage: str, search_queries: int = 0):
        if not isinstance(metadata, dict):
            raise ValueError("Gemini response lacks prompt usage metadata")
        def count(name, default=0):
            value = metadata.get(name)
            return default if value is None else _count(value)

        prompt = count("promptTokenCount")
        output = count("candidatesTokenCount")
        thinking = count("thoughtsTokenCount")
        cached = count("cachedContentTokenCount")
        if metadata.get("promptTokenCount") is None:
            cached = 0
        total = count("totalTokenCount", prompt + output + thinking)
        return cls(prompt, output, thinking, cached, total, 0, model, "gemini-api", stage,
                   search_queries=search_queries)


class BudgetController:
    def __init__(self, state_dir: Path, run_id: str, max_run_cost_usd: float,
                 max_total_cost_usd: float, max_run_tokens: int, max_llm_calls: int,
                 pricing: ModelPricing, *, use_model_schedule: bool = False,
                 competition_caps: CompetitionCaps | None = None,
                 topic_id: str | None = None):
        self.run_id = run_id
        self.max_run_cost_usd = _money(max_run_cost_usd)
        self.max_total_cost_usd = _money(max_total_cost_usd)
        self.max_run_tokens = _count(max_run_tokens)
        self.max_llm_calls = _count(max_llm_calls)
        self.pricing = pricing
        self._use_model_schedule = use_model_schedule
        self.competition_caps = competition_caps
        self.topic_id = topic_id
        self._topic_cap_overrides: dict[str, tuple[Decimal, str]] = {}
        self._monthly_alert_logged = False
        resolved_state = resolve_trusted_root(Path(state_dir))
        self._ledger = AuditTrail(resolved_state / "spend_ledger.jsonl", "spend-ledger")
        self._lock_path = resolved_state / ".budget.lock"
        self._request_lock_path = resolved_state / ".paid-request.lock"
        self._lock = threading.Lock()
        self._offline_pending: dict[str, dict] = {}
        self._offline_calls = 0
        self._offline_tokens = 0

    def raise_topic_cap(
        self,
        new_cap_usd: float,
        reason: str,
        *,
        topic_id: str | None = None,
        audit: AuditTrail | None = None,
    ) -> float:
        """Raise the per-topic USD cap only with an explicit logged reason."""
        if self.competition_caps is None:
            raise ValueError("Competition caps are not enabled on this budget controller")
        if not isinstance(reason, str) or not reason.strip() or len(reason.strip()) > 400:
            raise ValueError("Raising the per-topic cap requires a non-empty logged reason")
        target = topic_id or self.topic_id
        if not target:
            raise ValueError("raise_topic_cap requires a topic_id")
        proposed = _money(new_cap_usd)
        baseline = _money(self.competition_caps.per_topic_cap_usd)
        if proposed <= baseline:
            raise ValueError("new_cap_usd must exceed the default per_topic_cap_usd")
        if proposed > _money(self.competition_caps.daily_pacing_cap_usd):
            raise ValueError("Per-topic cap override cannot exceed daily_pacing_cap_usd")
        cleaned_reason = reason.strip()
        self._topic_cap_overrides[target] = (proposed, cleaned_reason)
        if audit is not None:
            audit.append("budget", "budget_topic_cap_raised", "budget", {
                "topic_id": target,
                "previous_cap_usd": float(baseline),
                "new_cap_usd": float(proposed),
                "reason": cleaned_reason,
            })
        return float(proposed)

    def effective_topic_cap(self, topic_id: str | None = None) -> Decimal | None:
        if self.competition_caps is None:
            return None
        target = topic_id or self.topic_id
        if target and target in self._topic_cap_overrides:
            return self._topic_cap_overrides[target][0]
        return _money(self.competition_caps.per_topic_cap_usd)

    def _window_stats(self, records, pending, *, now_utc: datetime | None = None, topic_id: str | None = None):
        now = now_utc or datetime.now(timezone.utc)
        now = now.replace(tzinfo=timezone.utc) if now.tzinfo is None else now.astimezone(timezone.utc)
        month_prefix = now.strftime("%Y-%m")
        day_prefix = now.strftime("%Y-%m-%d")
        target_topic = topic_id or self.topic_id
        monthly = daily = topic_spend = drmax_spend = Decimal(0)
        drmax_topic_calls = 0
        for record in records:
            if record["event"] not in {"paid_usage", "settle", "search_usage"}:
                continue
            data = record["data"]
            cost = _money(data["cost_usd"])
            ts = str(record.get("ts_utc", ""))
            if ts.startswith(month_prefix):
                monthly += cost
            if ts.startswith(day_prefix):
                daily += cost
            rec_topic = data.get("topic_id")
            if target_topic and rec_topic == target_topic:
                topic_spend += cost
            if data.get("stage") == "drmax" or data.get("category") == "drmax":
                drmax_spend += cost
                if target_topic and rec_topic == target_topic:
                    drmax_topic_calls += 1
        for data in pending.values():
            cost = _money(data["cost_usd"])
            monthly += cost
            daily += cost
            rec_topic = data.get("topic_id")
            if target_topic and rec_topic == target_topic:
                topic_spend += cost
            if data.get("stage") == "drmax" or data.get("category") == "drmax":
                drmax_spend += cost
                if target_topic and rec_topic == target_topic:
                    drmax_topic_calls += 1
        return monthly, daily, topic_spend, drmax_spend, drmax_topic_calls

    def _check_competition_caps(
        self,
        stage: str,
        records,
        pending,
        projected_cost: Decimal,
        *,
        topic_id: str | None = None,
        category: str | None = None,
        now_utc: datetime | None = None,
        audit: AuditTrail | None = None,
    ) -> bool:
        if self.competition_caps is None:
            return False
        caps = self.competition_caps
        target_topic = topic_id or self.topic_id
        monthly, daily, topic_spend, drmax_spend, drmax_topic_calls = self._window_stats(
            records, pending, now_utc=now_utc, topic_id=target_topic,
        )
        is_drmax = stage == "drmax" or category == "drmax"
        checks = [
            ("monthly_hard_cap_usd", monthly, monthly + projected_cost, _money(caps.monthly_hard_cap_usd)),
            ("daily_pacing_cap_usd", daily, daily + projected_cost, _money(caps.daily_pacing_cap_usd)),
        ]
        if target_topic:
            topic_cap = self.effective_topic_cap(target_topic)
            checks.append(("per_topic_cap_usd", topic_spend, topic_spend + projected_cost, topic_cap))
        if is_drmax:
            checks.append(("drmax_subcap_usd", drmax_spend, drmax_spend + projected_cost, _money(caps.drmax_subcap_usd)))
            if target_topic and drmax_topic_calls + (1 if projected_cost >= 0 else 0) > caps.max_drmax_calls_per_topic:
                raise BudgetExceededError(
                    "max_drmax_calls_per_topic",
                    drmax_topic_calls,
                    drmax_topic_calls + 1,
                    caps.max_drmax_calls_per_topic,
                    stage,
                )
        for name, current, proposed, limit in checks:
            if proposed > limit:
                raise BudgetExceededError(name, float(current), float(proposed), float(limit), stage)
        alert_reached = (monthly + projected_cost) >= _money(caps.monthly_target_alert_usd)
        if alert_reached and not self._monthly_alert_logged and audit is not None:
            self._monthly_alert_logged = True
            audit.append(stage, "budget_target_alert", "budget", {
                "monthly_spend_usd": float(monthly + projected_cost),
                "monthly_target_alert_usd": float(caps.monthly_target_alert_usd),
                "monthly_hard_cap_usd": float(caps.monthly_hard_cap_usd),
            })
        return alert_reached

    def assert_drmax_allowed(
        self,
        topic_id: str,
        *,
        unresolved_gaps: bool,
        estimated_cost_usd: float = 7.0,
        now_utc: datetime | None = None,
    ) -> None:
        """Gate Deep Research Max fallback: only if gaps remain unresolved, <=1/topic, <=$35 sub-cap."""
        if not unresolved_gaps:
            raise ValueError("Deep Research Max fallback is only allowed when gap checks remain unresolved")
        if self.competition_caps is None:
            return
        with self._lock, file_lock(self._lock_path):
            _, _, _, _, pending, records = self._state_with_records()
            self._check_competition_caps(
                "drmax", records, pending, _money(estimated_cost_usd),
                topic_id=topic_id, category="drmax", now_utc=now_utc,
            )

    def _state_with_records(self):
        result, records = self._ledger.read_verified()
        if not result.ok:
            raise RuntimeError("Spend ledger is corrupt or unreadable")
        pending = {}
        total = run = Decimal(0)
        tokens = self._offline_tokens
        calls = self._offline_calls
        try:
            for record in records:
                data = record["data"]
                owner = data["owner"]
                if not isinstance(owner, str):
                    raise ValueError("Invalid reservation owner")
                current_run = owner == self.run_id
                cost = _money(data["cost_usd"])
                count = _count(data["total_tokens"])
                ticket = data["reservation"]
                if record["event"] == "reserve":
                    if not isinstance(ticket, str) or ticket in pending:
                        raise ValueError("Invalid reservation")
                    pending[ticket] = data
                elif record["event"] in {"paid_usage", "release", "settle", "local_usage", "search_usage"}:
                    event = record["event"]
                    if event in {"paid_usage", "release", "settle"} and (ticket is not None or event != "paid_usage"):
                        reservation = pending.pop(ticket)
                        if reservation["owner"] != owner or reservation["stage"] != data["stage"]:
                            raise ValueError("Reservation and usage mismatch")
                    if event == "release" and (cost or count):
                        raise ValueError("Invalid release")
                    if event == "settle" and (cost != _money(reservation["cost_usd"])
                                              or count != reservation["total_tokens"]):
                        raise ValueError("Invalid settlement")
                    total += cost
                    if current_run:
                        run += cost
                        tokens += count
                        calls += int(event in {"paid_usage", "settle", "local_usage"})
                else:
                    raise ValueError("Invalid spend ledger record")
        except (KeyError, TypeError, ValueError, OverflowError):
            raise RuntimeError("Spend ledger contains invalid accounting records") from None
        return run, total, tokens, calls, pending, records

    def _state(self):
        run, total, tokens, calls, pending, _ = self._state_with_records()
        return run, total, tokens, calls, pending

    def _check(self, stage, state, projected):
        names = ("max_run_cost_usd", "max_total_cost_usd",
                 "max_run_tokens", "max_llm_calls")
        for name, current, proposed in zip(names, state, projected):
            limit = getattr(self, name)
            if proposed > limit:
                if isinstance(limit, Decimal):
                    current, proposed, limit = float(current), float(proposed), float(limit)
                raise BudgetExceededError(name, current, proposed, limit, stage)

    def preflight_check(self, stage: str, estimated_input_tokens: int, max_output_tokens: int,
                        paid: bool, *, max_thinking_tokens: int = 0,
                        estimated_search_queries: int = 0,
                        model: str = "gemini-4-carbon",
                        shared_output_limit: bool = False,
                        topic_id: str | None = None,
                        category: str | None = None,
                        audit: AuditTrail | None = None) -> str:
        prompt = _count(estimated_input_tokens)
        output = _count(max_output_tokens)
        thinking = _count(max_thinking_tokens)
        search = _count(estimated_search_queries)
        tokens = prompt + output + thinking
        pricing = (default_pricing_for_model(model)
                   if paid and self._use_model_schedule else self.pricing)
        cost = Decimal(0)
        if paid:
            cost = pricing.cost(prompt, output, thinking, 0)
            if shared_output_limit:
                cost = max(cost, pricing.cost(prompt, 0, output + thinking, 0))
            cost += SEARCH_QUERY_USD * search
        ticket = uuid4().hex
        active_topic = topic_id or self.topic_id
        data = {"owner": self.run_id, "stage": stage, "reservation": ticket,
                "cost_usd": float(cost), "total_tokens": tokens}
        if active_topic:
            data["topic_id"] = active_topic
        if category:
            data["category"] = category
        with self._lock, file_lock(self._lock_path):
            run, total, used, calls, pending, records = self._state_with_records()
            reserved_cost = sum((_money(item["cost_usd"]) for item in pending.values()),
                                Decimal(0))
            own = [item for item in pending.values() if item["owner"] == self.run_id]
            own_cost = sum((_money(item["cost_usd"]) for item in own), Decimal(0))
            own.extend(self._offline_pending.values())
            self._check(stage, (run, total, used, calls), (
                run + own_cost + cost, total + reserved_cost + cost,
                used + sum(item["total_tokens"] for item in own) + tokens,
                calls + len(own) + 1,
            ))
            if paid and self.competition_caps is not None:
                self._check_competition_caps(
                    stage, records, pending, cost,
                    topic_id=active_topic, category=category, audit=audit,
                )
            if paid:
                # An unsettled request can have unknown final charges after a transport failure.
                if pending:
                    raise RuntimeError("Paid spend has an unsettled request in the ledger")
                self._ledger.append(stage, "reserve", "budget", data)
            else:
                self._offline_pending[ticket] = data
        return ticket

    def paid_request_lock(self):
        return file_lock(self._request_lock_path, blocking=False)

    def _close(self, data, *, settle, reason, dispatched=False, audit=None):
        event = "settle" if settle else "release"
        closed = dict(data, reason=reason)
        if not settle:
            closed.update(cost_usd=0.0, total_tokens=0, dispatched=dispatched)
        self._ledger.append(data["stage"], event, "budget", closed)
        if audit is not None:
            audit.append(data["stage"], f"budget_{event}", "budget", closed)
        return closed

    def close_reservation(self, ticket, *, settle, reason, dispatched=False, audit=None):
        """Close one paid attempt. Repeating a close after usage was recorded is safe."""
        with self._lock, file_lock(self._lock_path):
            pending = self._state()[-1]
            if ticket not in pending:
                return None
            data = pending[ticket]
            if data["owner"] != self.run_id:
                raise RuntimeError("Reservation belongs to a different run")
            return self._close(data, settle=settle, reason=reason,
                               dispatched=dispatched, audit=audit)

    def settle_orphaned(self, reason: str) -> int:
        """Recover after a process exits, while excluding active runs and paid calls."""
        with (file_lock(self._lock_path.with_name(".run.lock"), blocking=False),
              self.paid_request_lock(), self._lock, file_lock(self._lock_path)):
            pending = self._state()[-1]
            for data in pending.values():
                self._close(data, settle=True, reason=reason)
            return len(pending)

    def record_usage(self, usage: UsageRecord, audit: AuditTrail | None = None,
                     *, reservation: str | None = None, latency_ms: float | None = None,
                     topic_id: str | None = None, category: str | None = None) -> UsageRecord:
        paid = usage.backend == "gemini-api"
        local_server = usage.backend in {"ollama", "openai-compatible"}
        if not paid and not local_server and usage.backend not in {"mock", "replay"}:
            raise ValueError("Unknown backend for usage accounting")
        pricing = (default_pricing_for_model(usage.model, datetime.fromisoformat(
            usage.ts_utc.replace("Z", "+00:00"),
        )) if paid and self._use_model_schedule else self.pricing)
        cost = (pricing.cost(usage.prompt_tokens, usage.output_tokens,
                             usage.thinking_tokens, usage.cached_tokens)
                + SEARCH_QUERY_USD * usage.search_queries if paid else Decimal(0))
        usage = replace(usage, cost_usd=float(cost))
        with self._lock, file_lock(self._lock_path):
            run, total, tokens, calls, pending, records = self._state_with_records()
            tickets = pending if paid else self._offline_pending
            if reservation is None:
                reservation = next((key for key, data in tickets.items()
                                    if data["owner"] == self.run_id
                                    and data["stage"] == usage.stage), None)
            reserved = None
            if reservation is not None:
                reserved = tickets.get(reservation)
                if (reserved is None or reserved["owner"] != self.run_id
                        or reserved["stage"] != usage.stage):
                    raise RuntimeError("Usage does not match its budget reservation")
            active_topic = topic_id or (reserved.get("topic_id") if reserved else None) or self.topic_id
            active_category = category or (reserved.get("category") if reserved else None)
            if paid:
                entry = {
                    **asdict(usage), "owner": self.run_id, "reservation": reservation,
                }
                if active_topic:
                    entry["topic_id"] = active_topic
                if active_category:
                    entry["category"] = active_category
                self._ledger.append(usage.stage, "paid_usage", "budget", entry)
            elif local_server:
                if reservation is not None:
                    del self._offline_pending[reservation]
                entry = {**asdict(usage), "owner": self.run_id, "reservation": None}
                if latency_ms is not None:
                    entry["latency_ms"] = round(float(latency_ms), 3)
                self._ledger.append(usage.stage, "local_usage", "budget", entry)
            else:
                if reservation is not None:
                    del self._offline_pending[reservation]
                self._offline_calls += 1
                self._offline_tokens += usage.total_tokens
            if audit is not None:
                audit.append(usage.stage, "budget_usage", "budget", asdict(usage))
            self._check(usage.stage, (run, total, tokens, calls),
                        (run + cost, total + cost, tokens + usage.total_tokens, calls + 1))
            if paid and self.competition_caps is not None:
                remaining_pending = {k: v for k, v in pending.items() if k != reservation}
                self._check_competition_caps(
                    usage.stage, records, remaining_pending, cost,
                    topic_id=active_topic, category=active_category, audit=audit,
                )
        return usage

    def release_offline_reservation(self, ticket: str | None) -> None:
        """Release an uncommitted local/offline budget reservation after an error."""
        if ticket is None:
            return
        with self._lock:
            self._offline_pending.pop(ticket, None)

    def preflight_external_cost(self, stage: str, projected_cost_usd: float,
                                audit: AuditTrail | None = None) -> float:
        """Fail closed before dispatching a paid external API call if projected spend breaches caps."""
        cost = _money(projected_cost_usd)
        with self._lock, file_lock(self._lock_path):
            run, total, tokens, calls, pending, records = self._state_with_records()
            pending_cost = sum((_money(item["cost_usd"]) for item in pending.values()), Decimal(0))
            own_pending = sum(
                (_money(item["cost_usd"]) for item in pending.values() if item["owner"] == self.run_id),
                Decimal(0),
            )
            self._check(stage, (run + own_pending, total + pending_cost, tokens, calls),
                        (run + own_pending + cost, total + pending_cost + cost, tokens, calls))
            if self.competition_caps is not None:
                self._check_competition_caps(
                    stage, records, pending, cost, topic_id=self.topic_id, audit=audit,
                )
        return float(cost)

    def record_external_cost(self, stage: str, backend: str, cost_usd: float,
                             audit: AuditTrail | None = None, *, detail: str = "") -> float:
        """Persist actual external API spend (e.g. paid search) and enforce caps."""
        cost = _money(cost_usd)
        with self._lock, file_lock(self._lock_path):
            run, total, tokens, calls, pending, records = self._state_with_records()
            payload = {
                "owner": self.run_id, "stage": stage, "backend": backend,
                "cost_usd": float(cost), "total_tokens": 0, "reservation": None,
            }
            if self.topic_id:
                payload["topic_id"] = self.topic_id
            if detail:
                payload["detail"] = detail
            self._ledger.append(stage, "search_usage", "budget", payload)
            if audit is not None:
                audit.append(stage, "search_usage", "budget", payload)
            self._check(stage, (run, total, tokens, calls),
                        (run + cost, total + cost, tokens, calls))
            if self.competition_caps is not None:
                self._check_competition_caps(
                    stage, records, pending, cost, topic_id=self.topic_id, audit=audit,
                )
        return float(cost)

    def snapshot(self) -> dict:
        with self._lock, file_lock(self._lock_path):
            run, total, tokens, calls, paid_pending, records = self._state_with_records()
            pending_cost = sum((_money(item["cost_usd"]) for item in paid_pending.values()),
                               Decimal(0))
            own_paid = [item for item in paid_pending.values() if item["owner"] == self.run_id]
            run_pending = sum((_money(item["cost_usd"]) for item in own_paid), Decimal(0))
            own_pending = own_paid + list(self._offline_pending.values())
            snap = {
                "run_cost_usd": float(run), "total_cost_usd": float(total),
                "tokens_used": tokens, "llm_calls": calls,
                "pending_cost_usd": float(pending_cost),
                "paid_request_pending": bool(paid_pending),
                "max_run_cost_usd": float(self.max_run_cost_usd),
                "max_total_cost_usd": float(self.max_total_cost_usd),
                "max_run_tokens": self.max_run_tokens, "max_llm_calls": self.max_llm_calls,
                "remaining_run_cost_usd": float(max(0, self.max_run_cost_usd - run - run_pending)),
                "remaining_total_cost_usd": float(max(0, self.max_total_cost_usd - total - pending_cost)),
                "remaining_run_tokens": max(0, self.max_run_tokens - tokens
                                            - sum(item["total_tokens"] for item in own_pending)),
                "remaining_llm_calls": max(0, self.max_llm_calls - calls - len(own_pending)),
            }
            if self.competition_caps is not None:
                monthly, daily, topic_spend, drmax_spend, drmax_calls = self._window_stats(
                    records, paid_pending, topic_id=self.topic_id,
                )
                caps = self.competition_caps
                snap.update({
                    "monthly_spend_usd": float(monthly),
                    "monthly_hard_cap_usd": float(caps.monthly_hard_cap_usd),
                    "monthly_target_alert_usd": float(caps.monthly_target_alert_usd),
                    "monthly_target_alert": monthly >= _money(caps.monthly_target_alert_usd),
                    "daily_spend_usd": float(daily),
                    "daily_pacing_cap_usd": float(caps.daily_pacing_cap_usd),
                    "topic_spend_usd": float(topic_spend),
                    "per_topic_cap_usd": float(self.effective_topic_cap()),
                    "drmax_spend_usd": float(drmax_spend),
                    "drmax_subcap_usd": float(caps.drmax_subcap_usd),
                    "drmax_topic_calls": drmax_calls,
                })
            return snap
