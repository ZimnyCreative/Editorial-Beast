"""INTENT-AFTER independent evaluator: score 0..5, max 1 revision, else kill with reason."""

import re
from dataclasses import asdict
from typing import Callable

from frontier.contracts import (
    IntentAfterReview,
    IntentBeforePlan,
    PersonalVerdict,
    ReaderProfile,
)
from frontier.intent_before import has_opening_disclosure
from frontier.safety.audit import AuditTrail

_WORD_RE = re.compile(r"[A-Za-z0-9]{3,}")
_ANGLE_HINTS = {
    "contrarian": ("however", "counter", "skeptic", "overstated", "wrong", "objection", "against", "critics", "contrarian"),
    "historical": ("history", "historical", "precedent", "decade", "past", "earlier", "cycle", "previous"),
    "practical": ("cost", "budget", "deploy", "operational", "operator", "practical", "latency", "cap", "workflow"),
    "stakeholder": ("vendor", "regulator", "incentive", "stakeholder", "buyer", "customer", "enterprise", "winner"),
}


def _tokens(text: str) -> set[str]:
    return {tok.casefold() for tok in _WORD_RE.findall(text)}


def _validate_independence(author_model: str, reviewer_model: str, reviewer_role: str) -> None:
    if reviewer_role.strip().casefold() == "writer" and reviewer_model.strip().casefold() == author_model.strip().casefold():
        raise ValueError("INTENT-AFTER requires a different reviewer role or different model than the writer")


def evaluate_intent_after(
    plan: IntentBeforePlan,
    profile: ReaderProfile,
    *,
    title: str,
    deck: str,
    body: str,
    verdict: PersonalVerdict | None,
    author_model: str,
    reviewer_model: str | None = None,
    reviewer_role: str = "independent-intent-auditor",
    revision_count: int = 0,
    scorer: Callable[..., tuple[int, str]] | None = None,
) -> IntentAfterReview:
    """Score 0..5 whether the finished piece answers what the reader meant."""
    effective_reviewer_model = reviewer_model or f"{author_model}#intent-auditor"
    _validate_independence(author_model, effective_reviewer_model, reviewer_role)

    if scorer is not None:
        score, rationale = scorer(
            plan=plan,
            profile=profile,
            title=title,
            deck=deck,
            body=body,
            verdict=verdict,
            revision_count=revision_count,
        )
    else:
        score, rationale = _deterministic_rubric(plan, profile, title, deck, body, verdict)

    if isinstance(score, bool) or not isinstance(score, (int, float)) or score != int(score):
        raise ValueError("INTENT-AFTER scorer must return an integer score")
    score = int(score)
    kill_reason = None
    if score < 3 and revision_count >= 1:
        kill_reason = (
            f"Killed after 1 revision: INTENT-AFTER score {score}/5 remains below pass threshold 3/5 "
            f"({rationale})"
        )

    return IntentAfterReview(
        reviewer_role=reviewer_role,
        reviewer_model=effective_reviewer_model,
        score=int(score),
        rationale=rationale,
        revision_count=revision_count,
        kill_reason=kill_reason,
    )


def _deterministic_rubric(
    plan: IntentBeforePlan,
    profile: ReaderProfile,
    title: str,
    deck: str,
    body: str,
    verdict: PersonalVerdict | None,
) -> tuple[int, str]:
    full_text = f"{title}\n{deck}\n{body}"
    text_tokens = _tokens(full_text)
    topic_tokens = _tokens(plan.topic)
    goal_tokens = {
        tok for goal in profile.goals for tok in _tokens(goal.description) if len(tok) >= 4
    }

    points = 0
    notes: list[str] = []

    # 1. Topic / chosen reading alignment
    if topic_tokens and (len(topic_tokens & text_tokens) / len(topic_tokens)) >= 0.34:
        points += 1
    else:
        notes.append("misses core topic terms")

    # 2. Low-confidence opening disclosure requirement
    if has_opening_disclosure(plan, body):
        points += 1
    else:
        notes.append("missing low-confidence opening reading disclosure")

    # 3. Reader verdict & goal linkage
    verdict_ok = False
    if verdict is not None:
        try:
            verdict.validate_against(profile)
            verdict_ok = True
        except ValueError:
            verdict_ok = False
    if verdict_ok:
        points += 1
    else:
        notes.append("verdict lacks valid reader goal citation")

    # 4. Multi-angle coverage (>=2 planned angles represented)
    covered_angles = sum(
        1 for hints in _ANGLE_HINTS.values() if any(hint in text_tokens for hint in hints)
    )
    if covered_angles >= 2:
        points += 1
    else:
        notes.append("insufficient angle coverage")

    # 5. Reader relevance & substance (not filler or goal-unrelated drift)
    body_words = _WORD_RE.findall(body)
    if len(body_words) >= 40 and (not goal_tokens or bool(goal_tokens & text_tokens)):
        points += 1
    else:
        notes.append("insufficient reader-goal substance")

    rationale = (
        f"Matched {points}/5 intent criteria cleanly."
        if not notes
        else f"Score {points}/5; gaps: {'; '.join(notes)}."
    )
    return points, rationale


def run_intent_after_gate(
    plan: IntentBeforePlan,
    profile: ReaderProfile,
    *,
    draft: dict,
    verdict: PersonalVerdict | None,
    author_model: str,
    revise_fn: Callable[[dict, IntentAfterReview], dict] | None = None,
    reviewer_model: str | None = None,
    reviewer_role: str = "independent-intent-auditor",
    scorer: Callable[..., tuple[int, str]] | None = None,
    audit: AuditTrail | None = None,
) -> tuple[IntentAfterReview, dict]:
    """Run INTENT-AFTER check; allow at most 1 revision on miss, then kill with logged reason."""
    current = dict(draft)
    review = evaluate_intent_after(
        plan,
        profile,
        title=current.get("title", ""),
        deck=current.get("deck", ""),
        body=current.get("body", ""),
        verdict=verdict,
        author_model=author_model,
        reviewer_model=reviewer_model,
        reviewer_role=reviewer_role,
        revision_count=0,
        scorer=scorer,
    )
    if audit is not None:
        audit.append("intent_after", "intent_after_scored", "intent_auditor", {
            **asdict(review),
            "action": review.action,
        })

    if review.action == "publish":
        return review, current

    if revise_fn is not None:
        current = dict(revise_fn(current, review))
        if audit is not None:
            audit.append("intent_after", "intent_after_revised", "writer", {
                "revision_count": 1,
                "prior_score": review.score,
            })

    second = evaluate_intent_after(
        plan,
        profile,
        title=current.get("title", ""),
        deck=current.get("deck", ""),
        body=current.get("body", ""),
        verdict=verdict,
        author_model=author_model,
        reviewer_model=reviewer_model,
        reviewer_role=reviewer_role,
        revision_count=1,
        scorer=scorer,
    )
    if audit is not None:
        event = "intent_after_passed" if second.action == "publish" else "intent_after_killed"
        audit.append("intent_after", event, "intent_auditor", {
            **asdict(second),
            "action": second.action,
        })
    return second, current


# --- Optional Gemini Decisions API client (POST /v1beta/decisions, gemini-decision-1) ---

import json as _json
import ssl as _ssl
from urllib.error import HTTPError as _HTTPError
from urllib.parse import urlsplit as _urlsplit
from urllib.request import (
    HTTPRedirectHandler as _HTTPRedirectHandler,
    HTTPSHandler as _HTTPSHandler,
    ProxyHandler as _ProxyHandler,
    Request as _Request,
    build_opener as _build_opener,
)
from frontier._files import strict_json as _strict_json
from frontier.safety.guardrails import FirewallBlocked as _FirewallBlocked, OutboundFirewall as _OutboundFirewall

DEFAULT_DECISIONS_URL = "https://generativelanguage.googleapis.com/v1beta/decisions"
DEFAULT_DECISION_MODEL = "gemini-decision-1"


class _DecisionNoRedirects(_HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        return None


class GeminiDecisionClient:
    """Pure-stdlib client for optional POST /v1beta/decisions (gemini-decision-1) intent-after scoring."""

    def __init__(
        self,
        *,
        api_key: str,
        endpoint_url: str = DEFAULT_DECISIONS_URL,
        model: str = DEFAULT_DECISION_MODEL,
        timeout_sec: float = 20.0,
        killswitch=None,
        budget=None,
        audit: AuditTrail | None = None,
    ):
        if not api_key or not api_key.strip():
            raise ValueError("GeminiDecisionClient requires an API key")
        self._api_key = api_key.strip()
        self.endpoint_url = endpoint_url.strip()
        self.model = model
        self.timeout_sec = float(timeout_sec)
        self._killswitch = killswitch
        self._budget = budget
        self._audit = audit
        host = (_urlsplit(self.endpoint_url).hostname or "").lower()
        allowed = {"generativelanguage.googleapis.com"}
        if host in {"127.0.0.1", "localhost"}:
            allowed.add(host)
        self._firewall = _OutboundFirewall(frozenset(allowed))

    def score(
        self,
        *,
        plan: IntentBeforePlan,
        profile: ReaderProfile,
        title: str,
        deck: str,
        body: str,
        verdict: PersonalVerdict | None,
        revision_count: int = 0,
    ) -> tuple[int, str]:
        """Request a structured 0..5 intent-after decision from gemini-decision-1."""
        checkpoint = (
            self._killswitch.checkpoint("intent_after", "gemini decision request")
            if self._killswitch is not None else None
        )
        if self._killswitch is not None:
            self._killswitch.assert_alive("intent_after", "gemini decision dispatch", since=checkpoint)
        payload = {
            "model": self.model,
            "options": [
                {"id": str(i), "description": f"Intent-after score {i} out of 5"}
                for i in range(6)
            ],
            "context": {
                "topic": plan.topic,
                "chosen_reading": plan.chosen_reading.interpretation,
                "reader_role": profile.role,
                "reader_goals": [{"id": g.id, "description": g.description} for g in profile.goals],
                "title": title,
                "deck": deck,
                "body_excerpt": body[:2000],
                "verdict": verdict.rating if verdict else "none",
                "revision_count": revision_count,
            },
        }
        encoded = _json.dumps(payload, sort_keys=True).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "x-goog-api-key": self._api_key,
        }
        decision = self._firewall.check_outbound(
            self.endpoint_url, payload=encoded.decode("utf-8"), headers=headers,
        )
        if not decision.allowed:
            raise _FirewallBlocked(decision.reason)

        parsed = _urlsplit(self.endpoint_url)
        host = (parsed.hostname or "").lower()
        is_paid = not (parsed.scheme == "http" and host in {"127.0.0.1", "localhost"})

        from contextlib import nullcontext as _nullcontext
        from frontier.safety.budget import UsageRecord as _UsageRecord

        ticket = None
        dispatched = False
        recorded = False
        reason = "Request failed before dispatch"
        est_tokens = (len(encoded) + 2) // 3
        lock_ctx = (
            self._budget.paid_request_lock()
            if (self._budget is not None and is_paid) else _nullcontext()
        )
        with lock_ctx:
            if self._budget is not None:
                ticket = self._budget.preflight_check(
                    "intent_after", est_tokens, 64, is_paid, model=self.model, audit=self._audit,
                )
            try:
                handlers = [_ProxyHandler({}), _DecisionNoRedirects()]
                if self.endpoint_url.startswith("https://"):
                    handlers.append(_HTTPSHandler(context=_ssl.create_default_context()))
                opener = _build_opener(*handlers)
                req = _Request(self.endpoint_url, data=encoded, headers=headers, method="POST")
                dispatched = True
                try:
                    with opener.open(req, timeout=self.timeout_sec) as resp:
                        raw = resp.read(512 * 1024 + 1)
                except _HTTPError as error:
                    reason = f"Gemini Decisions API returned HTTP {error.code}"
                    error.close()
                    raise RuntimeError(reason) from None
                if len(raw) > 512 * 1024:
                    reason = "Gemini Decisions response exceeded local size limit"
                    raise RuntimeError(reason)
                if self._killswitch is not None:
                    self._killswitch.assert_alive("intent_after", "gemini decision response", since=checkpoint)
                data = _strict_json(raw)
                if not isinstance(data, dict):
                    raise ValueError("Invalid Gemini Decisions JSON response")
                raw_choice = data.get("selectedOptionId", data.get("decision", data.get("score")))
                if isinstance(raw_choice, bool) or isinstance(raw_choice, float):
                    raise ValueError(f"Invalid score type returned by Gemini Decisions API: {type(raw_choice).__name__}")
                if isinstance(raw_choice, int):
                    score_val = raw_choice
                elif isinstance(raw_choice, str) and raw_choice.strip().isdigit():
                    score_val = int(raw_choice.strip())
                else:
                    raise ValueError(f"Invalid score returned by Gemini Decisions API: {raw_choice!r}")
                if not 0 <= score_val <= 5:
                    raise ValueError(f"Score out of bounds 0..5: {score_val}")
                rationale = str(data.get("rationale") or data.get("reason") or f"gemini-decision-1 selected {score_val}/5")
                if self._budget is not None:
                    usage_meta = data.get("usageMetadata") if isinstance(data.get("usageMetadata"), dict) else {}
                    p_tok = int(usage_meta.get("promptTokenCount") or est_tokens)
                    o_tok = int(usage_meta.get("candidatesTokenCount") or max(1, len(rationale.split())))
                    t_tok = int(usage_meta.get("totalTokenCount") or (p_tok + o_tok))
                    if t_tok < p_tok + o_tok:
                        t_tok = p_tok + o_tok
                    usage = _UsageRecord(
                        p_tok, o_tok, 0, 0, t_tok, 0.0,
                        self.model, "gemini-api" if is_paid else "mock", "intent_after",
                    )
                    self._budget.record_usage(usage, self._audit, reservation=ticket)
                    recorded = True
                return score_val, rationale
            finally:
                if self._budget is not None and ticket is not None and not recorded:
                    if is_paid:
                        self._budget.close_reservation(
                            ticket, settle=dispatched, reason=reason, dispatched=dispatched, audit=self._audit,
                        )
                    else:
                        self._budget.release_offline_reservation(ticket)
