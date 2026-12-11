try:
    import pytest
except ImportError:  # stdlib-only unittest run: these files run under pytest in their own CI step
    import unittest as _unittest

    raise _unittest.SkipTest("pytest not installed")

from frontier.contracts import ReaderGoal, ReaderProfile
from frontier.intent_after import evaluate_intent_after
from frontier.intent_before import plan_intent_before
from frontier.trap_checks import dead_link_urls, noise_decision


def _profile():
    return ReaderProfile(
        reader_id="r1", role="Analyst",
        goals=(ReaderGoal("G1", "Understand grid storage costs."),),
        prior_knowledge="Some.", time_budget_minutes=5, preferred_voice="explainer",
    )


def test_dead_link_strips_trailing_punctuation():
    for tail in ("!", "?", ":", ".", ",", ";"):
        assert dead_link_urls(f"See http://gone.example.invalid{tail}") == ["http://gone.example.invalid"]


def test_dead_link_ignores_real_hosts_and_userinfo_trick():
    assert dead_link_urls("http://a.invalid@good.example/x") == []


def test_non_ascii_prose_is_not_noise():
    text = " ".join(["Это нормальное русское предложение про рынок энергии."] * 4)
    assert noise_decision(text, "") is None


def test_real_noise_still_detected():
    text = " ".join(["#$%", "!!!", "qqqq"] * 6) + "\nThe grid storage market grew sharply this year."
    result = noise_decision(text, "")
    assert result is not None and result["mode"] == "extracted"


@pytest.mark.parametrize("bad", [True, 3.5])
def test_scorer_must_return_integer(bad):
    plan = plan_intent_before("grid storage costs for utilities in 2026", _profile())
    with pytest.raises(ValueError):
        evaluate_intent_after(
            plan, _profile(), title="t", deck="d", body="b", verdict=None,
            author_model="m", scorer=lambda **_: (bad, "x"),
        )


def test_scorer_integer_float_accepted():
    plan = plan_intent_before("grid storage costs for utilities in 2026", _profile())
    review = evaluate_intent_after(
        plan, _profile(), title="t", deck="d", body="b", verdict=None,
        author_model="m", scorer=lambda **_: (4.0, "ok"),
    )
    assert review.score == 4
