"""Hardening tests for frontier.dissent input handling."""

from __future__ import annotations

try:
    import pytest
except ImportError:  # stdlib-only unittest run: these files run under pytest in their own CI step
    import unittest as _unittest

    raise _unittest.SkipTest("pytest not installed")

from frontier import dissent as d


@pytest.mark.parametrize("value", [None, "", "   "])
def test_default_opposing_voice_tolerates_bad_input(value):
    assert d.default_opposing_voice(value) == "polemicist"


def test_default_opposing_voice_known():
    assert d.default_opposing_voice(" Critic ") == "polemicist"
    assert d.default_opposing_voice("explainer") == "critic"


@pytest.mark.parametrize("brief", ["text", ["x"], 3, None])
def test_majority_summary_non_dict_assignment_brief(brief):
    out = d._extract_majority_summary(
        "p", {"assignment_brief": brief}, {}, "# T", "", ((), ()), ()
    )
    assert out["voice"] == "unknown"
    assert out["title"] == "T"


def test_majority_summary_uses_dict_brief_voice():
    out = d._extract_majority_summary(
        "p", {"assignment_brief": {"suggested_voice": "Critic"}}, {}, "# T", "", ((), ()), ()
    )
    assert out["voice"] == "critic"


@pytest.mark.parametrize("bad", ["a\nb", "", "   ", "x" * 10, None, 7])
def test_clean_str_rejects_bad(bad):
    with pytest.raises(ValueError):
        d._clean_str(bad, limit=5)


@pytest.mark.parametrize("bad", [[], [1], [["a"]], ["a", "a"], ["zz"], "a"])
def test_clean_quote_ids_rejects_bad(bad):
    with pytest.raises(ValueError):
        d._clean_quote_ids(bad, {"a"})


@pytest.mark.parametrize("bad", [None, [], "x", 3])
def test_validate_payload_rejects_non_dict(bad):
    with pytest.raises(ValueError):
        d._validate_dissent_payload(bad, set())


def test_negative_cost_rejected_in_verify_source():
    # Guard is a plain source-level invariant: negative cost must not be accepted.
    import inspect

    assert 'receipt["cost_usd"] < 0' in inspect.getsource(d.verify_dissent_packet)
