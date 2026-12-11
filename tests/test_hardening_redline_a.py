"""Hardening regressions for frontier.redline (malformed lock rows, impossible dates, argument validation)."""

from __future__ import annotations

try:
    import pytest
except ImportError:  # stdlib-only unittest run: these files run under pytest in their own CI step
    import unittest as _unittest

    raise _unittest.SkipTest("pytest not installed")

from frontier import redline as r


def _sents(text: str):
    return r._split_draft_sentences(text)


@pytest.mark.parametrize("bad", ["x", None, [], {}, "", True, float("inf")])
def test_universal_negatives_ignores_malformed_lock_line_no(bad):
    sents = _sents("There were zero incidents of fraud.")
    claims = [{"line_no": bad, "signed_value": "0"}, "not-a-dict"]
    out = r.detect_universal_negatives(sents, locked_claims=claims)
    assert len(out) == 1


def test_universal_negatives_still_honours_valid_zero_claim():
    sents = _sents("There were zero incidents of fraud.")
    out = r.detect_universal_negatives(
        sents, locked_claims=[{"line_no": "1", "signed_value": "0"}, {"line_no": "bad", "signed_value": "0"}]
    )
    assert out == []


def test_calendar_dates_reject_impossible_days():
    text = "February 30, 2025 and 2025-02-31 and April 31, 2025 and February 29, 2023."
    assert r._extract_calendar_dates(text) == []


def test_calendar_dates_accept_real_dates_including_leap_day():
    keys = [k for k, _ in r._extract_calendar_dates("February 29, 2024 and 2025-03-05.")]
    assert (2024, 2, 29) in keys and (2025, 3, 5) in keys


@pytest.mark.parametrize("n", [2, 0, -1, True, 3.5, "6"])
def test_cross_essay_ngrams_rejects_bad_n(n):
    with pytest.raises(ValueError):
        r.lint_cross_essay_ngrams({"a": "x y z"}, n=n)


def test_cross_essay_ngrams_rejects_non_str_doc():
    with pytest.raises(TypeError):
        r.lint_cross_essay_ngrams({"a": None}, n=3)  # type: ignore[dict-item]


def test_cross_essay_ngrams_still_detects_shared_phrase():
    docs = {"a": "alpha beta gamma delta epsilon zeta", "b": "one alpha beta gamma delta epsilon zeta two"}
    assert r.lint_cross_essay_ngrams(docs, n=6)[0]["essays"] == ["a", "b"]
