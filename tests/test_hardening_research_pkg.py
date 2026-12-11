"""Offline hardening tests for frontier.research (no network)."""

from types import SimpleNamespace

try:
    import pytest
except ImportError:  # stdlib-only unittest run: these files run under pytest in their own CI step
    import unittest as _unittest

    raise _unittest.SkipTest("pytest not installed")

from frontier.research.airlock import AirlockViolation, normalize_as_of_rfc3339
from frontier.research.drmax import DeepResearchBudgetError, DeepResearchFallback
from frontier.research.origin import _normalize_url, canonical_origin_id, validate_iso_date


def test_schemeless_url_normalizes_like_schemed():
    assert _normalize_url("WWW.Example.com/a/") == _normalize_url("https://example.com/a")
    assert canonical_origin_id(SimpleNamespace(url="www.example.com/a?utm_x=1")) == "url:example.com/a"


def test_normalize_url_survives_malformed_and_schemeless():
    assert _normalize_url("http://[bad/x")  # no ValueError
    assert _normalize_url("example.com/p") == _normalize_url("https://www.example.com/p")


def test_validate_iso_date_rejects_unicode_digits_and_bad_dates():
    for bad in ("２０２４-01-01", "2024-02-30", "1800-01-01", "2024/01/01"):
        with pytest.raises(ValueError):
            validate_iso_date(bad)
    assert validate_iso_date(" 2024-01-01 ") == "2024-01-01"


def test_as_of_normalization():
    assert normalize_as_of_rfc3339("2024-05-01") == ("2024-05-01T23:59:59Z", "2024-05-01")
    assert normalize_as_of_rfc3339("2024-05-01T10:00:00+02:00")[0] == "2024-05-01T08:00:00Z"
    for bad in ("2024-05-01T10:00:00", "nonsense", 5):
        with pytest.raises(AirlockViolation):
            normalize_as_of_rfc3339(bad)


def test_drmax_caps():
    f = DeepResearchFallback(provider=lambda t, g, c: ({}, 1.0))
    with pytest.raises(DeepResearchBudgetError):
        f.invoke("t", {}, estimated_cost_usd=1)
    with pytest.raises(DeepResearchBudgetError):
        f.invoke("t", {"q": ["g"]}, estimated_cost_usd=36)
    assert f.invoke("T", {"q": ["g"]}, estimated_cost_usd=1).cost_usd == 1.0
    with pytest.raises(DeepResearchBudgetError):
        f.invoke(" t ", {"q": ["g"]}, estimated_cost_usd=1)
    with pytest.raises(ValueError):
        DeepResearchFallback(provider=lambda *a: ({}, 0), subcap_usd=True)
