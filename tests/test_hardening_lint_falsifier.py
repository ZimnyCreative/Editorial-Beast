"""Hardening regressions for frontier.lint_arithmetic and frontier.falsifier."""

import time
from decimal import Decimal

try:
    import pytest
except ImportError:  # stdlib-only unittest run: these files run under pytest in their own CI step
    import unittest as _unittest

    raise _unittest.SkipTest("pytest not installed")

from frontier import falsifier as F
from frontier import lint_arithmetic as L


@pytest.mark.parametrize("text", ["１２３", "١٢", "٣%", "1KWh", "1 kK"])
def test_non_ascii_digits_and_lookalikes_rejected(text):
    with pytest.raises(ValueError):
        L.parse_accounting_decimal(text)


@pytest.mark.parametrize("text", ["1,,2", "1__2", "1,_2"])
def test_malformed_digit_grouping_rejected(text):
    with pytest.raises(ValueError):
        L.parse_accounting_decimal(text)


def test_well_formed_values_still_parse():
    assert L.parse_accounting_decimal("(1,250.00)") == (Decimal("-1250.00"), "count")
    assert L.parse_accounting_decimal("$1 m") == (Decimal("1000000"), "$")
    assert L.parse_accounting_decimal("1,000.5 bps") == (Decimal("1000.5"), "bps")


def test_huge_int_rejected_like_decimal():
    with pytest.raises(ValueError):
        L.parse_accounting_decimal(10**60)
    with pytest.raises(ValueError):
        L.parse_accounting_decimal(Decimal(10) ** 60)
    assert L.parse_accounting_decimal(10**40)[0] == Decimal(10) ** 40


def test_zero_baseline_rate_delta_has_no_relative_pct():
    out = L.compute_rate_delta_breakdown(0, 5)
    assert out.relative_pct is None
    assert out.delta_bps == Decimal("500")


def test_unicode_hazard_linter_is_not_quadratic():
    text = "½ " * 20000
    start = time.perf_counter()
    findings = L.lint_unicode_numeric_hazards(text)
    assert time.perf_counter() - start < 5
    assert findings


def test_unicode_hazard_overlap_dedup_preserved():
    # Superscript hit must suppress the overlapping footnote-symbol/fraction detections.
    findings = L.lint_unicode_numeric_hazards("Revenue was 5² and 3½ and 7†.")
    assert len(findings) == 3


@pytest.mark.parametrize(
    "value",
    ["2026-01-01T00:00:00Z\n", "２０２６-01-01T00:00:00Z", "2026-01-01T00:00:00.1234567Z", "2026-02-30T00:00:00Z"],
)
def test_parse_utc_timestamp_rejects_malformed(value):
    with pytest.raises(ValueError):
        F.parse_utc_timestamp(value)


@pytest.mark.parametrize(
    "host",
    ["http://example.com:0", "http://example.com:99999", "http://example.com\n", "http://[::1]:80/",
     "http://user@example.com", "http://example.com..", "examрle.com"],
)
def test_is_authorized_domain_rejects_hostile_hosts(host):
    assert F.is_authorized_domain(host, "example.com") is False


def test_is_authorized_domain_accepts_subdomain_and_port():
    assert F.is_authorized_domain("https://a.example.com:8443/x", "example.com")
    assert not F.is_authorized_domain("notexample.com", "example.com")
