"""Hardening tests for frontier.reconcile edge cases."""

from __future__ import annotations

try:
    import pytest
except ImportError:  # stdlib-only unittest run: these files run under pytest in their own CI step
    import unittest as _unittest

    raise _unittest.SkipTest("pytest not installed")

from frontier import reconcile as r


def test_out_of_range_header_date_is_undated_not_a_crash():
    assert r._extract_precise_published_at("date: 9999-12-31T23:59:59-23:00\n") is None


def test_precise_published_at_normal_stamp_still_parsed():
    assert r._extract_precise_published_at("date: 2026-01-01T00:00:00Z\n") == "2026-01-01T00:00:00Z"


def test_lowercase_z_suffix_parses_as_utc():
    assert r._parse_utc_instant("2026-01-01T00:00:00z") == r._parse_utc_instant("2026-01-01T00:00:00Z")
    assert r.classify_then_vs_now("2026-02-01T00:00:00z", "2026-01-01") == "CHANGED_MIND"


@pytest.mark.parametrize(
    "published,as_of",
    [(5, "x"), (None, "2026-01-01"), ("2026-01-01", ""), ("0001-01-01T00:00:00+14:00", "2026-01-01"),
     ("2026-01-01", "0001-01-01T00:00:00+05:00"), ("2026-13-45", "2026-01-01")],
)
def test_classify_then_vs_now_never_raises(published, as_of):
    assert r.classify_then_vs_now(published, as_of) == "UNDATED_SOURCE_UNRESOLVED"


@pytest.mark.parametrize("decision", [None, [], "x", 3])
def test_verify_decision_rejects_non_objects(decision):
    ok, errors = r.verify_reconcile_decision(decision)
    assert not ok and errors


def test_verify_decision_wrong_types_do_not_crash():
    decision = {
        "disposition": ["x"],
        "claim_dispositions": [{"claim_id": "a", "disposition": {}}, "junk", {"claim_id": "a"}],
        "typed_affected_claim_ids": [["a"]],
        "warrant_blocking_claim_ids": [1, None],
        "warrant": [],
    }
    ok, errors = r.verify_reconcile_decision(decision, valid_claim_ids={"z"})
    assert not ok and errors


@pytest.mark.parametrize("payload", [None, 5, "s", {"evidence": None}, {"evidence": 3}])
def test_evidence_items_rejects_bad_payloads(payload):
    with pytest.raises(ValueError):
        r._evidence_items(payload)
