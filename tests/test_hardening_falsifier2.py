"""Hardening tests for counterfactual scenario handling in ``frontier.falsifier``."""

from __future__ import annotations

import hashlib

from frontier.falsifier import FalsifierPredicate, evaluate_counterfactual_grid

NOW = "2026-07-01T00:00:00Z"
BYTES = b"evidence"
DIGEST = hashlib.sha256(BYTES).hexdigest()


def _predicate(metric_id: str = "payrolls") -> FalsifierPredicate:
    return FalsifierPredicate.from_dict(
        {
            "metric_id": metric_id,
            "comparator": ">=",
            "threshold": "100",
            "window_utc": {"start_utc": "2026-01-01T00:00:00Z", "end_utc": "2026-12-31T00:00:00Z"},
            "source_authority_domain": "bls.gov",
        }
    )


def _record(metric_id: str = "payrolls") -> dict:
    return {
        "metric_id": metric_id,
        "observed_value": "150",
        "sha256_evidence": DIGEST,
        "source_url": "https://www.bls.gov/x",
        "observed_at_utc": "2026-06-01T00:00:00Z",
        "evidence_bytes": BYTES,
    }


def _scenario(spec, evidence, scenario):
    out = evaluate_counterfactual_grid(spec, evidence, now_utc=NOW, scenarios=[scenario])
    return out["scenarios"][0]


def test_override_of_withheld_metric_does_not_crash():
    result = _scenario(_predicate(), _record(), {"name": "w", "withhold": True, "overrides": {"payrolls": {"observed_value": 1}}})
    assert result["verdict"] == "DATA_INVALID"
    assert result["reason_codes"] == ["PRIMARY_EVIDENCE_MISSING"]


def test_override_of_unknown_metric_is_ignored():
    result = _scenario(_predicate(), _record(), {"name": "u", "overrides": {"other": {"observed_value": 1}}})
    assert result["verdict"] == "FALSIFIER_MET"


def test_withhold_bare_string_is_one_metric_id():
    # "payrolls" iterated as characters would remove nothing and leave the evidence in place.
    result = _scenario(_predicate(), _record(), {"name": "s", "withhold": "payrolls"})
    assert result["verdict"] == "DATA_INVALID"
    assert result["reason_codes"] == ["PRIMARY_EVIDENCE_MISSING"]


def test_withhold_single_character_metric_id_string():
    result = _scenario(_predicate("m"), _record("m"), {"name": "s", "withhold": "m"})
    assert result["verdict"] == "DATA_INVALID"


def test_explicit_none_now_uses_shared_instant_not_wall_clock():
    result = _scenario(_predicate(), _record(), {"name": "n", "now_utc": None})
    assert result["evaluation"]["evaluated_at_utc"] == NOW
