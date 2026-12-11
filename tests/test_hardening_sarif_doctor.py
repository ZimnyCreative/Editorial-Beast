"""Hardening regressions for frontier.sarif, frontier.doctor, frontier.verdict."""

import json
import os
import unittest
from unittest import mock

from frontier import doctor
from frontier.analysis import AnalysisPacket
from frontier.contracts import ReaderGoal, ReaderProfile
from frontier.sarif import (
    _redact_obj_secrets,
    build_diff_sarif,
    serialize_sarif,
)
from frontier.verdict import synthesize_personal_verdict


class SarifHardeningTests(unittest.TestCase):
    def test_non_finite_coverage_values_do_not_emit_invalid_json(self):
        report = {"changes": [], "coverage": {"ratio": float("nan"), "inf": float("inf"), "ok": 0.5}}
        text = serialize_sarif(build_diff_sarif(report))
        data = json.loads(text, parse_constant=lambda c: self.fail(f"non-JSON constant {c}"))
        self.assertEqual(data["runs"][0]["properties"]["coverage"], {"ok": 0.5})

    def test_serialize_rejects_nan_anywhere(self):
        with self.assertRaises(ValueError):
            serialize_sarif({"x": float("nan")})

    def test_sensitive_keys_redacted_in_nested_details(self):
        out = _redact_obj_secrets({"api_key": "plain-value", "nested": {"password": "hunter2"}, "ok": "x"})
        self.assertEqual(out["api_key"], "[REDACTED]")
        self.assertEqual(out["nested"]["password"], "[REDACTED]")
        self.assertEqual(out["ok"], "x")


class DoctorHardeningTests(unittest.TestCase):
    def test_invalid_port_does_not_raise(self):
        result = doctor._probe_loopback("http://127.0.0.1:notaport")
        self.assertFalse(result["reachable"])

    def test_empty_env_url_falls_back_to_default(self):
        with mock.patch.dict(os.environ, {"OLLAMA_API_BASE": "  "}), \
                mock.patch.object(doctor, "_probe_loopback", side_effect=lambda u, *a: {"url": u}) as probe:
            report = doctor.run_doctor()
        self.assertEqual(report["local_backends"]["ollama"]["url"], "http://127.0.0.1:11434")
        self.assertTrue(probe.called)

    def test_secret_file_oserror_is_false(self):
        with mock.patch.object(doctor.Path, "expanduser", side_effect=RuntimeError("no home")):
            self.assertFalse(doctor._secret_file_present("X_KEY_FILE", "~/nope"))


class VerdictHardeningTests(unittest.TestCase):
    def _profile(self):
        return ReaderProfile(
            reader_id="r1", role="analyst",
            goals=(
                ReaderGoal("g1", "inference cost " + "alpha " * 60),
                ReaderGoal("g2", "inference latency " + "beta " * 60),
            ),
            prior_knowledge="high", time_budget_minutes=10,
        )

    def _analysis(self):
        return mock.Mock(spec=AnalysisPacket, strongest_evidence_grade="strong", weakest_evidence_grade="moderate")

    def test_long_goal_descriptions_do_not_overflow_reason_cap(self):
        verdict = synthesize_personal_verdict(
            self._profile(), self._analysis(), topic_keywords=("inference",),
        )
        self.assertLessEqual(len(verdict.reason), 1200)
        self.assertEqual(set(verdict.cited_goal_ids), {"g1", "g2"})

    def test_non_string_override_is_value_error(self):
        with self.assertRaises(ValueError):
            synthesize_personal_verdict(
                self._profile(), self._analysis(), topic_keywords=("inference",), relevance_override=5,
            )


if __name__ == "__main__":
    unittest.main()
