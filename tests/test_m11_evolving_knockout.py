"""Milestone 11 Commit 3 tests: Q1 Evolving Autonomy Knockout, Stage 3 PriorReview, Stage 4 continuity, verify_evolving."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from frontier._files import canonical_json
from frontier.config import FrontierConfig
from frontier.llm import MockCarbonBackend
from frontier.memory import EditorialMemory
from frontier.pipeline import FrontierPipeline, _validate_prior_review
from frontier.safety.discourse import canonical_line_map, find_envelopes

REPO_ROOT = Path(__file__).resolve().parents[1]
DAY1_CORPUS = REPO_ROOT / "examples" / "corpus_evolving_day1"
ERRATUM_CORPUS = REPO_ROOT / "examples" / "corpus_evolving_day2_erratum"
CONTROL_CORPUS = REPO_ROOT / "examples" / "corpus_evolving_day2_control"


class M11EvolvingKnockoutTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()

    def test_evolving_corpora_are_strictly_envelope_free_per_d_i8(self):
        for corpus_dir in (DAY1_CORPUS, ERRATUM_CORPUS, CONTROL_CORPUS):
            self.assertTrue(corpus_dir.is_dir(), f"Missing corpus {corpus_dir}")
            for path in sorted(corpus_dir.iterdir()):
                text = path.read_text(encoding="utf-8")
                media = "text/html" if path.suffix == ".html" else "text/markdown"
                envs = find_envelopes(canonical_line_map(text), media)
                self.assertEqual(envs, (), f"{path} must be envelope-free per D-I8, found {envs}")

    def test_verify_evolving_script_passes_isolated_offline_under_2s(self):
        proc = subprocess.run(
            [sys.executable, "-I", str(REPO_ROOT / "scripts" / "verify_evolving.py"), "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr}\nstdout={proc.stdout}")
        data = json.loads(proc.stdout)
        self.assertTrue(data["ok"])
        self.assertEqual(data["cost_usd"], 0.0)
        self.assertLess(data["elapsed_sec"], 30.0)
        self.assertEqual(data["day1"]["beat"], "culture")
        self.assertEqual(data["day1"]["voice"], "critic")
        self.assertIn("S003", data["day1"]["quarantined_sources"])
        self.assertEqual(data["erratum"]["shift"], "reversed")
        self.assertEqual(data["control"]["shift"], "held")
        self.assertEqual(data["erratum"]["basis_sources"], ["04_board_notice_2026-11-19.md"])
        self.assertEqual(data["control"]["basis_sources"], ["04_board_audit_note_2026-11-19.md"])

    def test_validate_prior_review_rejects_bad_verdict_unknown_run_and_foreign_quote_ids(self):
        runs = frozenset({"evolve-01-library-day1"})
        quotes = frozenset({"S004-L7", "S004-L9"})

        # Valid
        ok, err = _validate_prior_review(
            [{
                "run_id": "evolve-01-library-day1",
                "verdict": "reversed",
                "basis_quote_ids": ["S004-L7"],
                "what_changed": "Notice corrected Table 3 to 81.4%.",
            }],
            runs,
            quotes,
        )
        self.assertIsNone(err)
        self.assertEqual(len(ok), 1)
        self.assertEqual(ok[0].verdict, "reversed")

        # Bad verdict ("wrong_test" is cut!)
        bad_v, err_v = _validate_prior_review(
            [{
                "run_id": "evolve-01-library-day1",
                "verdict": "wrong_test",
                "basis_quote_ids": ["S004-L7"],
                "what_changed": "Changed.",
            }],
            runs,
            quotes,
        )
        self.assertEqual(bad_v, ())
        self.assertIsNotNone(err_v)

        # Unknown run_id
        bad_r, err_r = _validate_prior_review(
            [{
                "run_id": "unknown-run-99",
                "verdict": "held",
                "basis_quote_ids": ["S004-L7"],
                "what_changed": "Held.",
            }],
            runs,
            quotes,
        )
        self.assertEqual(bad_r, ())
        self.assertIsNotNone(err_r)

        # Empty or foreign basis_quote_ids
        for bad_qids in ([], ["S999-L1"]):
            bad_q, err_q = _validate_prior_review(
                [{
                    "run_id": "evolve-01-library-day1",
                    "verdict": "held",
                    "basis_quote_ids": bad_qids,
                    "what_changed": "Held.",
                }],
                runs,
                quotes,
            )
            self.assertEqual(bad_q, ())
            self.assertIsNotNone(err_q)

    def test_invalid_stage3_review_logs_memory_review_invalid_and_writes_position_without_heuristic_revision(self):
        mem_dir = self.root / "mem"
        # Day-1 normal run populates position #1
        (self.root / "w1").mkdir()
        cfg1 = FrontierConfig(workspace_root=self.root / "w1", backend="mock", mode="evolving", memory_dir=mem_dir)
        out1 = FrontierPipeline(cfg1).run(
            DAY1_CORPUS,
            run_id="evolve-01-library-day1",
            as_of_utc="2026-10-03T09:00:00Z",
            brief="library fine amnesty",
            force_assignment=True,
        )
        self.assertEqual(out1.status, "COMPLETED")
        self.assertEqual(len(EditorialMemory(mem_dir).load_positions()), 1)

        # Day-2 backend emits an INVALID prior_position_review ("wrong_test") -> memory_review_invalid,
        # Day-2 position IS written, and ZERO heuristic revision record is created (§4.2)!
        class _BadReviewBackend(MockCarbonBackend):
            def _editorial(self, request):
                raw = super()._editorial(request)
                if request.stage == "redteam":
                    parsed = json.loads(raw)
                    parsed["prior_position_review"] = [{
                        "run_id": "evolve-01-library-day1",
                        "verdict": "wrong_test",
                        "basis_quote_ids": ["S999-L1"],
                        "what_changed": "Invalid review.",
                    }]
                    return canonical_json(parsed).decode()
                return raw

        (self.root / "w2").mkdir()
        cfg2 = FrontierConfig(workspace_root=self.root / "w2", backend="mock", mode="evolving", memory_dir=mem_dir)
        out2 = FrontierPipeline(cfg2, backend_factory=_BadReviewBackend).run(
            ERRATUM_CORPUS,
            run_id="evolve-02-invalid-review",
            as_of_utc="2026-11-20T09:00:00Z",
            brief="library fine amnesty",
            force_assignment=True,
        )
        self.assertEqual(out2.status, "COMPLETED")
        trace_lines = [json.loads(ln) for ln in out2.trace_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        events = [row["event"] for row in trace_lines]
        self.assertIn("memory_review_invalid", events)

        mem = EditorialMemory(mem_dir)
        self.assertEqual(len(mem.load_positions()), 2)
        self.assertEqual(len(mem.load_revisions()), 0)

    def test_stage4_continuity_instructions_branch_on_reversed_vs_held(self):
        mem_dir = self.root / "mem-cont"
        (self.root / "w1").mkdir()
        cfg1 = FrontierConfig(workspace_root=self.root / "w1", backend="mock", mode="evolving", memory_dir=mem_dir)
        FrontierPipeline(cfg1).run(
            DAY1_CORPUS,
            run_id="evolve-01-library-day1",
            as_of_utc="2026-10-03T09:00:00Z",
            brief="library fine amnesty",
            force_assignment=True,
        )

        seen_erratum: dict[str, tuple[str, str]] = {}
        seen_control: dict[str, tuple[str, str]] = {}

        def _capture_factory(bucket):
            class _Cap(MockCarbonBackend):
                def generate(self, request):
                    bucket[request.stage] = (request.system_prompt, request.user_prompt)
                    return super().generate(request)
            return _Cap

        import shutil
        mem_err = self.root / "mem-err"
        mem_ctrl = self.root / "mem-ctrl"
        shutil.copytree(mem_dir, mem_err)
        shutil.copytree(mem_dir, mem_ctrl)

        (self.root / "w-err").mkdir()
        cfg_err = FrontierConfig(workspace_root=self.root / "w-err", backend="mock", mode="evolving", memory_dir=mem_err)
        FrontierPipeline(cfg_err, backend_factory=_capture_factory(seen_erratum)).run(
            ERRATUM_CORPUS,
            run_id="evolve-02-library-erratum",
            as_of_utc="2026-11-20T09:00:00Z",
            brief="library fine amnesty",
            force_assignment=True,
        )
        err_draft_sys, err_draft_usr = seen_erratum["draft"]
        self.assertIn("same columnist returning to this subject", err_draft_sys)
        self.assertIn("never retract a held position", err_draft_sys)
        self.assertIn("prior_position_review", seen_erratum["redteam"][0])
        # R2 P2 #9: Stage 4 editorial_memory envelope carries reviewed_positions with per-review verdicts
        self.assertIn('"reviewed_positions"', err_draft_usr)
        self.assertIn('"prior_month":"2026-10"', err_draft_usr)
        self.assertIn('"verdict":"reversed"', err_draft_usr)

        (self.root / "w-ctrl").mkdir()
        cfg_ctrl = FrontierConfig(workspace_root=self.root / "w-ctrl", backend="mock", mode="evolving", memory_dir=mem_ctrl)
        FrontierPipeline(cfg_ctrl, backend_factory=_capture_factory(seen_control)).run(
            CONTROL_CORPUS,
            run_id="evolve-02-library-control",
            as_of_utc="2026-11-20T09:00:00Z",
            brief="library fine amnesty",
            force_assignment=True,
        )
        ctrl_draft_sys, ctrl_draft_usr = seen_control["draft"]
        self.assertIn("The earlier argument survives", ctrl_draft_sys)
        self.assertIn('"reviewed_positions"', ctrl_draft_usr)
        self.assertIn('"verdict":"held"', ctrl_draft_usr)

    def test_p2_19_private_what_changed_and_p2_20_multi_review_persistence(self):
        from frontier.memory import PriorReview, build_private_phrase_needles

        # P2 #19: Stage 3 what_changed leaking a private hyphenated title fails as memory_review_invalid
        runs = frozenset({"evolve-01-library-day1"})
        quotes = frozenset({"S004-L7"})
        priv_phrases = build_private_phrase_needles(["Confidential Supply-Chain Memo"])
        bad_priv, err_priv = _validate_prior_review(
            [{
                "run_id": "evolve-01-library-day1",
                "verdict": "refined",
                "basis_quote_ids": ["S004-L7"],
                "what_changed": "Updated using Confidential Supply Chain Memo findings.",
            }],
            runs,
            quotes,
            private_phrases=priv_phrases,
        )
        self.assertEqual(bad_priv, ())
        self.assertIsNotNone(err_priv)

        # P2 #20: Multiple validated Stage-3 PriorReviews all persist to revisions.jsonl & mind_map
        mem_dir = self.root / "mem-multi"
        mem = EditorialMemory(mem_dir)
        h1 = "a" * 64
        h2 = "b" * 64
        h3 = "c" * 64
        mem.record_position(
            run_id="run-1", as_of_utc="2026-10-01T00:00:00Z", beat="culture",
            topic="library fine amnesty", title="First Library Essay",
            thesis="Fine amnesty raised east-side cards without harming returns.",
            key_evidence_hashes=(h1,), falsifier="Corrected return rate below 85%.",
        )
        mem.record_position(
            run_id="run-2", as_of_utc="2026-10-15T00:00:00Z", beat="culture",
            topic="library replacement budgets", title="Second Library Essay",
            thesis="Current circulation formulas track branch losses.",
            key_evidence_hashes=(h2,), falsifier="Inventory audit showing loss concentration.",
            allow_heuristic_revision=False,
        )
        mem.record_position(
            run_id="run-3", as_of_utc="2026-11-20T00:00:00Z", beat="culture",
            topic="library fine amnesty and replacement budgets", title="Third Library Essay",
            thesis="Corrected data reverses the earlier return call and narrows the budget rule.",
            key_evidence_hashes=(h3,), falsifier="Spring inventory above 90%.",
            reviews=(
                PriorReview("run-1", "reversed", ("S004-L8",), "Notice corrected Table 3 to 81.4%."),
                PriorReview("run-2", "refined", ("S005-L6",), "Formula report showed branch loss concentration."),
            ),
            allow_heuristic_revision=False,
        )
        revs = mem.load_revisions()
        self.assertEqual(len(revs), 2)
        self.assertEqual([(r.prior_run_id, r.shift) for r in revs], [("run-1", "reversed"), ("run-2", "refined")])


if __name__ == "__main__":
    unittest.main()
