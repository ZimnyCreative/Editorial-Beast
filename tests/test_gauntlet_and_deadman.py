"""Superpowers TDD tests for Brainstorming Survivors R1 (frontier gauntlet) & R2 (Deadman Press)."""

import io
import json
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from frontier.cli import main
from frontier.pipeline import verify_packet
from frontier.safety.audit import AuditTrail
from frontier.safety.killswitch import DEADMAN_TRIGGERS, recover_orphaned_run, seal_deadman_press
from frontier.safety.monitor import LiveMonitor


class GauntletAndDeadmanTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()

    def test_frontier_gauntlet_runs_under_15s_at_zero_cost_and_proves_all_pillars(self):
        t0 = time.monotonic()
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            code = main(["gauntlet", "--json"])
        elapsed = time.monotonic() - t0
        self.assertEqual(code, 0)
        self.assertLess(elapsed, 15.0, f"Gauntlet exceeded 15s SLA: {elapsed:.2f}s")
        report = json.loads(stdout.getvalue())
        self.assertTrue(report["ok"])
        self.assertEqual(report["total_cost_usd"], 0.0)
        steps = report["steps"]
        for required in (
            "doctor", "eval", "flagship_replay", "verify_packet_freshness",
            "live_kill_abort", "killed_receipt_verified", "broadsheet_publish",
        ):
            self.assertTrue(steps[required]["ok"], f"Gauntlet step {required} failed: {steps[required]}")

    def test_deadman_press_unified_seal_and_sigkill_recovery_produce_verified_killed_receipts(self):
        for idx, trigger in enumerate(("operator_kill", "canary_trip", "step_timeout", "sigkill_recovery"), 1):
            self.assertIn(trigger, DEADMAN_TRIGGERS)
            run_id = f"dm-run-{idx}"
            out_dir = self.root / "output"
            run_dir = out_dir / run_id
            run_dir.mkdir(parents=True, exist_ok=True)
            (run_dir / "partial_draft.md").write_text("Unfinished draft content", encoding="utf-8")
            state_dir = self.root / f"state_{trigger}"
            trace_path = self.root / "traces" / f"{run_id}.jsonl"
            audit = AuditTrail(trace_path, run_id)
            audit.append("draft", "stage_started", "frontier", {})
            monitor = LiveMonitor(state_dir, run_id)
            monitor.bind_audit(audit)

            if trigger == "sigkill_recovery":
                receipt = recover_orphaned_run(run_id, out_dir, audit, monitor, reason="SIGKILL crash recovery")
            else:
                receipt = seal_deadman_press(
                    run_id, out_dir, audit, monitor,
                    stage="draft", action="generate", reason=f"Deadman test {trigger}", trigger=trigger,
                )
            self.assertTrue(receipt.is_file())
            self.assertTrue((run_dir / "QUARANTINED_PARTIAL" / "partial_draft.md").is_file())
            self.assertFalse((run_dir / "partial_draft.md").exists())
            verify_packet(run_dir, audit_path=trace_path)


if __name__ == "__main__":
    unittest.main()
