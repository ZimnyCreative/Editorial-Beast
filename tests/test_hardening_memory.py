"""Hardening tests: lessons ledger blank-field bricking and ledger/head atomicity."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from frontier import learning
from frontier.learning import load_active_lessons, record_lesson, verify_lessons_chain


class LessonsHardeningTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "lessons.jsonl"
        self.defect = sorted(learning.DEFECT_CLASSES)[0]

    def test_blank_signature_and_rule_do_not_brick_ledger(self):
        entry = record_lesson(self.path, defect_class=self.defect, signature="   ", counter_rule="  \n ")
        self.assertTrue(entry["signature"].strip())
        self.assertTrue(entry["counter_rule"].strip())
        ok, errors, _ = verify_lessons_chain(self.path)
        self.assertTrue(ok, errors)
        record_lesson(self.path, defect_class=self.defect, signature="[LEARNED HARD BLOCK]  ")
        self.assertIn(self.defect, load_active_lessons(self.path))

    def test_head_write_failure_rolls_ledger_back(self):
        record_lesson(self.path, defect_class=self.defect, signature="first")
        with patch.object(learning, "_write_head_checkpoint", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                record_lesson(self.path, defect_class=self.defect, signature="second")
        ok, errors, entries = verify_lessons_chain(self.path)
        self.assertTrue(ok, errors)
        self.assertEqual(len(entries), 1)

    def test_first_write_head_failure_leaves_no_ledger(self):
        with patch.object(learning, "_write_head_checkpoint", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                record_lesson(self.path, defect_class=self.defect, signature="first")
        self.assertFalse(self.path.exists())
        ok, errors, _ = verify_lessons_chain(self.path)
        self.assertTrue(ok, errors)


if __name__ == "__main__":
    unittest.main()
