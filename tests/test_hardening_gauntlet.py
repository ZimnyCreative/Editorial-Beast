import math
import unittest

from frontier.redteam import _coerce_int
from frontier.watchdog import _inspect_monitor_diff_doc, _safe_float, _safe_int


class HardeningTests(unittest.TestCase):
    def test_safe_numeric_coercion(self):
        for bad in (None, "x", True, float("nan"), float("inf"), [], {}):
            self.assertEqual(_safe_int(bad), 0)
            self.assertEqual(_safe_float(bad), 0.0)
            self.assertEqual(_coerce_int(bad), 0)
        self.assertEqual(_safe_int(3), 3)
        self.assertEqual(_safe_float(1.5), 1.5)
        self.assertEqual(_coerce_int(7.0), 7)
        self.assertEqual(_coerce_int(None, 5), 5)

    def test_monitor_diff_added_string_not_iterated_by_char(self):
        doc, q = _inspect_monitor_diff_doc("mon1", {"changed": True, "summary": "", "added": "abc"})
        self.assertIsNone(doc)
        self.assertIsNone(q)

    def test_monitor_diff_added_list_still_works(self):
        doc, q = _inspect_monitor_diff_doc("mon1", {"changed": True, "summary": "Plain change", "added": ["new fact"]})
        self.assertIsNone(q)
        self.assertIn("Added: new fact", doc[2])


if __name__ == "__main__":
    unittest.main()
