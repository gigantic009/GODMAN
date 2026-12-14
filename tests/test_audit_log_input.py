"""Regression tests for bounded audit-log input fields."""
import tempfile
import unittest
from pathlib import Path

from jarvis.security import AuditLog


class AuditLogInputTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.log = AuditLog(Path(self.temp_dir.name) / "audit.sqlite3")

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_record_accepts_normal_fields(self):
        self.log.record("inspect_file", "read", "success", "hash completed")
        row = self.log.recent(1)[0]
        self.assertEqual(row["tool_name"], "inspect_file")
        self.assertEqual(row["details"], "hash completed")

    def test_record_rejects_non_text_identity_fields(self):
        for field in ("tool_name", "risk", "outcome"):
            with self.subTest(field=field):
                values = ["tool", "read", "success"]
                values[("tool_name", "risk", "outcome").index(field)] = None
                with self.assertRaises(ValueError):
                    self.log.record(*values)

    def test_record_rejects_empty_or_oversized_identity_fields(self):
        cases = (("", "read", "success"), ("x" * 129, "read", "success"),
                 ("tool", "r" * 33, "success"), ("tool", "read", "s" * 65))
        for values in cases:
            with self.subTest(values=values):
                with self.assertRaises(ValueError):
                    self.log.record(*values)

    def test_record_rejects_nul_in_fields(self):
        with self.assertRaises(ValueError):
            self.log.record("tool\\x00name", "read", "success")
        with self.assertRaises(ValueError):
            self.log.record("tool", "read", "success", "detail\\x00bad")

    def test_record_bounds_details(self):
        self.log.record("tool", "read", "success", "d" * 5000)
        self.assertEqual(len(self.log.recent(1)[0]["details"]), 2000)

    def test_record_rejects_non_text_details(self):
        with self.assertRaises(ValueError):
            self.log.record("tool", "read", "success", 17)


if __name__ == "__main__":
    unittest.main()
