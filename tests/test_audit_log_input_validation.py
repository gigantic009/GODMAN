"""Regression tests for bounded, injection-resistant audit records."""
from pathlib import Path
import tempfile
import unittest

from jarvis.security import AuditLog


class AuditLogInputTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.log = AuditLog(Path(self.temp_dir.name) / "audit.sqlite")

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_control_characters_are_escaped_before_storage(self):
        self.log.record("tool\nFORGED", "read", "ok", "line1\r\nline2\tend\x00")
        self.assertNotIn("\n", row["tool_name"])
        self.assertEqual(row["tool_name"], "tool\\nFORGED")
        self.assertEqual(row["details"], "line1\\r\\nline2\\tend\\0")
        self.assertEqual(row["details"], "line1\\\\r\\\\nline2\\\\tend\\\\0")

    def test_non_text_fields_are_rejected(self):
        with self.assertRaises(TypeError):
            self.log.record(None, "read", "ok")
        with self.assertRaises(TypeError):
            self.log.record("tool", "read", 1)

    def test_required_fields_must_not_be_empty(self):
        with self.assertRaises(ValueError):
            self.log.record("  ", "read", "ok")
        with self.assertRaises(ValueError):
            self.log.record("tool", "read", "")

    def test_identity_fields_are_bounded(self):
        self.log.record("t" * 500, "r" * 100, "o" * 100)
        row = self.log.recent(1)[0]
        self.assertEqual(len(row["tool_name"]), 128)
        self.assertEqual(len(row["risk"]), 32)
        self.assertEqual(len(row["outcome"]), 64)

    def test_details_are_bounded(self):
        self.log.record("tool", "read", "ok", "x" * 5000)
        self.assertEqual(len(self.log.recent(1)[0]["details"]), 2000)

    def test_empty_details_remain_allowed(self):
        self.log.record("tool", "read", "ok", "")
        self.assertEqual(self.log.recent(1)[0]["details"], "")


if __name__ == "__main__":
    unittest.main()
