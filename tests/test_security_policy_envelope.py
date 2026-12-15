import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from jarvis.security import ApprovalRequired, SecurityPolicy

class SecurityPolicyEnvelopeTests(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self.policy = SecurityPolicy(lambda name, args: self.calls.append((name, args)) or True)

    def test_read_valid_envelope_skips_approval(self):
        self.policy.authorize("read_report", {"limit": 5}, risk="read")
        self.assertEqual(self.calls, [])

    def test_unknown_risk_rejected_before_fast_path(self):
        with self.assertRaises(ValueError):
            self.policy.authorize("read_report", {}, risk="read\n")
        self.assertEqual(self.calls, [])

    def test_non_dictionary_arguments_rejected(self):
        for args in ([], None, False, 0, "x"):
            with self.subTest(args=args):
                with self.assertRaises(TypeError):
                    self.policy.authorize("read_report", args, risk="read")
        self.assertEqual(self.calls, [])

    def test_non_string_argument_key_rejected(self):
        with self.assertRaises(TypeError):
            self.policy.authorize("read_report", {1: "x"}, risk="read")
        self.assertEqual(self.calls, [])

    def test_empty_or_padded_tool_name_rejected(self):
        for name in ("", " read_report", "read_report "):
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    self.policy.authorize(name, {}, risk="read")

    def test_invalid_callback_rejected_at_construction(self):
        with self.assertRaises(TypeError):
            SecurityPolicy(approval_callback=42)

    def test_sensitive_action_calls_approval_after_validation(self):
        self.policy.authorize("write_report", {"path": "x"}, risk="write")
        self.assertEqual(len(self.calls), 1)
        with self.assertRaises(ValueError):
            self.policy.authorize("write_report", {"path": "x"}, risk="unknown")
        self.assertEqual(len(self.calls), 1)

if __name__ == "__main__":
    unittest.main()
