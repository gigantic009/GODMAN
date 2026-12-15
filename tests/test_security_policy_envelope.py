"""Regression tests for fail-closed SecurityPolicy envelope validation."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from jarvis.security import ApprovalRequired, SecurityPolicy


class SecurityPolicyEnvelopeTests(unittest.TestCase):
    def test_valid_read_does_not_prompt(self):
        policy = SecurityPolicy(lambda *_: self.fail("read action must not prompt"))
        policy.authorize("status", {"scope": "local"}, risk="read")

    def test_unknown_risk_rejected_before_callback(self):
        policy = SecurityPolicy(lambda *_: self.fail("invalid request must not prompt"))
        with self.assertRaises(ValueError):
            policy.authorize("status", {}, risk="unknown")

    def test_non_dict_arguments_rejected_before_read_fast_path(self):
        policy = SecurityPolicy()
        for args in (None, [], "", 0, False):
            with self.subTest(args=args):
                with self.assertRaises(TypeError):
                    policy.authorize("status", args, risk="read")

    def test_non_string_argument_key_rejected(self):
        policy = SecurityPolicy()
        with self.assertRaises(TypeError):
            policy.authorize("status", {1: "unexpected"}, risk="read")

    def test_empty_or_padded_tool_name_rejected(self):
        policy = SecurityPolicy()
        for name in ("", " status", "status "):
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    policy.authorize(name, {}, risk="read")

    def test_invalid_callback_rejected_at_construction(self):
        for callback in (False, 0, "approve", []):
            with self.subTest(callback=callback):
                with self.assertRaises(TypeError):
                    SecurityPolicy(callback)

    def test_write_uses_callback_after_validation(self):
        seen = []
        policy = SecurityPolicy(lambda name, args: seen.append((name, dict(args))) or True)
        policy.authorize("save_note", {"title": "demo"}, risk="write")
        self.assertEqual(seen, [("save_note", {"title": "demo"})])

    def test_declined_write_raises_approval_required(self):
        policy = SecurityPolicy(lambda *_: False)
        with self.assertRaises(ApprovalRequired):
            policy.authorize("save_note", {}, risk="write")


if __name__ == "__main__":
    unittest.main()
