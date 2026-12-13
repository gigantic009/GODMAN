"""Regression tests for SecurityPolicy authorization-envelope validation."""
import unittest

from jarvis.security import ApprovalRequired, SecurityPolicy


class SecurityPolicyEnvelopeTests(unittest.TestCase):
    def test_read_action_valid_envelope_skips_approval(self):
        policy = SecurityPolicy(approval_callback=lambda *_: self.fail("read should not prompt"))
        policy.authorize("inspect_status", {}, risk="read")

    def test_invalid_risk_rejected_before_approval(self):
        policy = SecurityPolicy(approval_callback=lambda *_: self.fail("must reject first"))
        with self.assertRaises(ValueError):
            policy.authorize("inspect_status", {}, risk="unknown")

    def test_empty_tool_name_rejected(self):
        policy = SecurityPolicy(approval_callback=lambda *_: self.fail("must reject first"))
        with self.assertRaises(ValueError):
            policy.authorize("  ", {}, risk="read")

    def test_non_string_tool_name_rejected(self):
        policy = SecurityPolicy(approval_callback=lambda *_: self.fail("must reject first"))
        with self.assertRaises(ValueError):
            policy.authorize(None, {}, risk="read")

    def test_non_object_arguments_rejected_for_read(self):
        policy = SecurityPolicy(approval_callback=lambda *_: self.fail("must reject first"))
        with self.assertRaises(ValueError):
            policy.authorize("inspect_status", [], risk="read")

    def test_write_still_requires_approval(self):
        policy = SecurityPolicy(approval_callback=lambda *_: False)
        with self.assertRaises(ApprovalRequired):
            policy.authorize("change_setting", {}, risk="write")

    def test_approved_system_action_reaches_callback(self):
        calls = []
        policy = SecurityPolicy(approval_callback=lambda name, args: calls.append((name, args)) or True)
        policy.authorize("system_action", {"scope": "local"}, risk="system")
        self.assertEqual(calls, [("system_action", {"scope": "local"})])


if __name__ == "__main__":
    unittest.main()
