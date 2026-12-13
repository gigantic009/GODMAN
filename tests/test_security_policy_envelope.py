"""Regression tests for validating the tool-authorization envelope."""
import unittest

from jarvis.security import SecurityPolicy


class SecurityPolicyEnvelopeTests(unittest.TestCase):
    def setUp(self):
        self.policy = SecurityPolicy(approval_callback=lambda *_: True)

    def test_read_risk_does_not_bypass_unknown_risk_validation(self):
        with self.assertRaisesRegex(ValueError, "Unknown risk class"):
            self.policy.authorize("diagnostics", {}, risk="read\u200b")

    def test_empty_tool_name_is_rejected_before_read_authorization(self):
        with self.assertRaisesRegex(ValueError, "non-empty string"):
            self.policy.authorize("  ", {}, risk="read")

    def test_non_string_tool_name_is_rejected_before_read_authorization(self):
        with self.assertRaisesRegex(ValueError, "non-empty string"):
            self.policy.authorize(None, {}, risk="read")

    def test_non_dictionary_arguments_are_rejected_before_read_authorization(self):
        with self.assertRaisesRegex(ValueError, "dictionary"):
            self.policy.authorize("diagnostics", [], risk="read")

    def test_valid_read_envelope_needs_no_approval(self):
        calls = []
        policy = SecurityPolicy(approval_callback=lambda *args: calls.append(args) or True)
        policy.authorize("diagnostics", {"scope": "local"}, risk="read")
        self.assertEqual(calls, [])

    def test_system_action_still_requires_approval(self):
        calls = []
        policy = SecurityPolicy(approval_callback=lambda *args: calls.append(args) or False)
        from jarvis.security import ApprovalRequired
        with self.assertRaises(ApprovalRequired):
            policy.authorize("firewall_change", {"profile": "private"}, risk="system")
        self.assertEqual(len(calls), 1)


if __name__ == "__main__":
    unittest.main()
