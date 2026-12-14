import unittest

from jarvis.security import ApprovalRequired, SecurityPolicy


class SecurityPolicyEnvelopeTests(unittest.TestCase):
    def test_valid_read_does_not_prompt(self):
        policy = SecurityPolicy(approval_callback=lambda *_: self.fail("read prompted"))
        policy.authorize("inspect_status", {}, risk="read")

    def test_empty_tool_name_rejected_before_read_fast_path(self):
        policy = SecurityPolicy(approval_callback=lambda *_: True)
        with self.assertRaises(ValueError):
            policy.authorize(" ", {}, risk="read")

    def test_non_string_tool_name_rejected(self):
        policy = SecurityPolicy(approval_callback=lambda *_: True)
        with self.assertRaises(ValueError):
            policy.authorize(None, {}, risk="read")

    def test_non_dictionary_arguments_rejected(self):
        policy = SecurityPolicy(approval_callback=lambda *_: True)
        with self.assertRaises(ValueError):
            policy.authorize("inspect_status", [], risk="read")

    def test_unknown_risk_rejected_before_callback(self):
        policy = SecurityPolicy(approval_callback=lambda *_: self.fail("callback invoked"))
        with self.assertRaises(ValueError):
            policy.authorize("inspect_status", {}, risk="trusted")

    def test_write_requires_approval(self):
        policy = SecurityPolicy(approval_callback=lambda *_: False)
        with self.assertRaises(ApprovalRequired):
            policy.authorize("write_report", {}, risk="write")

    def test_approved_system_action_calls_callback(self):
        calls = []
        policy = SecurityPolicy(approval_callback=lambda name, args: calls.append((name, args)) or True)
        policy.authorize("system_check", {"scope": "local"}, risk="system")
        self.assertEqual(calls, [("system_check", {"scope": "local"})])


if __name__ == "__main__":
    unittest.main()
