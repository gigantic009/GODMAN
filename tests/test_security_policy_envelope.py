import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from jarvis.security import ApprovalRequired, SecurityPolicy


class SecurityPolicyEnvelopeTests(unittest.TestCase):
    def test_read_request_still_bypasses_approval_when_valid(self):
        policy = SecurityPolicy(lambda *_: self.fail("read should not prompt"))
        policy.authorize("inspect_status", {}, risk="read")

    def test_empty_tool_name_rejected_before_read_bypass(self):
        with self.assertRaises(ValueError):
            SecurityPolicy().authorize("", {}, risk="read")

    def test_non_string_tool_name_rejected_before_read_bypass(self):
        with self.assertRaises(ValueError):
            SecurityPolicy().authorize(None, {}, risk="read")

    def test_non_dict_arguments_rejected_before_read_bypass(self):
        with self.assertRaises(ValueError):
            SecurityPolicy().authorize("inspect_status", [], risk="read")

    def test_unknown_risk_rejected(self):
        with self.assertRaises(ValueError):
            SecurityPolicy().authorize("inspect_status", {}, risk="safe")

    def test_write_requires_approval(self):
        with self.assertRaises(ApprovalRequired):
            SecurityPolicy(lambda *_: False).authorize("write_file", {}, risk="write")

    def test_approved_system_action_calls_approval(self):
        calls = []
        policy = SecurityPolicy(lambda name, args: calls.append((name, args)) or True)
        policy.authorize("system_action", {"target": "local"}, risk="system")
        self.assertEqual(calls, [("system_action", {"target": "local"})])


if __name__ == "__main__":
    unittest.main()
