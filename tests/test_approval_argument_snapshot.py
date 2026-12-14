import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from jarvis.security import ApprovalRequired, SecurityPolicy


class ApprovalSnapshotTests(unittest.TestCase):
    def test_read_still_validates_envelope(self):
        policy = SecurityPolicy(approval_callback=lambda *_: self.fail("read prompted"))
        with self.assertRaises(ValueError):
            policy.authorize("inspect", {"x": float("nan")}, risk="read")

    def test_unknown_risk_rejected_before_callback(self):
        policy = SecurityPolicy(approval_callback=lambda *_: self.fail("callback invoked"))
        with self.assertRaises(ValueError):
            policy.authorize("inspect", {}, risk="trusted")

    def test_non_json_argument_rejected(self):
        policy = SecurityPolicy(approval_callback=lambda *_: True)
        with self.assertRaises(ValueError):
            policy.authorize("write", {"value": object()}, risk="write")

    def test_non_string_json_object_key_rejected_before_coercion(self):
        policy = SecurityPolicy(approval_callback=lambda *_: self.fail("callback invoked"))
        with self.assertRaises(ValueError):
            policy.authorize("write", {1: "numeric key"}, risk="write")

    def test_excessive_nesting_rejected_before_prompt(self):
        value = "leaf"
        for _ in range(SecurityPolicy._MAX_JSON_DEPTH + 2):
            value = [value]
        policy = SecurityPolicy(approval_callback=lambda *_: self.fail("callback invoked"))
        with self.assertRaises(ValueError):
            policy.authorize("write", {"payload": value}, risk="write")

    def test_oversized_arguments_rejected_before_prompt(self):
        policy = SecurityPolicy(approval_callback=lambda *_: self.fail("callback invoked"))
        with self.assertRaises(ValueError):
            policy.authorize("write", {"payload": "x" * 70000}, risk="write")

    def test_approval_receives_detached_json_snapshot(self):
        original = {"nested": {"items": [1, 2]}}
        seen = []

        def approve(name, snapshot):
            seen.append((name, snapshot))
            snapshot["nested"]["items"].append(99)
            return True

        SecurityPolicy(approval_callback=approve).authorize(" write_tool ", original, risk="write")
        self.assertEqual(seen[0][0], "write_tool")
        self.assertEqual(seen[0][1]["nested"]["items"], [1, 2, 99])
        self.assertEqual(original["nested"]["items"], [1, 2])

    def test_declined_action_raises(self):
        with self.assertRaises(ApprovalRequired):
            SecurityPolicy(approval_callback=lambda *_: False).authorize(
                "write_tool", {"target": "workspace"}, risk="write"
            )

    def test_invalid_tool_name_rejected(self):
        policy = SecurityPolicy(approval_callback=lambda *_: True)
        for name in ("   ", " write_tool", "write_tool "):
            with self.subTest(name=name), self.assertRaises(ValueError):
                policy.authorize(name, {}, risk="write")


if __name__ == "__main__":
    unittest.main()
