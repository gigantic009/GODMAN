"""Regression tests for SecurityPolicy's authorization input boundary."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from jarvis.security import ApprovalRequired, SecurityPolicy


class SecurityPolicyEnvelopeTests(unittest.TestCase):
    def test_read_request_still_validates(self):
        with self.assertRaises(ValueError):
            SecurityPolicy(lambda *_: True).authorize("", {}, risk="read")

    def test_unknown_risk_rejected(self):
        with self.assertRaises(ValueError):
            SecurityPolicy(lambda *_: True).authorize("tool", {}, risk="unknown")

    def test_non_string_keys_rejected_before_approval(self):
        called = []
        with self.assertRaises(ValueError):
            SecurityPolicy(lambda *args: called.append(args) or True).authorize(
                "tool", {1: "coercion"}, risk="write"
            )
        self.assertEqual(called, [])

    def test_non_finite_values_rejected(self):
        with self.assertRaises(ValueError):
            SecurityPolicy(lambda *_: True).authorize("tool", {"x": float("nan")}, risk="write")

    def test_callback_receives_detached_nested_snapshot(self):
        original = {"nested": {"value": 1}}
        captured = []

        def approve(name, args):
            captured.append(args)
            args["nested"]["value"] = 9
            return True

        SecurityPolicy(approve).authorize("tool", original, risk="write")
        self.assertEqual(original["nested"]["value"], 1)
        self.assertEqual(captured[0]["nested"]["value"], 9)

    def test_depth_limit_rejected_before_callback(self):
        args = {}
        cursor = args
        for _ in range(SecurityPolicy.MAX_ARGUMENT_DEPTH + 2):
            cursor["x"] = {}
            cursor = cursor["x"]
        called = []
        with self.assertRaises(ValueError):
            SecurityPolicy(lambda *_: called.append(True)).authorize("tool", args, risk="write")
        self.assertEqual(called, [])

    def test_size_limit_rejected_before_callback(self):
        called = []
        with self.assertRaises(ValueError):
            SecurityPolicy(lambda *_: called.append(True)).authorize(
                "tool", {"blob": "x" * SecurityPolicy.MAX_ARGUMENT_BYTES}, risk="write"
            )
        self.assertEqual(called, [])

    def test_oversized_string_rejected_before_serialization(self):
        called = []
        payload = "x" * (SecurityPolicy.MAX_STRING_CHARS + 1)
        with self.assertRaises(ValueError):
            SecurityPolicy(lambda *_: called.append(True)).authorize(
                "tool", {"payload": payload}, risk="write"
            )
        self.assertEqual(called, [])

    def test_oversized_key_rejected(self):
        called = []
        key = "k" * (SecurityPolicy.MAX_KEY_CHARS + 1)
        with self.assertRaises(ValueError):
            SecurityPolicy(lambda *_: called.append(True)).authorize(
                "tool", {key: "value"}, risk="write"
            )
        self.assertEqual(called, [])

    def test_lone_surrogate_rejected_before_serialization(self):
        called = []
        with self.assertRaises(ValueError):
            SecurityPolicy(lambda *_: called.append(True)).authorize(
                "tool", {"payload": "chr(0xD800)"}, risk="write"
            )
        self.assertEqual(called, [])

    def test_denial_raises(self):
        with self.assertRaises(ApprovalRequired):
            SecurityPolicy(lambda *_: False).authorize("tool", {}, risk="system")


if __name__ == "__main__":
    unittest.main()
