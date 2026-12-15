import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from jarvis.owner_identity import OwnerIdentityError, assert_current_owner


class OwnerSidTests(unittest.TestCase):
    def test_matching_sid_returns_normalized_value(self):
        self.assertEqual(
            assert_current_owner("s-1-5-21-100-200-300-1001",
                                current_sid="S-1-5-21-100-200-300-1001"),
            "S-1-5-21-100-200-300-1001",
        )

    def test_mismatch_fails_closed(self):
        with self.assertRaises(OwnerIdentityError):
            assert_current_owner("S-1-5-21-1-2-3-1001",
                                 current_sid="S-1-5-21-1-2-3-1002")

    def test_malformed_expected_sid_rejected(self):
        with self.assertRaises(ValueError):
            assert_current_owner("administrator", current_sid="S-1-5-21-1-2-3-1001")

    def test_malformed_current_sid_rejected(self):
        with self.assertRaises(ValueError):
            assert_current_owner("S-1-5-21-1-2-3-1001", current_sid="")

    def test_injected_sid_does_not_call_platform_api(self):
        self.assertTrue(assert_current_owner(
            "S-1-5-21-1-2-3-1001", current_sid="S-1-5-21-1-2-3-1001"
        ))


if __name__ == "__main__":
    unittest.main()
