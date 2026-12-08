import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from jarvis.evidence_manifest import build_manifest, canonical_record, verify_manifest


class EvidenceManifestTests(unittest.TestCase):
    def test_key_order_does_not_change_record_hash(self):
        self.assertEqual(
            canonical_record({"b": 2, "a": 1}),
            canonical_record({"a": 1, "b": 2}),
        )

    def test_manifest_is_deterministic_and_verifies(self):
        records = [{"id": "e1", "category": "login"}, {"id": "e2", "category": "alert"}]
        manifest = build_manifest(records)
        self.assertEqual(manifest, build_manifest(records))
        self.assertTrue(verify_manifest(records, manifest))

    def test_record_edit_and_reordering_are_detected(self):
        records = [{"id": "e1"}, {"id": "e2"}]
        manifest = build_manifest(records)
        self.assertFalse(verify_manifest([{"id": "e1", "changed": True}, records[1]], manifest))
        self.assertFalse(verify_manifest(list(reversed(records)), manifest))

    def test_manifest_edit_is_detected(self):
        manifest = build_manifest([{"id": "e1"}])
        manifest["root_sha256"] = "0" * 64
        self.assertFalse(verify_manifest([{"id": "e1"}], manifest))

    def test_non_json_values_and_non_string_keys_rejected(self):
        for record in ({"n": float("nan")}, {1: "bad-key"}, {"value": object()}):
            with self.subTest(record=record):
                with self.assertRaises(ValueError):
                    canonical_record(record)

    def test_record_count_is_bounded(self):
        with self.assertRaises(ValueError):
            build_manifest({"id": index} for index in range(10_001))


if __name__ == "__main__":
    unittest.main()
