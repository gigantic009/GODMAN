"""Offline tests for strict CISA KEV catalog validation."""
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from jarvis.kev_catalog import MAX_CATALOG_BYTES, validate_catalog_bytes


def fixture():
    entry = {
        "cveID": "CVE-2025-12345",
        "vendorProject": "Example Vendor",
        "product": "Example Product",
        "vulnerabilityName": "Example vulnerability",
        "dateAdded": "2025-01-02",
        "shortDescription": "Synthetic fixture only; not a real advisory.",
        "requiredAction": "Apply vendor remediation after validation.",
        "dueDate": "2025-02-02",
        "knownRansomwareCampaignUse": "Unknown",
        "cwes": ["CWE-79"],
    }
    return {"title": "CISA Catalog of Known Exploited Vulnerabilities",\n            "catalogVersion": "2025.01.02", "dateReleased": "2025-01-02T12:00:00Z",
            "count": 1, "vulnerabilities": [entry]}


class KevCatalogTests(unittest.TestCase):
    def test_valid_synthetic_catalog_is_returned(self):
        raw = json.dumps(fixture()).encode()
        self.assertEqual(validate_catalog_bytes(raw)["count"], 1)

    def test_duplicate_json_key_rejected(self):
        raw = b'{"catalogVersion":"a","catalogVersion":"b","dateReleased":"2025-01-02T00:00:00Z","count":0,"vulnerabilities":[]}'
        with self.assertRaisesRegex(ValueError, "duplicate_json_key"):
            validate_catalog_bytes(raw)

    def test_nonstandard_constant_and_invalid_utf8_rejected(self):
        for raw in (b'{"count":NaN}', b"\xff"):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                validate_catalog_bytes(raw)

    def test_count_mismatch_rejected(self):
        document = fixture()
        document["count"] = 0
        with self.assertRaisesRegex(ValueError, "count_mismatch"):
            validate_catalog_bytes(json.dumps(document).encode())

    def test_duplicate_cve_id_rejected(self):
        document = fixture()
        document["vulnerabilities"].append(dict(document["vulnerabilities"][0]))
        document["count"] = 2
        with self.assertRaisesRegex(ValueError, "duplicate_cve_id"):
            validate_catalog_bytes(json.dumps(document).encode())

    def test_invalid_date_and_unknown_field_rejected(self):
        document = fixture()
        document["vulnerabilities"][0]["dateAdded"] = "2025-02-30"
        with self.assertRaisesRegex(ValueError, "invalid_date_added"):
            validate_catalog_bytes(json.dumps(document).encode())
        document = fixture()
        document["vulnerabilities"][0]["runCommand"] = "echo unsafe"
        with self.assertRaisesRegex(ValueError, "invalid_vulnerability_fields"):
            validate_catalog_bytes(json.dumps(document).encode())

    def test_boolean_count_and_invalid_optional_enum_rejected(self):
        document = fixture()
        document["count"] = True
        with self.assertRaisesRegex(ValueError, "invalid_count"):
            validate_catalog_bytes(json.dumps(document).encode())
        document = fixture()
        document["vulnerabilities"][0]["knownRansomwareCampaignUse"] = "Maybe"
        with self.assertRaisesRegex(ValueError, "invalid_ransomware_value"):
            validate_catalog_bytes(json.dumps(document).encode())

    def test_lone_surrogate_in_text_is_rejected(self):
        document = fixture()
        document["vulnerabilities"][0]["vendorProject"] = "\\ud800"
        raw = json.dumps(document).encode("utf-8")
        with self.assertRaisesRegex(ValueError, "unicode_surrogate"):
            validate_catalog_bytes(raw)

    def test_release_timestamp_requires_utc_and_accepts_fractional_seconds(self):
        document = fixture()
        document["dateReleased"] = "2025-01-02T12:00:00.1234Z"
        self.assertEqual(validate_catalog_bytes(json.dumps(document).encode())["count"], 1)
        document["dateReleased"] = "2025-01-02T12:00:00"
        with self.assertRaisesRegex(ValueError, "invalid_date_released"):
            validate_catalog_bytes(json.dumps(document).encode())
        document["dateReleased"] = "2025-01-02T12:00:00+01:00"
        with self.assertRaisesRegex(ValueError, "invalid_date_released"):
            validate_catalog_bytes(json.dumps(document).encode())

    def test_unknown_catalog_root_field_rejected(self):
        document = fixture()
        document["unexpected"] = "value"
        with self.assertRaisesRegex(ValueError, "invalid_catalog_fields"):
            validate_catalog_bytes(json.dumps(document).encode())

    def test_input_size_bound(self):
        with self.assertRaisesRegex(ValueError, "catalog_too_large"):
            validate_catalog_bytes(b" " * (MAX_CATALOG_BYTES + 1))


if __name__ == "__main__":
    unittest.main()
