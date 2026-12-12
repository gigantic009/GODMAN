import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from jarvis.kev_catalog import (
    CatalogValidationError,
    MAX_SNAPSHOT_BYTES,
    validate_kev_snapshot,
)


def fixture_catalog():
    # Mirrors the required fields in CISA's published KEV JSON Schema.
    return {
        "catalogVersion": "2026.12.12",
        "dateReleased": "2026-12-12T19:44:39.000Z",
        "count": 1,
        "vulnerabilities": [{
            "cveID": "CVE-2026-12345",
            "vendorProject": "Example Vendor",
            "product": "Example Product",
            "vulnerabilityName": "Example vulnerability",
            "dateAdded": "2026-12-01",
            "shortDescription": "A test-only catalog entry.",
            "requiredAction": "Apply vendor guidance.",
            "dueDate": "2027-01-01",
            "knownRansomwareCampaignUse": "Unknown",
            "forensicTriage": "No",
            "notes": "",
            "cwes": ["CWE-79"],
        }],
    }


class KevCatalogTests(unittest.TestCase):
    def encoded(self, catalog=None):
        return json.dumps(catalog if catalog is not None else fixture_catalog()).encode("utf-8")

    def test_valid_schema_shaped_fixture_returns_digest_and_metadata(self):
        raw = self.encoded()
        result = validate_kev_snapshot(raw)
        self.assertEqual(result["entry_count"], 1)
        self.assertEqual(result["catalog_version"], "2026.12.12")
        self.assertEqual(result["sha256"], __import__("hashlib").sha256(raw).hexdigest())
        self.assertIn("does not authenticate", result["trust_note"])

    def test_optional_title_and_optional_entry_fields_are_accepted(self):
        catalog = fixture_catalog()
        del catalog["vulnerabilities"][0]["knownRansomwareCampaignUse"]
        del catalog["vulnerabilities"][0]["cwes"]
        self.assertEqual(validate_kev_snapshot(self.encoded(catalog))["entry_count"], 1)

    def test_real_catalog_fractional_seconds_precision_is_accepted(self):
        # CISA snapshots may use four fractional-second digits (not only .sss).
        catalog = fixture_catalog()
        catalog["dateReleased"] = "2026-10-04T18:52:56.0635Z"
        result = validate_kev_snapshot(self.encoded(catalog))
        self.assertEqual(result["date_released"], "2026-10-04T18:52:56.0635Z")

    def test_nanosecond_timestamp_is_valid_and_original_is_preserved(self):
        catalog = fixture_catalog()
        catalog["dateReleased"] = "2026-10-04T18:52:56.123456789+05:30"
        result = validate_kev_snapshot(self.encoded(catalog))
        self.assertEqual(
            result["date_released"],
            "2026-10-04T18:52:56.123456789+05:30",
        )

    def test_timezone_naive_release_timestamp_rejected(self):
        catalog = fixture_catalog()
        catalog["dateReleased"] = "2026-12-12T19:44:39"
        with self.assertRaisesRegex(CatalogValidationError, "RFC 3339|timezone"):
            validate_kev_snapshot(self.encoded(catalog))

    def test_non_rfc3339_release_timestamp_rejected(self):
        catalog = fixture_catalog()
        catalog["dateReleased"] = "2026-12-12 19:44:39Z"
        with self.assertRaisesRegex(CatalogValidationError, "RFC 3339"):
            validate_kev_snapshot(self.encoded(catalog))

    def test_date_only_release_timestamp_rejected(self):
        catalog = fixture_catalog()
        catalog["dateReleased"] = "2026-12-12"
        with self.assertRaisesRegex(CatalogValidationError, "date-time"):
            validate_kev_snapshot(self.encoded(catalog))

    def test_count_mismatch_rejected(self):
        catalog = fixture_catalog()
        catalog["count"] = 2
        with self.assertRaisesRegex(CatalogValidationError, "count"):
            validate_kev_snapshot(self.encoded(catalog))

    def test_duplicate_cve_rejected(self):
        catalog = fixture_catalog()
        catalog["vulnerabilities"].append(dict(catalog["vulnerabilities"][0]))
        catalog["count"] = 2
        with self.assertRaisesRegex(CatalogValidationError, "duplicate CVE"):
            validate_kev_snapshot(self.encoded(catalog))

    def test_invalid_date_rejected(self):
        catalog = fixture_catalog()
        catalog["vulnerabilities"][0]["dateAdded"] = "12/01/2026"
        with self.assertRaisesRegex(CatalogValidationError, "ISO date"):
            validate_kev_snapshot(self.encoded(catalog))

    def test_invalid_cve_format_rejected(self):
        catalog = fixture_catalog()
        catalog["vulnerabilities"][0]["cveID"] = "CVE-2026-abc"
        with self.assertRaisesRegex(CatalogValidationError, "CVE"):
            validate_kev_snapshot(self.encoded(catalog))

    def test_cve_identifier_over_schema_length_rejected(self):
        catalog = fixture_catalog()
        catalog["vulnerabilities"][0]["cveID"] = "CVE-2026-" + "1" * 20
        with self.assertRaisesRegex(CatalogValidationError, "CVE"):
            validate_kev_snapshot(self.encoded(catalog))

    def test_invalid_cwe_rejected(self):
        catalog = fixture_catalog()
        catalog["vulnerabilities"][0]["cwes"] = ["CWE-abc"]
        with self.assertRaisesRegex(CatalogValidationError, "CWE"):
            validate_kev_snapshot(self.encoded(catalog))

    def test_duplicate_json_key_rejected(self):
        raw = b'{"title":"a","title":"b"}'
        with self.assertRaisesRegex(CatalogValidationError, "duplicate"):
            validate_kev_snapshot(raw)

    def test_invalid_utf8_rejected(self):
        raw = b'{"title":"' + bytes([0xff]) + b'"}'
        with self.assertRaisesRegex(CatalogValidationError, "UTF-8"):
            validate_kev_snapshot(raw)

    def test_escaped_surrogate_rejected(self):
        raw = self.encoded().replace(b"Example Vendor", b"\\ud800")
        with self.assertRaisesRegex(CatalogValidationError, "Unicode surrogate"):
            validate_kev_snapshot(raw)

    def test_excessive_nesting_rejected_before_decode(self):
        raw = b'{"vulnerabilities":' + b'[' * 70 + b']' * 70 + b'}'
        with self.assertRaisesRegex(CatalogValidationError, "nesting"):
            validate_kev_snapshot(raw)

    def test_non_object_root_rejected(self):
        with self.assertRaisesRegex(CatalogValidationError, "root"):
            validate_kev_snapshot(b"[]")

    def test_oversized_snapshot_rejected(self):
        with self.assertRaisesRegex(CatalogValidationError, "byte limit"):
            validate_kev_snapshot(b"x" * (MAX_SNAPSHOT_BYTES + 1))

    def test_oversized_integer_token_rejected(self):
        raw = self.encoded().replace(b'"count": 1', b'"count": ' + b'9' * 100)
        with self.assertRaisesRegex(CatalogValidationError, "integer exceeds"):
            validate_kev_snapshot(raw)

    def test_non_finite_float_overflow_rejected(self):
        raw = self.encoded().replace(b'"count": 1', b'"count": 1e999')
        with self.assertRaisesRegex(CatalogValidationError, "finite"):
            validate_kev_snapshot(raw)

    def test_invalid_ransomware_campaign_enum_rejected(self):
        catalog = fixture_catalog()
        catalog["vulnerabilities"][0]["knownRansomwareCampaignUse"] = "Maybe"
        with self.assertRaisesRegex(CatalogValidationError, "Known or Unknown"):
            validate_kev_snapshot(self.encoded(catalog))

    def test_invalid_forensic_triage_enum_rejected(self):
        catalog = fixture_catalog()
        catalog["vulnerabilities"][0]["forensicTriage"] = "Required"
        with self.assertRaisesRegex(CatalogValidationError, "Yes or No"):
            validate_kev_snapshot(self.encoded(catalog))

    def test_missing_required_entry_field_rejected(self):
        catalog = fixture_catalog()
        del catalog["vulnerabilities"][0]["requiredAction"]
        with self.assertRaisesRegex(CatalogValidationError, "missing required"):
            validate_kev_snapshot(self.encoded(catalog))


    def test_boolean_catalog_count_rejected(self):
        catalog = fixture_catalog()
        catalog["count"] = True
        with self.assertRaisesRegex(CatalogValidationError, "count must be an integer"):
            validate_kev_snapshot(self.encoded(catalog))

    def test_invalid_timezone_offset_rejected(self):
        catalog = fixture_catalog()
        catalog["dateReleased"] = "2026-10-04T18:52:56.123456789+25:00"
        with self.assertRaisesRegex(CatalogValidationError, "RFC 3339"):
            validate_kev_snapshot(self.encoded(catalog))

    def test_six_fractional_digits_are_preserved(self):
        catalog = fixture_catalog()
        catalog["dateReleased"] = "2026-10-04T18:52:56.123456+00:00"
        result = validate_kev_snapshot(self.encoded(catalog))
        self.assertEqual(result["date_released"], catalog["dateReleased"])

    def test_long_rfc3339_fraction_is_preserved_without_datetime_overflow(self):
        catalog = fixture_catalog()
        timestamp = "2026-10-04T18:52:56." + "1" * 200 + "+00:00"
        catalog["dateReleased"] = timestamp
        result = validate_kev_snapshot(self.encoded(catalog))
        self.assertEqual(result["date_released"], timestamp)


if __name__ == "__main__":
    unittest.main()
