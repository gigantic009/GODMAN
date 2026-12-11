import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from jarvis.evidence_triage import Evidence, build_report, triage_evidence, validate_evidence


class EvidenceTriageTests(unittest.TestCase):
    def evidence(self, **kwargs):
        values = dict(
            finding_type="missing security header", asset="demo.local",
            observation="Strict-Transport-Security absent on HTTPS response",
            evidence_ref="fixture:response-001", severity="medium",
            confidence="high", exposure="internet",
            remediation="Configure HSTS after validating HTTPS coverage.", verified=True,
        )
        values.update(kwargs)
        return Evidence(**values)

    def test_valid_evidence_gets_structured_priority(self):
        result = triage_evidence(self.evidence())
        self.assertTrue(result["valid"])
        finding = result["finding"]
        self.assertEqual(finding["asset"], "demo.local")
        self.assertIn(finding["priority"], {"urgent", "high", "moderate", "low"})
        self.assertIn("not a CVSS", finding["limitations"])

    def test_invalid_evidence_is_rejected_not_scored(self):
        result = triage_evidence(self.evidence(evidence_ref="", severity="extreme"))
        self.assertFalse(result["valid"])
        self.assertIsNone(result["finding"])
        self.assertGreaterEqual(len(result["errors"]), 2)

    def test_report_sorts_by_risk_and_keeps_scope_note(self):
        low = self.evidence(severity="low", confidence="low", asset="a.local")
        high = self.evidence(severity="high", confidence="high", asset="b.local")
        report = build_report([low, high, self.evidence(observation="")])
        self.assertEqual(report["input_count"], 3)
        self.assertEqual(report["valid_count"], 2)
        self.assertEqual(report["rejected_count"], 1)
        self.assertGreaterEqual(report["findings"][0]["risk_score"], report["findings"][1]["risk_score"])
        self.assertIn("No network", report["scope_note"])

    def test_verified_flag_is_explicitly_caller_asserted(self):
        result = triage_evidence(self.evidence(verified=True))
        finding = result["finding"]
        self.assertEqual(
            finding["evidence_status"], "caller-marked verified observation"
        )
        self.assertIn("not authenticated", finding["limitations"])
        report = build_report([self.evidence(verified=True)])
        self.assertIn("not independently authenticated", report["scope_note"])

    def test_unverified_evidence_is_labeled(self):
        result = triage_evidence(self.evidence(verified=False))
        self.assertEqual(result["finding"]["evidence_status"], "unverified observation")

    def test_rejects_oversized_fields(self):
        self.assertTrue(validate_evidence(self.evidence(observation="x" * 4001)))

    def test_rejects_invisible_unicode_format_controls_in_identity_fields(self):
        for field, value in (
            ("finding_type", "alert\u202eexe"),
            ("asset", "host\u200bname.local"),
            ("evidence_ref", "ref\u2066hidden"),
            ("finding_type", "alert\u2028new-line"),
            ("asset", "host\u2029other-line"),
        ):
            with self.subTest(field=field, value=value):
                result = triage_evidence(self.evidence(**{field: value}))
                self.assertFalse(result["valid"])
                self.assertIsNone(result["finding"])
                self.assertTrue(any("Unicode format controls" in error for error in result["errors"]))

    def test_unhashable_enum_values_are_rejected(self):
        for field, value in (
            ("severity", []), ("severity", {}),
            ("confidence", []), ("confidence", {}),
            ("exposure", []), ("exposure", {}),
            ("severity", None), ("confidence", None), ("exposure", None),
        ):
            with self.subTest(field=field, value=value):
                result = triage_evidence(self.evidence(**{field: value}))
                self.assertFalse(result["valid"])
                self.assertIsNone(result["finding"])
                self.assertTrue(result["errors"])

    def test_report_record_count_is_bounded(self):
        with self.assertRaises(ValueError):
            build_report(self.evidence() for _ in range(10_001))


if __name__ == "__main__":
    unittest.main()
