"""Contract test for keeping telemetry visibility separate from threat findings.

Synthetic metadata only: this test does not collect or authenticate telemetry.
"""
import json
import unittest

from src.jarvis.telemetry_health import assess_telemetry_health
from src.jarvis.evidence_triage import build_report


class TelemetryTriageContractTests(unittest.TestCase):
    def test_missing_visibility_is_reported_even_when_findings_are_empty(self):
        visibility = assess_telemetry_health(
            [{"source_id": "endpoint-audit", "max_age_seconds": 300}],
            "2026-12-09T05:00:00Z",
        )
        findings = build_report([])

        # Compose the two existing outputs without converting sensor silence
        # into a clean threat verdict.
        analyst_report = {
            "findings_report": findings,
            "telemetry_health": visibility,
            "assessment": "insufficient_visibility",
        }

        self.assertEqual(analyst_report["findings_report"]["findings"], [])
        self.assertEqual(visibility["counts"]["missing"], 1)
        self.assertNotEqual(analyst_report["assessment"], "clean")
        self.assertIn("not be interpreted as a clean security assessment",
                      visibility["scope_note"])
        json.dumps(analyst_report, sort_keys=True)

    def test_healthy_source_does_not_claim_no_threats(self):
        visibility = assess_telemetry_health(
            [{"source_id": "endpoint-audit", "max_age_seconds": 300,
              "last_event_at": "2026-12-09T04:59:00Z"}],
            "2026-12-09T05:00:00Z",
        )
        findings = build_report([])
        report = {"findings": findings, "telemetry_health": visibility}

        self.assertEqual(visibility["counts"]["healthy"], 1)
        self.assertEqual(report["findings"]["findings"], [])
        self.assertNotIn("security_verdict", report)


if __name__ == "__main__":
    unittest.main()
