"""Regression tests for defensive evidence and event-correlation bounds.

These tests use synthetic records only and do not collect telemetry or contact
any network target.
"""
from __future__ import annotations

import sys
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from jarvis.evidence_triage import Evidence, build_report, triage_evidence
from jarvis.security_event_correlation import correlate_events


class DefensiveInputBoundsTests(unittest.TestCase):
    def test_boolean_is_not_accepted_as_correlation_window_integer(self):
        with self.assertRaises(ValueError):
            correlate_events([], window_seconds=True)

    def test_correlation_window_is_bounded(self):
        for value in (0, -1, 86401):
            with self.subTest(window_seconds=value):
                with self.assertRaises(ValueError):
                    correlate_events([], window_seconds=value)

    def test_event_limit_rejects_oversized_iterable(self):
        events = ({"timestamp": "2026-12-08T00:00:00Z",
                   "host": "fixture", "category": "test"} for _ in range(10001))
        with self.assertRaisesRegex(ValueError, "safety limit"):
            correlate_events(events)

    def test_oversized_host_identity_is_rejected_not_truncated(self):
        events = [
            {"timestamp": "2026-12-08T00:00:00Z", "host": "h" * 160,
             "category": "auth"},
            {"timestamp": "2026-12-08T00:01:00Z", "host": "h" * 161,
             "category": "endpoint"},
        ]
        clusters = correlate_events(events)
        self.assertEqual(clusters, [])

    def test_caller_verification_flag_must_be_boolean(self):
        item = Evidence(
            finding_type="synthetic", asset="fixture-host",
            observation="synthetic observation", evidence_ref="fixture:1",
            verified="yes",
        )
        result = triage_evidence(item)
        self.assertFalse(result["valid"])
        self.assertIn("verified must be a boolean", result["errors"])

    def test_report_limit_rejects_more_than_ten_thousand_records(self):
        item = Evidence(
            finding_type="synthetic", asset="fixture-host",
            observation="synthetic observation", evidence_ref="fixture:1",
        )
        records = (item for _ in range(10001))
        with self.assertRaisesRegex(ValueError, "safety limit"):
            build_report(records)

    def test_naive_timestamps_are_normalized_to_utc(self):
        events = [
            {"timestamp": "2026-12-08T00:00:00", "host": "fixture-host",
             "category": "auth", "event_id": "one"},
            {"timestamp": "2026-12-08T00:01:00Z", "host": "fixture-host",
             "category": "endpoint", "event_id": "two"},
        ]
        clusters = correlate_events(events, window_seconds=120)
        self.assertEqual(len(clusters), 1)
        self.assertTrue(clusters[0]["start"].endswith("+00:00"))
        self.assertTrue(clusters[0]["end"].endswith("+00:00"))


if __name__ == "__main__":
    unittest.main()
