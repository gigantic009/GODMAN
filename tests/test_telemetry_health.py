import unittest

from src.jarvis.telemetry_health import assess_telemetry_health


class TelemetryHealthTests(unittest.TestCase):
    NOW = "2026-12-08T12:00:00Z"

    def source(self, **overrides):
        return {"source_id": "endpoint-events", "max_age_seconds": 300,
                "last_event_at": "2026-12-08T11:58:00Z", **overrides}

    def test_fresh_source_is_healthy(self):
        report = assess_telemetry_health([self.source()], self.NOW)
        self.assertEqual(report["sources"][0]["status"], "healthy")

    def test_freshness_boundary_is_inclusive_and_one_second_over_is_stale(self):
        boundary = assess_telemetry_health([
            self.source(last_event_at="2026-12-08T11:55:00Z")], self.NOW)
        beyond = assess_telemetry_health([
            self.source(last_event_at="2026-12-08T11:54:59Z")], self.NOW)
        self.assertEqual(boundary["sources"][0]["status"], "healthy")
        self.assertEqual(beyond["sources"][0]["status"], "stale")

    def test_old_source_is_stale(self):
        report = assess_telemetry_health([
            self.source(last_event_at="2026-12-08T11:00:00Z")], self.NOW)
        self.assertEqual(report["sources"][0]["status"], "stale")

    def test_missing_observation_is_not_clean(self):
        report = assess_telemetry_health([
            {"source_id": "sensor", "max_age_seconds": 60}], self.NOW)
        self.assertEqual(report["sources"][0]["status"], "missing")
        self.assertIn("unproven", report["sources"][0]["reason"])

    def test_collector_error_degrades_source(self):
        self.assertEqual(assess_telemetry_health([
            self.source(collection_error=True)], self.NOW)["sources"][0]["status"],
            "degraded")

    def test_bad_schema_degrades_source(self):
        self.assertEqual(assess_telemetry_health([
            self.source(schema_valid=False)], self.NOW)["sources"][0]["status"],
            "degraded")

    def test_invalid_or_future_timestamp_is_unknown(self):
        for timestamp in ("not-a-date", "2026-12-09T00:00:00Z"):
            report = assess_telemetry_health([
                self.source(last_event_at=timestamp)], self.NOW)
            self.assertEqual(report["sources"][0]["status"], "unknown")

    def test_invalid_source_identity_is_unknown(self):
        for source_id in ("", "   ", "x" * 161, None):
            report = assess_telemetry_health([
                self.source(source_id=source_id)], self.NOW)
            self.assertEqual(report["sources"][0]["status"], "unknown")

    def test_invalid_limit_and_now_rejected(self):
        with self.assertRaises(ValueError):
            assess_telemetry_health([self.source(max_age_seconds=True)], self.NOW)
        with self.assertRaises(ValueError):
            assess_telemetry_health([], "bad")

    def test_source_count_is_bounded(self):
        with self.assertRaises(ValueError):
            assess_telemetry_health((self.source() for _ in range(1001)), self.NOW)

    def test_report_explicitly_disclaims_collection_and_verdict(self):
        report = assess_telemetry_health([self.source()], self.NOW)
        self.assertIn("no telemetry was collected", report["scope_note"])
        self.assertIn("clean security assessment", report["scope_note"])


if __name__ == "__main__":
    unittest.main()
