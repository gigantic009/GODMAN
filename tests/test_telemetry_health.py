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

    def test_offset_timestamp_is_normalized_to_utc(self):
        # 13:00 at UTC+01:00 is 12:00 UTC and therefore exactly current.
        report = assess_telemetry_health([
            self.source(last_event_at="2026-12-08T13:00:00+01:00")], self.NOW)
        self.assertEqual(report["sources"][0]["status"], "healthy")

    def test_naive_timestamp_is_treated_as_utc(self):
        report = assess_telemetry_health([
            self.source(last_event_at="2026-12-08T11:55:00")], self.NOW)
        self.assertEqual(report["sources"][0]["status"], "healthy")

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

    def test_date_only_observation_is_unknown(self):
        report = assess_telemetry_health([
            self.source(last_event_at="2026-12-08")], self.NOW)
        self.assertEqual(report["sources"][0]["status"], "unknown")

    def test_date_only_now_is_rejected(self):
        with self.assertRaises(ValueError):
            assess_telemetry_health([], "2026-12-08")

    def test_malformed_health_flag_types_are_unknown(self):
        for override in ({"schema_valid": "false"}, {"schema_valid": 0},
                         {"collection_error": 1}, {"collection_error": []}):
            with self.subTest(override=override):
                report = assess_telemetry_health([self.source(**override)], self.NOW)
                self.assertEqual(report["sources"][0]["status"], "unknown")

    def test_descriptive_collector_error_remains_degraded(self):
        report = assess_telemetry_health([
            self.source(collection_error="access denied")], self.NOW)
        self.assertEqual(report["sources"][0]["status"], "degraded")

    def test_invalid_or_future_timestamp_is_unknown(self):
        for timestamp in ("not-a-date", "2026-12-09T00:00:00Z"):
            report = assess_telemetry_health([
                self.source(last_event_at=timestamp)], self.NOW)
            self.assertEqual(report["sources"][0]["status"], "unknown")

    def test_source_identity_is_trimmed_to_a_canonical_form(self):
        report = assess_telemetry_health([self.source(source_id="  endpoint-events  ")], self.NOW)
        self.assertEqual(report["sources"][0]["source_id"], "endpoint-events")

    def test_invalid_source_identity_is_unknown(self):
        for source_id in ("", "   ", "x" * 161, None, "sensor\n[ALERT]", "sensor\x1b[31m", "sensor\u200b", "sensor\u202e", "sensor\u2028"):
            report = assess_telemetry_health([
                self.source(source_id=source_id)], self.NOW)
            self.assertEqual(report["sources"][0]["status"], "unknown")

    def test_invalid_long_source_identity_is_not_echoed_in_report(self):
        oversized_id = "potential-sensitive-value-" + "x" * 10000
        report = assess_telemetry_health([self.source(source_id=oversized_id)], self.NOW)
        self.assertIsNone(report["sources"][0]["source_id"])
        self.assertEqual(report["sources"][0]["status"], "unknown")
        self.assertNotIn(oversized_id, repr(report))
        self.assertLess(len(repr(report)), 2000)

    def test_invalid_limit_and_now_rejected(self):
        for invalid_limit in (True, 1.5, "300", 0, 31_536_001):
            with self.subTest(invalid_limit=invalid_limit):
                with self.assertRaises(ValueError):
                    assess_telemetry_health(
                        [self.source(max_age_seconds=invalid_limit)], self.NOW)
        with self.assertRaises(ValueError):
            assess_telemetry_health([], "bad")

    def test_source_count_is_bounded(self):
        with self.assertRaises(ValueError):
            assess_telemetry_health((self.source() for _ in range(1001)), self.NOW)

    def test_empty_input_returns_explicit_zero_visibility_counts(self):
        report = assess_telemetry_health([], self.NOW)
        self.assertEqual(report["source_count"], 0)
        self.assertEqual(report["sources"], [])
        self.assertEqual(
            report["counts"],
            {"healthy": 0, "stale": 0, "missing": 0, "degraded": 0, "unknown": 0},
        )
        self.assertIn("no telemetry was collected", report["scope_note"])

    def test_report_explicitly_disclaims_collection_and_verdict(self):
        report = assess_telemetry_health([self.source()], self.NOW)
        self.assertIn("no telemetry was collected", report["scope_note"])
        self.assertIn("clean security assessment", report["scope_note"])

    def test_empty_inventory_is_unknown_coverage_not_healthy(self):
        report = assess_telemetry_health([], self.NOW)
        self.assertEqual(report["visibility_status"], "unknown")

    def test_any_unhealthy_source_makes_visibility_limited(self):
        report = assess_telemetry_health([
            self.source(),
            self.source(source_id="silent-sensor", last_event_at=None),
        ], self.NOW)
        self.assertEqual(report["visibility_status"], "visibility_limited")

    def test_all_fresh_metadata_is_not_a_security_verdict(self):
        report = assess_telemetry_health([self.source()], self.NOW)
        self.assertEqual(report["visibility_status"], "healthy_metadata")
        self.assertIn("not be interpreted as a clean security assessment", report["scope_note"])


if __name__ == "__main__":
    unittest.main()
