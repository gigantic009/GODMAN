"""Offline tests for defensive sensor-health metadata assessment."""
import unittest
from datetime import datetime, timedelta, timezone

from jarvis.sensor_health import (
    SensorObservation, SensorState, assess_coverage, assess_sensor,
)

NOW = datetime(2026, 12, 14, 9, 0, tzinfo=timezone.utc)


class SensorHealthTests(unittest.TestCase):
    def test_recent_success_is_healthy(self):
        result = assess_sensor(SensorObservation("events", True, NOW - timedelta(minutes=3)),
                               now=NOW)
        self.assertEqual(result.state, SensorState.HEALTHY)
        self.assertEqual(result.reason, "recent_success_reported")

    def test_old_success_is_stale(self):
        result = assess_sensor(SensorObservation("events", True, NOW - timedelta(hours=25)),
                               now=NOW)
        self.assertEqual(result.state, SensorState.STALE)

    def test_no_success_is_unknown_not_healthy(self):
        result = assess_sensor(SensorObservation("defender", True, None), now=NOW)
        self.assertEqual(result.state, SensorState.UNKNOWN)

    def test_failure_without_success_is_degraded(self):
        result = assess_sensor(SensorObservation("events", True, None, False), now=NOW)
        self.assertEqual(result.state, SensorState.DEGRADED)

    def test_disabled_source_is_degraded(self):
        result = assess_sensor(SensorObservation("events", False, NOW), now=NOW)
        self.assertEqual(result.state, SensorState.DEGRADED)

    def test_latest_failure_overrides_recent_success(self):
        result = assess_sensor(SensorObservation("events", True, NOW, False), now=NOW)
        self.assertEqual(result.state, SensorState.DEGRADED)

    def test_future_timestamp_is_unknown(self):
        result = assess_sensor(SensorObservation("events", True, NOW + timedelta(minutes=1)),
                               now=NOW)
        self.assertEqual(result.state, SensorState.UNKNOWN)

    def test_naive_timestamp_rejected(self):
        with self.assertRaises(ValueError):
            assess_sensor(SensorObservation("events", True, datetime(2026, 12, 14, 9)),
                          now=NOW)

    def test_empty_coverage_is_unknown(self):
        self.assertEqual(assess_coverage([], now=NOW).state, SensorState.UNKNOWN)

    def test_aggregate_never_hides_unknown_source(self):
        result = assess_coverage([
            SensorObservation("events", True, NOW),
            SensorObservation("optional", True, None),
        ], now=NOW)
        self.assertEqual(result.state, SensorState.UNKNOWN)

    def test_nonpositive_freshness_window_rejected(self):
        with self.assertRaises(ValueError):
            assess_sensor(SensorObservation("events", True, NOW), now=NOW,
                          stale_after=timedelta(0))


if __name__ == "__main__":
    unittest.main()
