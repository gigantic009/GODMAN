import unittest
from datetime import datetime, timezone, timedelta

from src.jarvis.security_event_correlation import correlate_events


def event(minute, category, host="pc", event_id=""):
    return {
        "timestamp": f"2026-12-06T01:{minute:02d}:00Z",
        "category": category,
        "host": host,
        "event_id": event_id,
    }


class CorrelationTests(unittest.TestCase):
    def test_distinct_categories_same_host_and_host_isolation(self):
        result = correlate_events([
            event(0, "login_failure", "pc1", "a"),
            event(4, "defender_alert", "pc1", "b"),
            event(5, "login_failure", "pc2", "c"),
        ])
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["host"], "pc1")
        self.assertEqual(result[0]["confidence_kind"], "heuristic")
        self.assertEqual([e["event_id"] for e in result[0]["evidence"]], ["a", "b"])

    def test_single_category_is_not_cluster(self):
        self.assertEqual(correlate_events([event(0, "x")]), [])

    def test_bad_time_and_out_of_window_events_are_ignored(self):
        self.assertEqual(correlate_events([
            {"timestamp": "bad", "category": "x", "host": "pc"},
            event(0, "x"), event(59, "y"),
        ]), [])

    def test_naive_time_is_treated_as_utc(self):
        result = correlate_events([
            {"timestamp": "2026-12-06T01:00:00", "category": "a", "host": "pc"},
            {"timestamp": "2026-12-06T01:01:00Z", "category": "b", "host": "pc"},
        ])
        self.assertEqual(len(result), 1)

    def test_multiple_separate_clusters_are_returned(self):
        result = correlate_events([
            event(0, "a", event_id="1"), event(2, "b", event_id="2"),
            event(40, "c", event_id="3"), event(42, "d", event_id="4"),
        ], window_seconds=300)
        self.assertEqual(len(result), 2)
        self.assertEqual([cluster["event_count"] for cluster in result], [2, 2])

    def test_interleaved_hosts_preserve_all_evidence(self):
        result = correlate_events([
            event(0, "a", "pc1", "1"), event(1, "a", "pc2", "2"),
            event(2, "b", "pc1", "3"), event(3, "b", "pc2", "4"),
        ], window_seconds=300)
        self.assertEqual({cluster["host"] for cluster in result}, {"pc1", "pc2"})
        self.assertEqual(sorted(e["event_id"] for cluster in result for e in cluster["evidence"]),
                         ["1", "2", "3", "4"])

    def test_missing_or_blank_host_is_not_correlated(self):
        result = correlate_events([
            {"timestamp": "2026-12-06T01:00:00Z", "category": "a"},
            {"timestamp": "2026-12-06T01:01:00Z", "category": "b", "host": ""},
            event(2, "c", "known", "3"),
        ])
        self.assertEqual(result, [])

    def test_oversized_hosts_are_rejected_not_truncated_into_collisions(self):
        prefix = "h" * 160
        result = correlate_events([
            event(0, "login", prefix + "hostA"),
            event(1, "alert", prefix + "hostB"),
        ])
        self.assertEqual(result, [])

    def test_oversized_categories_are_rejected_not_truncated_into_diversity(self):
        prefix = "category" + ("x" * 72)
        result = correlate_events([
            event(0, prefix + "A", "pc"),
            event(1, prefix + "B", "pc"),
        ])
        self.assertEqual(result, [])

    def test_dense_single_category_input_keeps_linear_window_advancement(self):
        base = datetime(2026, 12, 6, tzinfo=timezone.utc)
        events = [
            {"timestamp": (base + timedelta(seconds=i)).isoformat(),
             "category": "routine", "host": "pc", "event_id": str(i)}
            for i in range(10_000)
        ]
        # The bounded 10k input must complete without repeatedly rescanning
        # every overlapping same-category window; no cluster is expected.
        self.assertEqual(correlate_events(events, window_seconds=900), [])

    def test_late_category_can_correlate_with_trailing_dense_events(self):
        base = datetime(2026, 12, 6, tzinfo=timezone.utc)
        events = [
            {"timestamp": (base + timedelta(seconds=i)).isoformat(),
             "category": "routine", "host": "pc", "event_id": str(i)}
            for i in range(1000)
        ]
        events.append({
            "timestamp": (base + timedelta(seconds=1000)).isoformat(),
            "category": "alert", "host": "pc", "event_id": "late",
        })
        result = correlate_events(events, window_seconds=900)
        self.assertTrue(any("alert" in cluster["categories"] for cluster in result))

    def test_malformed_identity_types_are_rejected_not_coerced(self):
        base = event(0, "a")
        for field, value in (("source", 7), ("event_id", None), ("source", []), ("event_id", {})):
            first = {**base, field: value}
            second = event(1, "b")
            self.assertEqual(correlate_events([first, second]), [])

    def test_unicode_control_and_format_characters_are_rejected(self):
        # Construct actual code points; escaped text like "\\u0085" is not a control.
        controls = (chr(0x0085), chr(0x009F), chr(0x202E), chr(0x2066))
        for field in ("host", "category", "source", "event_id"):
            for control in controls:
                first = {**event(0, "a"), field: "bad" + control + "value"}
                second = event(1, "b")
                self.assertEqual(correlate_events([first, second]), [])

    def test_timestamp_length_and_date_only_are_rejected(self):
        for timestamp in ("2026-12-06", "x" * 65, "2026-12-06T01:00:00Zbad"):
            first = {**event(0, "a"), "timestamp": timestamp}
            second = event(1, "b")
            self.assertEqual(correlate_events([first, second]), [])

    def test_terminal_utc_designator_and_offset_are_accepted(self):
        result = correlate_events([
            {**event(0, "a"), "timestamp": "2026-12-06T01:00:00Z"},
            {**event(1, "b"), "timestamp": "2026-12-06T02:01:00+01:00"},
        ])
        self.assertEqual(len(result), 1)

    def test_window_validation(self):
        for value in (0, 86401, True, "900"):
            with self.assertRaises(ValueError):
                correlate_events([], value)

    def test_extra_payload_is_not_retained(self):
        result = correlate_events([
            {**event(0, "a"), "secret": "x"},
            {**event(1, "b"), "payload": "y"},
        ])
        self.assertNotIn("secret", str(result))
        self.assertNotIn("payload", str(result))

    def test_event_count_is_bounded(self):
        with self.assertRaises(ValueError):
            correlate_events(iter({} for _ in range(10_001)))


if __name__ == "__main__":
    unittest.main()
