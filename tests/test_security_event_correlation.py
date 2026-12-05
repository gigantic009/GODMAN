import unittest
from src.jarvis.security_event_correlation import correlate_events

class CorrelationTests(unittest.TestCase):
    def test_distinct_categories_same_host(self):
        result = correlate_events([
            {"timestamp":"2026-12-06T01:00:00Z","category":"login_failure","host":"pc1","event_id":"a"},
            {"timestamp":"2026-12-06T01:04:00Z","category":"defender_alert","host":"pc1","event_id":"b"},
            {"timestamp":"2026-12-06T01:05:00Z","category":"login_failure","host":"pc2","event_id":"c"}])
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["host"], "pc1")
        self.assertEqual(result[0]["confidence_kind"], "heuristic")
        self.assertEqual([e["event_id"] for e in result[0]["evidence"]], ["a", "b"])
    def test_single_category_is_not_cluster(self):
        self.assertEqual(correlate_events([{"timestamp":"2026-12-06T01:00:00Z","category":"x","host":"pc"}]), [])
    def test_bad_time_and_separated_events(self):
        self.assertEqual(correlate_events([
            {"timestamp":"bad","category":"x","host":"pc"},
            {"timestamp":"2026-12-06T01:00:00Z","category":"x","host":"pc"},
            {"timestamp":"2026-12-06T02:00:00Z","category":"y","host":"pc"}]), [])
    def test_naive_time_is_utc(self):
        self.assertEqual(len(correlate_events([
            {"timestamp":"2026-12-06T01:00:00","category":"a","host":"pc"},
            {"timestamp":"2026-12-06T01:01:00Z","category":"b","host":"pc"}])), 1)
    def test_window_validation(self):
        for value in (0, 86401, True, "900"):
            with self.assertRaises(ValueError): correlate_events([], value)
    def test_extra_payload_not_retained(self):
        result = correlate_events([
            {"timestamp":"2026-12-06T01:00:00Z","category":"a","host":"pc","secret":"x"},
            {"timestamp":"2026-12-06T01:01:00Z","category":"b","host":"pc","payload":"y"}])
        self.assertNotIn("secret", str(result))
        self.assertNotIn("payload", str(result))

if __name__ == "__main__": unittest.main()
