"""Regression tests for bounded audit-event anomaly triage."""
import unittest
from datetime import datetime, timezone

from jarvis.audit_monitor import analyze_audit_events


NOW = datetime(2026, 12, 15, 9, 0, tzinfo=timezone.utc)


def event(tool="read_workspace_file", risk="read", outcome="denied", seconds=0):
    stamp = NOW.timestamp() + seconds
    from datetime import datetime
    return {"created_at": datetime.fromtimestamp(stamp, timezone.utc).isoformat(),
            "tool_name": tool, "risk": risk, "outcome": outcome,
            "details": "must not be copied to alert output"}


class AuditMonitorTests(unittest.TestCase):
    def test_repeated_denials_alert_by_tool(self):
        result = analyze_audit_events([event(seconds=-i) for i in range(5)],
                                      now=NOW, denial_threshold=5)
        self.assertEqual(result["alerts"][0]["kind"], "repeated_denials")
        self.assertEqual(result["alerts"][0]["count"], 5)

    def test_future_and_old_events_are_excluded(self):
        result = analyze_audit_events([event(seconds=1), event(seconds=-1000)],
                                      now=NOW)
        self.assertEqual(result["valid_events"], 0)

    def test_invalid_records_are_counted_not_crashing(self):
        result = analyze_audit_events([None, {}, event(risk="unknown")], now=NOW)
        self.assertEqual(result["invalid_events"], 3)

    def test_high_risk_burst_alert(self):
        records = [event(risk="system", outcome="success", seconds=-i) for i in range(3)]
        result = analyze_audit_events(records, now=NOW, high_risk_threshold=3)
        self.assertIn("high_risk_activity", [a["kind"] for a in result["alerts"]])

    def test_output_does_not_include_details(self):
        result = analyze_audit_events([event()], now=NOW)
        self.assertNotIn("details", str(result))
        self.assertNotIn("must not be copied", str(result))

    def test_invalid_window_rejected(self):
        with self.assertRaises(ValueError):
            analyze_audit_events([], window_seconds=0, now=NOW)

    def test_unknown_outcome_rejected_as_invalid(self):
        result = analyze_audit_events([event(outcome="maybe")], now=NOW)
        self.assertEqual(result["invalid_events"], 1)


if __name__ == "__main__":
    unittest.main()
