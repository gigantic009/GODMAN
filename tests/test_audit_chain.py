import unittest

from jarvis.audit_chain import append_event, verify_chain


class AuditChainTests(unittest.TestCase):
    def test_empty_chain_is_valid(self):
        self.assertTrue(verify_chain([])["valid"])

    def test_append_and_verify_multiple_events(self):
        events = []
        append_event(events, {"tool": "posture", "outcome": "ok"})
        append_event(events, {"tool": "triage", "outcome": "review"})
        result = verify_chain(events)
        self.assertTrue(result["valid"])
        self.assertEqual(result["checked"], 2)

    def test_returned_event_is_detached(self):
        events = []
        returned = append_event(events, {"note": "safe"})
        returned["payload"]["note"] = "changed"
        self.assertTrue(verify_chain(events)["valid"])

    def test_payload_tampering_detected(self):
        events = []
        append_event(events, {"outcome": "ok"})
        events[0]["payload"]["outcome"] = "altered"
        self.assertFalse(verify_chain(events)["valid"])

    def test_reordering_or_removal_detected(self):
        events = []
        append_event(events, {"n": 1})
        append_event(events, {"n": 2})
        self.assertFalse(verify_chain(events[1:])["valid"])

    def test_non_json_payload_rejected_without_append(self):
        events = []
        with self.assertRaises((TypeError, ValueError)):
            append_event(events, {"bad": float("nan")})
        self.assertEqual(events, [])

    def test_non_string_keys_rejected(self):
        with self.assertRaises(ValueError):
            append_event([], {1: "bad"})


if __name__ == "__main__":
    unittest.main()
