"""Integration contract tests for GODMAN's merged offline defensive foundations.

These fixtures are synthetic and caller-supplied. They do not collect endpoint
telemetry, authenticate evidence, scan a target, or perform response actions.
"""
from __future__ import annotations

import sys
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from jarvis.defensive_playbooks import search_playbooks
from jarvis.evidence_triage import Evidence, build_report
from jarvis.security_event_correlation import correlate_events


class OfflineInvestigationPipelineTests(unittest.TestCase):
    def test_synthetic_events_flow_through_correlation_triage_and_guidance(self):
        events = [
            {
                "timestamp": "2026-12-08T00:00:00Z",
                "host": "fixture-host-01",
                "category": "authentication_failure",
                "source": "synthetic-test",
                "event_id": "fixture-auth-001",
            },
            {
                "timestamp": "2026-12-08T00:04:00Z",
                "host": "fixture-host-01",
                "category": "endpoint_alert",
                "source": "synthetic-test",
                "event_id": "fixture-endpoint-002",
            },
        ]

        clusters = correlate_events(events, window_seconds=900)
        self.assertEqual(len(clusters), 1)
        cluster = clusters[0]
        self.assertEqual(cluster["host"], "fixture-host-01")
        self.assertEqual(cluster["confidence_kind"], "heuristic")
        self.assertEqual(len(cluster["evidence"]), 2)

        evidence = Evidence(
            finding_type="multi-category event cluster",
            asset=cluster["host"],
            observation="; ".join(cluster["rationale"]),
            evidence_ref="fixture:" + ",".join(
                event["event_id"] for event in cluster["evidence"]
            ),
            severity="high",
            confidence="medium",
            exposure="local",
            remediation="Review source events and validate context before response.",
            verified=False,
        )
        report = build_report([evidence])
        self.assertEqual(report["input_count"], 1)
        self.assertEqual(report["valid_count"], 1)
        self.assertEqual(report["rejected_count"], 0)
        finding = report["findings"][0]
        self.assertEqual(finding["asset"], "fixture-host-01")
        self.assertEqual(finding["evidence_status"], "unverified observation")
        self.assertIn("not a CVSS", finding["limitations"])
        self.assertIn("No network", report["scope_note"])

        guidance = search_playbooks("authentication session security")
        self.assertTrue(guidance)
        self.assertTrue(any("session" in item["title"].lower() for item in guidance))

    def test_cross_host_events_do_not_create_a_cluster_or_finding(self):
        events = [
            {
                "timestamp": "2026-12-08T00:00:00Z",
                "host": "fixture-host-A",
                "category": "authentication_failure",
                "source": "synthetic-test",
                "event_id": "fixture-a",
            },
            {
                "timestamp": "2026-12-08T00:01:00Z",
                "host": "fixture-host-B",
                "category": "endpoint_alert",
                "source": "synthetic-test",
                "event_id": "fixture-b",
            },
        ]
        clusters = correlate_events(events, window_seconds=900)
        self.assertEqual(clusters, [])

        # The pipeline must not manufacture triage findings from unrelated hosts.
        evidence_items = [
            Evidence(
                finding_type="event cluster",
                asset=cluster["host"],
                observation="; ".join(cluster["rationale"]),
                evidence_ref="fixture:" + ",".join(
                    event["event_id"] for event in cluster["evidence"]
                ),
                verified=False,
            )
            for cluster in clusters
        ]
        report = build_report(evidence_items)
        self.assertEqual(report["input_count"], 0)
        self.assertEqual(report["valid_count"], 0)
        self.assertEqual(report["rejected_count"], 0)
        self.assertEqual(report["findings"], [])

    def test_caller_verified_flag_is_not_promoted_to_authenticated_evidence(self):
        item = Evidence(
            finding_type="fixture finding",
            asset="fixture-host-01",
            observation="synthetic observation",
            evidence_ref="fixture:source-001",
            verified=True,
        )
        report = build_report([item])
        finding = report["findings"][0]
        self.assertEqual(
            finding["evidence_status"], "caller-marked verified observation"
        )
        self.assertIn("not authenticated", finding["limitations"])
        self.assertIn("not independently authenticated", report["scope_note"])


    def test_malformed_or_unbounded_event_identity_cannot_create_findings(self):
        events = [
            {
                "timestamp": "not-a-timestamp",
                "host": "fixture-host-01",
                "category": "authentication_failure",
                "source": "synthetic-test",
                "event_id": "fixture-invalid-time",
            },
            {
                "timestamp": "2026-12-08T00:01:00Z",
                "host": "H" * 161,
                "category": "endpoint_alert",
                "source": "synthetic-test",
                "event_id": "fixture-oversized-host",
            },
            {
                "timestamp": "2026-12-08T00:02:00Z",
                "host": "fixture-host-01",
                "category": "C" * 81,
                "source": "synthetic-test",
                "event_id": "fixture-oversized-category",
            },
        ]
        clusters = correlate_events(events, window_seconds=900)
        self.assertEqual(clusters, [])

        evidence_items = [
            Evidence(
                finding_type="event cluster",
                asset=cluster["host"],
                observation="; ".join(cluster["rationale"]),
                evidence_ref="fixture:" + ",".join(
                    event["event_id"] for event in cluster["evidence"]
                ),
                verified=False,
            )
            for cluster in clusters
        ]
        report = build_report(evidence_items)
        self.assertEqual(report["input_count"], 0)
        self.assertEqual(report["valid_count"], 0)
        self.assertEqual(report["rejected_count"], 0)
        self.assertEqual(report["findings"], [])
        self.assertIn("caller-supplied observations", report["scope_note"])


if __name__ == "__main__":
    unittest.main()
