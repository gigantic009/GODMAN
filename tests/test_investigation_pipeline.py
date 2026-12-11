import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from jarvis.evidence_triage import Evidence
from jarvis.investigation_pipeline import run_offline_investigation


class OfflineInvestigationPipelineTests(unittest.TestCase):
    def evidence(self, **changes):
        values = dict(
            finding_type="server-side request forgery review",
            asset="fixture.local",
            observation="User-controlled URL fetch requires destination allow-list",
            evidence_ref="fixture:case-001",
            severity="high",
            confidence="medium",
            exposure="internal",
            remediation="Restrict destination protocols and addresses.",
            verified=False,
        )
        values.update(changes)
        return Evidence(**values)

    def test_composes_correlation_triage_and_playbook_guidance(self):
        events = [
            {"timestamp": "2026-12-06T01:00:00Z", "host": "fixture", "category": "login", "event_id": "a"},
            {"timestamp": "2026-12-06T01:02:00Z", "host": "fixture", "category": "defender", "event_id": "b"},
        ]
        report = run_offline_investigation(events, [self.evidence()])
        self.assertEqual(report["report_type"], "offline_investigation")
        self.assertEqual(report["correlation"]["cluster_count"], 1)
        self.assertEqual(report["triage"]["valid_count"], 1)
        self.assertEqual(len(report["playbook_guidance"]), 1)
        self.assertEqual(report["playbook_guidance_omitted_count"], 0)
        self.assertTrue(report["playbook_guidance"][0]["playbooks"])
        self.assertIn("not authenticated", report["triage"]["findings"][0]["limitations"])

    def test_correlation_does_not_promote_clusters_to_findings(self):
        events = [
            {"timestamp": "2026-12-06T01:00:00Z", "host": "fixture", "category": "login"},
            {"timestamp": "2026-12-06T01:02:00Z", "host": "fixture", "category": "defender"},
        ]
        report = run_offline_investigation(events, [])
        self.assertEqual(report["correlation"]["cluster_count"], 1)
        self.assertEqual(report["triage"]["valid_count"], 0)
        self.assertEqual(report["playbook_guidance"], [])

    def test_invalid_observations_remain_rejected(self):
        report = run_offline_investigation([], [self.evidence(evidence_ref="", severity="critical-ish")])
        self.assertEqual(report["triage"]["rejected_count"], 1)
        self.assertEqual(report["playbook_guidance"], [])

    def test_report_discloses_offline_and_unauthenticated_scope(self):
        report = run_offline_investigation([], [self.evidence(verified=True)])
        self.assertIn("No collection", report["scope_note"])
        self.assertIn("not authenticated", report["triage"]["findings"][0]["limitations"])
        self.assertEqual(
            report["pipeline"],
            [
                "caller_supplied_event_correlation",
                "caller_supplied_evidence_triage",
                "offline_defensive_playbook_lookup",
            ],
        )

    def test_high_term_count_observation_does_not_abort_report(self):
        words = [f"term{i}" for i in range(100)]
        report = run_offline_investigation(
            [], [self.evidence(observation=" ".join(words))]
        )
        self.assertEqual(report["triage"]["valid_count"], 1)
        self.assertEqual(len(report["playbook_guidance"]), 1)
        self.assertIn(
            "analyst review required",
            report["playbook_guidance"][0]["guidance_status"],
        )

    def test_playbook_lookup_work_is_capped_and_omissions_are_reported(self):
        observations = [
            self.evidence(evidence_ref=f"fixture:case-{i:03d}", asset=f"host-{i:03d}")
            for i in range(101)
        ]
        report = run_offline_investigation([], observations)
        self.assertEqual(report["triage"]["valid_count"], 101)
        self.assertEqual(len(report["playbook_guidance"]), 100)
        self.assertEqual(report["playbook_guidance_omitted_count"], 1)
        self.assertEqual(report["playbook_guidance_limit"], 100)
        self.assertIn("remaining findings stay in triage", report["scope_note"])


if __name__ == "__main__":
    unittest.main()
