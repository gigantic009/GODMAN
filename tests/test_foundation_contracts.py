"""Cross-module contract tests for GODMAN's offline analyst foundations.

These tests use synthetic caller-provided records only. They do not collect
telemetry, access a target, or execute remediation.
"""
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from jarvis.defensive_playbooks import corpus_policy, search_playbooks
from jarvis.evidence_triage import Evidence, build_report


class FoundationContractTests(unittest.TestCase):
    def test_synthetic_evidence_report_remains_untrusted_and_json_serializable(self):
        evidence = Evidence(
            finding_type="ssrf defensive review",
            asset="fixture.local",
            observation="Synthetic test observed an unvalidated destination parameter",
            evidence_ref="fixture:ssrf-001",
            severity="high",
            confidence="medium",
            exposure="internal",
            remediation="Add destination allow-list and redirect validation.",
            verified=True,
        )
        report = build_report([evidence])
        self.assertEqual(report["input_count"], 1)
        self.assertEqual(report["valid_count"], 1)
        finding = report["findings"][0]
        self.assertEqual(finding["evidence_status"], "caller-marked verified observation")
        self.assertIn("not authenticated", finding["limitations"])
        self.assertIn("not a CVSS", finding["limitations"])
        self.assertIn("No network", report["scope_note"])
        json.dumps(report, sort_keys=True)

    def test_invalid_evidence_is_not_promoted_into_a_finding(self):
        bad = Evidence(
            finding_type="fixture",
            asset="fixture.local",
            observation="synthetic",
            evidence_ref="",
            severity="critical",
        )
        report = build_report([bad])
        self.assertEqual(report["valid_count"], 0)
        self.assertEqual(report["rejected_count"], 1)
        self.assertEqual(report["findings"], [])
        self.assertTrue(report["validation_errors"])

    def test_playbook_guidance_is_offline_and_has_safety_policy(self):
        results = search_playbooks("SSRF redirect")
        self.assertTrue(results)
        self.assertTrue(any("SSRF" in item["title"] for item in results))
        policy = corpus_policy()
        self.assertEqual(policy["network_targets"], "not supported")
        self.assertEqual(policy["payload_execution"], "not supported")

    def test_analyst_cli_search_emits_parseable_json(self):
        env = dict(os.environ)
        env["PYTHONPATH"] = str(ROOT / "src")
        completed = subprocess.run(
            [sys.executable, "-m", "jarvis.playbook_cli", "search", "SSRF redirect"],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        payload = json.loads(completed.stdout)
        self.assertGreater(payload["count"], 0)
        self.assertTrue(payload["results"])


if __name__ == "__main__":
    unittest.main()
