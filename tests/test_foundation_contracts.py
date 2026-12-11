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
    def _evidence(self, asset):
        return Evidence(
            finding_type="ssrf defensive review",
            asset=asset,
            observation="Synthetic test observed an unvalidated destination parameter",
            evidence_ref=f"fixture:ssrf-{asset}",
            severity="high",
            confidence="medium",
            exposure="internal",
            remediation="Add destination allow-list and redirect validation.",
            verified=True,
        )

    def test_synthetic_evidence_report_remains_untrusted_and_json_serializable(self):
        evidence = self._evidence("fixture.local")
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

    def test_generator_input_matches_list_and_report_is_deterministic(self):
        # Reports must be stable for the same input order/content and must
        # support one-shot iterables without losing the input count.
        evidence = [self._evidence("b.fixture"), self._evidence("a.fixture")]
        expected = build_report(evidence)
        generated = build_report(item for item in evidence)
        repeated = build_report(evidence)
        self.assertEqual(generated, expected)
        self.assertEqual(repeated, expected)
        self.assertEqual(expected["input_count"], 2)
        self.assertEqual(
            [finding["asset"] for finding in expected["findings"]],
            ["a.fixture", "b.fixture"],
        )

    def test_playbook_guidance_is_offline_and_has_safety_policy(self):
        results = search_playbooks("SSRF redirect")
        self.assertTrue(results)
        self.assertTrue(any("SSRF" in item["title"] for item in results))
        policy = corpus_policy()
        self.assertEqual(policy["network_targets"], "not supported")
        self.assertEqual(policy["payload_execution"], "not supported")

    def _run_cli(self, *args):
        env = dict(os.environ)
        env["PYTHONPATH"] = str(ROOT / "src")
        return subprocess.run(
            [sys.executable, "-m", "jarvis.playbook_cli", *args],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )

    def test_analyst_cli_search_emits_parseable_json(self):
        completed = self._run_cli("search", "SSRF redirect")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        payload = json.loads(completed.stdout)
        self.assertGreater(payload["count"], 0)
        self.assertTrue(payload["results"])

    def test_analyst_cli_no_match_is_json_and_nonzero(self):
        completed = self._run_cli("search", "zzqv-unmatched-fixture-term")
        self.assertEqual(completed.returncode, 1)
        payload = json.loads(completed.stdout)
        self.assertEqual(payload["count"], 0)
        self.assertEqual(payload["results"], [])

    def test_analyst_cli_rejects_oversized_query_with_json_error(self):
        completed = self._run_cli("search", "x" * 4097)
        self.assertEqual(completed.returncode, 2)
        payload = json.loads(completed.stderr)
        self.assertEqual(payload["error"], "invalid_search_input")
        self.assertIn("exceeds", payload["message"])


if __name__ == "__main__":
    unittest.main()
