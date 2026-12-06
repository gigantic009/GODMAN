import json
import os
import subprocess
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
ENV = os.environ.copy()
ENV["PYTHONPATH"] = str(ROOT / "src")


class PlaybookCliTests(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, "-m", "jarvis.playbook_cli", *args],
            cwd=ROOT, env=ENV, capture_output=True, text=True, timeout=10,
        )

    def test_search_returns_structured_ssrf_guidance(self):
        result = self.run_cli("search", "SSRF redirect")
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertGreater(payload["count"], 0)
        self.assertTrue(any("SSRF" in item["title"] for item in payload["results"]))

    def test_list_returns_all_playbooks(self):
        result = self.run_cli("list")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertGreaterEqual(json.loads(result.stdout)["count"], 7)

    def test_policy_explicitly_disables_network_and_execution(self):
        result = self.run_cli("policy")
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["network_targets"], "not supported")
        self.assertEqual(payload["payload_execution"], "not supported")

    def test_empty_search_exits_nonzero_and_returns_valid_json(self):
        result = self.run_cli("search", "topic-that-is-not-in-the-library")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stdout)["count"], 0)

    def test_oversized_query_returns_json_error_without_traceback(self):
        result = self.run_cli("search", "x" * 4097)
        self.assertEqual(result.returncode, 2)
        error = json.loads(result.stderr)
        self.assertEqual(error["error"], "invalid_search_input")
        self.assertNotIn("Traceback", result.stderr)

    def test_excessive_distinct_terms_returns_json_error(self):
        query = " ".join(f"term{i}" for i in range(65))
        result = self.run_cli("search", query)
        self.assertEqual(result.returncode, 2)
        error = json.loads(result.stderr)
        self.assertEqual(error["error"], "invalid_search_input")
        self.assertNotIn("Traceback", result.stderr)

    def test_search_limit_over_20_is_safely_clamped(self):
        result = self.run_cli("search", "web", "--limit", "100")
        self.assertIn(result.returncode, (0, 1), result.stderr)
        payload = json.loads(result.stdout)
        self.assertLessEqual(payload["count"], 20)


if __name__ == "__main__":
    unittest.main()
