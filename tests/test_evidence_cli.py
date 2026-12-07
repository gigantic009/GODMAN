import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENV = os.environ.copy()
ENV["PYTHONPATH"] = str(ROOT / "src")


class EvidenceCliTests(unittest.TestCase):
    def run_cli(self, payload):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "evidence.json"
            path.write_text(payload, encoding="utf-8")
            return subprocess.run(
                [sys.executable, "-m", "jarvis.evidence_cli", str(path)],
                cwd=ROOT, env=ENV, capture_output=True, text=True, timeout=10,
            )

    def test_valid_records_emit_json_report(self):
        payload = json.dumps([{
            "finding_type": "misconfiguration", "asset": "fixture.local",
            "observation": "synthetic test observation", "evidence_ref": "fixture:001",
            "severity": "high", "confidence": "medium", "exposure": "local",
        }])
        result = self.run_cli(payload)
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["valid_count"], 1)
        self.assertEqual(report["findings"][0]["asset"], "fixture.local")

    def test_unicode_report_is_ascii_escaped_and_round_trips(self):
        observation = "Suspicious process — café 🛡️"
        payload = json.dumps([{
            "finding_type": "misconfiguration", "asset": "fixture.local",
            "observation": observation, "evidence_ref": "fixture:unicode",
            "severity": "high", "confidence": "medium", "exposure": "local",
        }], ensure_ascii=False)
        result = self.run_cli(payload)
        self.assertEqual(result.returncode, 0, result.stderr)
        # JSON output must be representable by legacy Windows stdout code pages.
        result.stdout.encode("ascii")
        report = json.loads(result.stdout)
        self.assertEqual(report["findings"][0]["observation"], observation)

    def test_invalid_evidence_returns_report_and_nonzero(self):
        payload = json.dumps([{"finding_type": "", "asset": "a", "observation": "x", "evidence_ref": "r"}])
        result = self.run_cli(payload)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stdout)["rejected_count"], 1)

    def test_rejects_non_array_and_unknown_fields(self):
        for payload in ('{"record": 1}', '[{"finding_type":"x","unexpected":true}]'):
            with self.subTest(payload=payload):
                result = self.run_cli(payload)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(json.loads(result.stderr)["error"], "invalid_schema")

    def test_rejects_malformed_json_without_traceback(self):
        result = self.run_cli("{")
        self.assertEqual(result.returncode, 2)
        self.assertNotIn("Traceback", result.stderr)

    def test_rejects_deeply_nested_json_without_traceback(self):
        # 10,000 nested arrays exceed the stdlib decoder recursion depth on
        # supported CPython versions and exercise the RecursionError handler.
        result = self.run_cli("[" * 10000 + "]" * 10000)
        self.assertEqual(result.returncode, 2)
        self.assertNotIn("Traceback", result.stderr)
        self.assertEqual(json.loads(result.stderr)["error"], "input_read_error")

    def test_rejects_integer_exceeding_python_json_digit_limit(self):
        result = self.run_cli("[" + ("9" * 5000) + "]")
        self.assertEqual(result.returncode, 2)
        self.assertNotIn("Traceback", result.stderr)
        self.assertEqual(json.loads(result.stderr)["error"], "input_read_error")

    def test_rejects_oversized_file(self):
        result = self.run_cli(json.dumps(["x" * (5 * 1024 * 1024)]))
        self.assertEqual(result.returncode, 2)
        self.assertEqual(json.loads(result.stderr)["error"], "input_too_large")


if __name__ == "__main__":
    unittest.main()
