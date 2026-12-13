"""Regression tests for strict JSON parsing in the offline evidence CLI."""
import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from jarvis.evidence_cli import main


class EvidenceCliStrictJsonTests(unittest.TestCase):
    def run_cli(self, payload: bytes) -> tuple[int, str, str]:
        with tempfile.NamedTemporaryFile(delete=False) as handle:
            handle.write(payload)
            path = handle.name
        try:
            stdout = io.StringIO()
            stderr = io.StringIO()
            with patch("sys.argv", ["evidence_cli", path]):
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    status = main()
            return status, stdout.getvalue(), stderr.getvalue()
        finally:
            Path(path).unlink(missing_ok=True)

    def test_duplicate_object_key_is_rejected(self):
        payload = (
            b'[{"finding_type":"first","finding_type":"second","asset":"host",'
            b'"observation":"sample","evidence_ref":"fixture"}]'
        )
        status, stdout, stderr = self.run_cli(payload)
        self.assertEqual(status, 2)
        self.assertEqual(stdout, "")
        self.assertIn('"error": "input_read_error"', stderr)
        self.assertIn("ValueError", stderr)

    def test_nonstandard_nan_constant_is_rejected(self):
        payload = (
            b'[{"finding_type":"sample","asset":"host","observation":"sample",'
            b'"evidence_ref":"fixture","verified":NaN}]'
        )
        status, stdout, stderr = self.run_cli(payload)
        self.assertEqual(status, 2)
        self.assertEqual(stdout, "")
        self.assertIn('"error": "input_read_error"', stderr)
        self.assertIn("ValueError", stderr)

    def test_valid_standard_json_still_processes(self):
        payload = (
            b'[{"finding_type":"sample","asset":"host","observation":"sample",'
            b'"evidence_ref":"fixture","severity":"low","confidence":"medium",'
            b'"exposure":"unknown","verified":false}]'
        )
        status, stdout, stderr = self.run_cli(payload)
        self.assertEqual(status, 0)
        self.assertIn('"report_type": "evidence_triage"', stdout)
        self.assertEqual(stderr, "")


    def test_duplicate_keys_are_rejected_in_nested_objects_and_escaped_names(self):
        payloads = (
            b'[{"finding_type":"sample","asset":"host","observation":"sample",'
            b'"evidence_ref":"fixture","extra":{"key":1,"key":2}}]',
            b'[{"finding_type":"sample","asset":"host","observation":"sample",'
            b'"evidence_ref":"fixture","extra":{"name":1,"\\u006eame":2}}]',
        )
        for payload in payloads:
            with self.subTest(payload=payload):
                status, stdout, stderr = self.run_cli(payload)
                self.assertEqual(status, 2)
                self.assertEqual(stdout, "")
                self.assertIn('"error": "input_read_error"', stderr)
                self.assertIn("ValueError", stderr)


    def test_triage_exception_does_not_echo_untrusted_exception_text(self):
        payload = (
            b'[{"finding_type":"sample","asset":"host","observation":"sample",'
            b'"evidence_ref":"fixture"}]'
        )
        with patch("jarvis.evidence_cli.build_report", side_effect=ValueError("SECRET-INPUT-FRAGMENT")):
            status, stdout, stderr = self.run_cli(payload)
        self.assertEqual(status, 2)
        self.assertEqual(stdout, "")
        self.assertIn('"error": "triage_error"', stderr)
        self.assertIn("could not be processed safely", stderr)
        self.assertNotIn("SECRET-INPUT-FRAGMENT", stderr)


    def test_input_byte_limit_is_enforced_before_json_decode(self):
        with patch("jarvis.evidence_cli._MAX_INPUT_BYTES", 10):
            status, stdout, stderr = self.run_cli(b"[]" + b"x" * 9)
        self.assertEqual(status, 2)
        self.assertEqual(stdout, "")
        self.assertIn('"error": "input_too_large"', stderr)


    def test_deeply_nested_json_fails_closed_without_traceback(self):
        payload = (\n            b\'[{"finding_type":"sample","asset":"host","observation":"sample",\'\n            b\'"evidence_ref":"fixture","extra":\' + b"[" * 1200 + b"0" + b"]" * 1200 + b"}]"\n        )
        status, stdout, stderr = self.run_cli(payload)
        self.assertEqual(status, 2)
        self.assertEqual(stdout, "")
        self.assertIn('"error": "input_read_error"', stderr)
        self.assertIn("RecursionError", stderr)



    def test_unexpected_triage_exception_does_not_leak_details(self):
        payload = (
            b'[{"finding_type":"sample","asset":"host","observation":"sample",'
            b'"evidence_ref":"fixture"}]'
        )
        with patch("jarvis.evidence_cli.build_report", side_effect=RuntimeError("INTERNAL-DETAIL")):
            status, stdout, stderr = self.run_cli(payload)
        self.assertEqual(status, 2)
        self.assertEqual(stdout, "")
        self.assertIn('"error": "triage_error"', stderr)
        self.assertNotIn("INTERNAL-DETAIL", stderr)

    def test_semantically_invalid_fields_are_rejected_without_scoring(self):
        payloads = (
            b'[{"finding_type":"sample","asset":"host","observation":"sample",'
            b'"evidence_ref":"fixture","severity":"urgent"}]',
            b'[{"finding_type":"sample","asset":"host","observation":"sample",'
            b'"evidence_ref":"fixture","verified":"false"}]',
        )
        for payload in payloads:
            with self.subTest(payload=payload):
                status, stdout, stderr = self.run_cli(payload)
                report = json.loads(stdout)
                self.assertEqual(status, 1)
                self.assertEqual(stderr, "")
                self.assertEqual(report["input_count"], 1)
                self.assertEqual(report["valid_count"], 0)
                self.assertEqual(report["rejected_count"], 1)
                self.assertEqual(report["findings"], [])
                self.assertTrue(report["validation_errors"])


if __name__ == "__main__":
    unittest.main()
