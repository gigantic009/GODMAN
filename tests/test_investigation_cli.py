import contextlib
import io
import json
import sys
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from jarvis.investigation_cli import main


class InvestigationCliTests(unittest.TestCase):
    def invoke(self, payload, extra_args=()):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "case.json"
            path.write_text(json.dumps(payload), encoding="utf-8")
            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                with patch(
                    "sys.argv", ["godman-investigate", str(path), *extra_args]
                ):
                    code = main()
            return code, stdout.getvalue(), stderr.getvalue()

    def evidence(self):
        return {
            "finding_type": "endpoint hardening review",
            "asset": "fixture.local",
            "observation": "Firewall posture requires analyst verification",
            "evidence_ref": "fixture:case-1",
            "severity": "medium",
            "confidence": "medium",
            "exposure": "internal",
            "remediation": "Review the local firewall policy.",
            "verified": False,
        }

    def test_valid_input_emits_unified_json_report(self):
        code, output, error = self.invoke({"events": [], "observations": [self.evidence()]})
        report = json.loads(output)
        self.assertEqual(code, 0)
        self.assertEqual(error, "")
        self.assertEqual(report["report_type"], "offline_investigation")
        self.assertEqual(report["triage"]["valid_count"], 1)
        self.assertIn("No collection", report["scope_note"])

    def test_unknown_top_level_fields_are_rejected(self):
        code, output, error = self.invoke(
            {"events": [], "observations": [], "execute": True}
        )
        self.assertEqual(code, 2)
        self.assertEqual(output, "")
        self.assertIn("invalid_schema", error)

    def test_unknown_event_fields_are_rejected(self):
        code, output, error = self.invoke(
            {"events": [{"timestamp": "2026-12-12T00:00:00Z", "host": "fixture",
                        "category": "login", "raw_command": "ignored"}],
             "observations": []}
        )
        self.assertEqual(code, 2)
        self.assertIn("invalid_schema", error)

    def test_invalid_window_is_rejected_before_processing(self):
        code, output, error = self.invoke(
            {"events": [], "observations": []}, ("--window-seconds", "0")
        )
        self.assertEqual(code, 2)
        self.assertIn("invalid_window", error)


    def test_duplicate_json_keys_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "duplicate.json"
            path.write_text('{"events": [], "events": [], "observations": []}', encoding="utf-8")
            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                with patch("sys.argv", ["godman-investigate", str(path)]):
                    code = main()
            self.assertEqual(code, 2)
            self.assertEqual(stdout.getvalue(), "")
            self.assertIn("duplicate JSON object key", stderr.getvalue())

    def test_duplicate_key_error_does_not_echo_untrusted_key(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "duplicate.json"
            hostile_key = "x" * 100_000
            path.write_text(
                json.dumps({hostile_key: 1})[:-1] + f',"{hostile_key}":2}}',
                encoding="utf-8",
            )
            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                with patch("sys.argv", ["godman-investigate", str(path)]):
                    code = main()
            self.assertEqual(code, 2)
            self.assertEqual(stdout.getvalue(), "")
            self.assertNotIn(hostile_key, stderr.getvalue())
            self.assertLess(len(stderr.getvalue()), 500)

    def test_nonstandard_json_numbers_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "constant.json"
            path.write_text('{"events": [], "observations": [], "extra": NaN}', encoding="utf-8")
            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                with patch("sys.argv", ["godman-investigate", str(path)]):
                    code = main()
            self.assertEqual(code, 2)
            self.assertEqual(stdout.getvalue(), "")
            self.assertIn("input_read_error", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
