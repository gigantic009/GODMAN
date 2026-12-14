import contextlib
import hashlib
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
        expected_bytes = json.dumps({"events": [], "observations": [self.evidence()]}).encode("utf-8")
        provenance = report["input_provenance"]
        self.assertEqual(provenance["sha256"], hashlib.sha256(expected_bytes).hexdigest())
        self.assertEqual(provenance["byte_length"], len(expected_bytes))
        self.assertEqual(provenance["trust"], "caller_supplied_unverified_bytes")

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

    def test_event_fields_with_wrong_types_are_rejected(self):
        code, output, error = self.invoke({
            "events": [{"timestamp": 123, "host": "workstation", "category": "login"}],
            "observations": [],
        })
        self.assertEqual(code, 2)
        self.assertEqual(output, "")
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
            self.assertIn("input_read_error", stderr.getvalue())
            self.assertNotIn("duplicate JSON object key", stderr.getvalue())

    def test_duplicate_key_error_does_not_echo_untrusted_key(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "duplicate.json"
            hostile_key = "x" * 100_000
            path.write_text(
                '{"' + hostile_key + '":1,"' + hostile_key + '":2}',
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


    def test_excessive_json_nesting_is_rejected_before_decode(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "deep.json"
            path.write_text('{"events":' + '[' * 70 + ']' * 70 + ',"observations":[]}', encoding="utf-8")
            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                with patch("sys.argv", ["godman-investigate", str(path)]):
                    code = main()
            self.assertEqual(code, 2)
            self.assertEqual(stdout.getvalue(), "")
            self.assertIn("input_read_error", stderr.getvalue())

    def test_oversized_nested_json_string_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "long.json"
            path.write_text('{"events":[],"observations":[],"meta":{"note":"' + "x" * 70_000 + '"}}', encoding="utf-8")
            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                with patch("sys.argv", ["godman-investigate", str(path)]):
                    code = main()
            self.assertEqual(code, 2)
            self.assertEqual(stdout.getvalue(), "")
            self.assertIn("input_read_error", stderr.getvalue())

    def test_investigation_exception_details_are_not_disclosed(self):
        payload = {"events": [], "observations": []}
        with patch(
            "jarvis.investigation_cli.run_offline_investigation",
            side_effect=ValueError("internal path C:/private/secret and hostile input"),
        ):
            code, output, error = self.invoke(payload)
        self.assertEqual(code, 2)
        self.assertEqual(output, "")
        self.assertIn("investigation_error", error)
        self.assertNotIn("C:/private/secret", error)
        self.assertNotIn("hostile input", error)

    def test_unexpected_investigation_exception_is_sanitized(self):
        payload = {"events": [], "observations": []}
        secret = "PRIVATE_SENTINEL_internal_path_77"
        with patch(
            "jarvis.investigation_cli.run_offline_investigation",
            side_effect=RuntimeError(secret),
        ):
            code, output, error = self.invoke(payload)
        self.assertEqual(code, 2)
        self.assertEqual(output, "")
        self.assertIn("investigation_error", error)
        self.assertNotIn(secret, error)
        self.assertLess(len(error), 500)

    def test_event_missing_timestamp_is_rejected_instead_of_silently_skipped(self):
        code, output, error = self.invoke({
            "events": [{"host": "workstation", "category": "login"}],
            "observations": [],
        })
        self.assertEqual(code, 2)
        self.assertEqual(output, "")
        self.assertIn("invalid_schema", error)
        self.assertIn("timestamp", error)

    def test_event_timezone_naive_timestamp_is_rejected(self):
        code, output, error = self.invoke({
            "events": [{"timestamp": "2026-12-12T10:30:00", "host": "workstation",
                        "category": "login"}],
            "observations": [],
        })
        self.assertEqual(code, 2)
        self.assertEqual(output, "")
        self.assertIn("invalid_schema", error)
        self.assertIn("timezone", error)

    def test_event_oversized_timestamp_is_rejected(self):
        code, output, error = self.invoke({
            "events": [{"timestamp": "2" * 65, "host": "workstation",
                        "category": "login"}],
            "observations": [],
        })
        self.assertEqual(code, 2)
        self.assertEqual(output, "")
        self.assertIn("invalid_schema", error)
        self.assertIn("timestamp", error)

    def test_event_invalid_timestamp_is_rejected_instead_of_silently_skipped(self):
        code, output, error = self.invoke({
            "events": [{"timestamp": "yesterday-ish", "host": "workstation",
                        "category": "login"}],
            "observations": [],
        })
        self.assertEqual(code, 2)
        self.assertEqual(output, "")
        self.assertIn("invalid_schema", error)
        self.assertIn("ISO 8601", error)


if __name__ == "__main__":
    unittest.main()
