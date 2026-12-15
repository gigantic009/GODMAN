import io
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from jarvis.security import SecurityPolicy, AuditLog
from jarvis.tools import Tool, ToolRegistry


class AuthorizationEnvelopeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.audit = AuditLog(Path(self.temp.name) / "audit.sqlite3")

    def tearDown(self):
        self.temp.cleanup()

    def test_read_fast_path_rejects_unknown_risk(self):
        policy = SecurityPolicy(lambda *_: True)
        with self.assertRaises(ValueError):
            policy.authorize("safe_read", {}, risk="read-ish")

    def test_read_fast_path_rejects_non_dict_arguments(self):
        policy = SecurityPolicy(lambda *_: True)
        for bad in ([], False, 0, ""):
            with self.subTest(bad=bad), self.assertRaises(TypeError):
                policy.authorize("safe_read", bad, risk="read")

    def test_non_string_argument_keys_rejected(self):
        with self.assertRaises(TypeError):
            SecurityPolicy().authorize("read", {1: "value"}, risk="read")

    def test_padded_or_empty_tool_name_rejected(self):
        for name in ("", " read", "read "):
            with self.subTest(name=name), self.assertRaises(ValueError):
                SecurityPolicy().authorize(name, {}, risk="read")

    def test_falsey_non_callable_approval_is_not_silently_replaced(self):
        for callback in (False, 0, ""):
            with self.subTest(callback=callback), self.assertRaises(TypeError):
                SecurityPolicy(callback)

    def test_registry_rejects_bad_handler_and_risk(self):
        registry = ToolRegistry(SecurityPolicy(), self.audit)
        with self.assertRaises(TypeError):
            registry.register(Tool("bad_handler", "bad", "read", None))
        with self.assertRaises(ValueError):
            registry.register(Tool("bad_risk", "bad", "unknown", lambda: None))

    def test_execute_does_not_coerce_malformed_falsey_arguments(self):
        registry = ToolRegistry(SecurityPolicy(), self.audit)
        registry.register(Tool("read", "test", "read", lambda: "ok"))
        for bad in ([], False, 0, ""):
            with self.subTest(bad=bad), self.assertRaises(TypeError):
                registry.execute("read", bad)

    def test_none_arguments_remains_empty_object_compatibility(self):
        registry = ToolRegistry(SecurityPolicy(), self.audit)
        registry.register(Tool("read", "test", "read", lambda: "ok"))
        self.assertEqual(registry.execute("read", None), "ok")


    def test_console_approval_prompt_starts_with_newline(self):
        output = io.StringIO()
        with patch("builtins.input", return_value="YES"), redirect_stdout(output):
            approved = SecurityPolicy()._console_approval("write_file", {})
        self.assertTrue(approved)
        self.assertTrue(output.getvalue().startswith("\nGODMAN wants to run: write_file"))


if __name__ == "__main__":
    unittest.main()
