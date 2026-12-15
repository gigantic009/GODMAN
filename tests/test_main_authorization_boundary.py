import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from jarvis.security import SecurityPolicy, AuditLog
from jarvis.tools import Tool, ToolRegistry


class AuthorizationBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.audit = AuditLog(Path(self.temp.name) / "audit.sqlite3")

    def tearDown(self):
        self.temp.cleanup()

    def test_unknown_risk_cannot_use_read_fast_path(self):
        policy = SecurityPolicy(lambda *_: True)
        with self.assertRaises(ValueError):
            policy.authorize("read_tool", {}, risk="unknown")

    def test_malformed_arguments_rejected_before_read_bypass(self):
        policy = SecurityPolicy(lambda *_: True)
        with self.assertRaises(TypeError):
            policy.authorize("read_tool", [], risk="read")

    def test_invalid_falsey_callback_does_not_fall_back_to_console(self):
        with self.assertRaises(TypeError):
            SecurityPolicy(False)

    def test_registry_rejects_non_tool_registration(self):
        registry = ToolRegistry(SecurityPolicy(lambda *_: True), self.audit)
        with self.assertRaises(TypeError):
            registry.register({"name": "tool"})

    def test_registry_rejects_empty_description(self):
        registry = ToolRegistry(SecurityPolicy(lambda *_: True), self.audit)
        with self.assertRaises(ValueError):
            registry.register(Tool("tool", " ", "read", lambda: None))

    def test_registry_rejects_malformed_schema_required_field(self):
        registry = ToolRegistry(SecurityPolicy(lambda *_: True), self.audit)
        bad_schema = {"type": "object", "properties": {"path": {"type": "string"}}, "required": "path"}
        with self.assertRaises(ValueError):
            registry.register(Tool("tool", "test", "read", lambda path: None, bad_schema))

    def test_registry_rejects_required_name_missing_from_properties(self):
        registry = ToolRegistry(SecurityPolicy(lambda *_: True), self.audit)
        bad_schema = {"type": "object", "properties": {}, "required": ["path"]}
        with self.assertRaises(ValueError):
            registry.register(Tool("tool", "test", "read", lambda path: None, bad_schema))

    def test_unknown_risk_tool_registration_is_rejected(self):
        registry = ToolRegistry(SecurityPolicy(lambda *_: True), self.audit)
        with self.assertRaises(ValueError):
            registry.register(Tool("tool", "test", "unknown", lambda: None))

    def test_registry_rejects_non_callable_handler(self):
        registry = ToolRegistry(SecurityPolicy(lambda *_: True), self.audit)
        with self.assertRaises(TypeError):
            registry.register(Tool("tool", "test", "read", None))

    def test_execution_rejects_falsey_non_dict_arguments(self):
        registry = ToolRegistry(SecurityPolicy(lambda *_: True), self.audit)
        registry.register(Tool("tool", "test", "read", lambda: "ok"))
        for malformed in ([], "", 0, False):
            with self.subTest(arguments=malformed):
                with self.assertRaises(TypeError):
                    registry.execute("tool", malformed)

    def test_valid_read_tool_still_runs_without_approval(self):
        registry = ToolRegistry(SecurityPolicy(lambda *_: False), self.audit)
        registry.register(Tool("read_tool", "test", "read", lambda: "ok"))
        self.assertEqual(registry.execute("read_tool"), "ok")


if __name__ == "__main__":
    unittest.main()
