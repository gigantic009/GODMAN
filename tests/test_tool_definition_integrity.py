"""Regression tests for immutable, integrity-pinned tool definitions."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from jarvis.tools import Tool, ToolRegistry
from jarvis.security import AuditLog, SecurityPolicy


class ToolDefinitionIntegrityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.registry = ToolRegistry(
            SecurityPolicy(lambda _name, _args: True),
            AuditLog(self.root / "audit.sqlite3"),
        )

    def tearDown(self):
        self.temp.cleanup()

    def make_tool(self, parameters=None, handler=None):
        return Tool(
            "safe_read",
            "Read harmless fixture data.",
            "read",
            handler or (lambda: "ok"),
            parameters or {
                "type": "object",
                "properties": {},
                "additionalProperties": False,
            },
        )

    def test_registration_copies_caller_schema(self):
        schema = {"type": "object", "properties": {}, "additionalProperties": False}
        self.registry.register(self.make_tool(schema))
        schema["additionalProperties"] = True
        self.assertEqual(self.registry.execute("safe_read"), "ok")

    def test_model_schema_is_detached(self):
        self.registry.register(self.make_tool())
        self.registry.model_tools()[0]["parameters"]["additionalProperties"] = True
        self.assertEqual(self.registry.execute("safe_read"), "ok")

    def test_internal_schema_drift_fails_closed_before_handler(self):
        called = []
        self.registry.register(self.make_tool(handler=lambda: called.append(True)))
        self.registry._tools["safe_read"].parameters["additionalProperties"] = True
        with self.assertRaisesRegex(PermissionError, "definition changed"):
            self.registry.execute("safe_read")
        self.assertEqual(called, [])

    def test_description_or_risk_drift_detected(self):
        self.registry.register(self.make_tool())
        original = self.registry._tools["safe_read"]
        self.registry._tools["safe_read"] = Tool(
            original.name, original.description, "system",
            original.handler, original.parameters,
        )
        with self.assertRaisesRegex(PermissionError, "definition changed"):
            self.registry.execute("safe_read")


if __name__ == "__main__":
    unittest.main()
