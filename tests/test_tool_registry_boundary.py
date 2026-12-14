"""Regression tests for explicit tool-registration and schema boundaries."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from jarvis.security import AuditLog, SecurityPolicy
from jarvis.tools import Tool, ToolRegistry


def schema():
    return {
        "type": "object",
        "properties": {"value": {"type": "string"}},
        "required": ["value"],
        "additionalProperties": False,
    }


class ToolRegistryBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.registry = ToolRegistry(
            SecurityPolicy(lambda *_: True),
            AuditLog(Path(self.temp.name) / "audit.sqlite3"),
        )

    def tearDown(self):
        self.temp.cleanup()

    def tool(self, **overrides):
        fields = {
            "name": "safe_tool",
            "description": "A bounded test tool.",
            "risk": "read",
            "handler": lambda value: value,
            "parameters": schema(),
        }
        fields.update(overrides)
        return Tool(**fields)

    def test_unknown_risk_rejected_at_registration(self):
        with self.assertRaises(ValueError):
            self.registry.register(self.tool(risk="unknown"))

    def test_unpadded_and_bounded_name_required(self):
        for name in ("", " safe", "safe ", "x" * 129):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.registry.register(self.tool(name=name))

    def test_non_callable_handler_rejected(self):
        with self.assertRaises(ValueError):
            self.registry.register(self.tool(handler=None))

    def test_schema_must_disallow_additional_properties(self):
        invalid = schema()
        invalid["additionalProperties"] = True
        with self.assertRaises(ValueError):
            self.registry.register(self.tool(parameters=invalid))

    def test_required_fields_must_exist_in_properties(self):
        invalid = schema()
        invalid["required"] = ["missing"]
        with self.assertRaises(ValueError):
            self.registry.register(self.tool(parameters=invalid))

    def test_schema_snapshot_isolated_from_registration_caller(self):
        external_schema = schema()
        self.registry.register(self.tool(parameters=external_schema))
        external_schema["properties"]["value"]["type"] = "integer"
        self.assertEqual(
            self.registry.model_tools()[0]["parameters"]["properties"]["value"]["type"],
            "string",
        )

    def test_model_schema_output_cannot_mutate_registry(self):
        self.registry.register(self.tool())
        exposed = self.registry.model_tools()
        exposed[0]["parameters"]["properties"]["value"]["type"] = "integer"
        self.assertEqual(
            self.registry.model_tools()[0]["parameters"]["properties"]["value"]["type"],
            "string",
        )

    def test_duplicate_registration_rejected(self):
        self.registry.register(self.tool())
        with self.assertRaises(ValueError):
            self.registry.register(self.tool())

    def test_falsy_non_dict_arguments_are_not_silently_replaced(self):
        self.registry.register(self.tool())
        with self.assertRaises(ValueError):
            self.registry.execute("safe_tool", [])
        self.assertEqual(self.registry.audit.recent(1)[0]["outcome"], "error")


if __name__ == "__main__":
    unittest.main()
