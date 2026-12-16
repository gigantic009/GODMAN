import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from jarvis.security import ApprovalRequired, AuditLog, SecurityPolicy
from jarvis.tools import Tool, ToolRegistry, list_workspace_files, read_workspace_file, create_workspace_file


class ToolTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.audit = AuditLog(self.root / "audit.sqlite3")

    def tearDown(self):
        self.temp.cleanup()

    def test_read_tool_does_not_need_approval(self):
        registry = ToolRegistry(SecurityPolicy(lambda *_: False), self.audit)
        registry.register(Tool("read", "test", "read", lambda: "ok"))
        self.assertEqual(registry.execute("read"), "ok")

    def test_write_tool_requires_approval(self):
        registry = ToolRegistry(SecurityPolicy(lambda *_: False), self.audit)
        registry.register(Tool("write", "test", "write", lambda: "written"))
        with self.assertRaises(ApprovalRequired):
            registry.execute("write")
        self.assertEqual(self.audit.recent()[0]["outcome"], "denied")

    def test_workspace_path_traversal_is_rejected(self):
        with self.assertRaises(ValueError):
            list_workspace_files(str(self.root), "../")
        with self.assertRaises(ValueError):
            read_workspace_file(str(self.root), "../secret.txt")

    def test_create_file_never_overwrites(self):
        create_workspace_file(str(self.root), "notes/one.txt", "hello")
        with self.assertRaises(FileExistsError):
            create_workspace_file(str(self.root), "notes/one.txt", "replace")

    def test_registry_rejects_unknown_risk_and_non_callable_handler(self):
        registry = ToolRegistry(SecurityPolicy(lambda *_: True), self.audit)
        with self.assertRaises(ValueError):
            registry.register(Tool("bad_risk", "test", "unknown", lambda: None))
        with self.assertRaises(TypeError):
            registry.register(Tool("bad_handler", "test", "read", None))

    def test_execution_rejects_falsey_non_dict_arguments(self):
        registry = ToolRegistry(SecurityPolicy(lambda *_: True), self.audit)
        registry.register(Tool("safe_read", "test", "read", lambda: "ok"))
        for malformed in ([], "", 0, False):
            with self.subTest(arguments=malformed):
                with self.assertRaises(TypeError):
                    registry.execute("safe_read", malformed)

    def test_registry_rejects_malformed_tool_name_and_schema(self):
        registry = ToolRegistry(SecurityPolicy(lambda *_: True), self.audit)
        with self.assertRaises(ValueError):
            registry.register(Tool("Bad Name", "test", "read", lambda: None))
        with self.assertRaises(TypeError):
            registry.register(Tool("bad_schema", "test", "read", lambda: None, []))


    def test_execution_enforces_registered_schema_before_handler(self):
        approvals = []
        calls = []
        registry = ToolRegistry(SecurityPolicy(lambda *args: approvals.append(args) or True), self.audit)
        schema = {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["safe", "strict"]},
                "count": {"type": "integer", "minimum": 1, "maximum": 5},
                "labels": {"type": "array", "items": {"type": "string"}, "maxItems": 2},
            },
            "required": ["mode", "count"],
            "additionalProperties": False,
        }
        registry.register(Tool("validated_action", "test", "write",
                               lambda **kwargs: calls.append(kwargs) or "ok", schema))

        self.assertEqual(registry.execute("validated_action", {"mode": "safe", "count": 2}), "ok")
        self.assertEqual(len(approvals), 1)
        self.assertEqual(len(calls), 1)

        invalid_arguments = [
            {"mode": "safe"},  # missing required field
            {"mode": "safe", "count": "2"},  # wrong nested type
            {"mode": "unsafe", "count": 2},  # enum violation
            {"mode": "safe", "count": 6},  # numeric bound
            {"mode": "safe", "count": 2, "extra": True},  # unknown property
            {"mode": "safe", "count": 2, "labels": ["a", 3]},  # nested array item
            {"mode": "safe", "count": 2, "labels": ["a", "b", "c"]},  # array bound
        ]
        for arguments in invalid_arguments:
            with self.subTest(arguments=arguments):
                with self.assertRaises(ValueError):
                    registry.execute("validated_action", arguments)
        self.assertEqual(len(approvals), 1, "invalid arguments must not trigger approval")
        self.assertEqual(len(calls), 1, "invalid arguments must never reach the handler")
        self.assertEqual(self.audit.recent()[0]["outcome"], "invalid_arguments")
        self.assertEqual(self.audit.recent()[0]["details"], "ValueError")

    def test_schema_rejects_non_finite_and_contradictory_bounds(self):
        registry = ToolRegistry(SecurityPolicy(lambda *_: True), self.audit)
        invalid_schemas = [
            {"type": "object", "properties": {"n": {"type": "number", "minimum": float("nan")}},
             "required": ["n"], "additionalProperties": False},
            {"type": "object", "properties": {"n": {"type": "number", "maximum": float("inf")}},
             "required": ["n"], "additionalProperties": False},
            {"type": "object", "properties": {"s": {"type": "string", "minLength": 5, "maxLength": 2}},
             "required": ["s"], "additionalProperties": False},
            {"type": "object", "properties": {"items": {"type": "array", "items": {"type": "string"},
                                                               "minItems": -1}},
             "required": ["items"], "additionalProperties": False},
        ]
        for index, schema in enumerate(invalid_schemas):
            with self.subTest(schema=schema):
                with self.assertRaises((TypeError, ValueError)):
                    registry.register(Tool(f"bad_bounds_{index}", "test", "read", lambda **_: None, schema))

    def test_execution_rejects_non_finite_numbers(self):
        registry = ToolRegistry(SecurityPolicy(lambda *_: True), self.audit)
        schema = {"type": "object", "properties": {"value": {"type": "number"}},
                  "required": ["value"], "additionalProperties": False}
        calls = []
        registry.register(Tool("finite_number", "test", "read",
                               lambda **kwargs: calls.append(kwargs), schema))
        for value in (float("nan"), float("inf"), float("-inf")):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    registry.execute("finite_number", {"value": value})
        self.assertEqual(calls, [])

    def test_schema_rejects_unsupported_keywords(self):
        registry = ToolRegistry(SecurityPolicy(lambda *_: True), self.audit)
        schema = {"type": "object", "properties": {}, "additionalProperties": False,
                  "patternProperties": {}}
        with self.assertRaises(ValueError):
            registry.register(Tool("unsupported_schema", "test", "read", lambda: None, schema))


    def test_schema_rejects_type_incompatible_constraints(self):
        registry = ToolRegistry(SecurityPolicy(lambda *_: True), self.audit)
        invalid_schemas = [
            {"type": "string", "minimum": 1},
            {"type": "integer", "minLength": 1},
            {"type": "boolean", "maxItems": 2},
            {"type": "array", "items": {"type": "string"}, "maximum": 10},
            {"type": "object", "properties": {}, "required": [], "minItems": 1},
        ]
        for index, schema in enumerate(invalid_schemas):
            with self.subTest(schema=schema):
                root = {"type": "object", "properties": {"value": schema},
                        "required": ["value"], "additionalProperties": False}
                with self.assertRaises(ValueError):
                    registry.register(Tool(f"misplaced_{index}", "test", "read", lambda **_: None, root))


if __name__ == "__main__":
    unittest.main()
