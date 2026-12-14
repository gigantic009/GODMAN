import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from jarvis.security import AuditLog, SecurityPolicy
from jarvis.tools import Tool, ToolRegistry


class ToolExecutionEnvelopeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.audit = AuditLog(Path(self.temp.name) / "audit.sqlite3")
        self.registry = ToolRegistry(SecurityPolicy(lambda *_: True), self.audit)

    def tearDown(self):
        self.temp.cleanup()

    def test_falsy_non_dict_arguments_are_not_coerced_to_empty_object(self):
        self.registry.register(Tool("read", "test", "read", lambda: "ok"))
        for malformed in ([], "", 0, False):
            with self.subTest(arguments=malformed):
                with self.assertRaises(TypeError):
                    self.registry.execute("read", malformed)

    def test_non_string_argument_keys_are_rejected_before_handler(self):
        called = []
        self.registry.register(Tool("read", "test", "read", lambda **kwargs: called.append(kwargs)))
        with self.assertRaises(TypeError):
            self.registry.execute("read", {1: "bad"})
        self.assertEqual(called, [])

    def test_padded_tool_name_is_rejected(self):
        self.registry.register(Tool("read", "test", "read", lambda: "ok"))
        with self.assertRaises(ValueError):
            self.registry.execute(" read ")

    def test_unknown_risk_class_is_rejected_at_registration(self):
        with self.assertRaises(ValueError):
            self.registry.register(Tool("unknown-risk", "test", "admin", lambda: "bad"))

    def test_non_callable_handler_is_rejected_at_registration(self):
        with self.assertRaises(TypeError):
            self.registry.register(Tool("broken", "test", "read", None))


if __name__ == "__main__":
    unittest.main()
