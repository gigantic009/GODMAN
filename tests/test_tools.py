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

    def test_read_policy_rejects_unknown_risk_before_fast_path(self):
        policy = SecurityPolicy(lambda *_: True)
        with self.assertRaisesRegex(ValueError, "Unknown risk class"):
            policy.authorize("read", {}, risk="unknown")

    def test_policy_rejects_non_callable_approval_callback(self):
        with self.assertRaisesRegex(TypeError, "must be callable"):
            SecurityPolicy(approval_callback=False)

    def test_policy_rejects_non_dict_arguments(self):
        policy = SecurityPolicy(lambda *_: True)
        for malformed in ([], "", 0, False):
            with self.subTest(arguments=malformed):
                with self.assertRaisesRegex(TypeError, "dictionary"):
                    policy.authorize("read", malformed, risk="read")

    def test_approval_callback_must_return_exact_boolean(self):
        for malformed in ("false", 1, object()):
            with self.subTest(decision=type(malformed).__name__):
                policy = SecurityPolicy(lambda *_args, value=malformed: value)
                with self.assertRaisesRegex(TypeError, "must return a boolean"):
                    policy.authorize("write", {}, risk="write")

    def test_explicit_false_callback_denies(self):
        policy = SecurityPolicy(lambda *_: False)
        with self.assertRaises(ApprovalRequired):
            policy.authorize("write", {}, risk="write")

    def test_explicit_true_callback_approves(self):
        policy = SecurityPolicy(lambda *_: True)
        self.assertIsNone(policy.authorize("write", {}, risk="write"))

    def test_workspace_path_traversal_is_rejected(self):
        with self.assertRaises(ValueError):
            list_workspace_files(str(self.root), "../")
        with self.assertRaises(ValueError):
            read_workspace_file(str(self.root), "../secret.txt")

    def test_create_file_never_overwrites(self):
        create_workspace_file(str(self.root), "notes/one.txt", "hello")
        with self.assertRaises(FileExistsError):
            create_workspace_file(str(self.root), "notes/one.txt", "replace")


if __name__ == "__main__":
    unittest.main()
