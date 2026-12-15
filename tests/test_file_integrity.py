"""Tests for bounded workspace file integrity monitoring."""
import tempfile
import unittest
from pathlib import Path

from jarvis.file_integrity import create_baseline, verify_baseline


class FileIntegrityTests(unittest.TestCase):
    def test_clean_workspace_has_no_deltas(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "note.txt").write_text("safe", encoding="utf-8")
            baseline = create_baseline(tmp)
            self.assertEqual(verify_baseline(tmp, baseline),
                             {"added": [], "modified": [], "deleted": []})

    def test_detects_added_modified_and_deleted(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "edit.txt").write_text("before", encoding="utf-8")
            (root / "remove.txt").write_text("gone", encoding="utf-8")
            baseline = create_baseline(root)
            (root / "edit.txt").write_text("after", encoding="utf-8")
            (root / "remove.txt").unlink()
            (root / "new.txt").write_text("new", encoding="utf-8")
            self.assertEqual(verify_baseline(root, baseline),
                             {"added": ["new.txt"], "modified": ["edit.txt"],
                              "deleted": ["remove.txt"]})

    def test_symlink_file_is_not_followed(self):
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as outside:
            secret = Path(outside, "secret.txt")
            secret.write_text("outside", encoding="utf-8")
            link = Path(tmp, "linked.txt")
            try:
                link.symlink_to(secret)
            except (OSError, NotImplementedError):
                self.skipTest("Symlink creation unavailable")
            baseline = create_baseline(tmp)
            self.assertEqual(baseline["files"], {})

    def test_rejects_unsafe_baseline_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            baseline = {"version": 1, "files": {"../outside": "a" * 64}}
            with self.assertRaises(ValueError):
                verify_baseline(tmp, baseline)

    def test_rejects_bad_digest(self):
        with tempfile.TemporaryDirectory() as tmp:
            baseline = {"version": 1, "files": {"file.txt": "not-a-hash"}}
            with self.assertRaises(ValueError):
                verify_baseline(tmp, baseline)

    def test_enforces_file_limit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a").write_text("a", encoding="utf-8")
            (root / "b").write_text("b", encoding="utf-8")
            with self.assertRaises(ValueError):
                create_baseline(root, max_files=1)

    def test_rejects_boolean_limit(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                create_baseline(tmp, max_files=True)


if __name__ == "__main__":
    unittest.main()
