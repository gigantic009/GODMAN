"""Regression checks for common documentation rendering defects."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


class DocumentationFormattingTests(unittest.TestCase):
    def test_security_tool_list_has_real_markdown_line_breaks(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("- `run_endpoint_checkup`", readme)
        self.assertIn("- `collect_windows_security_posture`", readme)
        self.assertNotIn(r"\n- `collect_windows_security_posture`", readme)

    def test_command_list_has_real_markdown_line_breaks(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("- `/checkup`", readme)
        self.assertIn("- `/posture`", readme)
        self.assertNotIn(r"\n- `/posture`", readme)

    def test_coverage_matrix_heading_is_separated(self):
        matrix = (ROOT / "docs" / "REQUESTED_FEATURE_COVERAGE.md").read_text(encoding="utf-8")
        self.assertIn("|\n\n## Build order and release gates", matrix)
        self.assertNotIn(r"|\n\n## Build order and release gates", matrix)


if __name__ == "__main__":
    unittest.main()