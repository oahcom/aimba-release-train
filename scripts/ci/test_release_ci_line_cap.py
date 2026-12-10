#!/usr/bin/env python3
"""Guardrail test enforcing the <=1,000-line single-file cap across scripts/ci/*.py."""
from __future__ import annotations

import unittest
from pathlib import Path

CI_DIR = Path(__file__).resolve().parent
MAX_LINES_PER_FILE = 1000


class ReleaseCILineCapTests(unittest.TestCase):
    def test_no_scripts_ci_python_file_exceeds_1000_lines(self) -> None:
        violations: list[str] = []
        for py_file in sorted(CI_DIR.glob("*.py")):
            line_count = len(py_file.read_text(encoding="utf-8").splitlines())
            if line_count > MAX_LINES_PER_FILE:
                violations.append(f"{py_file.name}: {line_count} lines (> {MAX_LINES_PER_FILE})")
        self.assertEqual(
            violations,
            [],
            f"Files exceeding {MAX_LINES_PER_FILE}-line cap: {', '.join(violations)}",
        )


if __name__ == "__main__":
    unittest.main()
