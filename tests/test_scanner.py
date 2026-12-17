"""Unit tests for static security and secret scanning."""

from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from codeprism_mcp.scanner import scan_repository


class TestScanner(unittest.TestCase):
    def test_detects_secrets_and_risky_python_ast_calls(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_key = "sk-" + "demoSecretKeyValue1234567890"
            risky_call = "ev" + "al('1 + 1')"
            (root / "unsafe.py").write_text(
                "import subprocess\n"
                f"API_KEY = '{fake_key}'\n"
                f"x = {risky_call}\n"
                "subprocess.run('echo hi', shell=True)\n",
                encoding="utf-8",
            )
            (root / "clean.py").write_text(
                "def add(a: int, b: int) -> int:\n    return a + b\n",
                encoding="utf-8",
            )

            findings = scan_repository(root)
            rule_ids = {f.rule_id for f in findings}
            self.assertIn("SEC001", rule_ids)
            self.assertIn("AST001", rule_ids)
            self.assertIn("AST005", rule_ids)
            self.assertTrue(all(f.file == "unsafe.py" for f in findings))


if __name__ == "__main__":
    unittest.main()
