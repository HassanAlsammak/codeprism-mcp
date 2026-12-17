"""Unit tests for repository AST indexing, symbol search, and context reading."""

from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from codeprism_mcp.indexer import build_repo_index, find_symbols, read_symbol_context


class TestIndexer(unittest.TestCase):
    def test_indexes_python_and_typescript_symbols_and_imports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text(
                "import json\n"
                "from pathlib import Path\n\n"
                "class Engine:\n"
                "    \"\"\"Core engine.\"\"\"\n"
                "    def run(self, item: str) -> str:\n"
                "        return item\n\n"
                "def helper(x: int) -> int:\n"
                "    return x + 1\n",
                encoding="utf-8",
            )
            (root / "web.ts").write_text(
                "import { useState } from 'react';\n"
                "export async function fetchStatus() { return true; }\n",
                encoding="utf-8",
            )

            idx = build_repo_index(root)
            summary = idx.to_summary()
            self.assertEqual(summary["file_count"], 2)
            self.assertEqual(summary["languages"], {".py": 1, ".ts": 1})
            self.assertIn("json", idx.imports["app.py"])
            self.assertIn("react", idx.imports["web.ts"])

            matches = find_symbols(idx, "Engine")
            names = [m["name"] for m in matches]
            self.assertIn("Engine", names)
            self.assertIn("Engine.run", names)

            ts_matches = find_symbols(idx, "fetchStatus")
            self.assertEqual(len(ts_matches), 1)

            snippet = read_symbol_context(root, "app.py", 4, 7, padding=0)
            self.assertIn("4: class Engine:", snippet)

            with self.assertRaises(PermissionError):
                read_symbol_context(root, "../outside.py", 1, 2)


if __name__ == "__main__":
    unittest.main()
