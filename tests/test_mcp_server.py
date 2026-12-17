"""Integration tests for MCP JSON-RPC 2.0 stdio server and CLI."""

from __future__ import annotations

import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from codeprism_mcp.cli import main as cli_main
from codeprism_mcp.server import MCPServer


class TestMCPServer(unittest.TestCase):
    def test_stdio_jsonrpc_lifecycle(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "repo_summary", "arguments": {}},
            },
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "find_symbol", "arguments": {"query": "MCPServer"}},
            },
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {"name": "scan_security", "arguments": {}},
            },
            {"jsonrpc": "2.0", "id": 6, "method": "unknown/method"},
        ]

        stdin = io.StringIO("\n".join(json.dumps(r) for r in requests) + "\n")
        stdout = io.StringIO()
        MCPServer(repo_root).serve_stdio(stdin=stdin, stdout=stdout)

        responses = [json.loads(line) for line in stdout.getvalue().splitlines() if line.strip()]
        # Notification produces no response -> 6 responses total
        self.assertEqual(len(responses), 6)

        self.assertEqual(responses[0]["result"]["serverInfo"]["name"], "codeprism-mcp")
        tool_names = [t["name"] for t in responses[1]["result"]["tools"]]
        self.assertIn("scan_security", tool_names)

        summary = json.loads(responses[2]["result"]["content"][0]["text"])
        self.assertGreaterEqual(summary["file_count"], 5)

        symbols = json.loads(responses[3]["result"]["content"][0]["text"])
        self.assertTrue(any(s["name"] == "MCPServer" for s in symbols))

        sec = json.loads(responses[4]["result"]["content"][0]["text"])
        self.assertEqual(sec["finding_count"], 0)

        self.assertEqual(responses[5]["error"]["code"], -32601)

    def test_cli_index_and_scan_strict(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        self.assertEqual(cli_main(["index", "--root", str(repo_root)]), 0)
        self.assertEqual(cli_main(["scan", "--root", str(repo_root), "--strict"]), 0)

        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.py"
            bad.write_text("x = " + "ev" + "al('2+2')\n", encoding="utf-8")
            self.assertEqual(cli_main(["scan", "--root", tmp, "--strict"]), 1)


if __name__ == "__main__":
    unittest.main()
