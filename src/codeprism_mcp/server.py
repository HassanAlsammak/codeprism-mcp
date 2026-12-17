"""Model Context Protocol (MCP) JSON-RPC 2.0 stdio server for codebase intelligence."""

from __future__ import annotations

import json
from pathlib import Path
import sys
from typing import Any, TextIO

from .indexer import build_repo_index, find_symbols, read_symbol_context
from .scanner import scan_repository

PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "codeprism-mcp"
SERVER_VERSION = "0.1.0"

TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "repo_summary",
        "description": "Index the repository and return language counts, symbol totals, and top imports.",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "name": "find_symbol",
        "description": "Search indexed Python/JS/TS classes, functions, methods, and types by name.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Substring to match against symbol names."},
                "limit": {"type": "integer", "default": 25},
            },
            "required": ["query"],
            "additionalProperties": False,
        },
    },
    {
        "name": "read_symbol_context",
        "description": "Read numbered source lines around a file range inside the repository.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "file": {"type": "string"},
                "start_line": {"type": "integer"},
                "end_line": {"type": "integer"},
                "padding": {"type": "integer", "default": 3},
            },
            "required": ["file", "start_line", "end_line"],
            "additionalProperties": False,
        },
    },
    {
        "name": "dependency_graph",
        "description": "Return imported modules grouped by source file.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "file": {"type": "string", "description": "Optional relative file path filter."}
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "scan_security",
        "description": "Scan the repository for hardcoded secrets and risky AST constructs.",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
]


class MCPServer:
    """Handles MCP JSON-RPC 2.0 messages for a target repository root."""

    def __init__(self, root_dir: str | Path) -> None:
        self.root_dir = Path(root_dir).resolve()

    def handle_message(self, message: dict[str, Any]) -> dict[str, Any] | None:
        """Process one JSON-RPC 2.0 request/notification and return a response or None."""
        req_id = message.get("id")
        method = message.get("method")
        params = message.get("params") or {}

        # Notifications have no `id` and expect no reply.
        if req_id is None:
            return None

        if method == "initialize":
            return self._ok(
                req_id,
                {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                },
            )
        if method == "ping":
            return self._ok(req_id, {})
        if method == "tools/list":
            return self._ok(req_id, {"tools": TOOL_DEFINITIONS})
        if method == "tools/call":
            return self._handle_tool_call(req_id, params)

        return self._error(req_id, -32601, f"Method not found: {method}")

    def _handle_tool_call(self, req_id: Any, params: dict[str, Any]) -> dict[str, Any]:
        tool_name = params.get("name")
        args = params.get("arguments") or {}
        if not isinstance(tool_name, str) or not isinstance(args, dict):
            return self._error(req_id, -32602, "Invalid params for tools/call.")

        try:
            payload = self._dispatch_tool(tool_name, args)
            text = payload if isinstance(payload, str) else json.dumps(payload, indent=2, ensure_ascii=False)
            return self._ok(
                req_id,
                {"content": [{"type": "text", "text": text}], "isError": False},
            )
        except KeyError:
            return self._error(req_id, -32602, f"Unknown tool: {tool_name}")
        except Exception as exc:
            return self._ok(
                req_id,
                {"content": [{"type": "text", "text": f"{type(exc).__name__}: {exc}"}], "isError": True},
            )

    def _dispatch_tool(self, name: str, args: dict[str, Any]) -> Any:
        if name == "repo_summary":
            return build_repo_index(self.root_dir).to_summary()
        if name == "find_symbol":
            query = str(args.get("query", ""))
            limit = int(args.get("limit", 25))
            index = build_repo_index(self.root_dir)
            return find_symbols(index, query=query, limit=limit)
        if name == "read_symbol_context":
            return read_symbol_context(
                self.root_dir,
                file_path=str(args["file"]),
                start_line=int(args["start_line"]),
                end_line=int(args["end_line"]),
                padding=int(args.get("padding", 3)),
            )
        if name == "dependency_graph":
            index = build_repo_index(self.root_dir)
            file_filter = args.get("file")
            if file_filter:
                return {str(file_filter): index.imports.get(str(file_filter), [])}
            return index.imports
        if name == "scan_security":
            findings = [f.to_dict() for f in scan_repository(self.root_dir)]
            return {"finding_count": len(findings), "findings": findings}
        raise KeyError(name)

    def serve_stdio(self, stdin: TextIO | None = None, stdout: TextIO | None = None) -> None:
        """Read newline-delimited JSON-RPC 2.0 requests from stdin and write responses to stdout."""
        in_stream = stdin or sys.stdin
        out_stream = stdout or sys.stdout

        for raw_line in in_stream:
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                request = json.loads(stripped)
            except json.JSONDecodeError as exc:
                err = self._error(None, -32700, f"Parse error: {exc}")
                out_stream.write(json.dumps(err) + "\n")
                out_stream.flush()
                continue

            if not isinstance(request, dict):
                err = self._error(None, -32600, "Invalid Request: expected JSON object.")
                out_stream.write(json.dumps(err) + "\n")
                out_stream.flush()
                continue

            response = self.handle_message(request)
            if response is not None:
                out_stream.write(json.dumps(response, ensure_ascii=False) + "\n")
                out_stream.flush()

    @staticmethod
    def _ok(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    @staticmethod
    def _error(req_id: Any, code: int, message: str) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}
