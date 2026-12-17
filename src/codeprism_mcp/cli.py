"""CLI entry point for codeprism-mcp."""

from __future__ import annotations

import argparse
import json
import sys

from .indexer import build_repo_index, find_symbols
from .scanner import scan_repository
from .server import MCPServer


def build_parser() -> argparse.ArgumentParser:
    """Create CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="codeprism-mcp",
        description="Model Context Protocol server and CLI for AST indexing and static security audits.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    serve_p = sub.add_parser("serve", help="Run the JSON-RPC 2.0 MCP server over stdio.")
    serve_p.add_argument("--root", default=".", help="Repository root directory to expose.")

    index_p = sub.add_parser("index", help="Print repository symbol summary or search symbols.")
    index_p.add_argument("--root", default=".", help="Repository root directory.")
    index_p.add_argument("--query", default=None, help="Optional symbol name query.")

    scan_p = sub.add_parser("scan", help="Run static security & secret scan on a repository.")
    scan_p.add_argument("--root", default=".", help="Repository root directory.")
    scan_p.add_argument("--strict", action="store_true", help="Exit 1 if any high-severity findings exist.")

    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI main entry point."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "serve":
        MCPServer(args.root).serve_stdio()
        return 0

    if args.command == "index":
        repo_index = build_repo_index(args.root)
        if args.query is not None:
            print(json.dumps(find_symbols(repo_index, args.query), indent=2))
        else:
            print(json.dumps(repo_index.to_summary(), indent=2))
        return 0

    if args.command == "scan":
        findings = [f.to_dict() for f in scan_repository(args.root)]
        print(json.dumps({"finding_count": len(findings), "findings": findings}, indent=2))
        if args.strict and any(f["severity"] == "high" for f in findings):
            return 1
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
