# codeprism-mcp

**Zero-dependency Model Context Protocol (MCP) server for AST symbol indexing, dependency graphs, and static security auditing.**

`codeprism-mcp` exposes your local codebase to any MCP-compatible AI client (Claude Desktop, Cursor, VS Code, or custom agents) over standard JSON-RPC 2.0 `stdio` using only the Python standard library.

---

## Exposed MCP Tools

| Tool | Purpose |
| --- | --- |
| `repo_summary` | Returns language breakdown, file & symbol counts, and top imported modules |
| `find_symbol` | Searches indexed Python classes/methods/functions and JS/TS symbols |
| `read_symbol_context` | Safely reads numbered source lines confined to the repository root |
| `dependency_graph` | Returns module imports grouped by file |
| `scan_security` | Audits source files for hardcoded secrets (`SEC001`-`SEC004`) and risky Python AST calls (`eval`, `exec`, `pickle.loads`, `yaml.load`, `subprocess(..., shell=True)`) |

---

## Quick Start

```bash
pip install -e .
```

### Run as an MCP stdio server

```bash
codeprism-mcp serve --root /path/to/your/repo
```

Example MCP client config (`mcpServers`):

```json
{
  "mcpServers": {
    "codeprism": {
      "command": "python",
      "args": ["-m", "codeprism_mcp", "serve", "--root", "."]
    }
  }
}
```

### Run from CLI

```bash
PYTHONPATH=src python -m codeprism_mcp index --root .
PYTHONPATH=src python -m codeprism_mcp index --root . --query MCPServer
PYTHONPATH=src python -m codeprism_mcp scan --root . --strict
```

---

## Running Tests

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

---

## License

MIT — see [LICENSE](LICENSE).
