"""AST-based Python and JS/TS repository symbol indexer and import graph analyzer."""

from __future__ import annotations

import ast
from dataclasses import asdict, dataclass, field
from pathlib import Path
import re
from typing import Any

SKIP_DIRS = frozenset({".git", "__pycache__", "node_modules", ".venv", "venv", "dist", "build", ".mypy_cache"})
SUPPORTED_EXTENSIONS = frozenset({".py", ".js", ".ts", ".tsx", ".jsx"})

_JS_SYMBOL_RE = re.compile(
    r"^\s*(?:export\s+)?(?:async\s+)?(?:function|class|interface|type)\s+([A-Za-z_][A-Za-z0-9_]*)"
)
_JS_IMPORT_RE = re.compile(r"""^\s*import\s+.*?\s+from\s+['"]([^'"]+)['"]""")


@dataclass(frozen=True)
class SymbolEntry:
    """Represents a parsed class, function, method, or type definition."""

    name: str
    kind: str
    file: str
    line: int
    end_line: int
    signature: str = ""
    docstring: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize SymbolEntry to a JSON-compatible dictionary."""
        return asdict(self)


@dataclass
class RepoIndex:
    """In-memory index of files, symbols, and imports for a repository root."""

    root: str
    files: list[str] = field(default_factory=list)
    symbols: list[SymbolEntry] = field(default_factory=list)
    imports: dict[str, list[str]] = field(default_factory=dict)
    language_counts: dict[str, int] = field(default_factory=dict)

    def to_summary(self) -> dict[str, Any]:
        """Return compact repository overview metrics."""
        return {
            "root": self.root,
            "file_count": len(self.files),
            "symbol_count": len(self.symbols),
            "languages": dict(self.language_counts),
            "top_imported_modules": _top_imports(self.imports, limit=10),
        }


def _top_imports(imports_by_file: dict[str, list[str]], limit: int = 10) -> list[dict[str, Any]]:
    counts: dict[str, int] = {}
    for modules in imports_by_file.values():
        for mod in modules:
            counts[mod] = counts.get(mod, 0) + 1
    ranked = sorted(counts.items(), key=lambda pair: (-pair[1], pair[0]))[:limit]
    return [{"module": mod, "count": count} for mod, count in ranked]


def iter_source_files(root_dir: str | Path) -> list[Path]:
    """Yield supported source files beneath root_dir while skipping build/VCS directories."""
    root = Path(root_dir).resolve()
    collected: list[Path] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.relative_to(root).parts):
            continue
        if path.suffix.lower() in SUPPORTED_EXTENSIONS:
            collected.append(path)
    return collected


def _format_python_signature(node: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
    args = [arg.arg for arg in node.args.posonlyargs] + [arg.arg for arg in node.args.args]
    if node.args.vararg:
        args.append(f"*{node.args.vararg.arg}")
    args.extend(arg.arg for arg in node.args.kwonlyargs)
    if node.args.kwarg:
        args.append(f"**{node.args.kwarg.arg}")
    prefix = "async def" if isinstance(node, ast.AsyncFunctionDef) else "def"
    return f"{prefix} {node.name}({', '.join(args)})"


def _index_python_file(path: Path, rel_path: str) -> tuple[list[SymbolEntry], list[str]]:
    source = path.read_text(encoding="utf-8", errors="replace")
    try:
        tree = ast.parse(source, filename=rel_path)
    except SyntaxError:
        return [], []

    symbols: list[SymbolEntry] = []
    imports: list[str] = []

    for node in tree.body:
        if isinstance(node, ast.Import):
            imports.extend(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports.append(node.module.split(".")[0])
        elif isinstance(node, ast.ClassDef):
            doc = (ast.get_docstring(node) or "").splitlines()[0] if ast.get_docstring(node) else ""
            symbols.append(
                SymbolEntry(
                    name=node.name,
                    kind="class",
                    file=rel_path,
                    line=node.lineno,
                    end_line=getattr(node, "end_lineno", node.lineno) or node.lineno,
                    signature=f"class {node.name}",
                    docstring=doc[:160],
                )
            )
            for child in node.body:
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    mdoc = (ast.get_docstring(child) or "").splitlines()[0] if ast.get_docstring(child) else ""
                    symbols.append(
                        SymbolEntry(
                            name=f"{node.name}.{child.name}",
                            kind="method",
                            file=rel_path,
                            line=child.lineno,
                            end_line=getattr(child, "end_lineno", child.lineno) or child.lineno,
                            signature=_format_python_signature(child),
                            docstring=mdoc[:160],
                        )
                    )
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            doc = (ast.get_docstring(node) or "").splitlines()[0] if ast.get_docstring(node) else ""
            symbols.append(
                SymbolEntry(
                    name=node.name,
                    kind="function",
                    file=rel_path,
                    line=node.lineno,
                    end_line=getattr(node, "end_lineno", node.lineno) or node.lineno,
                    signature=_format_python_signature(node),
                    docstring=doc[:160],
                )
            )

    return symbols, sorted(set(imports))


def _index_js_file(path: Path, rel_path: str) -> tuple[list[SymbolEntry], list[str]]:
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    symbols: list[SymbolEntry] = []
    imports: list[str] = []
    for line_no, line in enumerate(lines, start=1):
        imp_match = _JS_IMPORT_RE.match(line)
        if imp_match:
            imports.append(imp_match.group(1))
        sym_match = _JS_SYMBOL_RE.match(line)
        if sym_match:
            symbols.append(
                SymbolEntry(
                    name=sym_match.group(1),
                    kind="symbol",
                    file=rel_path,
                    line=line_no,
                    end_line=line_no,
                    signature=line.strip()[:120],
                )
            )
    return symbols, sorted(set(imports))


def build_repo_index(root_dir: str | Path) -> RepoIndex:
    """Index all supported source files beneath root_dir."""
    root = Path(root_dir).resolve()
    index = RepoIndex(root=str(root))

    for file_path in iter_source_files(root):
        rel_path = file_path.relative_to(root).as_posix()
        ext = file_path.suffix.lower()
        index.files.append(rel_path)
        index.language_counts[ext] = index.language_counts.get(ext, 0) + 1

        if ext == ".py":
            syms, imps = _index_python_file(file_path, rel_path)
        else:
            syms, imps = _index_js_file(file_path, rel_path)
        index.symbols.extend(syms)
        if imps:
            index.imports[rel_path] = imps

    return index


def find_symbols(index: RepoIndex, query: str, limit: int = 25) -> list[dict[str, Any]]:
    """Search indexed symbols by case-insensitive substring match."""
    needle = query.strip().lower()
    if not needle:
        return [s.to_dict() for s in index.symbols[:limit]]
    matches = [s.to_dict() for s in index.symbols if needle in s.name.lower()]
    return matches[: max(1, limit)]


def read_symbol_context(
    root_dir: str | Path,
    file_path: str,
    start_line: int,
    end_line: int,
    padding: int = 3,
) -> str:
    """Safely read numbered source lines around a symbol inside root_dir."""
    root = Path(root_dir).resolve()
    target = (root / file_path).resolve()
    if not target.is_relative_to(root):
        raise PermissionError(f"Path '{file_path}' escapes repository root.")
    if not target.is_file():
        raise FileNotFoundError(f"File not found: {file_path}")
    lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
    lo = max(0, start_line - 1 - padding)
    hi = min(len(lines), end_line + padding)
    return "\n".join(f"{idx + 1}: {lines[idx]}" for idx in range(lo, hi))
