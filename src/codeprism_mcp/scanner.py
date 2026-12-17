"""Static security and hardcoded-secret scanner for source repositories."""

from __future__ import annotations

import ast
from dataclasses import asdict, dataclass
from pathlib import Path
import re
from typing import Any

from .indexer import iter_source_files


@dataclass(frozen=True)
class SecurityFinding:
    """Represents a static security or secret detection finding."""

    rule_id: str
    severity: str
    file: str
    line: int
    message: str
    snippet: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize finding to a JSON-compatible dictionary."""
        return asdict(self)


_SECRET_PATTERNS: tuple[tuple[str, str, re.Pattern[str], str], ...] = (
    (
        "SEC001",
        "high",
        re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
        "Potential hardcoded OpenAI/API secret key.",
    ),
    (
        "SEC002",
        "high",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "Potential hardcoded AWS Access Key ID.",
    ),
    (
        "SEC003",
        "high",
        re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
        "Potential hardcoded GitHub Personal Access Token.",
    ),
    (
        "SEC004",
        "high",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        "Private key material detected in source file.",
    ),
)

_DANGEROUS_PYTHON_CALLS: dict[str, tuple[str, str, str]] = {
    "eval": ("AST001", "high", "Dynamic eval() call can execute arbitrary code."),
    "exec": ("AST002", "high", "Dynamic exec() call can execute arbitrary code."),
    "pickle.loads": ("AST003", "medium", "Untrusted pickle.loads() deserialization risk."),
    "yaml.load": ("AST004", "medium", "yaml.load() without SafeLoader can execute arbitrary objects."),
}


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
        return f"{node.value.id}.{node.attr}"
    return ""


def _scan_python_ast(source: str, rel_path: str) -> list[SecurityFinding]:
    try:
        tree = ast.parse(source, filename=rel_path)
    except SyntaxError:
        return []

    findings: list[SecurityFinding] = []
    lines = source.splitlines()

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = _call_name(node.func)
        if name in _DANGEROUS_PYTHON_CALLS:
            rule_id, severity, msg = _DANGEROUS_PYTHON_CALLS[name]
            line_text = lines[node.lineno - 1].strip() if 0 < node.lineno <= len(lines) else ""
            findings.append(
                SecurityFinding(
                    rule_id=rule_id,
                    severity=severity,
                    file=rel_path,
                    line=node.lineno,
                    message=msg,
                    snippet=line_text[:160],
                )
            )
        if name.startswith("subprocess."):
            for kw in node.keywords:
                if (
                    kw.arg == "shell"
                    and isinstance(kw.value, ast.Constant)
                    and kw.value.value is True
                ):
                    line_text = lines[node.lineno - 1].strip() if 0 < node.lineno <= len(lines) else ""
                    findings.append(
                        SecurityFinding(
                            rule_id="AST005",
                            severity="high",
                            file=rel_path,
                            line=node.lineno,
                            message="subprocess called with shell=True (command injection risk).",
                            snippet=line_text[:160],
                        )
                    )
    return findings


def scan_repository(root_dir: str | Path) -> list[SecurityFinding]:
    """Scan supported source files under root_dir for hardcoded secrets and risky calls."""
    root = Path(root_dir).resolve()
    findings: list[SecurityFinding] = []

    for file_path in iter_source_files(root):
        rel_path = file_path.relative_to(root).as_posix()
        source = file_path.read_text(encoding="utf-8", errors="replace")
        for line_no, line in enumerate(source.splitlines(), start=1):
            for rule_id, severity, pattern, msg in _SECRET_PATTERNS:
                if pattern.search(line):
                    findings.append(
                        SecurityFinding(
                            rule_id=rule_id,
                            severity=severity,
                            file=rel_path,
                            line=line_no,
                            message=msg,
                            snippet="[redacted match]",
                        )
                    )
        if file_path.suffix.lower() == ".py":
            findings.extend(_scan_python_ast(source, rel_path))

    return findings
