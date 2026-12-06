"""AST-based detector for insecure Python patterns.

Using AST instead of regex means we match real calls, not strings in
comments — dramatically fewer false positives.
"""
from __future__ import annotations

import ast
from pathlib import Path

from ..models import Finding, Severity
from .base import Scanner

DANGEROUS_CALLS: dict[str, tuple[str, Severity, str]] = {
    "eval": ("PY-EVAL", Severity.HIGH, "Avoid eval(); use ast.literal_eval or explicit parsing."),
    "exec": ("PY-EXEC", Severity.HIGH, "Avoid exec(); refactor to explicit code."),
    "pickle.loads": ("PY-PICKLE", Severity.HIGH, "Untrusted pickle data can execute code; use JSON."),
    "yaml.load": ("PY-YAML", Severity.MEDIUM, "Use yaml.safe_load()."),
    "os.system": ("PY-OSSYSTEM", Severity.HIGH, "Use subprocess with a list of args, shell=False."),
}


class CodePatternScanner(Scanner):
    name = "code_patterns"

    def _call_name(self, node: ast.Call) -> str:
        func = node.func
        if isinstance(func, ast.Name):
            return func.id
        if isinstance(func, ast.Attribute):
            parts = []
            while isinstance(func, ast.Attribute):
                parts.append(func.attr)
                func = func.value
            if isinstance(func, ast.Name):
                parts.append(func.id)
            return ".".join(reversed(parts))
        return ""

    def _check_subprocess_shell(self, node: ast.Call, path: Path, findings: list[Finding]):
        name = self._call_name(node)
        if name not in {"subprocess.run", "subprocess.call", "subprocess.Popen"}:
            return
        for kw in node.keywords:
            if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                findings.append(Finding(
                    scanner=self.name, rule_id="PY-SHELL-TRUE", severity=Severity.HIGH,
                    title="subprocess called with shell=True",
                    file=str(path), line=node.lineno,
                    detail="shell=True enables shell injection if arguments are untrusted.",
                    remediation="Pass a list of arguments and keep shell=False.",
                ))

    def scan(self) -> list[Finding]:
        findings: list[Finding] = []
        for path in self.target.rglob("*.py"):
            if ".venv" in path.parts or "tests" in path.parts:
                continue
            try:
                tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            except (SyntaxError, OSError):
                continue
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                name = self._call_name(node)
                if name in DANGEROUS_CALLS:
                    rule_id, severity, remediation = DANGEROUS_CALLS[name]
                    findings.append(Finding(
                        scanner=self.name, rule_id=rule_id, severity=severity,
                        title=f"Dangerous call: {name}()",
                        file=str(path), line=node.lineno,
                        detail=f"{name}() is a known risky API.",
                        remediation=remediation,
                    ))
                self._check_subprocess_shell(node, path, findings)
        return findings