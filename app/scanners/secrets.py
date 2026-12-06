"""Regex-based secret detector.

This scanner intentionally covers high-signal patterns only to keep
false positives manageable. Each pattern is a (rule_id, regex, severity).
"""
from __future__ import annotations

import re

from ..models import Finding, Severity
from .base import Scanner

# High-signal patterns. Keep tight to reduce false positives.
PATTERNS: list[tuple[str, re.Pattern, Severity]] = [
    ("SEC-AWS-KEY", re.compile(r"AKIA[0-9A-Z]{16}"), Severity.CRITICAL),
    ("SEC-GITHUB-PAT", re.compile(r"ghp_[A-Za-z0-9]{36}"), Severity.CRITICAL),
    ("SEC-SLACK-TOKEN", re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), Severity.HIGH),
    ("SEC-GENERIC-APIKEY",
     re.compile(r"(?i)(api[_-]?key|secret|token)\s*[:=]\s*['\"][A-Za-z0-9_\-]{16,}['\"]"),
     Severity.HIGH),
    ("SEC-PRIVATE-KEY",
     re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----"),
     Severity.CRITICAL),
]

SKIP_DIRS = {".git", ".venv", "node_modules", "__pycache__", "reports"}
TEXT_SUFFIXES = {".py", ".js", ".ts", ".env", ".yaml", ".yml", ".json", ".txt", ".cfg", ".ini", ""}


class SecretsScanner(Scanner):
    name = "secrets"

    def _iter_files(self):
        for path in self.target.rglob("*"):
            if path.is_dir():
                continue
            if any(part in SKIP_DIRS for part in path.parts):
                continue
            if path.suffix.lower() in TEXT_SUFFIXES or path.name.startswith(".env"):
                yield path

    def scan(self) -> list[Finding]:
        findings: list[Finding] = []
        for path in self._iter_files():
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            for line_no, line in enumerate(text.splitlines(), start=1):
                # Allow inline suppressions:  # secauto:ignore
                if "secauto:ignore" in line:
                    continue
                for rule_id, pattern, severity in PATTERNS:
                    if pattern.search(line):
                        findings.append(Finding(
                            scanner=self.name,
                            rule_id=rule_id,
                            severity=severity,
                            title=f"Possible secret: {rule_id}",
                            file=str(path),
                            line=line_no,
                            detail="A high-entropy or well-known credential pattern was matched.",
                            remediation="Remove the secret, rotate it, and load it from "
                                        "an environment variable or secret manager.",
                        ))
        return findings