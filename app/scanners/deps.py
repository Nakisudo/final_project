"""Dependency vulnerability scanner.

Wraps `pip-audit` and normalizes its JSON output into Finding objects.
This demonstrates 'leverage your existing tools' rather than reinventing.
"""
from __future__ import annotations

import json
import subprocess
import sys

from ..models import Finding, Severity
from .base import Scanner


class DependencyScanner(Scanner):
    name = "dependencies"

    def scan(self) -> list[Finding]:
        proc = subprocess.run(
            [sys.executable, "-m", "pip_audit",
            "-r", "requirements.txt", "-f", "json", "--progress-spinner", "off"],
            capture_output=True, text=True, check=False, cwd=self.target,
        )
        # pip-audit exits non-zero when vulns are found; that's expected.
        if not proc.stdout.strip():
            return []
        try:
            data = json.loads(proc.stdout)
        except json.JSONDecodeError:
            return []
        findings: list[Finding] = []
        for dep in data.get("dependencies", []):
            for vuln in dep.get("vulns", []):
                # Map CVSS-ish fix availability to severity; default HIGH.
                findings.append(Finding(
                    scanner=self.name,
                    rule_id=vuln.get("id", "CVE-UNKNOWN"),
                    severity=Severity.HIGH,
                    title=f"Vulnerable dependency: {dep['name']} {dep['version']}",
                    detail=vuln.get("description", "")[:500],
                    remediation=f"Upgrade to {', '.join(vuln.get('fix_versions', [])) or 'a patched version'}.",
                    metadata={"package": dep["name"], "version": dep["version"]},
                ))
        return findings