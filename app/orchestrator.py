"""Runs every scanner, aggregates, applies policy, returns a result bundle."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from .models import Finding
from .policy import Policy
from .scanners.base import Scanner
from .scanners.code_patterns import CodePatternScanner
from .scanners.deps import DependencyScanner
from .scanners.secrets import SecretsScanner


@dataclass
class Result:
    findings: list[Finding]
    violations: list[Finding]

    @property
    def ok(self) -> bool:
        return not self.violations


def build_scanners(target: Path) -> list[Scanner]:
    return [SecretsScanner(target), CodePatternScanner(target), DependencyScanner(target)]


def run(target: Path, policy: Policy) -> Result:
    findings: list[Finding] = []
    for scanner in build_scanners(target):
        findings.extend(scanner.scan())
    findings.sort(key=lambda f: (-f.severity, f.file or "", f.line or 0))
    return Result(findings=findings, violations=policy.evaluate(findings))