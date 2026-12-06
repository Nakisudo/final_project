"""Policy-as-code: decide whether the build should fail.

A policy file (YAML) declares the minimum severity that fails the build
and optional rule allowlists. This is the core 'Security as Code' piece.
"""
from __future__ import annotations

from pathlib import Path

import yaml

from .models import Finding, Severity


class Policy:
    def __init__(self, fail_on: Severity, allowlist: set[str]):
        self.fail_on = fail_on
        self.allowlist = allowlist

    @classmethod
    def load(cls, path: Path) -> Policy:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        return cls(
            fail_on=Severity.from_str(data.get("fail_on", "HIGH")),
            allowlist=set(data.get("allowlist", [])),
        )

    def evaluate(self, findings: list[Finding]) -> list[Finding]:
        """Return the findings that violate policy."""
        return [
            f for f in findings
            if f.severity >= self.fail_on and f.rule_id not in self.allowlist
        ]