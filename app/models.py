"""Core data models shared by all scanners."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import IntEnum
from typing import Any


class Severity(IntEnum):
    """Ordered severity so we can compare/gate on it."""
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def from_str(cls, value: str) -> Severity:
        return cls[value.strip().upper()]


@dataclass
class Finding:
    """A single security issue discovered by a scanner."""
    scanner: str
    rule_id: str
    severity: Severity
    title: str
    file: str | None = None
    line: int | None = None
    detail: str = ""
    remediation: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.name
        return d