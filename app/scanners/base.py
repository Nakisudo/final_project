"""Abstract base class: every scanner must implement scan()."""
from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path

from ..models import Finding


class Scanner(ABC):
    name: str = "base"

    def __init__(self, target: Path):
        self.target = target

    @abstractmethod
    def scan(self) -> list[Finding]:
        """Return all findings for the target path."""
        ...