"""Severity scale and rule mode, shared by every rule."""

from __future__ import annotations

from enum import Enum, IntEnum


class Severity(IntEnum):
    """Ordered, so severities can be compared and max()-ed."""

    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name.title()

    @classmethod
    def from_label(cls, label: str) -> Severity:
        """'High' -> Severity.HIGH. Used when loading YAML."""
        try:
            return cls[str(label).upper()]
        except KeyError:
            raise ValueError(f"unknown severity {label!r}: use Critical, High, Medium or Low") from None


class Mode(str, Enum):
    SHADOW = "shadow"  # evaluate and record; never notify a human
    ACTIVE = "active"
