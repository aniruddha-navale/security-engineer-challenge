"""Finding: one candidate on a log line and the verdict the rule gave it."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from detectlib.severity import Severity


@dataclass(frozen=True)
class Finding:
    """A candidate and its verdict. `suppressed_by is None` means it fired.

    Every candidate gets a verdict, so nothing is dropped silently: a suppressed
    candidate records which layer stopped it ("luhn", "allowlist:SUP-001", ...).
    Those reasons become per-layer and per-allowlist-entry metrics (hit counts).
    """

    kind: Enum  # each rule defines its own Kind enum
    start: int
    end: int
    redacted: str  # safe to print; the raw value is never stored
    field: str | None = None
    brand: str | None = None
    severity: Severity | None = None
    signals: tuple[str, ...] = ()  # why it fired, for the analyst
    fingerprint: str | None = None  # keyed HMAC of the sensitive value
    suppressed_by: str | None = None

    @property
    def fired(self) -> bool:
        return self.suppressed_by is None
