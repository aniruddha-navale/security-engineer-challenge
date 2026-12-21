"""LogEvent: one log line plus the context the log pipeline attaches to it."""

from __future__ import annotations

import re
from dataclasses import dataclass

# `<timestamp> <LEVEL> <Component> ...`
_LINE_RE = re.compile(r"(?P<ts>\S+)\s+(?P<level>[A-Z]+)\s+(?P<component>[A-Za-z_][\w.]*)\s")
# The `key=` / `"key": ` text that ends right before a value.
_KEY_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_.\-]*)[\"']?\s*[=:]\s*[\"']?$")


@dataclass(frozen=True)
class LogEvent:
    raw: str
    env: str = "prod"
    service: str = "unknown"
    component: str = "unknown"
    timestamp: str | None = None

    @classmethod
    def parse(cls, raw: str, *, env: str = "prod", service: str = "unknown") -> LogEvent:
        """Read `<timestamp> <LEVEL> <Component> ...`; unknown shapes still scan."""
        m = _LINE_RE.match(raw)
        if not m:
            return cls(raw=raw, env=env, service=service)
        return cls(raw=raw, env=env, service=service, component=m["component"], timestamp=m["ts"])


def field_before(line: str, start: int) -> str | None:
    """Name of the key=value / "key": value field whose value starts at `start`."""
    m = _KEY_RE.search(line, max(0, start - 80), start)
    return m.group(1).lower() if m else None
