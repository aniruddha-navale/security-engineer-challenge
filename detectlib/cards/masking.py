"""The PCI display policy: at most first six and last four digits visible."""

from __future__ import annotations

MAX_VISIBLE_PREFIX, MAX_VISIBLE_SUFFIX = 6, 4


def mask(visible_prefix: str, hidden: int, visible_suffix: str) -> str:
    """mask("4111111111111111", 6, "4111111111111111") -> "411111******1111"."""
    return visible_prefix[:MAX_VISIBLE_PREFIX] + "*" * hidden + visible_suffix[-MAX_VISIBLE_SUFFIX:]
