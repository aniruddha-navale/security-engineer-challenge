"""Luhn mod-10 check: every real card number passes it, ~90% of random numbers fail."""

from __future__ import annotations

_LUHN_DOUBLED = (0, 2, 4, 6, 8, 1, 3, 5, 7, 9)  # digit sum of 2*d, precomputed


def luhn_valid(digits: str) -> bool:
    """`digits` must be ASCII digits only."""
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = ord(ch) - 48
        total += _LUHN_DOUBLED[d] if i & 1 else d
    return total % 10 == 0
