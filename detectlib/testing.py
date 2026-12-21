"""Helpers for tests. Every card number they produce is a test number.

Real card numbers must never be added to this repository.
"""

from __future__ import annotations

from detectlib.cards import luhn_valid

VISA = "4111111111111111"  # published test PAN
MASTERCARD = "5500005555555559"  # published test PAN


def luhn_complete(prefix: str) -> str:
    """Append the check digit that makes `prefix` pass Luhn."""
    return next(prefix + c for c in "0123456789" if luhn_valid(prefix + c))


def synthetic_pan(i: int) -> str:
    """A distinct, Luhn-valid number in the Visa test BIN 411111."""
    return luhn_complete(f"411111{i:09d}")
