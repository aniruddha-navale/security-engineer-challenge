"""Card schemes (IIN prefix ranges + lengths) and published test PANs.

The tables themselves are data in config/card_schemes.yml and
config/test_pans.yml, reviewed against the payments team's BIN table.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from detectlib.cards.luhn import luhn_valid
from detectlib.config import ConfigError, config_file, load_yaml, require


@dataclass(frozen=True)
class Scheme:
    brand: str
    prefixes: tuple[tuple[int, int], ...]  # inclusive IIN prefix ranges
    lengths: frozenset[int]

    def issues(self, pan: str) -> bool:
        if len(pan) not in self.lengths:
            return False
        return any(lo <= int(pan[: len(str(lo))]) <= hi for lo, hi in self.prefixes)


def load_schemes(path: Path) -> tuple[Scheme, ...]:
    schemes = []
    for i, entry in enumerate((load_yaml(path) or {}).get("schemes") or []):
        where = f"{path} entry {i + 1}"
        require(entry, ("brand", "prefixes", "lengths"), where)
        scheme = Scheme(
            brand=entry["brand"],
            prefixes=tuple((int(lo), int(hi)) for lo, hi in entry["prefixes"]),
            lengths=frozenset(int(n) for n in entry["lengths"]),
        )
        if not scheme.lengths <= set(range(13, 20)):
            raise ConfigError(f"{where}: card lengths must be 13 to 19")
        if any(lo > hi or len(str(lo)) != len(str(hi)) for lo, hi in scheme.prefixes):
            raise ConfigError(f"{where}: each prefix range needs lo <= hi with the same number of digits")
        schemes.append(scheme)
    if not schemes:
        raise ConfigError(f"{path}: no schemes defined")
    return tuple(schemes)


def load_test_pans(path: Path) -> frozenset[str]:
    pans = frozenset(str(p) for p in (load_yaml(path) or {}).get("test_pans") or [])
    bad = sorted(p for p in pans if not (p.isdigit() and luhn_valid(p)))
    if bad:
        raise ConfigError(f"{path}: not valid test PANs: {bad}")
    return pans


SCHEMES: tuple[Scheme, ...] = load_schemes(config_file("card_schemes.yml"))

# Published test numbers. Never suppressed: in prod they prove the leaking code
# path exists; outside prod they are a leading indicator.
TEST_PANS: frozenset[str] = load_test_pans(config_file("test_pans.yml"))


def card_brand(pan: str) -> str | None:
    """Brand whose IIN range and length the number fits, else None."""
    return next((s.brand for s in SCHEMES if s.issues(pan)), None)
