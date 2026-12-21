"""Suppressions (the allowlist): false-positive handling as code.

Each rule keeps its allowlist in its own suppressions.yml. Changing it is a pull
request; CODEOWNERS routes it to detection engineering plus the owning team.

Policy, enforced on load (so CI fails on a bad entry):
  * scoped to named log fields, never a whole service
  * has a reason, an owner and a ticket
  * expires within MAX_SUPPRESSION_DAYS; an expired entry stops applying,
    so the rule fails closed (noisy), never open (blind)
"""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import date, timedelta
from pathlib import Path

from detectlib.config import ConfigError, load_yaml, require
from detectlib.events import LogEvent

MAX_SUPPRESSION_DAYS = 365  # never longer than the yearly PCI assessment cycle


@dataclass(frozen=True)
class Suppression:
    """One reviewable exception. The scope is always a named log field."""

    id: str
    fields: tuple[str, ...]  # exact, lower-case field names (mandatory)
    reason: str  # why these values are not sensitive data
    owner: str  # team accepting the residual risk
    ticket: str
    added: date
    expires: date  # after this date the entry stops applying
    component: str | None = None  # None = any component
    max_digits: int = 19  # only values up to this length are covered

    def covers(self, event: LogEvent, field: str | None, digits: str, today: date) -> bool:
        return (
            today <= self.expires
            and field in self.fields
            and len(digits) <= self.max_digits
            and self.component in (None, event.component)
        )


def load_suppressions(path: Path, *, forbidden_field: Callable[[str], bool] | None = None) -> tuple[Suppression, ...]:
    """Load and validate a suppressions.yml.

    `forbidden_field` lets a rule ban fields that must never be allowlisted
    (for PCI-LOG-001: anything card-labelled, such as `pan` or `card_number`).
    """
    data = load_yaml(path) or {}
    entries = data.get("suppressions") or []
    loaded = []
    for i, entry in enumerate(entries):
        where = f"{path} entry {i + 1}"
        require(entry, ("id", "fields", "reason", "owner", "ticket", "added", "expires"), where)
        s = Suppression(
            id=entry["id"],
            fields=tuple(entry["fields"]),
            reason=" ".join(str(entry["reason"]).split()),
            owner=entry["owner"],
            ticket=entry["ticket"],
            added=_as_date(entry["added"], where),
            expires=_as_date(entry["expires"], where),
            component=entry.get("component"),
            max_digits=int(entry.get("max_digits", 19)),
        )
        problems = validate_suppression(s, forbidden_field)
        if problems:
            raise ConfigError(f"{where} ({s.id}): " + "; ".join(problems))
        loaded.append(s)
    ids = [s.id for s in loaded]
    if len(ids) != len(set(ids)):
        raise ConfigError(f"{path}: duplicate suppression ids")
    return tuple(loaded)


def validate_suppression(s: Suppression, forbidden_field: Callable[[str], bool] | None = None) -> list[str]:
    problems = []
    if not re.fullmatch(r"SUP-\d{3}", s.id):
        problems.append("id must look like SUP-001")
    if not s.fields or any(f != f.lower() for f in s.fields):
        problems.append("fields must be a non-empty list of lower-case field names")
    if forbidden_field and any(forbidden_field(f) for f in s.fields):
        problems.append("this field can never be allowlisted")
    if len(s.reason) < 40:
        problems.append("reason must explain why the values are safe (40+ characters)")
    if not re.fullmatch(r"SEC-\d+", s.ticket):
        problems.append("ticket must look like SEC-1234")
    if not s.added < s.expires <= s.added + timedelta(days=MAX_SUPPRESSION_DAYS):
        problems.append(f"expires must be after added and at most {MAX_SUPPRESSION_DAYS} days later")
    if not 1 <= s.max_digits <= 19:
        problems.append("max_digits must be between 1 and 19")
    return problems


def check_suppressions(suppressions: Sequence[Suppression], today: date, warn_days: int = 30) -> int:
    """Exit status for CI: 1 if any suppression has expired, else 0."""
    status = 0
    for s in suppressions:
        if today > s.expires:
            print(f"ERROR {s.id} expired {s.expires} (owner {s.owner}, {s.ticket}): renew with evidence or delete")
            status = 1
        elif today + timedelta(days=warn_days) > s.expires:
            print(f"WARN  {s.id} expires {s.expires} (owner {s.owner}, {s.ticket})")
    return status


def _as_date(value: object, where: str) -> date:
    if isinstance(value, date):
        return value
    try:
        return date.fromisoformat(str(value))
    except ValueError:
        raise ConfigError(f"{where}: {value!r} is not a YYYY-MM-DD date") from None
