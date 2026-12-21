"""CI check: validate every rule's suppressions.yml and fail if any entry has expired.

    python tools/check_suppressions.py            # as of today
    python tools/check_suppressions.py 2027-05-17 # as of a given date

Warns 30 days before an entry expires. Runs on every PR and nightly.
"""

from __future__ import annotations

import sys
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from detectlib.config import ConfigError
from detectlib.registry import find_rules
from detectlib.suppressions import check_suppressions


def main(argv: list[str]) -> int:
    today = date.fromisoformat(argv[0]) if argv else date.today()
    status = 0
    for rule in find_rules():
        try:
            # Importing the rule loads its allowlist with the rule's own policy
            # (for PCI-LOG-001: card fields can never be allowlisted).
            suppressions = rule.load_module().SUPPRESSIONS
        except ConfigError as exc:
            print(f"ERROR {rule.metadata.id}: {exc}")
            status = 1
            continue
        print(f"{rule.metadata.id}: {len(suppressions)} suppression(s)")
        status = max(status, check_suppressions(suppressions, today))
    return status


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
