"""Command line for PCI-LOG-001: replay a log file, explain verdicts, lint the allowlist.

python -m rules.pci.pci_log_001 <logfile> [--explain | --slack] [--mode active]
python -m rules.pci.pci_log_001 --check-suppressions
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from datetime import date

from detectlib.alerting import Alert, group_alerts
from detectlib.events import LogEvent
from detectlib.severity import Mode
from detectlib.suppressions import check_suppressions as _check
from rules.pci.pci_log_001.rule import RULE, SUPPRESSIONS, Detector


def check_suppressions(today: date, warn_days: int = 30) -> int:
    """Exit status for CI: 1 if any of this rule's suppressions has expired."""
    return _check(SUPPRESSIONS, today, warn_days)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m rules.pci.pci_log_001", description=f"{RULE.id}: {RULE.name}")
    parser.add_argument("logfile", nargs="?", help="log file to scan (default: stdin)")
    parser.add_argument("--env", default="prod")
    parser.add_argument("--service", default="unknown")
    parser.add_argument("--mode", choices=[m.value for m in Mode], default=Mode.SHADOW.value)
    parser.add_argument("--explain", action="store_true", help="print the verdict for every candidate")
    parser.add_argument("--slack", action="store_true", help="render alerts as Slack messages")
    parser.add_argument("--check-suppressions", action="store_true", help="fail if an allowlist entry expired")
    args = parser.parse_args(argv)

    if args.check_suppressions:
        return check_suppressions(date.today())

    detector = Detector(mode=Mode(args.mode))
    alerts: list[Alert] = []
    with open(args.logfile, encoding="utf-8") if args.logfile else sys.stdin as stream:
        for number, raw in enumerate(stream, start=1):
            event = LogEvent.parse(raw.rstrip("\n"), env=args.env, service=args.service)
            if args.explain:
                for f in detector.evaluate(event):
                    print(f"line {number}: {f.kind.value:<21} {f.redacted:<20} {f.suppressed_by or 'FIRED'}")
            elif alert := detector.detect(event):
                alerts.append(alert)
    for alert in group_alerts(alerts):
        print(alert.to_slack() + "\n" if args.slack else json.dumps(alert.to_dict()))
    return 0
