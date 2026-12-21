"""Scaffold a new rule folder with every file a rule needs.

    python tools/new_rule.py CLOUD-DEPLOY-001 --domain cloud --name "Deploy outside the pipeline"

Creates rules/<domain>/<rule_id>/ with stubs. rule.yml starts with TODO
values that fail validation on purpose, so CI stays red until the author fills
in the owner, description, ATT&CK mapping and runbook. The stub tests fail
until real true-positive and false-positive fixtures are written.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from detectlib.registry import RULES_DIR, folder_name_for

RULE_YML = """\
# {rule_id} metadata. Validated on import by detectlib/metadata.py.
id: {rule_id}
name: {name}
version: 0.1.0
description: >
  TODO: the threat in two or three sentences - what goes wrong and why it matters.
severity: Medium
owner: TODO-team
data_source: TODO - which log source, from which pipeline
runbook: https://runbooks.example.internal/detections/{rule_id}

mitre_attack:
  - tactic: TA0000 TODO
    technique: TODO
    name: TODO

compliance:
  - TODO

dedup_window_minutes: 60
routing: pci              # a profile in config/routing.yml

response_steps:
  - TODO first thing the responder does
"""

SUPPRESSIONS_YML = """\
# {rule_id} allowlist. Field-scoped, owned, ticketed, expiring (max 365 days).
# Add entries by pull request, with evidence from shadow mode.
suppressions: []
"""

RULE_PY = '''\
"""{rule_id} - {name}.

Only the logic that is new for this rule lives here. detect() (dedup,
redaction, enrichment, routing) comes from detectlib.engine.BaseDetector.
"""

from __future__ import annotations

from enum import Enum
from pathlib import Path

from detectlib.alerting import load_routing_profile
from detectlib.engine import BaseDetector
from detectlib.events import LogEvent
from detectlib.findings import Finding
from detectlib.metadata import load_rule
from detectlib.suppressions import Suppression, load_suppressions

HERE = Path(__file__).parent

RULE = load_rule(HERE / "rule.yml")
SUPPRESSIONS: tuple[Suppression, ...] = load_suppressions(HERE / "suppressions.yml")
ROUTING = load_routing_profile(RULE.routing)


class Kind(str, Enum):
    TODO = "todo"  # one value per kind of finding this rule reports


class Detector(BaseDetector):
    rule = RULE
    routing = ROUTING

    def __init__(self, **kwargs) -> None:
        kwargs.setdefault("suppressions", SUPPRESSIONS)
        super().__init__(**kwargs)

    def evaluate(self, event: LogEvent) -> list[Finding]:
        """Every candidate on the line, each with a verdict (fired or suppressed_by)."""
        raise NotImplementedError("TODO: write the rule logic - start from a failing test")
'''

INIT_PY = '''\
"""{rule_id} - {name}."""

from rules.{domain}.{folder}.rule import RULE, SUPPRESSIONS, Detector, Kind

__all__ = ["RULE", "SUPPRESSIONS", "Detector", "Kind"]
'''

TEST_PY = '''\
"""Tests for {rule_id}. Write the fixtures first, then the logic."""

from __future__ import annotations

from datetime import date

import pytest

import rules.{domain}.{folder} as r
from detectlib.events import LogEvent
from detectlib.severity import Mode

TODAY = date(2026, 1, 1)  # pinned, so the suite gives the same answer on any day


@pytest.fixture
def detector():
    return r.Detector(mode=Mode.ACTIVE, today=TODAY)


def event(line: str, *, env: str = "prod", service: str = "unknown") -> LogEvent:
    return LogEvent.parse(line, env=env, service=service)


def test_true_positive_fires(detector):
    pytest.fail("TODO: add a log line that MUST fire, and assert severity and fields")


def test_false_positive_does_not_fire(detector):
    pytest.fail("TODO: add a realistic look-alike that must NOT fire, and assert why (suppressed_by)")
'''

RUNBOOK_MD = """\
# {rule_id} runbook: {name}

## What fired
TODO

## Do now
1. TODO

## Is it a false positive?
TODO: how to tell in under a minute, and how to propose a suppression (PR to suppressions.yml).

## Escalation
TODO
"""

README_MD = """\
# {rule_id}: {name}

TODO: threat, logic (one line per layer), precision vs recall, accepted misses.

```bash
pytest rules/{domain}/{folder}
```
"""


def scaffold(rule_id: str, domain: str, name: str, rules_dir: Path = RULES_DIR) -> Path:
    if not re.fullmatch(r"[A-Z]+-[A-Z]+-\d{3}", rule_id):
        raise SystemExit(f"rule id {rule_id!r} must look like CLOUD-DEPLOY-001")
    if not re.fullmatch(r"[a-z][a-z0-9_]*", domain):
        raise SystemExit(f"domain {domain!r} must be lower-case, e.g. cloud")
    folder = folder_name_for(rule_id)
    target = rules_dir / domain / folder
    if target.exists():
        raise SystemExit(f"{target} already exists")
    values = {"rule_id": rule_id, "name": name, "domain": domain, "folder": folder}

    (target / "tests" / "fixtures").mkdir(parents=True)
    domain_init = rules_dir / domain / "__init__.py"
    if not domain_init.exists():
        domain_init.write_text("")
    files = {
        "__init__.py": INIT_PY,
        "rule.py": RULE_PY,
        "rule.yml": RULE_YML,
        "suppressions.yml": SUPPRESSIONS_YML,
        "runbook.md": RUNBOOK_MD,
        "README.md": README_MD,
        f"tests/test_{folder}.py": TEST_PY,
        "tests/fixtures/.gitkeep": "",
    }
    for relative, template in files.items():
        (target / relative).write_text(template.format(**values), encoding="utf-8")
    return target


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Scaffold a new detection rule")
    parser.add_argument("rule_id", help="e.g. CLOUD-DEPLOY-001")
    parser.add_argument("--domain", required=True, help="folder under rules/, e.g. cloud")
    parser.add_argument("--name", required=True, help="human-readable rule name")
    args = parser.parse_args(argv)
    target = scaffold(args.rule_id, args.domain, args.name)
    print(f"created {target.relative_to(RULES_DIR.parent)}")
    print("next: write a failing true-positive test, then the logic, then fill in rule.yml")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
