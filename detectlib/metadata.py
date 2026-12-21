"""RuleMetadata: loads and validates a rule's rule.yml.

The checks here run every time a rule is imported, in tests and in CI, so a
rule with a missing owner, runbook or framework mapping cannot ship.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from detectlib.config import ConfigError, load_yaml, require
from detectlib.severity import Severity

_REQUIRED = (
    "id",
    "name",
    "version",
    "description",
    "severity",
    "owner",
    "data_source",
    "runbook",
    "mitre_attack",
    "compliance",
    "dedup_window_minutes",
    "routing",
    "response_steps",
)


@dataclass(frozen=True)
class RuleMetadata:
    id: str
    name: str
    version: str
    description: str
    severity: Severity  # typical severity; every alert computes its own
    owner: str
    data_source: str
    runbook: str
    mitre_attack: tuple[tuple[str, str, str], ...]  # (tactic, technique, name)
    compliance: tuple[str, ...]
    dedup_window_minutes: int
    routing: str  # name of a routing profile in config/routing.yml
    response_steps: tuple[str, ...]  # the "Do now" lines in every alert


def load_rule(path: Path) -> RuleMetadata:
    data = load_yaml(path)
    require(data, _REQUIRED, str(path))
    try:
        rule = RuleMetadata(
            id=data["id"],
            name=data["name"],
            version=str(data["version"]),
            description=" ".join(str(data["description"]).split()),
            severity=Severity.from_label(data["severity"]),
            owner=data["owner"],
            data_source=data["data_source"],
            runbook=data["runbook"],
            mitre_attack=tuple((str(m["tactic"]), str(m["technique"]), str(m["name"])) for m in data["mitre_attack"]),
            compliance=tuple(data["compliance"]),
            dedup_window_minutes=int(data["dedup_window_minutes"]),
            routing=data["routing"],
            response_steps=tuple(data["response_steps"]),
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise ConfigError(f"{path}: {exc}") from None
    problems = validate_rule(rule)
    if problems:
        raise ConfigError(f"{path}: " + "; ".join(problems))
    return rule


def validate_rule(rule: RuleMetadata) -> list[str]:
    """Every policy a rule.yml must meet. Returns the list of problems."""
    problems = []
    texts = [rule.name, rule.description, rule.owner, rule.data_source, *rule.compliance, *rule.response_steps]
    texts += [part for entry in rule.mitre_attack for part in entry]
    if any("TODO" in text for text in texts):
        problems.append("still has TODO values: fill in every field")
    if not re.fullmatch(r"[A-Z]+-[A-Z]+-\d{3}", rule.id):
        problems.append(f"id {rule.id!r} must look like PCI-LOG-001")
    if not re.fullmatch(r"\d+\.\d+\.\d+", rule.version):
        problems.append(f"version {rule.version!r} must be semver (1.0.0)")
    if len(rule.description) < 80:
        problems.append("description must explain the threat (80+ characters)")
    if not (rule.runbook.startswith("https://") and rule.runbook.endswith(rule.id)):
        problems.append("runbook must be an https URL ending in the rule id")
    for tactic, technique, name in rule.mitre_attack:
        if not re.match(r"TA\d{4} \w+", tactic) or not re.fullmatch(r"T\d{4}(\.\d{3})?", technique) or not name:
            problems.append(f"bad MITRE ATT&CK entry: {tactic} / {technique} / {name}")
    if rule.dedup_window_minutes <= 0:
        problems.append("dedup_window_minutes must be positive")
    return problems
