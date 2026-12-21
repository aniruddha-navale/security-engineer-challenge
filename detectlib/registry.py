"""Find every rule in the repo. A rule is a folder under rules/ holding a rule.yml."""

from __future__ import annotations

import importlib
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType

from detectlib.config import REPO_ROOT
from detectlib.metadata import RuleMetadata, load_rule

RULES_DIR = REPO_ROOT / "rules"

# Every rule folder must contain these. Checked by tests/test_repo_hygiene.py.
REQUIRED_FILES = ("__init__.py", "rule.py", "rule.yml", "suppressions.yml", "runbook.md", "README.md")


@dataclass(frozen=True)
class RuleFolder:
    path: Path
    metadata: RuleMetadata

    @property
    def module_name(self) -> str:
        """rules/pci/pci_log_001 -> rules.pci.pci_log_001"""
        return ".".join(self.path.relative_to(REPO_ROOT).parts)

    def load_module(self) -> ModuleType:
        return importlib.import_module(self.module_name)


def folder_name_for(rule_id: str) -> str:
    """PCI-LOG-001 -> pci_log_001"""
    return rule_id.lower().replace("-", "_")


def find_rules(rules_dir: Path = RULES_DIR) -> list[RuleFolder]:
    return [RuleFolder(p.parent, load_rule(p)) for p in sorted(rules_dir.glob("*/*/rule.yml"))]
