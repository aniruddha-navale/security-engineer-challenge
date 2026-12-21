"""Repo-wide checks that every rule folder must pass, now and for every future rule.

These run in CI on every pull request, so the structure cannot rot as rules are added.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from detectlib.config import REPO_ROOT
from detectlib.engine import BaseDetector
from detectlib.registry import REQUIRED_FILES, find_rules, folder_name_for
from tools.catalog import attack_layer
from tools.new_rule import scaffold

RULES = find_rules()


def test_there_is_at_least_one_rule():
    assert RULES


def test_rule_ids_are_unique():
    ids = [r.metadata.id for r in RULES]
    assert len(ids) == len(set(ids))


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.metadata.id)
class TestEveryRule:
    def test_has_every_required_file(self, rule):
        missing = [f for f in REQUIRED_FILES if not (rule.path / f).is_file()]
        assert not missing, f"{rule.path} is missing {missing}"

    def test_has_tests_and_fixtures(self, rule):
        assert list((rule.path / "tests").glob("test_*.py")), "a rule ships with its tests"
        assert (rule.path / "tests" / "fixtures").is_dir(), "a rule ships with its fixtures"

    def test_folder_name_matches_rule_id(self, rule):
        assert rule.path.name == folder_name_for(rule.metadata.id)

    def test_module_exposes_a_detector_for_this_rule(self, rule):
        module = rule.load_module()
        assert issubclass(module.Detector, BaseDetector)
        assert module.Detector.rule.id == rule.metadata.id
        assert rule.metadata == module.RULE

    def test_new_rules_start_in_shadow_mode(self, rule):
        assert rule.load_module().Detector().mode.value == "shadow"

    def test_domain_has_a_codeowner(self, rule):
        domain = "/" + "/".join(rule.path.relative_to(REPO_ROOT).parts[:2]) + "/"
        owners = (REPO_ROOT / "CODEOWNERS").read_text(encoding="utf-8")
        assert any(line.startswith(domain) for line in owners.splitlines()), f"add {domain} to CODEOWNERS"


def test_attack_layer_covers_every_mapped_technique():
    exported = {t["techniqueID"] for t in attack_layer()["techniques"]}
    mapped = {technique for r in RULES for _, technique, _ in r.metadata.mitre_attack}
    assert exported == mapped


def test_scaffold_creates_a_complete_rule_folder(tmp_path: Path):
    target = scaffold("CLOUD-DEPLOY-001", "cloud", "Deploy outside the pipeline", rules_dir=tmp_path)
    assert target == tmp_path / "cloud" / "cloud_deploy_001"
    assert all((target / f).is_file() for f in REQUIRED_FILES)
    assert (target / "tests" / "test_cloud_deploy_001.py").is_file()
    assert "id: CLOUD-DEPLOY-001" in (target / "rule.yml").read_text(encoding="utf-8")
