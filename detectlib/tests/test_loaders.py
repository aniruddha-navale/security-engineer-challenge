"""Tests for the YAML loaders: a bad config file must fail loudly, in CI, not in prod."""

from __future__ import annotations

from datetime import date
from pathlib import Path

import pytest

from detectlib.alerting import load_routing_profile
from detectlib.cards.schemes import load_schemes, load_test_pans
from detectlib.config import REPO_ROOT, ConfigError
from detectlib.metadata import load_rule
from detectlib.severity import Mode, Severity
from detectlib.suppressions import load_suppressions

GOOD_RULE = (REPO_ROOT / "rules" / "pci" / "pci_log_001" / "rule.yml").read_text(encoding="utf-8")

GOOD_SUPPRESSION = """\
suppressions:
  - id: SUP-001
    fields: [ref]
    reason: Settlement references are numeric acquirer IDs, never card numbers.
    owner: payments-settlement
    ticket: SEC-1042
    added: 2026-11-16
    expires: 2027-05-16
"""


def write(tmp_path: Path, name: str, text: str) -> Path:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


class TestRuleMetadataLoader:
    def test_the_real_rule_loads(self, tmp_path):
        rule = load_rule(write(tmp_path, "rule.yml", GOOD_RULE))
        assert rule.id == "PCI-LOG-001" and rule.severity is Severity.HIGH
        assert rule.mitre_attack[0] == ("TA0007 Discovery", "T1654", "Log Enumeration")

    @pytest.mark.parametrize(
        ("old", "new", "error"),
        [
            ("owner: detection-engineering", "owner:", "missing required field(s): owner"),
            ("severity: High", "severity: Urgent", "unknown severity"),
            ("technique: T1654", "technique: 1654", "bad MITRE ATT&CK entry"),
            ("version: 1.0.0", "version: v1", "must be semver"),
            ("detections/PCI-LOG-001", "detections/other", "runbook must be an https URL ending in the rule id"),
            ("owner: detection-engineering", "owner: TODO-team", "still has TODO values"),
        ],
    )
    def test_broken_rule_is_rejected(self, tmp_path, old, new, error):
        assert old in GOOD_RULE
        with pytest.raises(ConfigError, match=error.replace("(", r"\(").replace(")", r"\)")):
            load_rule(write(tmp_path, "rule.yml", GOOD_RULE.replace(old, new)))


class TestSuppressionLoader:
    def test_good_entry_loads_with_dates(self, tmp_path):
        (s,) = load_suppressions(write(tmp_path, "s.yml", GOOD_SUPPRESSION))
        assert s.fields == ("ref",) and s.expires == date(2027, 5, 16) and s.component is None

    def test_empty_file_means_no_suppressions(self, tmp_path):
        assert load_suppressions(write(tmp_path, "s.yml", "suppressions: []\n")) == ()

    @pytest.mark.parametrize(
        ("old", "new", "error"),
        [
            ("expires: 2027-05-16", "expires: 2028-05-16", "at most 365 days"),
            ("expires: 2027-05-16", "expires: 2026-11-01", "expires must be after added"),
            ("    owner: payments-settlement\n", "", "missing required field"),
            ("fields: [ref]", "fields: [Ref]", "lower-case field names"),
            ("ticket: SEC-1042", "ticket: JIRA-1", "ticket must look like SEC-1234"),
            ("reason: Settlement references are numeric acquirer IDs, never card numbers.", "reason: ok", "40+"),
            ("id: SUP-001", "id: allow-ref", "id must look like SUP-001"),
        ],
    )
    def test_broken_entry_is_rejected(self, tmp_path, old, new, error):
        assert old in GOOD_SUPPRESSION
        with pytest.raises(ConfigError, match=error):
            load_suppressions(write(tmp_path, "s.yml", GOOD_SUPPRESSION.replace(old, new)))

    def test_rule_can_forbid_fields(self, tmp_path):
        path = write(tmp_path, "s.yml", GOOD_SUPPRESSION.replace("fields: [ref]", "fields: [pan]"))
        with pytest.raises(ConfigError, match="can never be allowlisted"):
            load_suppressions(path, forbidden_field=lambda f: f == "pan")

    def test_duplicate_ids_are_rejected(self, tmp_path):
        body = GOOD_SUPPRESSION.split("\n", 1)[1]
        with pytest.raises(ConfigError, match="duplicate"):
            load_suppressions(write(tmp_path, "s.yml", GOOD_SUPPRESSION + body))


class TestRoutingLoader:
    def test_pci_profile_routes_by_severity_and_mode(self):
        pci = load_routing_profile("pci")
        assert pci.routes_for(Severity.CRITICAL, Mode.ACTIVE, "#team-x")[0] == "pagerduty:security-oncall"
        assert "slack:#team-x" in pci.routes_for(Severity.HIGH, Mode.ACTIVE, "#team-x")
        assert "slack:#team-x" not in pci.routes_for(Severity.MEDIUM, Mode.ACTIVE, "#team-x")
        for severity in Severity:
            assert pci.routes_for(severity, Mode.SHADOW, "#team-x") == ("log:detections-shadow",)

    def test_unknown_profile_is_rejected(self):
        with pytest.raises(ConfigError, match="not defined"):
            load_routing_profile("does-not-exist")

    def test_profile_must_route_every_severity(self, tmp_path):
        path = write(
            tmp_path,
            "routing.yml",
            "shadow_routes: [log:x]\nprofiles:\n  p:\n    notify_owner_from: High\n    routes:\n      Critical: [a]\n",
        )
        with pytest.raises(ConfigError, match="every severity"):
            load_routing_profile("p", path)


class TestCardTableLoaders:
    def test_scheme_with_impossible_length_is_rejected(self, tmp_path):
        path = write(tmp_path, "s.yml", "schemes:\n  - brand: x\n    prefixes: [[4, 4]]\n    lengths: [12]\n")
        with pytest.raises(ConfigError, match="13 to 19"):
            load_schemes(path)

    def test_test_pan_that_fails_luhn_is_rejected(self, tmp_path):
        with pytest.raises(ConfigError, match="not valid test PANs"):
            load_test_pans(write(tmp_path, "t.yml", 'test_pans: ["4111111111111112"]\n'))
