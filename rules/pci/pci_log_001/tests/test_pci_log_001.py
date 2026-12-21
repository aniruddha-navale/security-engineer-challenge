"""Tests for PCI-LOG-001 (run with `pytest`).

Shared building blocks (Luhn, IIN table) are tested in detectlib/tests/.

Every card number here is a published test PAN or is generated below from a
test BIN. Real card numbers must never be added to this repository.

False-positive tests assert *why* a value was ignored (not a candidate, Luhn,
unknown IIN, or a named allowlist entry). That stops one layer from hiding a
regression in another: if Luhn broke, the allowlist must not make the suite green.
"""

from __future__ import annotations

import json
import random
import re
from datetime import date, timedelta
from pathlib import Path

import pytest

import rules.pci.pci_log_001 as d
from detectlib.testing import MASTERCARD, VISA, luhn_complete, synthetic_pan

TODAY = date(2026, 11, 16)  # pinned, so the suite gives the same answer on any day
KEY = b"unit-test-key"
SAMPLE_LOG = Path(__file__).parent / "fixtures" / "app.log"  # synthetic sample


def event(message: str, *, component: str = "CardGateway", env: str = "prod", service: str = "checkout-svc"):
    return d.LogEvent.parse(f"2026-11-02T14:20:31Z INFO {component} {message}", env=env, service=service)


@pytest.fixture
def detector() -> d.Detector:
    return d.Detector(mode=d.Mode.ACTIVE, today=TODAY, fingerprint_key=KEY)


# --------------------------------------------------------------------------- #
# Building blocks
# --------------------------------------------------------------------------- #


# --------------------------------------------------------------------------- #
# The sample log, replayed end to end
# --------------------------------------------------------------------------- #


class TestSampleLog:
    @pytest.fixture
    def lines(self) -> list[str]:
        return SAMPLE_LOG.read_text(encoding="utf-8").splitlines()

    def test_exactly_the_two_leaking_lines_alert(self, detector, lines):
        alerting = [n for n, raw in enumerate(lines, start=1) if detector.detect(d.LogEvent.parse(raw))]
        assert alerting == [5, 6]

    def test_raw_payload_line_is_critical_pan_plus_cvv(self, detector, lines):
        alert = detector.detect(d.LogEvent.parse(lines[4]))
        assert alert.severity is d.Severity.CRITICAL
        assert alert.kinds == ("pan", "cvv")
        assert alert.component == "CheckoutParser"
        assert alert.brands == ("visa",)

    def test_declined_payment_line_is_high(self, detector, lines):
        alert = detector.detect(d.LogEvent.parse(lines[5]))
        assert alert.severity is d.Severity.HIGH
        assert alert.kinds == ("pan",)
        assert alert.fields == ("pan",)
        assert alert.brands == ("mastercard",)

    @pytest.mark.parametrize("line_number", [1, 2, 3])
    def test_order_id_token_and_phone_are_not_even_candidates(self, detector, lines, line_number):
        assert detector.evaluate(d.LogEvent.parse(lines[line_number - 1])) == []

    def test_settlement_ref_is_rejected_by_luhn_not_by_the_allowlist(self, detector, lines):
        """SUP-001 would also cover this line. The cheaper, general layer must win."""
        (finding,) = detector.evaluate(d.LogEvent.parse(lines[3]))
        assert finding.suppressed_by == "luhn"


# --------------------------------------------------------------------------- #
# True positives
# --------------------------------------------------------------------------- #


class TestTruePositives:
    @pytest.mark.parametrize("pan", sorted(d.TEST_PANS))
    def test_every_scheme_fires_high_in_prod(self, detector, pan):
        alert = detector.detect(event(f"authorising {pan} now"))
        assert alert.severity is d.Severity.HIGH
        assert alert.brands == (d.card_brand(pan),)

    @pytest.mark.parametrize(
        "message",
        [
            "card=4111 1111 1111 1111",
            "card=4111-1111-1111-1111",
            "amex 3782 822463 10005 declined",
            "diners 3056-930902-5904 declined",
            f'{{"msg":"auth","card":{{"number":"{VISA}"}}}}',
            f"GET /pay?pan={VISA}&amount=10",
            f"customer typed ({VISA}).",
            f"PAN: '{VISA}'",
            f"id_{VISA}",
        ],
    )
    def test_formats_and_embeddings(self, detector, message):
        alert = detector.detect(event(message))
        assert alert is not None and "pan" in alert.kinds

    def test_two_pans_on_one_line_are_both_found(self, detector):
        findings = detector.evaluate(event(f"retry from={VISA} to={MASTERCARD}"))
        assert [f.brand for f in findings if f.fired] == ["visa", "mastercard"]
        assert len({f.fingerprint for f in findings}) == 2

    def test_unknown_iin_in_a_card_field_still_fires_at_medium(self, detector):
        """The field name vouches for the value, so recall beats the IIN table."""
        alert = detector.detect(event(f"card_number={luhn_complete('999900000000000')}"))
        assert alert.severity is d.Severity.MEDIUM
        assert "iin:unknown" in alert.signals

    @pytest.mark.parametrize(
        "token",
        [
            "41111111****1111",  # first eight / last four
            "411111*****11111",  # first six / last five
            "4111111111111***",  # only the tail hidden
            "***********11111",  # last five
            "41111111xxxx1111",
            "41111111••••1111",
        ],
    )
    def test_mask_showing_more_than_first6_last4_fires(self, detector, token):
        alert = detector.detect(event(f"card={token}"))
        assert alert.kinds == ("pan_overexposed_mask",)
        assert alert.severity is d.Severity.MEDIUM

    @pytest.mark.parametrize("message", ["cvv=123", "CVC2: 1234", '{"cvv":"987"}', "security_code=321", "cvn=555"])
    def test_verification_code_alone_fires_at_medium(self, detector, message):
        alert = detector.detect(event(message))
        assert alert.kinds == ("cvv",)
        assert alert.severity is d.Severity.MEDIUM

    def test_every_synthetic_card_is_caught(self, detector):
        missed = [i for i in range(500) if detector.detect(event(f"x {synthetic_pan(i)} y")) is None]
        assert missed == []


# --------------------------------------------------------------------------- #
# False positives
# --------------------------------------------------------------------------- #

NOT_A_CANDIDATE = {
    "order id, 9 digits": "order_id=204815537 amount=1299 ccy=AUD",
    "E.164 phone": "phone=+352621000123",
    "Visa-shaped German mobile, Luhn-valid": f"caller=+{luhn_complete('491511234567')}",
    "ISO-8601 timestamp": "started=2026-11-02T14:19:02.123456Z",
    "date next to short numbers": "2026-10-11 09 14 02 batch 778",
    "float mantissa": "score=0.4111111111111111",
    "hex digest": f"sha=9f{VISA}ab",
    "hex digest ending in digits": f"etag=9f{VISA}",
    "hex digest starting with digits": f"etag={VISA}ab",
    "uuid": "id=41111111-1111-4111-8111-111111111111",
    "PAN inside a 24-digit id": f"blob=0000{VISA}0000",
    "12-digit reference": "rrn=411111111111",
    "ipv4 and port": "peer=10.0.4.55:8443",
    "first six and last four as fields": "first6=411111 last4=4242",
    "compliant truncation": "card=411111******1111",
    "last four only": "pan=************1111",
    "compliant truncation with x": "card=411111xxxxxx1111",
    "redaction placeholder": "card=XXXXXXXXXXXXXXXX",
    "masked phone": "phone=+61400***456",
    "non-ASCII digits": "card=٤١١١١١١١١١١١١١١١",
    "masked cvc": "cvc=***",
    "cid is not a card keyword": "cid=123",
    "cvv flag, not a value": "cvv_present=true",
    "cvc too short": "cvc=12",
    "cvv too long": "cvv=12345",
}

# Each value below is Luhn-valid by construction, so Luhn cannot be what saves us.
SUPPRESSED = {
    "settlement ref in the sample log": ("ref=9876543298765432", "luhn"),
    "pan-labelled field failing Luhn": ("pan=9876543298765432", "luhn"),
    "epoch milliseconds": (f"ts={luhn_complete('176017404212')}", "unknown_iin"),
    "epoch microseconds": (f"ts={luhn_complete('176017404212345')}", "unknown_iin"),
    "compact timestamp": (f"at={luhn_complete('2026101109140')}", "unknown_iin"),
    "16-digit order id": (f"order_id={luhn_complete('204815537000001')}", "unknown_iin"),
    "all zeros": ("ref=0000000000000000", "unknown_iin"),
    "numeric trace id, Visa-19-shaped": (f"dd.trace_id={luhn_complete('412345678901234567')}", "allowlist:SUP-002"),
    "span id in JSON": (f'{{"span_id": {luhn_complete("620000000012345")}}}', "allowlist:SUP-002"),
    "German mobile without plus": (f"phone={luhn_complete('491511234567')}", "allowlist:SUP-003"),
}


class TestFalsePositives:
    @pytest.mark.parametrize("message", NOT_A_CANDIDATE.values(), ids=NOT_A_CANDIDATE.keys())
    def test_structurally_excluded(self, detector, message):
        assert detector.evaluate(event(message)) == []

    @pytest.mark.parametrize(("message", "reason"), SUPPRESSED.values(), ids=SUPPRESSED.keys())
    def test_suppressed_for_the_expected_reason(self, detector, message, reason):
        (finding,) = detector.evaluate(event(message))
        assert finding.suppressed_by == reason
        assert detector.detect(event(message)) is None

    def test_luhn_invalid_numbers_never_fire(self, detector):
        rng = random.Random(7)
        fired = 0
        for _ in range(2000):
            number = "4" + "".join(rng.choices("0123456789", k=15))
            if not d.luhn_valid(number):
                fired += detector.detect(event(f"id={number}")) is not None
        assert fired == 0


# --------------------------------------------------------------------------- #
# Allowlist: every entry is scoped, bounded and expiring
# --------------------------------------------------------------------------- #


class TestAllowlist:
    CARD_SHAPED_REF = luhn_complete("411111000000000")  # Luhn-valid and Visa-shaped

    def test_settlement_ref_is_suppressed_only_for_its_component_and_field(self, detector):
        value = self.CARD_SHAPED_REF
        (inside,) = detector.evaluate(event(f"batch=3051 ref={value}", component="ReconcileJob"))
        assert inside.suppressed_by == "allowlist:SUP-001"
        assert detector.detect(event(f"ref={value}", component="CardGateway")) is not None
        assert detector.detect(event(f"memo={value}", component="ReconcileJob")) is not None

    def test_expired_suppression_fails_closed(self):
        message = event(f"ref={self.CARD_SHAPED_REF}", component="ReconcileJob")
        expiry = next(s.expires for s in d.SUPPRESSIONS if s.id == "SUP-001")
        on_expiry = d.Detector(today=expiry)
        day_after = d.Detector(today=expiry + timedelta(days=1))
        assert on_expiry.detect(message) is None
        assert day_after.detect(message) is not None

    def test_phone_suppression_is_bounded_to_e164_length(self, detector):
        assert detector.detect(event(f"phone={VISA}")) is not None  # 16 digits is not a phone number

    def test_without_the_allowlist_the_same_values_fire(self):
        """Proves the entries are doing the suppressing, and nothing else is."""
        bare = d.Detector(suppressions=(), today=TODAY)
        for message, reason in SUPPRESSED.values():
            if reason.startswith("allowlist:"):
                assert bare.detect(event(message)) is not None

    def test_entries_are_reviewable(self):
        ids = [s.id for s in d.SUPPRESSIONS]
        assert len(ids) == len(set(ids))
        for s in d.SUPPRESSIONS:
            assert s.fields and all(f == f.lower() for f in s.fields), "scope must be named fields"
            assert not any(d._is_card_field(f) for f in s.fields), "card fields can never be allowlisted"
            assert len(s.reason) >= 40 and s.owner
            assert re.fullmatch(r"SEC-\d+", s.ticket)
            assert s.added < s.expires <= s.added + timedelta(days=d.MAX_SUPPRESSION_DAYS)

    def test_ci_check_fails_once_an_entry_has_expired(self, capsys):
        assert d.check_suppressions(TODAY) == 0
        assert d.check_suppressions(date(2027, 5, 1)) == 0
        assert "WARN  SUP-001" in capsys.readouterr().out
        assert d.check_suppressions(date(2027, 5, 17)) == 1
        assert "ERROR SUP-001" in capsys.readouterr().out


# --------------------------------------------------------------------------- #
# Severity
# --------------------------------------------------------------------------- #


class TestSeverity:
    REAL_LOOKING = luhn_complete("411111000000001")  # valid, but not a published test PAN

    def test_pan_with_cvv_is_critical(self, detector):
        assert detector.detect(event(f"card={VISA} cvv=123")).severity is d.Severity.CRITICAL

    def test_pan_alone_is_high(self, detector):
        assert detector.detect(event(f"card={VISA}")).severity is d.Severity.HIGH

    def test_test_pan_in_prod_is_not_downgraded(self, detector):
        """A test card in prod logs still proves the code path logs PANs."""
        assert detector.detect(event(f"card={VISA}", env="prod")).severity is d.Severity.HIGH

    @pytest.mark.parametrize("env", sorted(d.NON_PROD_ENVS))
    def test_test_pan_outside_prod_is_low_but_never_silent(self, detector, env):
        alert = detector.detect(event(f"card={VISA} cvc=123", env=env))
        assert alert.severity is d.Severity.LOW
        assert "published-test-pan" in alert.signals

    def test_unknown_pan_outside_prod_stays_high(self, detector):
        """A number that is not a known test PAN may be live data in pre-prod."""
        assert detector.detect(event(f"card={self.REAL_LOOKING}", env="staging")).severity is d.Severity.HIGH

    def test_one_real_pan_beside_a_test_pan_is_not_capped(self, detector):
        alert = detector.detect(event(f"a={VISA} b={self.REAL_LOOKING}", env="staging"))
        assert alert.severity is d.Severity.HIGH


# --------------------------------------------------------------------------- #
# Alert output: redaction, enrichment, dedup, routing
# --------------------------------------------------------------------------- #


class TestAlertNeverLeaks:
    def test_no_raw_pan_or_cvv_in_any_output(self, detector):
        alert = detector.detect(event(f"raw payload card={VISA} exp=12/27 cvc=123"))
        rendered = json.dumps(alert.to_dict()) + alert.to_slack() + repr(alert)
        assert VISA not in rendered
        assert "cvc=123" not in rendered
        assert "card=411111******1111 exp=12/27 cvc=***" in alert.evidence

    def test_suppressed_candidates_are_masked_in_evidence_too(self, detector):
        alert = detector.detect(event(f"ref=9876543298765432 pan={MASTERCARD}"))
        assert "9876543298765432" not in alert.evidence
        assert "ref=987654******5432 pan=550000******5559" in alert.evidence

    def test_overexposed_mask_is_remasked_to_policy(self, detector):
        alert = detector.detect(event("card=41111111****1111"))
        assert "card=411111******1111" in alert.evidence

    def test_findings_never_hold_the_raw_value(self, detector):
        for finding in detector.evaluate(event(f"card=4111 1111 1111 1111 pan={MASTERCARD} cvv=123")):
            assert VISA not in repr(finding) and MASTERCARD not in repr(finding)
            assert "4111 1111 1111 1111" not in repr(finding) and "123" not in finding.redacted

    def test_evidence_is_length_capped(self, detector):
        alert = detector.detect(event(f"card={VISA} " + "x" * 5000))
        assert len(alert.evidence) == 300

    def test_fingerprint_is_a_keyed_hmac(self):
        message = event(f"card={VISA}")
        with_key = d.Detector(fingerprint_key=KEY).detect(message)
        same_key = d.Detector(fingerprint_key=KEY).detect(message)
        other_key = d.Detector(fingerprint_key=b"another-key").detect(message)
        assert with_key.fingerprints == same_key.fingerprints != other_key.fingerprints

    def test_no_key_means_no_fingerprint_rather_than_a_weak_hash(self, monkeypatch):
        monkeypatch.delenv("PAN_FINGERPRINT_KEY", raising=False)
        alert = d.Detector().detect(event(f"card={VISA}"))
        assert alert.fingerprints == frozenset()


class TestEnrichment:
    def test_alert_carries_what_a_responder_needs(self, detector):
        payload = detector.detect(event(f"card={VISA}", component="CheckoutParser")).to_dict()
        assert payload["rule_id"] == "PCI-LOG-001"
        assert payload["severity"] in {"Critical", "High", "Medium", "Low"}
        assert payload["title"] == "[High] Cardholder data in application logs: CheckoutParser (checkout-svc/prod)"
        assert payload["owner"] == "#team-payments"
        assert payload["runbook"] == d.RULE.runbook
        assert payload["signals"] == ["luhn", "iin:visa", "len:16", "field:card"]
        assert payload["mitre_attack"] == ["T1654", "T1213"]
        assert payload["first_seen"] == "2026-11-02T14:20:31Z"
        json.dumps(payload)  # must be serialisable as-is

    def test_unowned_service_falls_back_to_security_triage(self, detector):
        alert = detector.detect(event(f"card={VISA}", service="brand-new-svc"))
        assert alert.owner_channel == d.DEFAULT_OWNER_CHANNEL

    def test_slack_message_is_self_contained(self, detector):
        text = detector.detect(event(f"card={VISA} cvv=123")).to_slack()
        for expected in ("[Critical]", "pan + cvv", "`card`", "#team-payments", d.RULE.runbook, "Do now"):
            assert expected in text


class TestDedupAndGrouping:
    def test_hot_code_path_becomes_one_alert_with_counts(self, detector):
        alerts = [detector.detect(event(f"declined pan={synthetic_pan(i % 50)}")) for i in range(500)]
        (grouped,) = d.group_alerts(alerts)
        assert grouped.count == 500
        assert grouped.to_dict()["distinct_cards"] == 50

    def test_dedup_key_identifies_the_code_path_not_the_card(self, detector):
        def key(message, **ctx):
            return detector.detect(event(message, **ctx)).dedup_key

        base = key(f"pan={VISA}")
        assert key(f"pan={MASTERCARD}") == base
        assert key(f"card={VISA}") != base
        assert key(f"pan={VISA}", component="CheckoutParser") != base
        assert key(f"pan={VISA}", service="refunds-svc") != base
        assert key(f"pan={VISA}", env="staging") != base

    def test_group_keeps_highest_severity_and_time_range(self, detector):
        early = d.LogEvent.parse(f"2026-10-11T09:00:00Z INFO Gateway pan={luhn_complete('411111000000002')}", env="dev")
        late = d.LogEvent.parse(f"2026-10-11T09:30:00Z INFO Gateway pan={VISA}", env="dev")
        (grouped,) = d.group_alerts([detector.detect(late), detector.detect(early)])
        assert grouped.severity is d.Severity.HIGH  # the non-test PAN wins over the Low test PAN
        assert (grouped.first_seen, grouped.last_seen) == ("2026-10-11T09:00:00Z", "2026-10-11T09:30:00Z")


class TestRouting:
    @pytest.mark.parametrize(
        ("message", "env", "routes"),
        [
            (
                f"card={VISA} cvv=123",
                "prod",
                ("pagerduty:security-oncall", "slack:#sec-incidents-pci", "slack:#team-payments"),
            ),
            (f"card={VISA}", "prod", ("slack:#sec-alerts-pci", "ticket:security", "slack:#team-payments")),
            ("cvv=123", "prod", ("ticket:owning-team",)),
            (f"card={VISA}", "dev", ("digest:owning-team-weekly",)),
        ],
        ids=["critical-pages", "high-posts", "medium-tickets", "low-digests"],
    )
    def test_route_follows_severity(self, detector, message, env, routes):
        assert detector.detect(event(message, env=env)).routes == routes

    def test_shadow_mode_records_but_never_notifies(self):
        alert = d.Detector(mode=d.Mode.SHADOW).detect(event(f"card={VISA} cvv=123"))
        assert alert.severity is d.Severity.CRITICAL
        assert alert.routes == ("log:detections-shadow",)

    def test_shadow_is_the_default(self):
        assert d.Detector().mode is d.Mode.SHADOW


# --------------------------------------------------------------------------- #
# Rule hygiene: what CI lints before a human reviews
# --------------------------------------------------------------------------- #


class TestRuleMetadata:
    def test_metadata_is_complete_and_well_formed(self):
        rule = d.RULE
        assert re.fullmatch(r"[A-Z]+-[A-Z]+-\d{3}", rule.id)
        assert re.fullmatch(r"\d+\.\d+\.\d+", rule.version)
        assert isinstance(rule.severity, d.Severity)
        assert len(rule.description) >= 80
        assert rule.owner and rule.data_source
        assert rule.runbook.startswith("https://") and rule.runbook.endswith(rule.id)
        assert rule.dedup_window_minutes > 0
        assert rule.compliance

    def test_attack_mapping_uses_real_identifier_shapes(self):
        assert d.RULE.mitre_attack
        for tactic, technique, name in d.RULE.mitre_attack:
            assert re.match(r"TA\d{4} \w+", tactic)
            assert re.fullmatch(r"T\d{4}(\.\d{3})?", technique)
            assert name


class TestCli:
    def test_replay_prints_one_json_alert_per_code_path(self, capsys):
        assert d.main([str(SAMPLE_LOG)]) == 0
        alerts = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
        assert [(a["component"], a["severity"]) for a in alerts] == [
            ("CheckoutParser", "Critical"),
            ("CardGateway", "High"),
        ]
        assert all(a["mode"] == "shadow" for a in alerts)

    def test_explain_shows_every_verdict(self, capsys):
        assert d.main([str(SAMPLE_LOG), "--explain"]) == 0
        out = capsys.readouterr().out
        assert "line 4" in out and "luhn" in out
        assert out.count("FIRED") == 3
        assert VISA not in out and MASTERCARD not in out
