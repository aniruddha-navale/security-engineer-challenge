"""PCI-LOG-001 - Cardholder data in application logs.

Policy: a log line must never contain a PAN beyond first-six / last-four.
This rule flags log lines that contain

  * a full PAN                        regex shape -> Luhn -> card-scheme IIN + length
  * a masked PAN that shows too much  more than first six / last four visible
  * a card verification code          CVV/CVC = sensitive authentication data (SAD)

This file holds ONLY what is special about this rule. Everything shared
(events, Luhn, IIN table, allowlist loading, redaction, dedup, routing, alert
rendering, and Detector.detect()) comes from detectlib/. Metadata is in rule.yml, the allowlist in
suppressions.yml.

    LogEvent --> candidates --> verdict per candidate --> Alert --> group_alerts()
                 (regex)        (fired | suppressed_by)   (severity, dedup key,
                                                           redacted evidence, routes)

Three invariants, each enforced by a test:

  1. Every candidate gets a verdict. Nothing is dropped silently.
  2. An alert never contains what it detects (re-masked evidence, keyed HMAC).
  3. Suppressions are code: field-scoped, owned, ticketed and expiring.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import replace
from datetime import date
from enum import Enum
from pathlib import Path

from detectlib.alerting import SERVICE_OWNERS, load_routing_profile
from detectlib.cards import MAX_VISIBLE_PREFIX, MAX_VISIBLE_SUFFIX, TEST_PANS, card_brand, luhn_valid, mask
from detectlib.engine import BaseDetector
from detectlib.environments import NON_PROD_ENVS
from detectlib.events import LogEvent, field_before
from detectlib.findings import Finding
from detectlib.metadata import load_rule
from detectlib.severity import Mode, Severity
from detectlib.suppressions import Suppression, load_suppressions

HERE = Path(__file__).parent

# --------------------------------------------------------------------------- #
# 1. What this rule looks for
# --------------------------------------------------------------------------- #


class Kind(str, Enum):
    PAN = "pan"
    PAN_OVEREXPOSED_MASK = "pan_overexposed_mask"
    CVV = "cvv"


# A candidate must stand alone as a token. These boundaries remove whole
# false-positive classes before Luhn is even computed:
#   letters/digits either side  -> hex digests, UUIDs, 20+ digit IDs
#   "<digit>." before           -> float mantissas (score=0.4111111111111111)
#   "+" before                  -> E.164 phone numbers (+49... is Visa-shaped)
#   mask characters either side -> handled by the masked-PAN check instead
_LEFT = r"(?<![A-Za-z0-9*•])(?<![0-9]\.)(?<!\+)"
_RIGHT = r"(?![A-Za-z0-9*•])"

_PAN_RE = re.compile(
    _LEFT + r"(?:"
    r"[0-9]{13,19}"  # contiguous
    r"|[0-9]{4}([ -])[0-9]{4}\1[0-9]{4}\1[0-9]{4}(?:\1[0-9]{3})?"  # 4-4-4-4(-3)
    r"|[0-9]{4}([ -])[0-9]{6}\2[0-9]{4,5}"  # 4-6-4 Diners, 4-6-5 Amex
    r")" + _RIGHT
)
_MASK_RE = re.compile(r"(?<![A-Za-z0-9*•])([0-9]{0,19})([*•xX]{2,})([0-9]{0,19})(?![A-Za-z0-9*•])")
_CVV_RE = re.compile(
    r"(?<![A-Za-z0-9])(cvv2?|cvc2?|cvn|security[_-]?code)[\"']?\s*[=:]\s*[\"']?([0-9]{3,4})(?![0-9])",
    re.IGNORECASE,
)

# Field names that say "this value is a card number" (compared after normalising).
CARD_FIELDS: frozenset[str] = frozenset(
    {"pan", "card", "cardnumber", "cardnum", "cardno", "cc", "ccnum", "ccnumber", "creditcard", "primaryaccountnumber"}
)


def _is_card_field(field: str | None) -> bool:
    return field is not None and re.sub(r"[^a-z0-9]", "", field) in CARD_FIELDS


# --------------------------------------------------------------------------- #
# 2. Metadata, allowlist and routing, loaded (and validated) from YAML
# --------------------------------------------------------------------------- #

RULE = load_rule(HERE / "rule.yml")
SUPPRESSIONS: tuple[Suppression, ...] = load_suppressions(HERE / "suppressions.yml", forbidden_field=_is_card_field)
ROUTING = load_routing_profile(RULE.routing)

# --------------------------------------------------------------------------- #
# 3. The detector: only the logic that is new for this rule.
#    detect() (dedup, redaction, enrichment, routing) comes from BaseDetector.
# --------------------------------------------------------------------------- #


class Detector(BaseDetector):
    rule = RULE
    routing = ROUTING

    def __init__(
        self,
        *,
        mode: Mode = Mode.SHADOW,  # a rule can only reach a human if deploy config says so
        suppressions: Sequence[Suppression] = SUPPRESSIONS,
        owners: Mapping[str, str] = SERVICE_OWNERS,
        today: date | None = None,
        fingerprint_key: bytes | None = None,
    ) -> None:
        super().__init__(mode=mode, suppressions=suppressions, owners=owners, today=today)
        # No key means no fingerprint. Never fall back to an unkeyed hash:
        # the PAN space is small enough to brute-force.
        self._key = fingerprint_key or os.environ.get("PAN_FINGERPRINT_KEY", "").encode() or None

    def evaluate(self, event: LogEvent) -> list[Finding]:
        """Every card-data candidate on the line, with its verdict."""
        line = event.raw
        findings = [self._judge_pan(event, m) for m in _PAN_RE.finditer(line)]
        findings += [f for m in _MASK_RE.finditer(line) if (f := self._judge_mask(line, m))]
        findings += [self._judge_cvv(m) for m in _CVV_RE.finditer(line)]
        return sorted(findings, key=lambda f: f.start)

    def alert_severity(self, fired: Sequence[Finding]) -> Severity:
        """Critical: PAN + CVV. High: PAN. Medium: partial/uncertain. Low: test PAN outside prod."""
        pans = [f for f in fired if f.kind is Kind.PAN]
        if pans and all(f.severity is Severity.LOW for f in pans):
            return Severity.LOW
        has_real_pan = any(f.severity is Severity.HIGH for f in pans)
        if has_real_pan and any(f.kind is Kind.CVV for f in fired):
            return Severity.CRITICAL
        return max(f.severity or Severity.LOW for f in fired)

    # -- verdicts: cheapest and most general layer first --------------------- #

    def _judge_pan(self, event: LogEvent, m: re.Match[str]) -> Finding:
        digits = m.group().replace(" ", "").replace("-", "")
        field = field_before(event.raw, m.start())
        brand = card_brand(digits)
        labelled = _is_card_field(field)
        finding = Finding(
            kind=Kind.PAN,
            start=m.start(),
            end=m.end(),
            redacted=mask(digits, len(digits) - MAX_VISIBLE_PREFIX - MAX_VISIBLE_SUFFIX, digits),
            field=field,
            brand=brand,
        )
        # Layer 2: Luhn
        if not luhn_valid(digits):
            return replace(finding, suppressed_by="luhn")
        # Layer 3: card-scheme IIN + length (a card-labelled field overrides it)
        if brand is None and not labelled:
            return replace(finding, suppressed_by="unknown_iin")
        # Layer 4: field-scoped allowlist from suppressions.yml
        for suppression in self.suppressions:
            if suppression.covers(event, field, digits, self.today):
                return replace(finding, suppressed_by=f"allowlist:{suppression.id}")

        test_pan_outside_prod = digits in TEST_PANS and event.env in NON_PROD_ENVS
        signals = ["luhn", f"iin:{brand or 'unknown'}", f"len:{len(digits)}"]
        if labelled:
            signals.append(f"field:{field}")
        if test_pan_outside_prod:
            signals.append("published-test-pan")
            severity = Severity.LOW  # early warning: the code path leaks, no live data yet
        elif brand:
            severity = Severity.HIGH
        else:
            severity = Severity.MEDIUM  # card-labelled field, unknown issuer
        return replace(finding, severity=severity, signals=tuple(signals), fingerprint=self._fingerprint(digits))

    def _judge_mask(self, line: str, m: re.Match[str]) -> Finding | None:
        prefix, _, suffix = m.groups()
        if not 13 <= len(m.group()) <= 19:
            return None  # not card-shaped
        if prefix and prefix[0] not in "23456":
            return None  # no payment scheme issues under this first digit
        if len(prefix) <= MAX_VISIBLE_PREFIX and len(suffix) <= MAX_VISIBLE_SUFFIX:
            return None  # compliant truncation: at most first six / last four
        shown_prefix, shown_suffix = prefix[:MAX_VISIBLE_PREFIX], suffix[-MAX_VISIBLE_SUFFIX:]
        return Finding(
            kind=Kind.PAN_OVEREXPOSED_MASK,
            start=m.start(),
            end=m.end(),
            redacted=mask(prefix, len(m.group()) - len(shown_prefix) - len(shown_suffix), suffix),
            field=field_before(line, m.start()),
            severity=Severity.MEDIUM,
            signals=(f"mask-shows:{len(prefix)}+{len(suffix)}",),
        )

    @staticmethod
    def _judge_cvv(m: re.Match[str]) -> Finding:
        return Finding(
            kind=Kind.CVV,
            start=m.start(2),
            end=m.end(2),
            redacted="***",
            field=m.group(1).lower(),
            severity=Severity.MEDIUM,
            signals=(f"sad-keyword:{m.group(1).lower()}",),
        )

    def _fingerprint(self, digits: str) -> str | None:
        if self._key is None:
            return None
        return hmac.new(self._key, digits.encode(), hashlib.sha256).hexdigest()[:16]
