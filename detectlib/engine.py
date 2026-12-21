"""BaseDetector: the part of every detector that is the same for every rule.

A rule subclasses it and writes only what is new:

    class Detector(BaseDetector):
        rule = RULE            # from rule.yml
        routing = ROUTING      # from config/routing.yml

        def evaluate(self, event): ...          # find candidates, give each a verdict
        def alert_severity(self, fired): ...    # optional: rule-specific severity

detect() then turns fired findings into one deduplicated, redacted, routed Alert.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import date
from typing import ClassVar

from detectlib.alerting import DEFAULT_OWNER_CHANNEL, SERVICE_OWNERS, Alert, RoutingProfile, dedup_key, redact
from detectlib.events import LogEvent
from detectlib.findings import Finding
from detectlib.metadata import RuleMetadata
from detectlib.severity import Mode, Severity
from detectlib.suppressions import Suppression


class BaseDetector:
    """Stateless rule evaluator. All policy is injected, so all policy is testable."""

    rule: ClassVar[RuleMetadata]
    routing: ClassVar[RoutingProfile]

    def __init__(
        self,
        *,
        mode: Mode = Mode.SHADOW,  # a rule can only reach a human if deploy config says so
        suppressions: Sequence[Suppression] = (),
        owners: Mapping[str, str] = SERVICE_OWNERS,
        today: date | None = None,
    ) -> None:
        self.mode = mode
        self.suppressions = tuple(suppressions)
        self.owners = owners
        self.today = today or date.today()

    # -- what each rule implements ------------------------------------------- #

    def evaluate(self, event: LogEvent) -> list[Finding]:
        """Every candidate on the line, each with a verdict (fired or suppressed_by)."""
        raise NotImplementedError

    def alert_severity(self, fired: Sequence[Finding]) -> Severity:
        """Default: the highest finding severity. Rules override for combinations."""
        return max(f.severity or Severity.LOW for f in fired)

    # -- shared by every rule ------------------------------------------------ #

    def detect(self, event: LogEvent) -> Alert | None:
        """The alert for this line, or None if nothing fired."""
        findings = self.evaluate(event)
        fired = [f for f in findings if f.fired]
        if not fired:
            return None
        return Alert(
            rule=self.rule,
            routing=self.routing,
            severity=self.alert_severity(fired),
            mode=self.mode,
            dedup_key=dedup_key(self.rule.id, event, fired),
            env=event.env,
            service=event.service,
            component=event.component,
            owner_channel=self.owners.get(event.service, DEFAULT_OWNER_CHANNEL),
            kinds=tuple(dict.fromkeys(f.kind.value for f in fired)),
            fields=tuple(dict.fromkeys(f.field for f in fired if f.field)),
            brands=tuple(dict.fromkeys(f.brand for f in fired if f.brand)),
            signals=tuple(dict.fromkeys(s for f in fired for s in f.signals)),
            evidence=redact(event.raw, findings),
            first_seen=event.timestamp,
            last_seen=event.timestamp,
            fingerprints=frozenset(f.fingerprint for f in fired if f.fingerprint),
        )
