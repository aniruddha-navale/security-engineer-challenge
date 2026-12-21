"""Alert: what a responder receives. Holds only redacted data."""

from __future__ import annotations

from dataclasses import dataclass, field

from detectlib.alerting.routing import RoutingProfile
from detectlib.metadata import RuleMetadata
from detectlib.severity import Mode, Severity

_SEVERITY_ICON = {Severity.CRITICAL: "🔴", Severity.HIGH: "🟠", Severity.MEDIUM: "🟡", Severity.LOW: "⚪"}


@dataclass(frozen=True)
class Alert:
    """One alert per leaking code path."""

    rule: RuleMetadata = field(repr=False)
    routing: RoutingProfile = field(repr=False)
    severity: Severity
    mode: Mode
    dedup_key: str
    env: str
    service: str
    component: str
    owner_channel: str
    kinds: tuple[str, ...]
    fields: tuple[str, ...]
    brands: tuple[str, ...]
    signals: tuple[str, ...]
    evidence: str  # the log line with every candidate re-masked
    first_seen: str | None = None
    last_seen: str | None = None
    count: int = 1
    fingerprints: frozenset[str] = frozenset()

    @property
    def title(self) -> str:
        return f"[{self.severity.label}] {self.rule.name}: {self.component} ({self.service}/{self.env})"

    @property
    def routes(self) -> tuple[str, ...]:
        return self.routing.routes_for(self.severity, self.mode, self.owner_channel)

    def to_dict(self) -> dict[str, object]:
        return {
            "rule_id": self.rule.id,
            "rule_version": self.rule.version,
            "title": self.title,
            "severity": self.severity.label,
            "mode": self.mode.value,
            "dedup_key": self.dedup_key,
            "dedup_window_minutes": self.rule.dedup_window_minutes,
            "routes": list(self.routes),
            "env": self.env,
            "service": self.service,
            "component": self.component,
            "owner": self.owner_channel,
            "kinds": list(self.kinds),
            "fields": list(self.fields),
            "brands": list(self.brands),
            "signals": list(self.signals),
            "count": self.count,
            "distinct_cards": len(self.fingerprints),
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "evidence": self.evidence,
            "runbook": self.rule.runbook,
            "mitre_attack": [technique for _, technique, _ in self.rule.mitre_attack],
            "compliance": list(self.rule.compliance),
        }

    def to_slack(self) -> str:
        """Everything the responder needs to act, in one message."""
        fields = ", ".join(f"`{f}`" for f in self.fields) or "free text"
        steps = "  ".join(f"{i}) {step}" for i, step in enumerate(self.rule.response_steps, start=1))
        return "\n".join(
            [
                f"{_SEVERITY_ICON[self.severity]} *{self.title}*",
                f"*What:* {' + '.join(self.kinds)} in {fields} - {self.count} line(s), "
                f"{len(self.fingerprints)} distinct card(s), {self.first_seen} to {self.last_seen}",
                f"*Why it fired:* {', '.join(self.signals)}",
                f"*Sample (redacted):* `{self.evidence}`",
                f"*Owner:* {self.owner_channel}  *Runbook:* {self.rule.runbook}",
                f"*Do now:* {steps}",
            ]
        )
