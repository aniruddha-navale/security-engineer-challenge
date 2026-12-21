"""Dedup and grouping: one alert per thing to fix, not one per log line."""

from __future__ import annotations

import hashlib
from collections.abc import Iterable, Sequence
from dataclasses import replace

from detectlib.alerting.alert import Alert
from detectlib.events import LogEvent
from detectlib.findings import Finding


def dedup_key(rule_id: str, event: LogEvent, fired: Sequence[Finding]) -> str:
    """Stable per leaking code path, deliberately independent of the sensitive value.

    One key = one leaking log statement = one fix = one owner.
    """
    where = sorted({f"{f.kind.value}:{f.field or '-'}" for f in fired})
    raw = "|".join([rule_id, event.env, event.service, event.component, *where])
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def group_alerts(alerts: Iterable[Alert]) -> list[Alert]:
    """Collapse alerts that share a dedup key into one, keeping counts.

    The runner calls this once per rule.dedup_window_minutes, so a hot code
    path produces one notification with `count=48211`, not 48,211 pages.
    """
    grouped: dict[str, Alert] = {}
    for alert in alerts:
        seen = grouped.get(alert.dedup_key)
        if seen is None:
            grouped[alert.dedup_key] = alert
            continue
        times = sorted(t for t in (seen.first_seen, seen.last_seen, alert.first_seen, alert.last_seen) if t)
        grouped[alert.dedup_key] = replace(
            seen,
            severity=max(seen.severity, alert.severity),
            count=seen.count + alert.count,
            fingerprints=seen.fingerprints | alert.fingerprints,
            first_seen=times[0] if times else None,
            last_seen=times[-1] if times else None,
        )
    return list(grouped.values())
