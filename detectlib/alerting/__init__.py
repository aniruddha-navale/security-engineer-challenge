"""Alert output shared by every rule: redaction, dedup/grouping, routing, rendering."""

from detectlib.alerting.alert import Alert
from detectlib.alerting.dedup import dedup_key, group_alerts
from detectlib.alerting.redact import redact
from detectlib.alerting.routing import (
    DEFAULT_OWNER_CHANNEL,
    SERVICE_OWNERS,
    RoutingProfile,
    load_routing_profile,
)

__all__ = [
    "DEFAULT_OWNER_CHANNEL",
    "SERVICE_OWNERS",
    "Alert",
    "RoutingProfile",
    "dedup_key",
    "group_alerts",
    "load_routing_profile",
    "redact",
]
