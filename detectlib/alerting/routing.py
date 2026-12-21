"""Routing: who gets told, decided by severity. Data lives in config/.

config/routing.yml         severity -> destinations, per routing profile
config/service_owners.yml  service -> owning team channel
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from detectlib.config import ConfigError, config_file, load_yaml, require
from detectlib.severity import Mode, Severity


@dataclass(frozen=True)
class RoutingProfile:
    name: str
    routes: Mapping[Severity, tuple[str, ...]]
    notify_owner_from: Severity  # at or above this, also post to the owning team
    shadow_routes: tuple[str, ...]  # where shadow-mode alerts go: never a human

    def routes_for(self, severity: Severity, mode: Mode, owner_channel: str) -> tuple[str, ...]:
        if mode is Mode.SHADOW:
            return self.shadow_routes
        routes = self.routes[severity]
        if severity >= self.notify_owner_from:
            routes += (f"slack:{owner_channel}",)
        return routes


def load_routing_profile(name: str, path: Path | None = None) -> RoutingProfile:
    path = path or config_file("routing.yml")
    data = load_yaml(path) or {}
    profile = (data.get("profiles") or {}).get(name)
    where = f"{path} profile {name!r}"
    if profile is None:
        raise ConfigError(f"{where}: not defined")
    require(profile, ("routes", "notify_owner_from"), where)
    require(data, ("shadow_routes",), str(path))
    routes = {Severity.from_label(sev): tuple(dest) for sev, dest in profile["routes"].items()}
    if set(routes) != set(Severity):
        raise ConfigError(f"{where}: needs a route for every severity (Critical, High, Medium, Low)")
    return RoutingProfile(
        name=name,
        routes=routes,
        notify_owner_from=Severity.from_label(profile["notify_owner_from"]),
        shadow_routes=tuple(data["shadow_routes"]),
    )


def _load_owners(path: Path) -> tuple[Mapping[str, str], str]:
    data = load_yaml(path) or {}
    require(data, ("default_channel",), str(path))
    return dict(data.get("services") or {}), data["default_channel"]


# Stand-in for the service catalogue lookup (service -> owning team channel).
SERVICE_OWNERS, DEFAULT_OWNER_CHANNEL = _load_owners(config_file("service_owners.yml"))
