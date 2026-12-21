"""Loading YAML config files from the repository.

Data (metadata, allowlists, routing, BIN tables) is kept in YAML so it can be
reviewed by people who do not read Python. Every loader validates what it reads
and raises ConfigError, so a broken file fails CI instead of failing in prod.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
CONFIG_DIR = REPO_ROOT / "config"


class ConfigError(ValueError):
    """A config file is missing, malformed, or breaks a policy."""


def config_file(name: str) -> Path:
    """Path of a shared config file, e.g. config_file("routing.yml")."""
    return CONFIG_DIR / name


def load_yaml(path: Path) -> Any:
    """Read a YAML file with the safe loader (no arbitrary Python objects)."""
    try:
        with open(path, encoding="utf-8") as fh:
            return yaml.safe_load(fh)
    except FileNotFoundError:
        raise ConfigError(f"{path}: file not found") from None
    except yaml.YAMLError as exc:
        raise ConfigError(f"{path}: invalid YAML: {exc}") from None


def require(data: Any, keys: tuple[str, ...], where: str) -> None:
    """Raise ConfigError if `data` is not a mapping holding every key."""
    if not isinstance(data, dict):
        raise ConfigError(f"{where}: expected a mapping")
    missing = [k for k in keys if data.get(k) in (None, "", [])]
    if missing:
        raise ConfigError(f"{where}: missing required field(s): {', '.join(missing)}")
