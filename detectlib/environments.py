"""Environment classification, from config/environments.yml."""

from __future__ import annotations

from detectlib.config import config_file, load_yaml, require

_data = load_yaml(config_file("environments.yml"))
require(_data, ("non_prod",), "config/environments.yml")

# Environments that never hold live cardholder data.
NON_PROD_ENVS: frozenset[str] = frozenset(_data["non_prod"])
