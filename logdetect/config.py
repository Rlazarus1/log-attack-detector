"""Detection settings: thresholds, time windows and an allowlist.

The defaults below work for the sample logs and are a sensible start for a
small server. Every value can be overridden with a JSON file passed as
--config (see config.example.json). Only the keys you set are changed.
"""

from __future__ import annotations

import copy
import ipaddress
import json
from typing import Optional

DEFAULT_CONFIG = {
    # N failed SSH logins from one IP inside the window = brute force.
    "ssh_bruteforce": {
        "threshold": 5,
        "window_seconds": 60,
        # How long after a brute-force burst a successful login from the
        # same IP still counts as "the attacker got in".
        "success_lookahead_seconds": 300,
    },
    # One IP touching N different ports inside the window = port scan.
    "port_scan": {"threshold": 15, "window_seconds": 60},
    # One IP touching N different hosts inside the window = network sweep.
    "host_sweep": {"threshold": 10, "window_seconds": 60},
    # One IP getting N "404 Not Found" answers inside the window = directory brute force.
    "web_dir_bruteforce": {"threshold": 20, "window_seconds": 60},
    # Source IPs or networks that are never reported (your own office, monitoring, etc.).
    "allowlist": [],
}


def _merge(base: dict, override: dict) -> dict:
    """Recursively copy values from override into base."""
    for key, value in override.items():
        if key not in base:
            raise ValueError(f"Unknown config key: {key}")
        if isinstance(base[key], dict) and isinstance(value, dict):
            _merge(base[key], value)
        else:
            base[key] = value
    return base


def load_config(path: Optional[str] = None) -> dict:
    """Return the default config, with values from the JSON file at `path` on top."""
    config = copy.deepcopy(DEFAULT_CONFIG)
    if path:
        with open(path, encoding="utf-8") as handle:
            _merge(config, json.load(handle))
    return config


class Allowlist:
    """Checks whether an IP falls inside any allowlisted address or CIDR range."""

    def __init__(self, entries):
        self.networks = [ipaddress.ip_network(entry, strict=False) for entry in entries]

    def __contains__(self, ip: str) -> bool:
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(address in network for network in self.networks)
