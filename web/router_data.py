"""Read-only state helpers shared by the router web UI."""
import json
import os
from router_paths import DEVICE_STATE, DHCP_LEASES


def load_json(path, default):
    try:
        with open(path) as source:
            return json.load(source)
    except (OSError, json.JSONDecodeError):
        return default


def load_env(path):
    env = {}
    with open(path) as source:
        for line in source:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            env[key.strip()] = value.strip()
    return env


def device_modes():
    return load_json(DEVICE_STATE, {})


def dhcp_leases():
    leases = {}
    try:
        with open(DHCP_LEASES) as source:
            for line in source:
                parts = line.split()
                if len(parts) >= 4:
                    leases[parts[1].lower()] = {
                        "ip": parts[2],
                        "hostname": None if parts[3] == "*" else parts[3],
                    }
    except OSError:
        pass
    return leases
