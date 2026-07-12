"""Persisted VPN transport state for the web UI."""
from router_data import load_json
from router_paths import TRANSPORT_STATE



def transport_state():
    return load_json(TRANSPORT_STATE, {"transport": "xray"})


def active_transport():
    transport = transport_state().get("transport")
    return transport if transport in {"xray", "naive"} else "xray"
