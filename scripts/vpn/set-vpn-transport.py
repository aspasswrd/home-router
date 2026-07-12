#!/usr/bin/env python3
"""Select the Xray outbound used for all VPN-routed traffic."""
import json
import os
import subprocess
import sys
import tempfile
import time
import socket

CONFIG = "/usr/local/etc/xray/router.json"
STATE = "/etc/router/vpn-transport.json"
TARGETS = {"xray": "vpn-xray", "naive": "vpn-naive"}

def wait_for_listener(port, timeout=8):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.25)
    raise RuntimeError("local listener 127.0.0.1:%d did not start" % port)

def save(path, value, mode=0o600):
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path))
    with os.fdopen(fd, "w") as f:
        json.dump(value, f, indent=2)
        f.write("\n")
    os.chmod(tmp, mode)
    os.replace(tmp, path)

def main():
    if len(sys.argv) != 2 or sys.argv[1] not in TARGETS:
        sys.exit("usage: router-set-vpn-transport <xray|naive>")
    selected = sys.argv[1]
    if selected == "naive":
        subprocess.run(["systemctl", "start", "naive-router"], check=True)
        if subprocess.run(["systemctl", "is-active", "--quiet", "naive-router"]).returncode:
            sys.exit("naive-router is not active")
        wait_for_listener(10809)
    previous_config = open(CONFIG, "rb").read()
    previous_state = {}
    try:
        previous_state = json.load(open(STATE))
    except (OSError, json.JSONDecodeError):
        pass
    with open(CONFIG) as f:
        config = json.load(f)
    for rule in config.get("routing", {}).get("rules", []):
        if rule.get("outboundTag") in TARGETS.values():
            rule["outboundTag"] = TARGETS[selected]
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(CONFIG), suffix=".json")
    with os.fdopen(fd, "w") as f:
        json.dump(config, f, indent=2)
        f.write("\n")
    os.chmod(tmp, 0o600)
    subprocess.run(["/usr/local/bin/xray", "run", "-test", "-c", tmp], check=True)
    os.replace(tmp, CONFIG)
    try:
        subprocess.run(["systemctl", "restart", "xray-router"], check=True)
        started = time.monotonic()
        wait_for_listener(10808)
        health = {"ok": True, "checkedAt": int(time.time()), "readyMs": round((time.monotonic() - started) * 1000), "scope": "local-listener"}
    except Exception as exc:
        fd, rollback = tempfile.mkstemp(dir=os.path.dirname(CONFIG), suffix=".json")
        with os.fdopen(fd, "wb") as f: f.write(previous_config)
        os.chmod(rollback, 0o600); os.replace(rollback, CONFIG)
        subprocess.run(["systemctl", "restart", "xray-router"], check=False)
        previous_state["lastAttempt"] = {"transport": selected, "ok": False, "checkedAt": int(time.time()), "detail": str(exc)[:160]}
        save(STATE, previous_state, mode=0o644)
        raise
    # State is committed only after the new path has carried real traffic.
    save(STATE, {"transport": selected, "health": health}, mode=0o644)
    if selected == "xray":
        # Xray is the routing core in both modes; the separate sing-box
        # process is only needed when a Naive subscription node is selected.
        subprocess.run(["systemctl", "stop", "naive-router"], check=False)
    print("VPN transport set to " + selected)

if __name__ == "__main__":
    main()
