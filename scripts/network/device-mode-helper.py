#!/usr/bin/env python3
import json
import os
import subprocess
import sys
import tempfile

STATE_FILE = "/etc/router/device-vpn-modes.json"
TABLE_ARGS = ["inet", "router_filter"]
MODE_TO_SET = {
    "selective": "selective_clients",
    "foreign": "foreign_vpn_clients",
    "force": "force_vpn_clients",
}
ALL_SETS = list(MODE_TO_SET.values())


def load_state():
    if os.path.exists(STATE_FILE):
        with open(STATE_FILE) as f:
            return json.load(f)
    return {}


def save_state(state):
    directory = os.path.dirname(STATE_FILE)
    os.makedirs(directory, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(dir=directory)
    with os.fdopen(fd, "w") as f:
        json.dump(state, f, indent=2, sort_keys=True)
        f.write("\n")
    os.replace(tmp_path, STATE_FILE)
    os.chmod(STATE_FILE, 0o644)


def set_members(set_name):
    out = subprocess.run(
        ["nft", "-j", "list", "set"] + TABLE_ARGS + [set_name],
        capture_output=True, text=True, check=True,
    ).stdout
    data = json.loads(out)
    members = set()
    for item in data.get("nftables", []):
        s = item.get("set")
        if not s or s.get("name") != set_name:
            continue
        for el in s.get("elem", []):
            members.add(el if isinstance(el, str) else el.get("elem"))
    return members


def apply_nft_script(lines):
    if not lines:
        return
    script = "\n".join(lines) + "\n"
    subprocess.run(["nft", "-f", "-"], input=script, text=True, check=True)


def sanitize_name(raw):
    cleaned = "".join(ch for ch in raw if ch.isprintable()).strip()
    return cleaned[:40]


def set_mode(mac, mode, name=None):
    state = load_state()
    entry = state.get(mac, {})
    entry["mode"] = mode
    if name:
        clean = sanitize_name(name)
        if clean:
            entry["name"] = clean
    entry.setdefault("name", "device-" + mac.replace(":", "")[-4:])
    state[mac] = entry
    save_state(state)

    target_set = MODE_TO_SET.get(mode)
    lines = []
    for set_name in ALL_SETS:
        if set_name == target_set:
            continue
        if mac in set_members(set_name):
            lines.append("delete element %s %s { %s }" % (" ".join(TABLE_ARGS), set_name, mac))
    if target_set and mac not in set_members(target_set):
        lines.append("add element %s %s { %s }" % (" ".join(TABLE_ARGS), target_set, mac))
    apply_nft_script(lines)
    print("ok: %s -> %s" % (mac, mode))


def apply_all():
    state = load_state()
    lines = []
    for set_name in ALL_SETS:
        current = set_members(set_name)
        desired = {
            mac for mac, entry in state.items()
            if MODE_TO_SET.get(entry.get("mode")) == set_name
        }
        for mac in desired - current:
            lines.append("add element %s %s { %s }" % (" ".join(TABLE_ARGS), set_name, mac))
        for mac in current - desired:
            lines.append("delete element %s %s { %s }" % (" ".join(TABLE_ARGS), set_name, mac))
    apply_nft_script(lines)
    print("ok: reconciled %d devices" % len(state))


def main():
    if len(sys.argv) < 2:
        sys.exit("usage: router-device-mode-helper <set-mode <mac> <mode>|apply-all>")
    cmd = sys.argv[1]
    if cmd == "set-mode":
        if len(sys.argv) not in (4, 5):
            sys.exit("usage: router-device-mode-helper set-mode <mac> <mode> [name]")
        name = sys.argv[4] if len(sys.argv) == 5 else None
        set_mode(sys.argv[2], sys.argv[3], name)
    elif cmd == "apply-all":
        apply_all()
    else:
        sys.exit("unknown command: %s" % cmd)


if __name__ == "__main__":
    main()
