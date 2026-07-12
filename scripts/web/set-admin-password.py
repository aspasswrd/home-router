#!/usr/bin/env python3
import getpass
import grp
import hashlib
import json
import os
import secrets
import sys
import tempfile

STATE_FILE = "/etc/router/admin-password.json"
ITERATIONS = 200_000


def hash_password(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, ITERATIONS).hex()


def main():
    if os.geteuid() != 0:
        sys.exit("must be run as root (sudo router-set-admin-password)")

    password = getpass.getpass("New admin password: ")
    if len(password) < 8:
        sys.exit("password must be at least 8 characters")
    confirm = getpass.getpass("Confirm: ")
    if password != confirm:
        sys.exit("passwords did not match")

    salt = secrets.token_bytes(16)
    data = {
        "salt": salt.hex(),
        "hash": hash_password(password, salt),
        "iterations": ITERATIONS,
    }

    directory = os.path.dirname(STATE_FILE)
    os.makedirs(directory, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(dir=directory)
    with os.fdopen(fd, "w") as f:
        json.dump(data, f, indent=2)
        f.write("\n")
    os.replace(tmp_path, STATE_FILE)
    try:
        router_web_gid = grp.getgrnam("router-web").gr_gid
        os.chown(STATE_FILE, 0, router_web_gid)
        os.chmod(STATE_FILE, 0o640)
    except KeyError:
        os.chmod(STATE_FILE, 0o600)
    print("Admin password set.")


if __name__ == "__main__":
    main()
