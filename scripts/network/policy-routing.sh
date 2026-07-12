#!/usr/bin/env bash
set -euo pipefail

case "${1:-start}" in
  start)
    ip route replace local 0.0.0.0/0 dev lo table 100
    if ! ip rule show | grep -q 'fwmark 0x1 lookup 100'; then
      ip rule add fwmark 1 table 100 priority 100
    fi
    ;;
  stop)
    while ip rule show | grep -q 'fwmark 0x1 lookup 100'; do
      ip rule del fwmark 1 table 100 priority 100 || break
    done
    ip route flush table 100
    ;;
  *)
    echo "usage: $0 {start|stop}" >&2
    exit 2
    ;;
esac
