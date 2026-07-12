#!/usr/bin/env bash
set -euo pipefail

# shellcheck disable=SC1091
source /etc/router/router.env

echo "== services =="
systemctl --no-pager --plain is-active xray-router dnsmasq nftables router-policy-routing NetworkManager ModemManager

echo
echo "== interfaces =="
ip -br addr show "${LAN_IF}"
ip -br addr show "${WAN_IF}" || true

echo
echo "== public ip =="
env -u http_proxy -u https_proxy -u all_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY \
  curl -fsS --max-time 5 https://api.ipify.org || true
echo
curl -fsS --max-time 5 --socks5-hostname 127.0.0.1:10808 https://api.ipify.org || true
echo "  (via VPN)"

echo
echo "== dhcp leases =="
cat /var/lib/misc/dnsmasq.leases 2>/dev/null || true

echo
echo "== lte modem =="
modem_path="$(mmcli -L 2>/dev/null | awk -F/ '/Modem/ {print $NF; exit}' | awk '{print $1}')"
if [[ -n "${modem_path}" ]]; then
  mmcli -m "${modem_path}" --signal-get 2>/dev/null || mmcli -m "${modem_path}" 2>/dev/null | sed -n '1,120p'
else
  echo "No modem found by ModemManager."
fi
