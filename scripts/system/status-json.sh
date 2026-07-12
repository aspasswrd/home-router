#!/usr/bin/env bash
set -euo pipefail

LEASES_FILE=/var/lib/misc/dnsmasq.leases

svc_state() {
  systemctl is-active "$1" 2>/dev/null || echo "inactive"
}

router_mode="selective-vpn"
if [[ "$(svc_state xray-router)" != "active" || "$(svc_state router-policy-routing)" != "active" ]]; then
  router_mode="simple-nat"
fi

lease_count=0
if [[ -r "$LEASES_FILE" ]]; then
  lease_count=$(wc -l < "$LEASES_FILE" | tr -d ' ')
fi

modem_path=""
if command -v mmcli >/dev/null 2>&1; then
  modem_path="$(mmcli -L 2>/dev/null | awk -F/ '/Modem/ {print $NF; exit}' | awk '{print $1}')"
fi

modem_info=""
if [[ -n "$modem_path" ]]; then
  modem_info="$(mmcli -m "$modem_path" -K 2>/dev/null || true)"
fi

mm_field() {
  awk -v k="$1" 'BEGIN{FS=":"} {
    line=$0; keypart=$1; gsub(/[ \t]+$/, "", keypart)
    if (keypart==k) { sub(/^[^:]*:[ \t]*/, "", line); print line; exit }
  }' <<<"$modem_info"
}

operator="$(mm_field "modem.3gpp.operator-name")"
signal_percent="$(mm_field "modem.generic.signal-quality.value")"
access_tech="$(mm_field "modem.generic.access-technologies.value[1]")"
modem_state="$(mm_field "modem.generic.state")"

python3 - "$router_mode" "$lease_count" \
  "$(svc_state xray-router)" "$(svc_state dnsmasq)" \
  "$(svc_state nftables)" "$(svc_state router-policy-routing)" "$(svc_state naive-router)" \
  "$operator" "$signal_percent" "$access_tech" "$modem_state" <<'PY'
import json
import sys

(mode, lease_count, xray, dnsmasq, nftables, policy_routing, naive,
 operator, signal_percent, access_tech, modem_state) = sys.argv[1:12]

lte = None
if modem_state == "connected":
    percent = int(signal_percent) if signal_percent.isdigit() else None
    quality = None
    if percent is not None:
        if percent >= 80:
            quality = "Отличное"
        elif percent >= 60:
            quality = "Хорошее"
        elif percent >= 40:
            quality = "Среднее"
        elif percent >= 20:
            quality = "Слабое"
        else:
            quality = "Очень слабое"
    lte = {
        "operator": operator or None,
        "signalPercent": percent,
        "quality": quality,
        "tech": (access_tech or "").upper() or None,
    }

print(json.dumps({
    "mode": mode,
    "leaseCount": int(lease_count),
    "services": {
        "xray-router": xray,
        "dnsmasq": dnsmasq,
        "nftables": nftables,
    "router-policy-routing": policy_routing,
    "naive-router": naive,
    },
    "lte": lte,
}, indent=2))
PY
