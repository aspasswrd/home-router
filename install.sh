#!/usr/bin/env bash
# Deploy this checkout to a router and apply it at the service level.
set -euo pipefail

TARGET="${1:?usage: ./install.sh <user@host>}"
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REMOTE_DIR="${REMOTE_DIR:?usage: REMOTE_DIR=<path on remote host> ./install.sh <user@host>}"

for directory in configs scripts systemd web; do
  rsync -a --delete "${ROOT}/${directory}/" "${TARGET}:${REMOTE_DIR}/${directory}/"
done
rsync -a "${ROOT}/install.sh" "${ROOT}/README.md" "${ROOT}/.gitignore" "${TARGET}:${REMOTE_DIR}/"
[[ -r "${ROOT}/router.env" ]] && rsync -a "${ROOT}/router.env" "${TARGET}:${REMOTE_DIR}/router.env"

# Quoted heredoc delimiter ('REMOTE_SCRIPT') is deliberate: it stops the local
# shell from expanding anything in this script body (command substitutions,
# $variables) before it reaches the remote host. Only REMOTE_DIR is meant to
# be resolved locally, so it's passed in as an env var on the ssh command line
# instead of being interpolated into the script text.
ssh "${TARGET}" "REMOTE_DIR='${REMOTE_DIR}' bash -s" <<'REMOTE_SCRIPT'
set -euo pipefail
cd "${REMOTE_DIR}"
if [[ -r router.env ]]; then
  install -d -m755 /etc/router
  install -m644 router.env /etc/router/router.env
fi
./scripts/install.sh
systemctl daemon-reload
sysctl --system >/dev/null
XRAY_LOCATION_ASSET=/usr/local/share/xray /usr/local/bin/xray run -test -c /usr/local/etc/xray/router.json >/dev/null
/usr/local/bin/sing-box check -c /usr/local/etc/sing-box/naive.json
systemctl restart router-policy-routing nftables
/usr/local/sbin/router-vpn-subscription sync-endpoints
systemctl restart router-vpn-endpoints.timer
systemctl restart xray-router dnsmasq
transport=$(python3 -c 'import json; print(json.load(open("/etc/router/vpn-transport.json")).get("transport", "xray"))' 2>/dev/null || echo xray)
/usr/local/sbin/router-set-vpn-transport "$transport"
systemctl restart router-web-apply-modes router-web-self
systemctl is-active xray-router dnsmasq nftables router-policy-routing router-web-self
if [[ "$transport" == "naive" ]]; then systemctl is-active naive-router; fi
# shellcheck disable=SC1091
source /etc/router/router.env
for _ in {1..10}; do
  curl --fail --silent "http://${LAN_IP}/api/status" >/dev/null && break
  sleep 1
done
curl --fail --silent "http://${LAN_IP}/api/status" >/dev/null
REMOTE_SCRIPT

echo "Deployment to ${TARGET} completed."
