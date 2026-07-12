#!/usr/bin/env bash
set -euo pipefail

SRC_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
command -v xray >/dev/null || { echo "xray must be installed first" >&2; exit 1; }
command -v sing-box >/dev/null || { echo "sing-box must be installed first" >&2; exit 1; }
command -v envsubst >/dev/null || { echo "envsubst must be installed first (Debian/Ubuntu: apt install gettext-base)" >&2; exit 1; }
[[ -r /usr/local/share/xray/geoip.dat && -r /usr/local/share/xray/geosite.dat ]] || { echo "Xray geo assets must be installed in /usr/local/share/xray" >&2; exit 1; }

ROUTER_ENV=/etc/router/router.env
[[ -r "${ROUTER_ENV}" ]] || { echo "Missing ${ROUTER_ENV}. Copy ${SRC_DIR}/router.env.example there and edit it for your hardware first." >&2; exit 1; }
set -a
# shellcheck disable=SC1090
source "${ROUTER_ENV}"
set +a
for var in LAN_IF WAN_IF LAN_NET LAN_IP DHCP_RANGE_START DHCP_RANGE_END LAN_DOMAIN; do
  [[ -n "${!var:-}" ]] || { echo "${ROUTER_ENV} is missing ${var}" >&2; exit 1; }
done
ip link show "${LAN_IF}" >/dev/null 2>&1 || { echo "LAN_IF=${LAN_IF}: no such network interface" >&2; exit 1; }
ip link show "${WAN_IF}" >/dev/null 2>&1 || { echo "WAN_IF=${WAN_IF}: no such network interface" >&2; exit 1; }
if ! getent passwd router-web >/dev/null; then
  useradd --system --user-group --home-dir /nonexistent --shell /usr/sbin/nologin router-web
fi

install -d -m755 /etc/router
envsubst < "${SRC_DIR}/configs/nftables/router-vars.nft.tmpl" > /etc/router/nftables-vars.nft
chmod 644 /etc/router/nftables-vars.nft

install -d /usr/local/etc/xray
install -m600 "${SRC_DIR}/configs/xray/router.json" /usr/local/etc/xray/router.json
install -d /usr/local/etc/sing-box
if [[ ! -r /usr/local/etc/sing-box/naive.json ]]; then
  install -m600 "${SRC_DIR}/configs/sing-box/naive-bootstrap.json" /usr/local/etc/sing-box/naive.json
fi
envsubst < "${SRC_DIR}/configs/dnsmasq/router.conf.tmpl" > /etc/dnsmasq.d/router.conf
chmod 644 /etc/dnsmasq.d/router.conf
install -m600 "${SRC_DIR}/configs/nftables/selective-vpn.nft" /etc/nftables.conf
install -Dm644 "${SRC_DIR}/configs/nftables/simple-nat.nft" /usr/local/share/router/router-simple-nat.nft
envsubst < "${SRC_DIR}/configs/sysctl/99-router.conf.tmpl" > /etc/sysctl.d/99-router.conf
chmod 644 /etc/sysctl.d/99-router.conf
install -m644 "${SRC_DIR}/systemd/xray-router.service" /etc/systemd/system/xray-router.service
install -m644 "${SRC_DIR}/systemd/naive-router.service" /etc/systemd/system/naive-router.service
install -m644 "${SRC_DIR}/systemd/router-policy-routing.service" /etc/systemd/system/router-policy-routing.service
install -m644 "${SRC_DIR}/systemd/router-vpn-endpoints.service" /etc/systemd/system/router-vpn-endpoints.service
install -m644 "${SRC_DIR}/systemd/router-vpn-endpoints.timer" /etc/systemd/system/router-vpn-endpoints.timer
install -Dm755 "${SRC_DIR}/scripts/network/policy-routing.sh" /usr/local/libexec/router-policy-routing
install -Dm755 "${SRC_DIR}/scripts/network/device-mode-helper.py" /usr/local/libexec/router-device-mode-helper
install -Dm755 "${SRC_DIR}/scripts/network/device-mode.sh" /usr/local/sbin/router-set-device-mode
install -Dm755 "${SRC_DIR}/scripts/network/device-mode.sh" /usr/local/sbin/router-apply-device-modes
install -Dm755 "${SRC_DIR}/scripts/network/rollback-simple-nat.sh" /usr/local/sbin/router-rollback-simple-nat
install -Dm755 "${SRC_DIR}/scripts/network/restore-selective-vpn.sh" /usr/local/sbin/router-restore-selective-vpn
install -Dm755 "${SRC_DIR}/scripts/vpn/restart-xray.sh" /usr/local/sbin/router-restart-xray
install -Dm755 "${SRC_DIR}/scripts/vpn/set-vpn-transport.py" /usr/local/sbin/router-set-vpn-transport
install -Dm755 "${SRC_DIR}/scripts/vpn/subscription.py" /usr/local/sbin/router-vpn-subscription
install -Dm755 "${SRC_DIR}/scripts/system/backup-configs.sh" /usr/local/sbin/router-backup-configs
install -Dm755 "${SRC_DIR}/scripts/system/restore-configs.sh" /usr/local/sbin/router-restore-configs
install -Dm755 "${SRC_DIR}/scripts/system/status.sh" /usr/local/sbin/router-status
install -Dm755 "${SRC_DIR}/scripts/system/status-json.sh" /usr/local/sbin/router-status-json
install -Dm755 "${SRC_DIR}/scripts/web/set-admin-password.py" /usr/local/sbin/router-set-admin-password
rm -f /etc/router/vpn-profiles.json /usr/local/sbin/router-ping-xray-server
install -d -m755 /etc/sudoers.d
install -m440 "${SRC_DIR}/configs/sudoers/router-web" /etc/sudoers.d/router-web
visudo -cf /etc/sudoers.d/router-web
install -Dm755 "${SRC_DIR}/web/self_app.py" /usr/local/share/router/self_app.py
install -Dm644 "${SRC_DIR}/web/router_data.py" /usr/local/share/router/router_data.py
install -Dm644 "${SRC_DIR}/web/router_profiles.py" /usr/local/share/router/router_profiles.py
install -Dm644 "${SRC_DIR}/web/router_paths.py" /usr/local/share/router/router_paths.py
install -m644 "${SRC_DIR}/systemd/router-web-self.service" /etc/systemd/system/router-web-self.service
install -m644 "${SRC_DIR}/systemd/router-web-apply-modes.service" /etc/systemd/system/router-web-apply-modes.service
systemctl daemon-reload
systemctl enable xray-router router-policy-routing router-web-apply-modes router-web-self router-vpn-endpoints.timer >/dev/null

# The repository contains a safe base Xray config.  If an administrator has
# selected an imported subscription node, overlay it again after installing the
# new base so a regular project deploy does not silently discard that choice.
/usr/local/sbin/router-vpn-subscription reapply >/dev/null || {
  echo "Could not reapply the active VPN subscription node" >&2
  exit 1
}

echo "Router files installed. Run service restarts manually if you want to apply changes now."
echo "Validate Xray: sudo XRAY_LOCATION_ASSET=/usr/local/share/xray /usr/local/bin/xray run -test -c /usr/local/etc/xray/router.json"
