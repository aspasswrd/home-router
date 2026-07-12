#!/usr/bin/env bash
set -euo pipefail
exec 9>/run/lock/router-vpn.lock
flock -n 9 || { echo "another VPN operation is already running" >&2; exit 1; }

backup_dir="${1:-}"
[[ -d "${backup_dir}" && -r "${backup_dir}/SHA256SUMS" ]] || {
  echo "usage: router-restore-configs <backup-directory>" >&2
  exit 2
}

cd "${backup_dir}"
sha256sum -c SHA256SUMS
[[ -r xray-router.json && -r dnsmasq-router.conf && -r nftables.conf && -r 99-router.conf ]] || {
  echo "backup is missing required files" >&2
  exit 1
}

XRAY_LOCATION_ASSET=/usr/local/share/xray /usr/local/bin/xray run -test -c xray-router.json
nft -c -f nftables.conf
[[ ! -r naive.json ]] || /usr/local/bin/sing-box check -c naive.json

rollback_dir="$(mktemp -d /root/router-restore-rollback-XXXXXX)"
cp -a /usr/local/etc/xray/router.json "${rollback_dir}/xray-router.json"
cp -a /etc/dnsmasq.d/router.conf "${rollback_dir}/dnsmasq-router.conf"
cp -a /etc/nftables.conf "${rollback_dir}/nftables.conf"

install -m600 xray-router.json /usr/local/etc/xray/router.json
install -m644 dnsmasq-router.conf /etc/dnsmasq.d/router.conf
install -m600 nftables.conf /etc/nftables.conf
install -m644 99-router.conf /etc/sysctl.d/99-router.conf
[[ ! -r naive.json ]] || install -m600 naive.json /usr/local/etc/sing-box/naive.json
[[ ! -r router.env ]] || install -m644 router.env /etc/router/router.env
if [[ -r admin-password.json ]]; then
  install -m640 admin-password.json /etc/router/admin-password.json
  chown root:router-web /etc/router/admin-password.json
fi
[[ ! -r device-vpn-modes.json ]] || install -m644 device-vpn-modes.json /etc/router/device-vpn-modes.json
[[ ! -r vpn-transport.json ]] || install -m644 vpn-transport.json /etc/router/vpn-transport.json
for name in vpn-subscription vpn-subscription-cache vpn-subscription-active; do
  [[ ! -r "${name}.json" ]] || install -m600 "${name}.json" "/etc/router/${name}.json"
done

sysctl --system >/dev/null
nft -f /etc/nftables.conf
systemctl restart dnsmasq router-policy-routing xray-router
/usr/local/sbin/router-apply-device-modes
/usr/local/sbin/router-vpn-subscription sync-endpoints
echo "Restored ${backup_dir}; pre-restore configs are in ${rollback_dir}"
