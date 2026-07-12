#!/usr/bin/env bash
set -euo pipefail
exec 9>/run/lock/router-backup.lock
flock -n 9 || { echo "another backup is already running" >&2; exit 1; }

# shellcheck disable=SC1091
source /etc/router/router.env

umask 077
backup_root=/root/router-backups
mkdir -p "${backup_root}"
backup_dir="$(mktemp -d "${backup_root}/$(date +%Y%m%d-%H%M%S)-XXXXXX")"

cp -a /usr/local/etc/xray/router.json "${backup_dir}/xray-router.json"
cp -a /etc/dnsmasq.d/router.conf "${backup_dir}/dnsmasq-router.conf"
cp -a /etc/nftables.conf "${backup_dir}/nftables.conf"
cp -a /etc/sysctl.d/99-router.conf "${backup_dir}/99-router.conf"
cp -a /etc/router/router.env "${backup_dir}/router.env"
cp -a /etc/router/admin-password.json "${backup_dir}/admin-password.json" 2>/dev/null || true
cp -a /usr/local/etc/sing-box/naive.json "${backup_dir}/naive.json" 2>/dev/null || true
cp -a /etc/router/device-vpn-modes.json "${backup_dir}/device-vpn-modes.json" 2>/dev/null || true
cp -a /etc/router/vpn-transport.json "${backup_dir}/vpn-transport.json" 2>/dev/null || true
cp -a /etc/router/vpn-subscription.json "${backup_dir}/vpn-subscription.json" 2>/dev/null || true
cp -a /etc/router/vpn-subscription-cache.json "${backup_dir}/vpn-subscription-cache.json" 2>/dev/null || true
cp -a /etc/router/vpn-subscription-active.json "${backup_dir}/vpn-subscription-active.json" 2>/dev/null || true
nmcli connection show "${LAN_CONNECTION}" > "${backup_dir}/nmcli-lan.txt" 2>/dev/null || true
nmcli connection show "${WAN_CONNECTION}" > "${backup_dir}/nmcli-wan.txt" 2>/dev/null || true

(
  cd "${backup_dir}"
  find . -maxdepth 1 -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS
)

mapfile -t old_backups < <(find "${backup_root}" -mindepth 1 -maxdepth 1 -type d -printf '%T@ %p\n' | sort -rn | tail -n +11 | cut -d' ' -f2-)
if ((${#old_backups[@]})); then
  rm -rf -- "${old_backups[@]}"
fi

echo "${backup_dir}"
