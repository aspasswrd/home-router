#!/usr/bin/env bash
set -euo pipefail

systemctl stop xray-router || true
systemctl stop router-policy-routing || true
nft -f /usr/local/share/router/router-simple-nat.nft
systemctl restart dnsmasq

echo "Router is now in simple NAT mode: LAN DHCP/DNS/NAT stay active, transparent VPN is disabled."
echo "To restore selective VPN mode: systemctl start router-policy-routing xray-router && nft -f /etc/nftables.conf"
