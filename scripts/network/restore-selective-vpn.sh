#!/usr/bin/env bash
set -euo pipefail

systemctl start router-policy-routing
systemctl start xray-router
nft -f /etc/nftables.conf
systemctl restart dnsmasq

echo "Selective VPN router mode restored."
