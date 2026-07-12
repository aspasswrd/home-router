#!/usr/bin/env bash
set -euo pipefail

systemctl restart xray-router
echo "xray-router restarted"
