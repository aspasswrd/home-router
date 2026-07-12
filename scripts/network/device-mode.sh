#!/usr/bin/env bash
set -euo pipefail

MAC_RE='^([0-9a-f]{2}:){5}[0-9a-f]{2}$'
VALID_MODES="direct selective foreign force"
HELPER=/usr/local/libexec/router-device-mode-helper

case "$(basename "$0")" in
  router-set-device-mode)
    raw_mac="${1:-}"
    mode="${2:-}"
    name="${3:-}"
    mac="$(printf '%s' "$raw_mac" | tr 'A-F' 'a-f')"
    if [[ ! "$mac" =~ $MAC_RE ]]; then
      echo "usage: router-set-device-mode <mac> <direct|selective|foreign|force> [name]" >&2
      echo "invalid mac: $raw_mac" >&2
      exit 2
    fi
    case " $VALID_MODES " in
      *" $mode "*) ;;
      *)
        echo "usage: router-set-device-mode <mac> <direct|selective|foreign|force> [name]" >&2
        echo "invalid mode: $mode" >&2
        exit 2
        ;;
    esac
    if [[ -n "$name" ]]; then
      exec "$HELPER" set-mode "$mac" "$mode" "$name"
    fi
    exec "$HELPER" set-mode "$mac" "$mode"
    ;;
  router-apply-device-modes)
    exec "$HELPER" apply-all
    ;;
  *)
    echo "usage: invoke as router-set-device-mode <mac> <mode> or router-apply-device-modes" >&2
    exit 2
    ;;
esac
