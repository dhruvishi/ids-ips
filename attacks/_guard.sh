#!/bin/bash
# Shared safety guard for the attack scripts.
#
# These scripts exist ONLY to test your own IPS on a private lab network that
# you own (a phone hotspot or travel router -- never campus/shared Wi-Fi). The
# guard refuses any target that is not an RFC1918 private address, and requires
# you to set I_OWN_THIS_NETWORK=yes to confirm authorization.
set -euo pipefail

require_private_target() {
  local ip="$1"
  if [[ "${I_OWN_THIS_NETWORK:-}" != "yes" ]]; then
    echo "Refusing to run: set I_OWN_THIS_NETWORK=yes to confirm this is your" >&2
    echo "own lab network and you are authorized to attack $ip." >&2
    exit 2
  fi
  if ! [[ "$ip" =~ ^10\. || "$ip" =~ ^192\.168\. || "$ip" =~ ^172\.(1[6-9]|2[0-9]|3[0-1])\. ]]; then
    echo "Refusing: $ip is not a private (RFC1918) address. Lab targets only." >&2
    exit 2
  fi
}

need_tool() {
  command -v "$1" >/dev/null 2>&1 || {
    echo "Missing tool '$1'. Install via Homebrew: brew install $2" >&2
    exit 3
  }
}
