#!/bin/bash
# Remove everything the IPS added to pf and restore the system ruleset.
#
# Run:  sudo ./pf/teardown_pf.sh
set -euo pipefail

ANCHOR_NAME="ids_ips"
SYS_CONF="/etc/pf.conf"

if [[ "$(uname)" != "Darwin" ]]; then
  echo "This script is for macOS (pf)." >&2
  exit 1
fi
if [[ $EUID -ne 0 ]]; then
  echo "Run with sudo: sudo $0" >&2
  exit 1
fi

echo "Flushing <blocklist> table..."
pfctl -a "$ANCHOR_NAME" -t blocklist -T flush 2>/dev/null || true

echo "Clearing the $ANCHOR_NAME anchor rules..."
pfctl -a "$ANCHOR_NAME" -F rules 2>/dev/null || true

echo "Restoring system ruleset from $SYS_CONF..."
pfctl -f "$SYS_CONF"

echo "Done. (pf left enabled; run 'sudo pfctl -d' to disable it entirely.)"
