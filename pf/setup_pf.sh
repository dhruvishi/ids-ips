#!/bin/bash
# Load the IPS pf anchor WITHOUT modifying the Mac's system firewall config.
#
# Strategy: build a temporary ruleset that is the current /etc/pf.conf plus a
# reference to our dedicated "ids_ips" anchor, load it, and enable pf. The
# system's own rules (Apple's anchors) are preserved. Everything we add lives
# under the ids_ips anchor and the <blocklist> table, so teardown is clean.
#
# Run:  sudo ./pf/setup_pf.sh
set -euo pipefail

ANCHOR_NAME="ids_ips"
HERE="$(cd "$(dirname "$0")" && pwd)"
ANCHOR_FILE="$HERE/ids.anchor"
SYS_CONF="/etc/pf.conf"
WORK_CONF="$(mktemp /tmp/ids_pf.XXXXXX.conf)"

if [[ "$(uname)" != "Darwin" ]]; then
  echo "This script is for macOS (pf). Current OS: $(uname)." >&2
  exit 1
fi
if [[ $EUID -ne 0 ]]; then
  echo "Run with sudo: sudo $0" >&2
  exit 1
fi

# Preserve the existing ruleset, then append our anchor reference + loader.
# anchor/load lines belong in the filter section, which is the end of pf.conf.
cp "$SYS_CONF" "$WORK_CONF"
cat >> "$WORK_CONF" <<EOF

# --- added by ids-ips setup (temporary ruleset) ---
anchor "$ANCHOR_NAME"
load anchor "$ANCHOR_NAME" from "$ANCHOR_FILE"
EOF

echo "Loading ruleset (system rules preserved + $ANCHOR_NAME anchor)..."
pfctl -f "$WORK_CONF"

echo "Enabling pf (reference-counted; won't disable others)..."
pfctl -E 2>&1 | sed 's/^/  /' || true

echo "Verifying anchor + table..."
pfctl -a "$ANCHOR_NAME" -s rules 2>/dev/null | sed 's/^/  /' || true
pfctl -a "$ANCHOR_NAME" -t blocklist -T show >/dev/null 2>&1 && \
  echo "  table <blocklist> ready (empty)."

rm -f "$WORK_CONF"
echo "Done. Block with: sudo pfctl -a $ANCHOR_NAME -t blocklist -T add <ip>"
echo "Tear down with: sudo ./pf/teardown_pf.sh"
