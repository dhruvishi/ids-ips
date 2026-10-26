#!/bin/bash
# Port scan with nmap (SYN scan). Usage: ./portscan.sh <victim_ip> [ports]
source "$(dirname "$0")/_guard.sh"
VICTIM="${1:?usage: portscan.sh <victim_ip> [ports]}"
PORTS="${2:-1-1000}"
require_private_target "$VICTIM"
need_tool nmap nmap
echo "SYN-scanning $VICTIM ports $PORTS ..."
sudo nmap -sS -Pn -p "$PORTS" -T4 "$VICTIM"
