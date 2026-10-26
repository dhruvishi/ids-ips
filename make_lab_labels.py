#!/usr/bin/env python3
"""Build labels.csv for the lab PCAPs by reading each one's real flows.

Restricts each run to only attacker<->victim traffic, since capture ran on a
shared home network and other devices' traffic could otherwise leak in.
"""
import csv
import os
import sys
from scapy.all import rdpcap, Ether

sys.path.insert(0, "src")
from ips.flow import make_key

ATTACKER = "192.168.1.108"

RUNS = [
    ("logs/run0_benign.pcap", "BENIGN", "192.168.1.2"),
    ("logs/run2_portscan.pcap", "PORT_SCAN", "192.168.1.2"),
    ("logs/run3_synflood.pcap", "DOS", "192.168.1.2"),
    ("logs/run4_bruteforce.pcap", "BRUTE_FORCE", "192.168.1.2"),
    ("logs/run5_httpflood.pcap", "DOS", "192.168.1.2"),
]

def extract_tuples(pcap_path, victim_ip):
    seen = {}
    total_ip = 0
    pkts = rdpcap(pcap_path)
    for raw in pkts:
        p = Ether(bytes(raw))
        if not p.haslayer("IP"):
            continue
        ip = p["IP"]
        total_ip += 1
        if {ip.src, ip.dst} != {ATTACKER, victim_ip}:
            continue  # traffic involving some other device -- drop it
        if p.haslayer("TCP"):
            l4 = p["TCP"]; proto = 6
        elif p.haslayer("UDP"):
            l4 = p["UDP"]; proto = 17
        else:
            continue
        key = make_key(ip.src, int(l4.sport), ip.dst, int(l4.dport), proto)
        if key not in seen:
            seen[key] = (ip.src, int(l4.sport), ip.dst, int(l4.dport), proto)
    return list(seen.values()), total_ip

def main():
    rows = []
    for pcap_path, label, victim_ip in RUNS:
        tuples, total_ip = extract_tuples(pcap_path, victim_ip)
        print(f"  {pcap_path:30s} total IP pkts={total_ip:6d}  kept flows={len(tuples):5d} -> {label}")
        for (sip, sp, dip, dp, proto) in tuples:
            rows.append([sip, dip, sp, dp, proto, label])

    out_path = "data/lab_labels.csv"
    os.makedirs("data", exist_ok=True)
    with open(out_path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["src_ip", "dst_ip", "src_port", "dst_port", "proto", "label"])
        w.writerows(rows)
    print(f"\nwrote {len(rows)} labeled flows -> {out_path}")

if __name__ == "__main__":
    main()
