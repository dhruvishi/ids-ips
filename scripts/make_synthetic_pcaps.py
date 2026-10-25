#!/usr/bin/env python3
"""Generate small, labeled synthetic PCAPs for testing and development.

These are NOT a substitute for CICIDS2017 or real lab captures — they exist so
the flow tracker, feature extractor, and training/live pipelines can be proven
correct end-to-end without a 30 GB download. Each scenario produces traffic
whose shape matches the real attack class closely enough to be separable.

Outputs (default into tests/fixtures/):
  benign.pcap, synflood.pcap, portscan.pcap, udpflood.pcap, bruteforce.pcap
  combined.pcap        -- all of the above merged, time-ordered
  labels.csv           -- flow 5-tuple -> label (mimics CICIDS2017's label CSV)

Run:  python scripts/make_synthetic_pcaps.py [out_dir]
"""

from __future__ import annotations

import csv
import os
import random
import sys

from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.utils import wrpcap

# TCP flag shorthands
S, SA, A, PA, FA, R = "S", "SA", "A", "PA", "FA", "R"

VICTIM = "192.168.50.10"
ROUTER = "192.168.50.1"
BENIGN_HOSTS = ["192.168.50.20", "192.168.50.21", "192.168.50.22"]
ATTACKER = "192.168.50.99"

random.seed(1337)


def _pkt(ts, src, dst, sport, dport, proto="tcp", flags=None, size=0):
    """Build one Ether/IP/(TCP|UDP) packet with a given wire time and payload."""
    eth = Ether()
    ip = IP(src=src, dst=dst)
    if proto == "tcp":
        l4 = TCP(sport=sport, dport=dport, flags=flags or "")
    else:
        l4 = UDP(sport=sport, dport=dport)
    payload = b"\x00" * max(0, size)
    p = eth / ip / l4 / payload
    p.time = ts
    return p


def gen_benign(start):
    """Normal web/stream flows: full handshakes, bidirectional data, teardown."""
    pkts, labels = [], []
    t = start
    for i in range(200):
        host = random.choice(BENIGN_HOSTS)
        sport = random.randint(1024, 65000)
        dport = random.choice([80, 443, 443, 443])  # mostly HTTPS
        labels.append((host, VICTIM, sport, dport, 6, "BENIGN"))
        # handshake
        pkts.append(_pkt(t, host, VICTIM, sport, dport, flags=S, size=0)); t += 0.02
        pkts.append(_pkt(t, VICTIM, host, dport, sport, flags=SA, size=0)); t += 0.02
        pkts.append(_pkt(t, host, VICTIM, sport, dport, flags=A, size=0)); t += 0.03
        # a handful of data exchanges with realistic-ish sizes and gaps
        for _ in range(random.randint(4, 12)):
            pkts.append(_pkt(t, host, VICTIM, sport, dport, flags=PA,
                             size=random.randint(200, 1400))); t += random.uniform(0.01, 0.15)
            pkts.append(_pkt(t, VICTIM, host, dport, sport, flags=PA,
                             size=random.randint(200, 1400))); t += random.uniform(0.01, 0.15)
        pkts.append(_pkt(t, host, VICTIM, sport, dport, flags=FA, size=0)); t += 0.02
        t += random.uniform(0.1, 0.4)
    return pkts, labels


def gen_synflood(start):
    """SYN flood: many half-open SYNs to one port from spoofed-ish src ports."""
    pkts, labels = [], []
    t = start
    for i in range(400):
        sport = random.randint(1024, 65000)
        labels.append((ATTACKER, VICTIM, sport, 80, 6, "SYN_FLOOD"))
        pkts.append(_pkt(t, ATTACKER, VICTIM, sport, 80, flags=S, size=0)); t += 0.0005
        # victim sometimes answers SYN-ACK; attacker never completes
        if random.random() < 0.5:
            pkts.append(_pkt(t, VICTIM, ATTACKER, 80, sport, flags=SA, size=0)); t += 0.0002
    return pkts, labels


def gen_portscan(start):
    """Port scan: SYN to many ports on one host, 1-2 packets per flow."""
    pkts, labels = [], []
    t = start
    sport_base = 40000
    for i, dport in enumerate(range(1, 501)):  # 500 ports
        sport = sport_base + i
        labels.append((ATTACKER, VICTIM, sport, dport, 6, "PORT_SCAN"))
        pkts.append(_pkt(t, ATTACKER, VICTIM, sport, dport, flags=S, size=0)); t += 0.001
        # closed ports RST back, open ports SYN-ACK (either way, flow stays tiny)
        if random.random() < 0.8:
            pkts.append(_pkt(t, VICTIM, ATTACKER, dport, sport, flags=R, size=0)); t += 0.0003
    return pkts, labels


def gen_udpflood(start):
    """UDP flood: many UDP packets to one port."""
    pkts, labels = [], []
    t = start
    for i in range(400):
        sport = random.randint(1024, 65000)
        labels.append((ATTACKER, VICTIM, sport, 53, 17, "UDP_FLOOD"))
        pkts.append(_pkt(t, ATTACKER, VICTIM, sport, 53, proto="udp",
                         size=random.randint(0, 20))); t += 0.0006
    return pkts, labels


def gen_bruteforce(start):
    """SSH brute force: many short, complete TCP connections to port 22."""
    pkts, labels = [], []
    t = start
    for i in range(120):
        sport = random.randint(1024, 65000)
        labels.append((ATTACKER, VICTIM, sport, 22, 6, "BRUTE_FORCE"))
        pkts.append(_pkt(t, ATTACKER, VICTIM, sport, 22, flags=S, size=0)); t += 0.01
        pkts.append(_pkt(t, VICTIM, ATTACKER, 22, sport, flags=SA, size=0)); t += 0.01
        pkts.append(_pkt(t, ATTACKER, VICTIM, sport, 22, flags=A, size=0)); t += 0.01
        # a few auth exchange packets then reset (failed login)
        for _ in range(random.randint(2, 4)):
            pkts.append(_pkt(t, ATTACKER, VICTIM, sport, 22, flags=PA,
                             size=random.randint(40, 120))); t += 0.02
            pkts.append(_pkt(t, VICTIM, ATTACKER, 22, sport, flags=PA,
                             size=random.randint(40, 120))); t += 0.02
        pkts.append(_pkt(t, ATTACKER, VICTIM, sport, 22, flags=R, size=0)); t += 0.05
    return pkts, labels


SCENARIOS = {
    "benign": gen_benign,
    "synflood": gen_synflood,
    "portscan": gen_portscan,
    "udpflood": gen_udpflood,
    "bruteforce": gen_bruteforce,
}


def main(out_dir: str) -> None:
    os.makedirs(out_dir, exist_ok=True)
    all_pkts = []
    all_labels = []
    base = 1_700_000_000.0
    for i, (name, fn) in enumerate(SCENARIOS.items()):
        pkts, labels = fn(base + i * 1000.0)
        wrpcap(os.path.join(out_dir, f"{name}.pcap"), pkts)
        all_pkts.extend(pkts)
        all_labels.extend(labels)
        print(f"  {name:11s} {len(pkts):5d} packets, {len(labels):4d} flows")

    all_pkts.sort(key=lambda p: p.time)
    wrpcap(os.path.join(out_dir, "combined.pcap"), all_pkts)

    labels_path = os.path.join(out_dir, "labels.csv")
    with open(labels_path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["src_ip", "dst_ip", "src_port", "dst_port", "proto", "label"])
        w.writerows(all_labels)
    print(f"  combined    {len(all_pkts):5d} packets")
    print(f"  labels   -> {labels_path} ({len(all_labels)} flows)")


if __name__ == "__main__":
    out = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
        os.path.dirname(__file__), "..", "tests", "fixtures"
    )
    main(os.path.abspath(out))
