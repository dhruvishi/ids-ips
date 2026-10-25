#!/usr/bin/env python3
"""Summarize a live/replay run into the live-results figures.

Reads the pipeline's JSONL logs (logs/alerts.jsonl, logs/blocks.jsonl) and
writes:
  detection_latency.png   histogram of time-from-first-packet-to-block
  live_summary.json        counts: alerts, blocks, unique blocked IPs, and --
                           when a benign-IP list is supplied -- false positives

Detection latency == time to containment here, because a confident detection
blocks immediately; firewall insertion is sub-millisecond.

Run:  python scripts/live_report.py [logs_dir] [out_dir] [--benign ip ip ...]
"""

from __future__ import annotations

import argparse
import json
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt


def read_jsonl(path):
    if not os.path.exists(path):
        return []
    with open(path) as f:
        return [json.loads(line) for line in f if line.strip()]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("logs_dir", nargs="?", default="logs")
    ap.add_argument("out_dir", nargs="?", default="results")
    ap.add_argument("--benign", nargs="*", default=[],
                    help="IPs that are known-benign; any block of them is a false positive")
    args = ap.parse_args()
    os.makedirs(args.out_dir, exist_ok=True)

    alerts = read_jsonl(os.path.join(args.logs_dir, "alerts.jsonl"))
    blocks = read_jsonl(os.path.join(args.logs_dir, "blocks.jsonl"))

    lats_ms = [b["detect_latency"] * 1000 for b in blocks
               if b.get("detect_latency") is not None]
    if lats_ms:
        plt.figure(figsize=(7, 4))
        plt.hist(lats_ms, bins=30)
        plt.xlabel("detection / containment latency (ms)")
        plt.ylabel("blocks")
        plt.title("Time from flow's first packet to block")
        plt.grid(alpha=0.3)
        plt.tight_layout()
        plt.savefig(os.path.join(args.out_dir, "detection_latency.png"), dpi=140)
        plt.close()

    benign = set(args.benign)
    blocked_ips = sorted({b["src_ip"] for b in blocks})
    false_positives = sorted(ip for ip in blocked_ips if ip in benign)
    summary = {
        "alerts": len(alerts),
        "blocks": len(blocks),
        "unique_blocked_ips": blocked_ips,
        "false_positive_blocks": false_positives,
        "false_positive_count": len(false_positives),
        "latency_ms_min": min(lats_ms) if lats_ms else None,
        "latency_ms_max": max(lats_ms) if lats_ms else None,
        "latency_ms_mean": (sum(lats_ms) / len(lats_ms)) if lats_ms else None,
    }
    with open(os.path.join(args.out_dir, "live_summary.json"), "w") as f:
        json.dump(summary, f, indent=2)
    print(json.dumps(summary, indent=2))
    print(f"figures -> {args.out_dir}")


if __name__ == "__main__":
    main()
