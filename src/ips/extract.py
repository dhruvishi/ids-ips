"""Offline feature extraction: PCAP(s) + label CSV -> feature-row CSV.

Design goals (see the project plan's "extraction performance" section):
  * Early-stop per flow  -- only the first N packets are ever scored, so flows
    stop accumulating feature work once past the largest milestone.
  * Lightweight dissection -- PcapReader streams packets; only header fields are
    touched via the shared scapy adapter.
  * Per-class caps        -- cap flows per label so dev runs are small/fast;
    optional early file-abort once every cap is met.
  * Bounded memory        -- idle flows are evicted (emitting their full-flow
    baseline row) so a 30 GB capture doesn't hold every flow in RAM.

One row is emitted per (flow, milestone) plus one per flow for the full-flow
baseline (milestone label "full"). Rows carry the shared feature columns, the
milestone, flow identity, and the reconciled label.
"""

from __future__ import annotations

import csv
import os
from typing import Dict, Iterable, Iterator, List, Optional, Tuple

from scapy.utils import PcapReader

from .features import FEATURE_NAMES, compute_features
from .flow import FlowTracker, make_key
from .scapy_adapter import to_packet_info

# Milestone 1 is always included so short-flow attacks (port scans are ~1-2
# packet flows) are represented and scored via their per-source window context.
DEFAULT_MILESTONES = [1, 3, 5, 10, 20]

ROW_FIELDS = ["src_ip", "dst_ip", "src_port", "dst_port", "proto", "n", "label"] + FEATURE_NAMES


def load_labels(path: str) -> Dict[Tuple, str]:
    """Load a label CSV into a {canonical_flow_key: label} map.

    Mimics reconciling CICIDS2017's per-flow label CSV against extracted flows:
    both sides are reduced to the same direction-normalized 5-tuple key.
    """
    labels: Dict[Tuple, str] = {}
    with open(path, newline="") as f:
        for row in csv.DictReader(f):
            key = make_key(
                row["src_ip"], int(row["src_port"]),
                row["dst_ip"], int(row["dst_port"]), int(row["proto"]),
            )
            labels[key] = row["label"]
    return labels


def iter_feature_rows(
    pcap_path: str,
    milestones: List[int] = DEFAULT_MILESTONES,
    window: float = 5.0,
    labels: Optional[Dict[Tuple, str]] = None,
    default_label: str = "BENIGN",
    caps: Optional[Dict[str, int]] = None,
    idle_timeout: float = 120.0,
    sweep_every: int = 50_000,
    stop_when_capped: bool = False,
) -> Iterator[Dict]:
    """Stream feature rows from one PCAP.

    ``caps`` maps label -> max flows emitted for that label. ``stop_when_capped``
    aborts reading once every capped label is full (fast dev runs; note it can
    truncate per-source windows, so use full caps for final numbers).
    """
    labels = labels or {}
    caps = caps or {}
    tracker = FlowTracker(milestones, window=window)
    class_counts: Dict[str, int] = {}
    counted_flows: set = set()   # flows admitted against a class budget
    emitted_full: set = set()
    last_ts = 0.0
    n_pkts = 0

    def label_for(key) -> str:
        return labels.get(key, default_label)

    def admit(key, label: str) -> bool:
        """Can this flow emit a row? Admit once per flow against its class cap.

        A flow already admitted keeps emitting all its milestones even after the
        class fills up (so its early-N and full rows stay consistent)."""
        if key in counted_flows:
            return True
        cap = caps.get(label)
        if cap is not None and class_counts.get(label, 0) >= cap:
            return False
        counted_flows.add(key)
        class_counts[label] = class_counts.get(label, 0) + 1
        return True

    def all_capped() -> bool:
        return bool(caps) and all(
            class_counts.get(lbl, 0) >= cap for lbl, cap in caps.items()
        )
    # note: class_counts reflects admitted flows, so all_capped is accurate.

    def row_for(key, flow, n, snapshot, label) -> Dict:
        feats = compute_features(flow, n, snapshot)
        (a_ip, a_port), (b_ip, b_port), proto = key
        row = {
            "src_ip": flow.src_ip, "dst_ip": flow.dst_ip,
            "src_port": a_port if (a_ip, a_port) == flow.initiator else b_port,
            "dst_port": flow.dest_port, "proto": proto,
            "n": n, "label": label,
        }
        row.update(feats)
        return row

    def evict_idle(now: float) -> Iterator[Dict]:
        cutoff = now - idle_timeout
        stale = [k for k, fl in tracker.flows.items() if fl.last_ts < cutoff]
        for k in stale:
            fl = tracker.flows.pop(k)
            tracker._fired.pop(k, None)
            snaps = tracker.snapshots.pop(k, {})
            if k not in emitted_full:
                emitted_full.add(k)
                lbl = label_for(k)
                if admit(k, lbl):
                    best = snaps.get(max(snaps)) if snaps else None
                    yield row_for(k, fl, None, best, lbl)

    reader = PcapReader(pcap_path)
    try:
        for pkt in reader:
            pi = to_packet_info(pkt)
            if pi is None:
                continue
            n_pkts += 1
            last_ts = pi.ts
            reached = tracker.add_packet(pi)
            for key, m in reached:
                lbl = label_for(key)
                if not admit(key, lbl):
                    continue
                flow = tracker.flows[key]
                snap = tracker.snapshots[key][m]
                yield row_for(key, flow, m, snap, lbl)

            if n_pkts % sweep_every == 0:
                yield from evict_idle(last_ts)
                if stop_when_capped and all_capped():
                    break
    finally:
        reader.close()

    # Flush remaining flows as full-flow baseline rows.
    for k in list(tracker.flows.keys()):
        if k in emitted_full:
            continue
        fl = tracker.flows[k]
        snaps = tracker.snapshots.get(k, {})
        lbl = label_for(k)
        if admit(k, lbl):
            best = snaps.get(max(snaps)) if snaps else None
            yield row_for(k, fl, None, best, lbl)


def extract_to_csv(
    pcaps: Iterable[str],
    out_csv: str,
    milestones: List[int] = DEFAULT_MILESTONES,
    window: float = 5.0,
    labels_path: Optional[str] = None,
    caps: Optional[Dict[str, int]] = None,
    default_label: str = "BENIGN",
    stop_when_capped: bool = False,
) -> int:
    """Extract one or more PCAPs into a single feature CSV. Returns row count."""
    labels = load_labels(labels_path) if labels_path else {}
    os.makedirs(os.path.dirname(os.path.abspath(out_csv)) or ".", exist_ok=True)
    n = 0
    with open(out_csv, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=ROW_FIELDS)
        writer.writeheader()
        for pcap in pcaps:
            for row in iter_feature_rows(
                pcap, milestones=milestones, window=window, labels=labels,
                default_label=default_label, caps=caps,
                stop_when_capped=stop_when_capped,
            ):
                writer.writerow(row)
                n += 1
    return n
