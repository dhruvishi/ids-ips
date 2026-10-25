"""Feature extraction — the single source of truth.

Every consumer (offline extractor, test suite, live pipeline) builds feature
vectors through this module, so a model trained on these columns sees exactly
the same columns live. The canonical column order is :data:`FEATURE_NAMES`;
always vectorize through :func:`vectorize` so order can never drift.
"""

from __future__ import annotations

from typing import Dict, List, Optional

from .flow import Flow

# Canonical feature order. Training writes columns in this order; the live
# system vectorizes in this order. Never reorder without retraining.
FEATURE_NAMES: List[str] = [
    # packet-size statistics
    "pkt_size_mean",
    "pkt_size_min",
    "pkt_size_max",
    "pkt_size_var",
    # inter-arrival-time statistics (seconds)
    "iat_mean",
    "iat_min",
    "iat_max",
    "iat_var",
    # TCP flag counts
    "syn_count",
    "ack_count",
    "rst_count",
    "fin_count",
    # directionality
    "fwd_packets",
    "bwd_packets",
    "fwd_bwd_ratio",
    # volume / timing
    "pkt_count",
    "byte_count",
    "duration",
    # addressing
    "dest_port",
    "is_tcp",
    "is_udp",
    # per-source window context (scans / floods)
    "src_distinct_dst_ports",
    "src_distinct_dst_hosts",
    "src_new_connections",
    "src_window_packets",
    "src_window_syns",
]

_EMPTY_WINDOW = {
    "src_distinct_dst_ports": 0,
    "src_distinct_dst_hosts": 0,
    "src_new_connections": 0,
    "src_window_packets": 0,
    "src_window_syns": 0,
}


def _mean(xs: List[float]) -> float:
    return sum(xs) / len(xs) if xs else 0.0


def _var(xs: List[float]) -> float:
    if len(xs) < 2:
        return 0.0
    m = _mean(xs)
    return sum((x - m) ** 2 for x in xs) / len(xs)


def _iats(times: List[float]) -> List[float]:
    return [times[i] - times[i - 1] for i in range(1, len(times))]


def compute_features(
    flow: Flow,
    n: Optional[int],
    source_snapshot: Optional[Dict[str, float]] = None,
) -> Dict[str, float]:
    """Compute features for ``flow`` over its first ``n`` packets.

    ``n=None`` means the full-flow baseline: counts/bytes/flags/duration come
    from exact running aggregates, while size/IAT *variance* is taken over the
    stored packets (the first ``cap``) since full packet history isn't kept.

    ``source_snapshot`` is the per-source window features captured when this
    flow reached ``n`` (point-in-time correct). Callers pass it in; when absent
    an all-zero window is used.
    """
    snap = source_snapshot if source_snapshot is not None else _EMPTY_WINDOW

    stored = flow.packets  # (length, direction, flags, ts), first `cap` packets
    if n is not None:
        stored = stored[:n]

    lengths = [p[0] for p in stored]
    times = [p[3] for p in stored]
    iats = _iats(times)

    if n is None:
        # Full-flow: exact aggregates where we have them.
        pkt_count = flow.total_packets
        byte_count = flow.total_bytes
        size_mean = byte_count / pkt_count if pkt_count else 0.0
        size_min = flow.min_len or 0
        size_max = flow.max_len or 0
        syn, ack, rst, fin = (
            flow.flag_counts["SYN"],
            flow.flag_counts["ACK"],
            flow.flag_counts["RST"],
            flow.flag_counts["FIN"],
        )
        fwd, bwd = flow.fwd_packets, flow.bwd_packets
        duration = flow.last_ts - flow.start_ts
    else:
        pkt_count = len(stored)
        byte_count = sum(lengths)
        size_mean = _mean(lengths)
        size_min = min(lengths) if lengths else 0
        size_max = max(lengths) if lengths else 0
        syn = sum(1 for p in stored if p[2] is not None and p[2] & 0x02)
        ack = sum(1 for p in stored if p[2] is not None and p[2] & 0x10)
        rst = sum(1 for p in stored if p[2] is not None and p[2] & 0x04)
        fin = sum(1 for p in stored if p[2] is not None and p[2] & 0x01)
        fwd = sum(1 for p in stored if p[1] == "fwd")
        bwd = sum(1 for p in stored if p[1] == "bwd")
        duration = (times[-1] - times[0]) if len(times) >= 2 else 0.0

    return {
        "pkt_size_mean": size_mean,
        "pkt_size_min": float(size_min),
        "pkt_size_max": float(size_max),
        "pkt_size_var": _var(lengths),
        "iat_mean": _mean(iats),
        "iat_min": min(iats) if iats else 0.0,
        "iat_max": max(iats) if iats else 0.0,
        "iat_var": _var(iats),
        "syn_count": float(syn),
        "ack_count": float(ack),
        "rst_count": float(rst),
        "fin_count": float(fin),
        "fwd_packets": float(fwd),
        "bwd_packets": float(bwd),
        "fwd_bwd_ratio": (fwd / bwd) if bwd else float(fwd),
        "pkt_count": float(pkt_count),
        "byte_count": float(byte_count),
        "duration": float(duration),
        "dest_port": float(flow.dest_port),
        "is_tcp": 1.0 if flow.proto == 6 else 0.0,
        "is_udp": 1.0 if flow.proto == 17 else 0.0,
        "src_distinct_dst_ports": float(snap["src_distinct_dst_ports"]),
        "src_distinct_dst_hosts": float(snap["src_distinct_dst_hosts"]),
        "src_new_connections": float(snap["src_new_connections"]),
        "src_window_packets": float(snap["src_window_packets"]),
        "src_window_syns": float(snap["src_window_syns"]),
    }


def vectorize(feats: Dict[str, float]) -> List[float]:
    """Turn a feature dict into a list in canonical :data:`FEATURE_NAMES` order."""
    return [feats[name] for name in FEATURE_NAMES]
