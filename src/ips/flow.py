"""Flow tracking: group packets into bidirectional flows by 5-tuple, and keep
per-source sliding-window state for scan/flood detection.

This module is deliberately independent of Scapy. Both the offline PCAP reader
and the live sniffer convert their packets into :class:`PacketInfo` records and
feed them here, so flow construction is identical in training and in production
(and unit-testable without any capture library).
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from typing import Deque, Dict, List, Optional, Tuple

# TCP flag bit masks (match Scapy / RFC 793 ordering).
FIN = 0x01
SYN = 0x02
RST = 0x04
PSH = 0x08
ACK = 0x10
URG = 0x20

Endpoint = Tuple[str, int]  # (ip, port)


@dataclass
class PacketInfo:
    """A minimal, parser-independent view of one packet.

    ``length`` is the IP total length (header + payload) in bytes.
    ``tcp_flags`` is the raw TCP flags byte, or ``None`` for non-TCP.
    """

    ts: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    proto: int  # IANA protocol number: 6 TCP, 17 UDP, else other
    length: int
    tcp_flags: Optional[int] = None


def make_key(
    src_ip: str, src_port: int, dst_ip: str, dst_port: int, proto: int
) -> Tuple[Endpoint, Endpoint, int]:
    """Direction-normalized 5-tuple so both directions share one key.

    Used by the tracker and by the offline labeler, so a flow and its label row
    map to the same key regardless of which direction each was recorded in.
    """
    a: Endpoint = (src_ip, src_port)
    b: Endpoint = (dst_ip, dst_port)
    if a <= b:
        return (a, b, proto)
    return (b, a, proto)


def flow_key(pkt: PacketInfo) -> Tuple[Endpoint, Endpoint, int]:
    """Direction-normalized 5-tuple for a packet."""
    return make_key(pkt.src_ip, pkt.src_port, pkt.dst_ip, pkt.dst_port, pkt.proto)


class Flow:
    """A bidirectional conversation.

    Keeps the first ``cap`` packets (enough for the largest early-N we score)
    plus running aggregates over *all* packets for the full-flow baseline, so
    we never have to store an unbounded number of packets.
    """

    def __init__(self, first: PacketInfo, cap: int):
        self.cap = cap
        # The initiator is whoever sent the first packet; that is the host we
        # may ultimately block (scanners/flooders initiate).
        self.initiator: Endpoint = (first.src_ip, first.src_port)
        self.src_ip = first.src_ip
        self.dst_ip = first.dst_ip
        self.dest_port = first.dst_port  # service contacted on first packet
        self.proto = first.proto
        self.start_ts = first.ts

        # First-cap packets, kept as (length, direction, flags, ts).
        self.packets: List[Tuple[int, str, Optional[int], float]] = []

        # Running aggregates over every packet (for the full-flow baseline).
        self.total_packets = 0
        self.fwd_packets = 0
        self.bwd_packets = 0
        self.total_bytes = 0
        self.min_len = None
        self.max_len = None
        self.flag_counts = {"SYN": 0, "ACK": 0, "RST": 0, "FIN": 0}
        self.last_ts = first.ts

        self.add(first)

    def direction(self, pkt: PacketInfo) -> str:
        """'fwd' if the packet travels from the initiator, else 'bwd'."""
        return "fwd" if (pkt.src_ip, pkt.src_port) == self.initiator else "bwd"

    def add(self, pkt: PacketInfo) -> None:
        d = self.direction(pkt)
        self.total_packets += 1
        if d == "fwd":
            self.fwd_packets += 1
        else:
            self.bwd_packets += 1
        self.total_bytes += pkt.length
        self.min_len = pkt.length if self.min_len is None else min(self.min_len, pkt.length)
        self.max_len = pkt.length if self.max_len is None else max(self.max_len, pkt.length)
        if pkt.tcp_flags is not None:
            if pkt.tcp_flags & SYN:
                self.flag_counts["SYN"] += 1
            if pkt.tcp_flags & ACK:
                self.flag_counts["ACK"] += 1
            if pkt.tcp_flags & RST:
                self.flag_counts["RST"] += 1
            if pkt.tcp_flags & FIN:
                self.flag_counts["FIN"] += 1
        self.last_ts = pkt.ts

        if len(self.packets) < self.cap:
            self.packets.append((pkt.length, d, pkt.tcp_flags, pkt.ts))

    @property
    def n_packets(self) -> int:
        return self.total_packets


@dataclass
class _SourceEvent:
    ts: float
    dst_ip: str
    dst_port: int
    key: Tuple[Endpoint, Endpoint, int]
    is_syn: bool


class SourceWindows:
    """Per-source sliding-window state.

    A single flow cannot reveal a port scan (each probe looks like a tiny,
    harmless flow). These windows aggregate everything a source IP did in the
    last ``window`` seconds, so the feature extractor can see "this host just
    touched 400 ports on 1 host in 2 seconds".
    """

    def __init__(self, window: float = 5.0):
        self.window = window
        self._events: Dict[str, Deque[_SourceEvent]] = {}

    def observe(self, pkt: PacketInfo, key: Tuple[Endpoint, Endpoint, int]) -> None:
        ev = _SourceEvent(
            ts=pkt.ts,
            dst_ip=pkt.dst_ip,
            dst_port=pkt.dst_port,
            key=key,
            is_syn=bool(pkt.tcp_flags is not None and pkt.tcp_flags & SYN and not pkt.tcp_flags & ACK),
        )
        dq = self._events.setdefault(pkt.src_ip, deque())
        dq.append(ev)
        self._evict(dq, pkt.ts)

    def _evict(self, dq: Deque[_SourceEvent], now: float) -> None:
        cutoff = now - self.window
        while dq and dq[0].ts < cutoff:
            dq.popleft()

    def features(self, src_ip: str, now: float) -> Dict[str, float]:
        """Window features for ``src_ip`` as of time ``now``."""
        dq = self._events.get(src_ip)
        if not dq:
            return {
                "src_distinct_dst_ports": 0,
                "src_distinct_dst_hosts": 0,
                "src_new_connections": 0,
                "src_window_packets": 0,
                "src_window_syns": 0,
            }
        self._evict(dq, now)
        ports = set()
        hosts = set()
        keys = set()
        syns = 0
        for ev in dq:
            ports.add(ev.dst_port)
            hosts.add(ev.dst_ip)
            keys.add(ev.key)
            if ev.is_syn:
                syns += 1
        return {
            "src_distinct_dst_ports": len(ports),
            "src_distinct_dst_hosts": len(hosts),
            "src_new_connections": len(keys),
            "src_window_packets": len(dq),
            "src_window_syns": syns,
        }


class FlowTracker:
    """Groups packets into flows and reports when a flow reaches a milestone.

    ``milestones`` are the packet counts at which a flow should be scored. The
    live system passes a single value (the configured early-N); the offline
    extractor passes the whole sweep so every N is captured in one pass.
    """

    def __init__(self, milestones, window: float = 5.0):
        self.milestones = sorted(set(int(m) for m in milestones))
        self.cap = max(self.milestones) if self.milestones else 20
        self.flows: Dict[Tuple[Endpoint, Endpoint, int], Flow] = {}
        self.sources = SourceWindows(window)
        # Remembers which milestones a flow has already fired, so each fires once.
        self._fired: Dict[Tuple[Endpoint, Endpoint, int], set] = {}
        # Snapshot of source-window features captured the instant a flow fired a
        # milestone (time-correct for that moment).
        self.snapshots: Dict[Tuple[Endpoint, Endpoint, int], Dict[int, Dict[str, float]]] = {}

    def add_packet(self, pkt: PacketInfo) -> List[Tuple[Tuple, int]]:
        """Add a packet; return list of (flow_key, milestone_n) newly reached.

        The per-source window is updated *before* the snapshot so the window
        reflects this packet too (e.g. the Nth scan probe counts itself).
        """
        key = flow_key(pkt)
        self.sources.observe(pkt, key)

        flow = self.flows.get(key)
        if flow is None:
            flow = Flow(pkt, cap=self.cap)
            self.flows[key] = flow
            self._fired[key] = set()
        else:
            flow.add(pkt)

        reached: List[Tuple[Tuple, int]] = []
        for m in self.milestones:
            if flow.n_packets >= m and m not in self._fired[key]:
                self._fired[key].add(m)
                snap = self.sources.features(flow.src_ip, pkt.ts)
                self.snapshots.setdefault(key, {})[m] = snap
                reached.append((key, m))
        return reached

    def get(self, key) -> Optional[Flow]:
        return self.flows.get(key)
