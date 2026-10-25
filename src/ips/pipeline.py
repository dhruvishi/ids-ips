"""Live pipeline: capture -> flow tracker -> classifier -> decision -> blocker.

The exact same :mod:`ips.flow` and :mod:`ips.features` code used to train the
model is used here, so live feature vectors match training vectors column for
column. ``run_replay`` feeds a PCAP through this pipeline (no root, no pf, great
for tests and demos); ``run_live`` sniffs a real interface.
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import asdict, dataclass, field
from typing import Dict, List, Optional

import yaml

from .blocker import Blocker, DryRunBlocker, make_blocker
from .decision import DecisionEngine, Verdict
from .features import compute_features, vectorize
from .flow import FlowTracker, PacketInfo
from .model import ModelBundle


def load_config(path: Optional[str]) -> dict:
    if path and os.path.exists(path):
        with open(path) as f:
            return yaml.safe_load(f) or {}
    return {}


@dataclass
class Event:
    ts: float
    kind: str              # "alert" | "block" | "unblock"
    src_ip: str
    label: str
    confidence: float
    n: object
    detect_latency: Optional[float] = None
    reason: str = ""


class Pipeline:
    """Stateful processor. Feed it :class:`PacketInfo`s; it emits events."""

    def __init__(self, model: ModelBundle, engine: DecisionEngine,
                 blocker: Blocker, early_n: int, window: float = 5.0,
                 log_dir: str = "logs", recent: int = 200):
        self.model = model
        self.engine = engine
        self.blocker = blocker
        self.early_n = early_n
        milestones = sorted({1, early_n})
        self.tracker = FlowTracker(milestones, window=window)
        self.log_dir = log_dir
        os.makedirs(log_dir, exist_ok=True)
        self.alerts_path = os.path.join(log_dir, "alerts.jsonl")
        self.blocks_path = os.path.join(log_dir, "blocks.jsonl")
        self.state_path = os.path.join(log_dir, "state.json")

        self.events: List[Event] = []
        self.recent = recent
        self.n_packets = 0
        self.n_flows_scored = 0
        self._last_state_write = 0.0

    def _log(self, path: str, obj: dict) -> None:
        with open(path, "a") as f:
            f.write(json.dumps(obj) + "\n")

    def process(self, pi: PacketInfo) -> List[Event]:
        self.n_packets += 1
        now = pi.ts

        out: List[Event] = []
        for key, m in self.tracker.add_packet(pi):
            flow = self.tracker.flows[key]
            snap = self.tracker.snapshots[key][m]
            feats = compute_features(flow, m, snap)
            label, conf = self.model.predict(vectorize(feats))
            self.n_flows_scored += 1

            verdict = self.engine.evaluate(flow.src_ip, label, conf)
            if verdict.action == "ignore":
                continue

            # Detection latency: time from this flow's first packet to the
            # decision. For a flood/scan flagged at N=1 this is ~0; for a flow
            # flagged at early-N it is the time to accumulate those packets.
            latency = now - flow.start_ts
            ev = Event(ts=now, kind=verdict.action, src_ip=flow.src_ip,
                       label=label, confidence=conf, n=m,
                       detect_latency=latency, reason=verdict.reason)
            self.events.append(ev)
            out.append(ev)
            self._log(self.alerts_path, asdict(ev))

            if verdict.action == "block":
                self.blocker.block(flow.src_ip, reason=label, now=now)
                self._log(self.blocks_path, asdict(ev))

        # expire blocks whose TTL passed; forget those sources
        for ip in self.blocker.tick(now):
            self.engine.reset_source(ip)
            uev = Event(ts=now, kind="unblock", src_ip=ip, label="", confidence=0.0,
                        n=None, reason="ttl-expired")
            self.events.append(uev)
            out.append(uev)

        if len(self.events) > self.recent * 4:
            self.events = self.events[-self.recent:]

        self._maybe_write_state(now)
        return out

    def _maybe_write_state(self, now: float, force: bool = False) -> None:
        wall = time.time()
        if not force and (wall - self._last_state_write) < 0.25:
            return
        self._last_state_write = wall
        exp = self.blocker.expiry()
        state = {
            "updated": wall,
            "packets": self.n_packets,
            "flows_scored": self.n_flows_scored,
            "active_flows": len(self.tracker.flows),
            "blocklist": [{"ip": ip, "expires": e} for ip, e in exp.items()],
            "recent_events": [asdict(e) for e in self.events[-self.recent:]],
        }
        tmp = self.state_path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(state, f)
        os.replace(tmp, self.state_path)

    def summary(self) -> dict:
        blocks = [e for e in self.events if e.kind == "block"]
        alerts = [e for e in self.events if e.kind == "alert"]
        lat = [e.detect_latency for e in blocks if e.detect_latency is not None]
        return {
            "packets": self.n_packets,
            "flows_scored": self.n_flows_scored,
            "alerts": len(alerts),
            "blocks": len(blocks),
            "blocked_ips": sorted({e.src_ip for e in blocks}),
            "detect_latency_min": min(lat) if lat else None,
            "detect_latency_max": max(lat) if lat else None,
            "detect_latency_mean": (sum(lat) / len(lat)) if lat else None,
        }


def _build(model_path: str, config_path: Optional[str],
           force_dry: bool = False) -> Pipeline:
    cfg = load_config(config_path)
    early_n = int(cfg.get("early_n", 5))
    window = float(cfg.get("source_window_seconds", 5.0))
    model = ModelBundle.load(model_path)
    engine = DecisionEngine.from_config(cfg)
    blocker = DryRunBlocker(
        default_ttl=float(cfg.get("decision", {}).get("block_ttl_seconds", 300))
    ) if force_dry else make_blocker(cfg)
    log_dir = os.path.dirname(cfg.get("logging", {}).get("alerts_file", "logs/x")) or "logs"
    return Pipeline(model, engine, blocker, early_n=early_n, window=window, log_dir=log_dir)


def run_replay(pcap: str, model_path: str, config_path: Optional[str] = None,
               force_dry: bool = True) -> int:
    """Feed a PCAP through the live pipeline. Defaults to the dry-run blocker."""
    from scapy.utils import PcapReader
    from .scapy_adapter import to_packet_info

    pipe = _build(model_path, config_path, force_dry=force_dry)
    print(f"replaying {pcap} (early_n={pipe.early_n}, "
          f"blocker={type(pipe.blocker).__name__})")
    reader = PcapReader(pcap)
    try:
        for pkt in reader:
            pi = to_packet_info(pkt)
            if pi is None:
                continue
            for ev in pipe.process(pi):
                if ev.kind == "block":
                    print(f"  BLOCK  {ev.src_ip:16s} {ev.label:12s} "
                          f"conf={ev.confidence:.2f} N={ev.n} "
                          f"latency={ev.detect_latency*1000:.0f}ms")
    finally:
        reader.close()
    pipe._maybe_write_state(time.time(), force=True)
    s = pipe.summary()
    print("\nsummary:", json.dumps(s, indent=2))
    return 0


def run_live(iface: Optional[str], model_path: str,
             config_path: Optional[str] = None) -> int:
    """Sniff a live interface (macOS, sudo) and detect + block in real time."""
    from scapy.sendrecv import sniff
    from .scapy_adapter import to_packet_info

    cfg = load_config(config_path)
    iface = iface or cfg.get("capture", {}).get("interface")
    bpf = cfg.get("capture", {}).get("bpf", "ip")
    pipe = _build(model_path, config_path, force_dry=False)
    print(f"sniffing {iface or '(default)'} filter={bpf!r} "
          f"early_n={pipe.early_n} blocker={type(pipe.blocker).__name__}")
    print("Ctrl-C to stop.")

    def cb(pkt):
        pi = to_packet_info(pkt)
        if pi is None:
            return
        for ev in pipe.process(pi):
            tag = ev.kind.upper()
            lat = f" latency={ev.detect_latency*1000:.0f}ms" if ev.detect_latency else ""
            print(f"  {tag:7s} {ev.src_ip:16s} {ev.label:12s} "
                  f"conf={ev.confidence:.2f} N={ev.n}{lat}")

    try:
        sniff(iface=iface, filter=bpf, prn=cb, store=False)
    except PermissionError:
        print("error: live capture needs root. Re-run with sudo.", flush=True)
        return 1
    except KeyboardInterrupt:
        pass
    finally:
        pipe._maybe_write_state(time.time(), force=True)
        print("\nsummary:", json.dumps(pipe.summary(), indent=2))
    return 0
