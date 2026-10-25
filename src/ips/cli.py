"""Command-line entry points.

    python -m ips.cli extract  --pcaps a.pcap b.pcap --labels labels.csv --out feats.csv
    python -m ips.cli train    --data feats.csv --out models/ [--early-n 5]
    python -m ips.cli run-live  --iface en0 --model models/model_rf_N5.joblib [--config config/config.yaml]
    python -m ips.cli replay   --pcap capture.pcap --model models/model_rf_N5.joblib [--config ...]

run-live and replay import the live pipeline lazily so extract/train work even
where Scapy live capture or pf are unavailable.
"""

from __future__ import annotations

import argparse
import sys
from typing import List

from .extract import DEFAULT_MILESTONES, extract_to_csv


def _parse_caps(items: List[str]):
    caps = {}
    for it in items or []:
        label, _, n = it.partition("=")
        caps[label] = int(n)
    return caps


def cmd_extract(args) -> int:
    caps = _parse_caps(args.cap)
    n = extract_to_csv(
        pcaps=args.pcaps, out_csv=args.out,
        milestones=args.milestones or DEFAULT_MILESTONES,
        window=args.window, labels_path=args.labels,
        caps=caps or None, default_label=args.default_label,
        stop_when_capped=args.stop_when_capped,
    )
    print(f"wrote {n} feature rows -> {args.out}")
    return 0


def cmd_train(args) -> int:
    from .train import train
    train(
        data_csv=args.data, out_dir=args.out,
        n_sweep=args.n_sweep, early_n=args.early_n,
        models=args.models,
    )
    return 0


def cmd_run_live(args) -> int:
    from .pipeline import run_live
    return run_live(iface=args.iface, model_path=args.model, config_path=args.config)


def cmd_replay(args) -> int:
    from .pipeline import run_replay
    return run_replay(pcap=args.pcap, model_path=args.model, config_path=args.config)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="ips")
    sub = p.add_subparsers(dest="cmd", required=True)

    e = sub.add_parser("extract", help="PCAP(s) -> feature CSV")
    e.add_argument("--pcaps", nargs="+", required=True)
    e.add_argument("--labels", default=None, help="label CSV (5-tuple -> label)")
    e.add_argument("--out", required=True)
    e.add_argument("--milestones", type=int, nargs="+", default=None)
    e.add_argument("--window", type=float, default=5.0)
    e.add_argument("--cap", nargs="+", default=None,
                   help="per-class caps, e.g. BENIGN=50000 PORT_SCAN=20000")
    e.add_argument("--default-label", default="BENIGN")
    e.add_argument("--stop-when-capped", action="store_true")
    e.set_defaults(func=cmd_extract)

    t = sub.add_parser("train", help="train the early-N sweep")
    t.add_argument("--data", required=True)
    t.add_argument("--out", default="models")
    t.add_argument("--n-sweep", type=int, nargs="+", default=[3, 5, 10, 20])
    t.add_argument("--early-n", type=int, default=5)
    t.add_argument("--models", nargs="+", default=["rf", "xgb"])
    t.set_defaults(func=cmd_train)

    r = sub.add_parser("run-live", help="live capture + detect + block (macOS, sudo)")
    r.add_argument("--iface", default=None)
    r.add_argument("--model", required=True)
    r.add_argument("--config", default="config/config.yaml")
    r.set_defaults(func=cmd_run_live)

    p2 = sub.add_parser("replay", help="feed a PCAP through the live pipeline")
    p2.add_argument("--pcap", required=True)
    p2.add_argument("--model", required=True)
    p2.add_argument("--config", default="config/config.yaml")
    p2.set_defaults(func=cmd_replay)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
