#!/usr/bin/env python3
"""Convert CICIDS2017 labelled-flow CSVs into the extractor's labels.csv.

CICIDS2017 ships per-day flow CSVs (the "TrafficLabelling" / "MachineLearningCVE"
files) with one row per flow and columns like " Source IP", " Destination Port",
" Protocol", " Label" (note the leading spaces). Our extractor wants a simple
labels.csv with: src_ip,dst_ip,src_port,dst_port,proto,label -- matched to
extracted flows by direction-normalized 5-tuple.

This reads one or more of those CSVs (chunked, so big files are fine) and writes
that labels.csv. With --group it maps CICIDS's fine-grained attack names onto
coarse families (optional; the model works with either).

Usage:
  python scripts/cicids_labels.py --csvs "CIC/*.csv" --out data/labels.csv [--group]
"""

from __future__ import annotations

import argparse
import csv
import glob
from typing import Dict

import pandas as pd

def group_label(lbl: str) -> str:
    """Map a CICIDS2017 label onto a coarse attack family.

    Uses substring matching so the odd bytes in the raw "Web Attack" labels and
    the DoS/DDoS variants are handled without hard-coding exact strings.
    """
    u = str(lbl).strip().upper()
    if u == "BENIGN":
        return "BENIGN"
    if u.startswith("DDOS"):
        return "DDOS"
    if u.startswith("DOS") or u == "HEARTBLEED":
        return "DOS"
    if "PORTSCAN" in u:
        return "PORT_SCAN"
    if "PATATOR" in u:
        return "BRUTE_FORCE"
    if u == "BOT":
        return "BOTNET"
    if "WEB ATTACK" in u:
        return "WEB_ATTACK"
    if "INFILTR" in u:
        return "INFILTRATION"
    return u.replace(" ", "_")


def _canon(cols) -> Dict[str, str]:
    """Map normalized (lowercased, stripped) names -> actual column names."""
    out = {}
    for c in cols:
        out[c.strip().lower()] = c
    return out


def _pick(canon: Dict[str, str], *candidates: str) -> str:
    for cand in candidates:
        if cand in canon:
            return canon[cand]
    raise KeyError(f"none of {candidates} found; have {list(canon)}")


def convert(csv_glob: str, out_path: str, group: bool) -> int:
    paths = sorted(glob.glob(csv_glob))
    if not paths:
        raise SystemExit(f"no CSVs matched {csv_glob!r}")

    seen = set()  # dedupe identical 5-tuples (last label wins otherwise)
    n = 0
    with open(out_path, "w", newline="") as fout:
        w = csv.writer(fout)
        w.writerow(["src_ip", "dst_ip", "src_port", "dst_port", "proto", "label"])
        for path in paths:
            print(f"reading {path} ...")
            for chunk in pd.read_csv(path, chunksize=200_000, low_memory=False,
                                     encoding="latin-1"):
                canon = _canon(chunk.columns)
                c_sip = _pick(canon, "source ip", "src ip")
                c_dip = _pick(canon, "destination ip", "dst ip")
                c_sp = _pick(canon, "source port", "src port")
                c_dp = _pick(canon, "destination port", "dst port")
                c_pr = _pick(canon, "protocol")
                c_lb = _pick(canon, "label")
                for row in chunk[[c_sip, c_dip, c_sp, c_dp, c_pr, c_lb]].itertuples(index=False):
                    sip, dip, sp, dp, pr, lb = row
                    try:
                        sp, dp, pr = int(sp), int(dp), int(pr)
                    except (ValueError, TypeError):
                        continue
                    key = (str(sip), str(dip), sp, dp, pr)
                    if key in seen:
                        continue
                    seen.add(key)
                    label = group_label(lb) if group else str(lb).strip()
                    w.writerow([sip, dip, sp, dp, pr, label])
                    n += 1
    print(f"wrote {n} labelled flows -> {out_path}")
    return n


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--csvs", required=True, help="glob for CICIDS2017 CSV(s)")
    ap.add_argument("--out", default="data/labels.csv")
    ap.add_argument("--group", action="store_true", help="map labels to coarse families")
    args = ap.parse_args()
    convert(args.csvs, args.out, args.group)
