#!/usr/bin/env python3
"""Tune the decision engine's confidence threshold against a labeled dataset.

For each candidate threshold it simulates the engine's core rule -- flag a flow
only if the model predicts a non-benign class AND confidence >= threshold -- and
reports the false-positive rate (benign flows wrongly flagged) against the
detection rate (attack flows caught). Pick the lowest threshold that keeps FPR
near zero while detection stays high, and put it in config.yaml.

Run:  python scripts/tune_decision.py --data <feats.csv[.gz]> --model <model.joblib> [--n 5]
"""

from __future__ import annotations

import argparse
import os
import sys

import numpy as np
import pandas as pd

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from ips.features import FEATURE_NAMES
from ips.model import ModelBundle


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", required=True, help="feature CSV (.csv or .csv.gz)")
    ap.add_argument("--model", required=True)
    ap.add_argument("--n", type=int, default=5, help="milestone (packets) to evaluate at")
    ap.add_argument("--benign-label", default="BENIGN")
    ap.add_argument("--out", default="results")
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)

    df = pd.read_csv(args.data)
    if "n" in df.columns:
        sub = df[df["n"] == args.n]
        if sub.empty:                       # fall back to all rows if that N absent
            sub = df[df["n"].notna()]
    else:
        sub = df
    bundle = ModelBundle.load(args.model)

    X = sub[FEATURE_NAMES].astype(float).to_numpy()
    proba = bundle.estimator.predict_proba(X)
    conf = proba.max(axis=1)
    pred = np.array([bundle.classes[i] for i in proba.argmax(axis=1)])
    true_benign = sub["label"].to_numpy() == args.benign_label
    n_benign = max(1, int(true_benign.sum()))
    n_attack = max(1, int((~true_benign).sum()))

    print(f"evaluated at N={args.n}: {len(sub)} flows "
          f"({n_benign} benign, {n_attack} attack)\n")
    print(f"{'threshold':>9} | {'FPR (benign blocked)':>22} | {'detection (attacks)':>20}")
    print("-" * 60)
    rows = []
    for thr in np.round(np.arange(0.50, 1.00, 0.05), 2):
        flagged = (pred != args.benign_label) & (conf >= thr)
        fpr = (flagged & true_benign).sum() / n_benign
        det = (flagged & ~true_benign).sum() / n_attack
        rows.append((thr, fpr, det))
        print(f"{thr:>9.2f} | {fpr:>22.4f} | {det:>20.4f}")

    # recommend the lowest threshold with FPR == 0 (else lowest FPR)
    zero_fp = [r for r in rows if r[1] == 0.0]
    best = min(zero_fp, key=lambda r: r[0]) if zero_fp else min(rows, key=lambda r: r[1])
    print(f"\nrecommended confidence_threshold: {best[0]:.2f} "
          f"(FPR={best[1]:.4f}, detection={best[2]:.4f})")
    print("note: repeat_offense >= 2 drives FPR lower still by requiring two "
          "confident flows from the same source before blocking.")

    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        thr, fpr, det = zip(*rows)
        plt.figure(figsize=(7, 4))
        plt.plot(thr, fpr, marker="o", label="false-positive rate")
        plt.plot(thr, det, marker="s", label="detection rate")
        plt.axvline(best[0], ls="--", alpha=0.5, label=f"chosen = {best[0]:.2f}")
        plt.xlabel("confidence threshold"); plt.ylabel("rate"); plt.ylim(-0.02, 1.02)
        plt.title(f"Decision-engine threshold tuning (N={args.n})")
        plt.grid(alpha=0.3); plt.legend(fontsize=8); plt.tight_layout()
        plt.savefig(os.path.join(args.out, "threshold_tuning.png"), dpi=140)
        print(f"figure -> {os.path.join(args.out, 'threshold_tuning.png')}")
    except Exception as e:
        print("(plot skipped:", e, ")")


if __name__ == "__main__":
    main()
