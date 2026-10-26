#!/usr/bin/env python3
"""Feature ablation: what does early detection actually rely on?

Retrains Random Forest across the N-sweep with groups of features removed and
reports macro-F1 for each, so we can see how much of the accuracy comes from the
destination port and the per-source window context versus the packets of the
flow itself.

Feature sets:
  all             every feature (the main result)
  no_dest_port    drop dest_port
  no_src_window   drop the five per-source window features
  packets_only    drop both: only what the flow's own packets show

Writes:
  ablation.csv    one row per (feature set, N): macro-F1, accuracy, per-class F1
  ablation.png    macro-F1 vs N, one line per feature set

Run:  python scripts/ablation.py [feats_csv] [out_dir]
"""

from __future__ import annotations

import csv
import os
import sys

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report, f1_score
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder

from ips.features import FEATURE_NAMES

FLOW_COLS = ["src_ip", "dst_ip", "src_port", "dst_port", "proto"]
WINDOW = ["src_distinct_dst_ports", "src_distinct_dst_hosts",
          "src_new_connections", "src_window_packets", "src_window_syns"]
N_SWEEP = [1, 3, 5, 10, 20]

FEATURE_SETS = {
    "all": FEATURE_NAMES,
    "no_dest_port": [f for f in FEATURE_NAMES if f != "dest_port"],
    "no_src_window": [f for f in FEATURE_NAMES if f not in WINDOW],
    "packets_only": [f for f in FEATURE_NAMES if f != "dest_port" and f not in WINDOW],
}


def dataset_at(df: pd.DataFrame, n) -> pd.DataFrame:
    """Same construction as train.py: one row per flow, largest milestone <= n."""
    if n == "full":
        return df[df["n_num"].isna()]
    num = df[df["n_num"].notna() & (df["n_num"] <= n)]
    return num.sort_values("n_num").groupby(FLOW_COLS, sort=False).tail(1)


def evaluate(sub: pd.DataFrame, features) -> dict:
    X = sub[features].to_numpy(dtype=float)
    le = LabelEncoder()
    y = le.fit_transform(sub["label"].to_numpy())
    strat = y if np.min(np.bincount(y)) >= 2 else None
    X_tr, X_te, y_tr, y_te = train_test_split(
        X, y, test_size=0.3, random_state=42, stratify=strat)
    est = RandomForestClassifier(n_estimators=200, n_jobs=-1, random_state=42,
                                 class_weight="balanced_subsample")
    est.fit(X_tr, y_tr)
    y_pred = est.predict(X_te)
    report = classification_report(y_te, y_pred, target_names=list(le.classes_),
                                   output_dict=True, zero_division=0)
    return {
        "accuracy": accuracy_score(y_te, y_pred),
        "macro_f1": f1_score(y_te, y_pred, average="macro", zero_division=0),
        "per_class_f1": {c: report[c]["f1-score"] for c in le.classes_},
    }


def main(feats_csv, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    df = pd.read_csv(feats_csv)
    df["n_num"] = pd.to_numeric(df["n"], errors="coerce")

    points = N_SWEEP + ["full"]
    results = {}  # (set, n) -> metrics
    for name, feats in FEATURE_SETS.items():
        for n in points:
            results[(name, n)] = evaluate(dataset_at(df, n), feats)
        print(f"{name:14s} " + " | ".join(
            f"N={n}: {results[(name, n)]['macro_f1']:.3f}" for n in points))

    classes = sorted({c for r in results.values() for c in r["per_class_f1"]})
    with open(os.path.join(out_dir, "ablation.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["feature_set", "N", "accuracy", "macro_f1"]
                   + [f"F1_{c}" for c in classes])
        for (name, n), r in results.items():
            w.writerow([name, n, f"{r['accuracy']:.3f}", f"{r['macro_f1']:.3f}"]
                       + [f"{r['per_class_f1'].get(c, float('nan')):.3f}"
                          for c in classes])

    xs = list(range(len(points)))
    plt.figure(figsize=(7, 4.5))
    for name in FEATURE_SETS:
        plt.plot(xs, [results[(name, n)]["macro_f1"] for n in points],
                 marker="o", label=name)
    plt.xticks(xs, [str(n) for n in points])
    plt.xlabel("packets observed (N)")
    plt.ylabel("macro F1 (RF)")
    plt.title("Feature ablation: macro-F1 vs. N")
    plt.ylim(0, 1.02)
    plt.grid(alpha=0.3)
    plt.legend(fontsize=8)
    plt.tight_layout()
    plt.savefig(os.path.join(out_dir, "ablation.png"), dpi=140)
    plt.close()
    print(f"wrote ablation.csv + ablation.png -> {out_dir}")


if __name__ == "__main__":
    feats_csv = sys.argv[1] if len(sys.argv) > 1 else "data/feats_all.csv"
    out_dir = sys.argv[2] if len(sys.argv) > 2 else "results"
    main(feats_csv, out_dir)
