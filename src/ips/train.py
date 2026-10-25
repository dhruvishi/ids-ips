"""Train classifiers across the early-N sweep and emit the headline results.

For each target N the dataset is built as "what the system would know after at
most N packets of each flow": per flow, the row at the largest milestone <= N.
Short-flow attacks (e.g. port scans, ~1-2 packets) are therefore represented at
every N by their first-packet row, carrying the per-source window context.

Outputs (into --out):
  metrics.json                     per-N, per-model F1 (macro/weighted/per-class),
                                   accuracy, and inference speed
  feature_importance.json          per-model importances at the configured N
  model_<type>_N<n>.joblib         deployable bundles at the configured early-N

Run:  python -m ips.cli train --data data/feats.csv --out models/ [--early-n 5]
"""

from __future__ import annotations

import json
import os
import time
from typing import Dict, List, Optional

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import f1_score, accuracy_score, classification_report
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder

from .features import FEATURE_NAMES
from .model import ModelBundle

FLOW_COLS = ["src_ip", "dst_ip", "src_port", "dst_port", "proto"]


def _dataset_at_n(df: pd.DataFrame, n: int) -> pd.DataFrame:
    """One row per flow using the largest milestone <= n it reached."""
    num = df[df["n_num"].notna() & (df["n_num"] <= n)]
    if num.empty:
        return num
    # largest milestone per flow: sort then keep last per flow key
    return num.sort_values("n_num").groupby(FLOW_COLS, sort=False).tail(1)


def _dataset_full(df: pd.DataFrame) -> pd.DataFrame:
    return df[df["is_full"]]


def _make_estimator(model_type: str):
    if model_type == "rf":
        return RandomForestClassifier(
            n_estimators=200, max_depth=None, n_jobs=-1, random_state=42,
            class_weight="balanced_subsample",
        )
    if model_type == "xgb":
        from xgboost import XGBClassifier
        return XGBClassifier(
            n_estimators=300, max_depth=8, learning_rate=0.2,
            subsample=0.9, colsample_bytree=0.9, n_jobs=-1,
            tree_method="hist", eval_metric="mlogloss", random_state=42,
        )
    raise ValueError(model_type)


def _evaluate(model_type: str, sub: pd.DataFrame) -> Dict:
    """Train + evaluate one model on one N-dataset; return a metrics dict."""
    X = sub[FEATURE_NAMES].to_numpy(dtype=float)
    le = LabelEncoder()
    y = le.fit_transform(sub["label"].to_numpy())
    if len(le.classes_) < 2 or len(sub) < 20:
        return {"skipped": True, "n_samples": int(len(sub))}

    strat = y if np.min(np.bincount(y)) >= 2 else None
    X_tr, X_te, y_tr, y_te = train_test_split(
        X, y, test_size=0.3, random_state=42, stratify=strat
    )
    est = _make_estimator(model_type)
    est.fit(X_tr, y_tr)

    t0 = time.perf_counter()
    y_pred = est.predict(X_te)
    dt = time.perf_counter() - t0
    infer_us = (dt / len(X_te)) * 1e6 if len(X_te) else 0.0

    report = classification_report(
        y_te, y_pred, target_names=list(le.classes_),
        output_dict=True, zero_division=0,
    )
    per_class_f1 = {cls: report[cls]["f1-score"] for cls in le.classes_}
    return {
        "skipped": False,
        "n_samples": int(len(sub)),
        "classes": list(le.classes_),
        "accuracy": float(accuracy_score(y_te, y_pred)),
        "macro_f1": float(f1_score(y_te, y_pred, average="macro", zero_division=0)),
        "weighted_f1": float(f1_score(y_te, y_pred, average="weighted", zero_division=0)),
        "per_class_f1": per_class_f1,
        "infer_us_per_sample": infer_us,
    }


def _fit_full_bundle(model_type: str, sub: pd.DataFrame, n_label) -> ModelBundle:
    """Fit on all rows of a dataset for deployment (no held-out split)."""
    X = sub[FEATURE_NAMES].to_numpy(dtype=float)
    le = LabelEncoder()
    y = le.fit_transform(sub["label"].to_numpy())
    est = _make_estimator(model_type)
    est.fit(X, y)
    return ModelBundle(
        estimator=est, classes=list(le.classes_),
        feature_names=list(FEATURE_NAMES), n=n_label, model_type=model_type,
    )


def train(
    data_csv: str,
    out_dir: str,
    n_sweep: List[int],
    early_n: int,
    models: Optional[List[str]] = None,
) -> Dict:
    models = models or ["rf", "xgb"]
    os.makedirs(out_dir, exist_ok=True)

    df = pd.read_csv(data_csv)
    # normalize the milestone column: numeric milestones vs the full-flow baseline
    df["is_full"] = df["n"].isna() | (df["n"].astype(str).str.lower() == "full")
    df["n_num"] = pd.to_numeric(df["n"], errors="coerce")

    targets = list(dict.fromkeys(list(n_sweep)))  # ordered, unique
    metrics: Dict = {"targets": {}, "full": {}, "early_n": early_n}

    for n in targets:
        sub = _dataset_at_n(df, n)
        metrics["targets"][str(n)] = {
            m: _evaluate(m, sub) for m in models
        }
        print(f"N={n:>3}: {len(sub):6d} flows | " + " | ".join(
            f"{m} macroF1="
            f"{metrics['targets'][str(n)][m].get('macro_f1', float('nan')):.3f}"
            for m in models
        ))

    full = _dataset_full(df)
    if not full.empty:
        metrics["full"] = {m: _evaluate(m, full) for m in models}
        print(f"full: {len(full):6d} flows | " + " | ".join(
            f"{m} macroF1={metrics['full'][m].get('macro_f1', float('nan')):.3f}"
            for m in models
        ))

    # Deployable bundles + feature importance.
    #
    # The live pipeline scores every flow at each milestone it reaches in
    # {1, early_n}. To avoid a train/serve mismatch, the deployed model is
    # trained on ALL milestone rows (every N), so it has seen each class -- the
    # benign class especially -- at N=1 (a lone SYN) as well as at larger N.
    # (The N-sweep metrics above still use one row per flow; that answers a
    # different question: accuracy of a single decision made at exactly N.)
    importance: Dict = {}
    deploy_sub = df[df["n_num"].notna()]
    for m in models:
        if deploy_sub.empty:
            continue
        bundle = _fit_full_bundle(m, deploy_sub, early_n)
        path = os.path.join(out_dir, f"model_{m}_N{early_n}.joblib")
        bundle.save(path)
        est = bundle.estimator
        if hasattr(est, "feature_importances_"):
            importance[m] = dict(
                sorted(zip(FEATURE_NAMES, (float(v) for v in est.feature_importances_)),
                       key=lambda kv: kv[1], reverse=True)
            )
        print(f"saved {path}")

    with open(os.path.join(out_dir, "metrics.json"), "w") as f:
        json.dump(metrics, f, indent=2)
    with open(os.path.join(out_dir, "feature_importance.json"), "w") as f:
        json.dump(importance, f, indent=2)
    return metrics
