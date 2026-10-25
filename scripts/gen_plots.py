#!/usr/bin/env python3
"""Turn training metrics into the project's headline figures.

Reads models/metrics.json (+ feature_importance.json) and writes PNGs:
  accuracy_vs_n.png        macro-F1 vs packets observed, per model (the headline)
  per_class_f1.png         per-attack F1 vs N (which attacks need more packets)
  model_comparison.png     RF vs XGBoost: macro-F1 and inference speed
  feature_importance.png   top features at the configured early-N

Run:  python scripts/gen_plots.py [models_dir] [out_dir]
"""

from __future__ import annotations

import json
import os
import sys

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt


def _load(models_dir):
    with open(os.path.join(models_dir, "metrics.json")) as f:
        metrics = json.load(f)
    imp_path = os.path.join(models_dir, "feature_importance.json")
    importance = {}
    if os.path.exists(imp_path):
        with open(imp_path) as f:
            importance = json.load(f)
    return metrics, importance


def _targets(metrics):
    return sorted((int(k) for k in metrics["targets"]), key=int)


def _models(metrics):
    any_t = next(iter(metrics["targets"].values()))
    return list(any_t.keys())


def plot_accuracy_vs_n(metrics, out):
    ns = _targets(metrics)
    plt.figure(figsize=(7, 4.5))
    for m in _models(metrics):
        ys = [metrics["targets"][str(n)][m].get("macro_f1", float("nan")) for n in ns]
        plt.plot(ns, ys, marker="o", label=f"{m.upper()} (early-N)")
        if metrics.get("full") and m in metrics["full"]:
            full_f1 = metrics["full"][m].get("macro_f1")
            if full_f1 is not None:
                plt.axhline(full_f1, ls="--", alpha=0.4,
                            label=f"{m.upper()} full-flow baseline")
    plt.xlabel("packets observed (N)")
    plt.ylabel("macro F1")
    plt.title("Detection accuracy vs. packets observed")
    plt.ylim(0, 1.02)
    plt.grid(alpha=0.3)
    plt.legend(fontsize=8)
    plt.tight_layout()
    plt.savefig(os.path.join(out, "accuracy_vs_n.png"), dpi=140)
    plt.close()


def plot_per_class_f1(metrics, out):
    ns = _targets(metrics)
    model = _models(metrics)[0]  # use first model for the per-class view
    # collect class names seen anywhere
    classes = set()
    for n in ns:
        classes |= set(metrics["targets"][str(n)][model].get("per_class_f1", {}))
    plt.figure(figsize=(7, 4.5))
    for cls in sorted(classes):
        ys = [metrics["targets"][str(n)][model].get("per_class_f1", {}).get(cls, float("nan"))
              for n in ns]
        plt.plot(ns, ys, marker="o", label=cls)
    plt.xlabel("packets observed (N)")
    plt.ylabel("F1")
    plt.title(f"Per-attack F1 vs. N ({model.upper()})")
    plt.ylim(0, 1.02)
    plt.grid(alpha=0.3)
    plt.legend(fontsize=8)
    plt.tight_layout()
    plt.savefig(os.path.join(out, "per_class_f1.png"), dpi=140)
    plt.close()


def plot_model_comparison(metrics, out):
    ns = _targets(metrics)
    models = _models(metrics)
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10, 4))
    for m in models:
        ax1.plot(ns, [metrics["targets"][str(n)][m].get("macro_f1", float("nan")) for n in ns],
                 marker="o", label=m.upper())
        ax2.plot(ns, [metrics["targets"][str(n)][m].get("infer_us_per_sample", float("nan")) for n in ns],
                 marker="s", label=m.upper())
    ax1.set(title="macro F1", xlabel="N", ylabel="F1", ylim=(0, 1.02))
    ax2.set(title="inference time", xlabel="N", ylabel="µs / sample")
    for ax in (ax1, ax2):
        ax.grid(alpha=0.3)
        ax.legend(fontsize=8)
    plt.tight_layout()
    plt.savefig(os.path.join(out, "model_comparison.png"), dpi=140)
    plt.close()


def plot_feature_importance(importance, out, top=15):
    if not importance:
        return
    model = next(iter(importance))
    items = list(importance[model].items())[:top][::-1]
    names = [k for k, _ in items]
    vals = [v for _, v in items]
    plt.figure(figsize=(7, 5))
    plt.barh(names, vals)
    plt.xlabel("importance")
    plt.title(f"Top features at early-N ({model.upper()})")
    plt.tight_layout()
    plt.savefig(os.path.join(out, "feature_importance.png"), dpi=140)
    plt.close()


def main(models_dir, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    metrics, importance = _load(models_dir)
    plot_accuracy_vs_n(metrics, out_dir)
    plot_per_class_f1(metrics, out_dir)
    plot_model_comparison(metrics, out_dir)
    plot_feature_importance(importance, out_dir)
    print(f"wrote figures -> {out_dir}")


if __name__ == "__main__":
    models_dir = sys.argv[1] if len(sys.argv) > 1 else "models"
    out_dir = sys.argv[2] if len(sys.argv) > 2 else "results"
    main(models_dir, out_dir)
