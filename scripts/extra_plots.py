#!/usr/bin/env python3
"""Extra offline figures + a results table, complementing gen_plots.py.

Reads models/metrics.json and writes:
  per_class_f1_both.png    per-attack F1 vs N, RF and XGBoost side by side
                           (gen_plots.py shows only the first model)
  results_table.csv        one row per (model, N): accuracy, macro/weighted F1,
                           inference speed, and F1 for every class
  results_table.md         the same table as Markdown, ready for slides/report

Run:  python scripts/extra_plots.py [models_dir] [out_dir]
"""

from __future__ import annotations

import csv
import json
import os
import sys

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt


def _load(models_dir):
    with open(os.path.join(models_dir, "metrics.json")) as f:
        return json.load(f)


def _points(metrics):
    """Ordered (x-label, result-dict) pairs: each N in the sweep, then 'full'."""
    pts = [(str(n), metrics["targets"][str(n)])
           for n in sorted(int(k) for k in metrics["targets"])]
    if metrics.get("full"):
        pts.append(("full", metrics["full"]))
    return pts


def _models(metrics):
    return list(next(iter(metrics["targets"].values())).keys())


def _classes(points, models):
    classes = set()
    for _, res in points:
        for m in models:
            classes |= set(res.get(m, {}).get("per_class_f1", {}))
    return sorted(classes)


def plot_per_class_both(metrics, out):
    points = _points(metrics)
    models = _models(metrics)
    classes = _classes(points, models)
    xs = list(range(len(points)))
    fig, axes = plt.subplots(1, len(models), figsize=(6 * len(models), 4.5),
                             sharey=True, squeeze=False)
    for ax, m in zip(axes[0], models):
        for cls in classes:
            ys = [res.get(m, {}).get("per_class_f1", {}).get(cls, float("nan"))
                  for _, res in points]
            ax.plot(xs, ys, marker="o", label=cls)
        ax.set_xticks(xs)
        ax.set_xticklabels([p for p, _ in points])
        ax.set(title=f"Per-attack F1 vs. N ({m.upper()})",
               xlabel="packets observed (N)", ylim=(0, 1.02))
        ax.grid(alpha=0.3)
    axes[0][0].set_ylabel("F1")
    axes[0][-1].legend(fontsize=8, loc="lower right")
    plt.tight_layout()
    plt.savefig(os.path.join(out, "per_class_f1_both.png"), dpi=140)
    plt.close()


def write_table(metrics, out):
    points = _points(metrics)
    models = _models(metrics)
    classes = _classes(points, models)
    header = (["model", "N", "flows", "accuracy", "macro_f1", "weighted_f1",
               "infer_us_per_flow"] + [f"F1_{c}" for c in classes])
    rows = []
    for m in models:
        for label, res in points:
            r = res.get(m, {})
            if not r or r.get("skipped"):
                continue
            pc = r.get("per_class_f1", {})
            rows.append([m.upper(), label, r["n_samples"],
                         f"{r['accuracy']:.3f}", f"{r['macro_f1']:.3f}",
                         f"{r['weighted_f1']:.3f}",
                         f"{r['infer_us_per_sample']:.1f}"]
                        + [f"{pc[c]:.3f}" if c in pc else "" for c in classes])

    with open(os.path.join(out, "results_table.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(header)
        w.writerows(rows)

    with open(os.path.join(out, "results_table.md"), "w") as f:
        f.write("| " + " | ".join(header) + " |\n")
        f.write("|" + "---|" * len(header) + "\n")
        for r in rows:
            f.write("| " + " | ".join(str(v) for v in r) + " |\n")


def main(models_dir, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    metrics = _load(models_dir)
    plot_per_class_both(metrics, out_dir)
    write_table(metrics, out_dir)
    print(f"wrote per_class_f1_both.png + results_table.csv/.md -> {out_dir}")


if __name__ == "__main__":
    models_dir = sys.argv[1] if len(sys.argv) > 1 else "models"
    out_dir = sys.argv[2] if len(sys.argv) > 2 else "results"
    main(models_dir, out_dir)
