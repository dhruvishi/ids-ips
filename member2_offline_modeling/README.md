# Dhruvishi — Offline modeling & figures

**Status: complete.** I've finished all of my checklist items.

- [x] Downloaded CICIDS2017 Monday (benign), Tuesday (brute force) and Friday (PortScan + DDoS + Bot)
- [x] Extracted each day against its own day's labels, then combined them with Wednesday (DoS) into one feature set
- [x] Ran the full N-sweep training (RF + XGBoost) at N = 1 / 3 / 5 / 10 / 20 / full on the multi-class set
- [x] Produced the offline figures: accuracy-vs-N, per-attack F1, RF vs XGBoost (accuracy + inference speed), feature importance
- [x] Extra: I added per-attack F1 for both models, a full results table, and a feature-ablation study

## Dataset

I built a set of 63,510 flows from CICIDS2017 across 6 classes. I capped each day at
10,000 flows per class to keep the classes balanced.

| Class | Source day | Flows |
|---|---|---|
| BENIGN | Mon, Tue, Wed, Fri | ~32,000 |
| DDOS | Fri | 10,000 |
| PORT_SCAN | Fri | 10,000 |
| BRUTE_FORCE (FTP + SSH Patator) | Tue | 5,439 |
| DOS | Wed | 4,833 |
| BOTNET | Fri | 1,228 |

## Main result: accuracy vs. packets observed (N)

| N | RF macro-F1 | XGB macro-F1 |
|---|---|---|
| 1 | 0.998 | 0.999 |
| 3 | 0.999 | 0.999 |
| 5 | 0.999 | 0.999 |
| 10 | 0.999 | 1.000 |
| 20 | 0.999 | 1.000 |
| full flow | 0.999 | 0.999 |

I found that both models detect attacks from the **first packet** as accurately as from
the whole flow. Every attack class reached F1 >= 0.996 at every N, and inference takes
about 1-2 µs per flow for both models (see `results_table.md`).

## Ablation: what makes 1-packet detection work?

The feature-importance chart showed that the model relies most on `dest_port` and the
per-source window features (`figures/feature_importance.png`). To test this, I retrained
RF with those features removed:

| Features | N=1 | N=3 | N=5 | full |
|---|---|---|---|---|
| all | 0.998 | 0.999 | 0.999 | 0.999 |
| no dest_port | 0.964 | 0.999 | 0.999 | 0.999 |
| no source-window | 0.958 | 0.989 | 0.999 | 0.999 |
| packets only | **0.438** | **0.914** | 0.998 | 0.997 |

**What I found:** 1-packet detection depends on context (the target port and the sender's
recent behaviour). Using only the flow's own packets, about **5 packets** are needed. By
N=5 every feature set matches full-flow accuracy, which supports using `early_n: 5` in
the live config.

## Caveats

- CICIDS2017 is an "easy" dataset: each attack comes from one attacker and one tool on
  fixed ports, so I expect lower scores on our own lab traffic (Member 4's generalization test will show this).
- Labels are matched to flows by 5-tuple: 78% of brute-force and 64% of botnet flows matched.
- BOTNET is a small class (1,228 flows).
- I took the Monday benign sample from the first ~2 GB of the capture (morning traffic).

## Files

| Path | What |
|---|---|
| `figures/accuracy_vs_n.png` | Headline: macro-F1 vs N, RF and XGB, with full-flow baseline |
| `figures/per_class_f1.png`, `figures/per_class_f1_both.png` | Per-attack F1 vs N |
| `figures/model_comparison.png` | RF vs XGBoost: macro-F1 and inference µs/flow |
| `figures/feature_importance.png` | Top features (RF) |
| `figures/ablation.png`, `ablation.csv` | Feature-ablation study |
| `results_table.md` / `.csv` | All metrics for every model and N |
| `models/model_rf_N5.joblib`, `models/model_xgb_N5.joblib` | Deployable models for the live pipeline (early_n = 5) |
| `models/metrics.json`, `models/feature_importance.json` | Raw training outputs |
| `data/feats_all.csv.gz` | Combined feature set (read with `pd.read_csv("feats_all.csv.gz")`) |

## How I ran it

    # per day (Tuesday shown); for Monday I used --stop-when-capped and no labels
    python scripts/cicids_labels.py --csvs "cic/TrafficLabelling*/Tuesday*ISCX.csv" --out data/labels_Tuesday.csv --group
    python -m ips.cli extract --pcaps pcaps/Tuesday-WorkingHours.pcap --labels data/labels_Tuesday.csv --cap BENIGN=10000 --out data/feats_Tuesday.csv
    # Friday: --cap BENIGN=10000 PORT_SCAN=10000 DDOS=10000
    # I combined the four day CSVs into data/feats_all.csv, then:
    python -m ips.cli train --data data/feats_all.csv --out models/ --n-sweep 1 3 5 10 20 --early-n 5
    python scripts/gen_plots.py models/ results/
    python scripts/extra_plots.py models/ results/
    python scripts/ablation.py data/feats_all.csv results/
