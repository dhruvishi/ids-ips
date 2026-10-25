# Report outline

A structure for the written report, mapped to where each result comes from.

## 1. Problem and motivation
- IDS vs IPS; why late (full-flow) detection and "99% accuracy, no action"
  projects fall short in practice.
- Research question: how early can attacks be reliably detected from the first
  few packets, and how fast can a live system detect and contain them?

## 2. Background and related work
- Flow-based detection and the 5-tuple; CICIDS2017 and its flow-CSV features.
- Early traffic classification; why full-flow features leak timing you can't use
  live.
- Prior real-time IDS efforts and the train/serve feature-mismatch pitfall.

## 3. System design
- Architecture diagram (README) and the seven pipeline stages.
- The shared feature module as the correctness backbone (offline == live).
- Per-flow features vs per-source window features; why scans need the latter and
  are scored at N=1.
- Decision engine safety: threshold, whitelist, repeat-offense, TTL.
- Response via a dedicated `pf` anchor + `blocklist` table (no system-config
  changes).

## 4. Implementation
- `flow.py` / `features.py` (FEATURE_NAMES as the pinned contract), extraction
  performance choices (header-only parse, early-stop, caps, idle eviction).
- Model bundle pins feature order + classes; the deployed model is trained on
  all milestone rows to match how the live pipeline scores (document the
  train/serve-mismatch fix explicitly — it is a key implementation insight).
- Live pipeline, blocker backends, dashboard.

## 5. Offline evaluation (from `results/`)
- **Accuracy vs. N** (`accuracy_vs_n.png`): macro-F1 at N=3/5/10/20 vs full-flow
  baseline. Expected: floods/scans saturate by N=1–3; brute force needs more.
- **Per-attack F1 vs N** (`per_class_f1.png`): which attacks need more packets.
- **Model comparison** (`model_comparison.png`): RF vs XGBoost accuracy and
  inference µs/sample.
- **Feature importance** (`feature_importance.png`): expect src-window features
  dominant for scans, flag/size for floods.
- **Generalization**: train on CICIDS2017, test on your own lab captures (run
  `extract` on both, train on one, evaluate on the other).

## 6. Live evaluation (from `logs/` via `scripts/live_report.py`)
- **Detection latency == time to containment** (`detection_latency.png`):
  histogram of first-packet-to-block.
- **False positive rate**: blocks of known-benign IPs over an hour+ of normal
  use (browsing, streaming, calls). Report as blocks/hour and % of benign flows.
- **Throughput**: packets/sec before Scapy starts dropping (measure with
  increasing offered load; note the drop point).

## 7. Limitations
- Single-host protection, not network-wide.
- Pure-Python capture throughput ceiling.
- Small lab network; synthetic/benign diversity limits.
- Source-IP blocking is evadable by spoofing/rotation.

## 8. Future work
- Network-wide deployment on a router or SDN controller.
- Faster capture in a compiled language (e.g. eBPF/Go/Rust) feeding the same
  feature contract.
- Adaptive thresholds and online learning; richer per-source behavioral models.

## 9. Reproducibility
- Repo, exact commands (README), `requirements.txt`, synthetic fixtures, saved
  models, and the captured lab dataset.
