# IDS/IPS — Complete results summary

Everything in one place: offline (CICIDS2017) and live (lab demo). Full detail
lives in `member1_core_and_live/`, `member2_offline_modeling/`, and
`docs/live_results.md`; this is the consolidated view.

## TL;DR
- **Early detection works:** ~99% F1 from the first 3 packets (offline).
- **Live:** 3 of 4 real attack types detected and auto-blocked in milliseconds.
- **The honest catch:** the CICIDS-trained model is under-confident on real
  traffic, so the threshold needed to catch real attacks also blocks legitimate
  services. "99% on a dataset" is not the same as "deployable."

## 1. Offline results (CICIDS2017)

### Accuracy vs. packets observed (early detection)
| N | RF macro-F1 | XGB macro-F1 |
|---|---|---|
| 1 | 0.998 | 0.999 |
| 3 | 0.999 | 0.999 |
| 5 | 0.999 | 0.999 |
| full | 0.999 | 0.999 |

Your Wednesday 2-class run: DoS macro-F1 **0.996 at N=3**. Finding: ~99% F1 from
the first 1-3 packets, equal to the full flow -> waiting for the whole flow buys
nothing.

### Per-class F1 (offline)
Every class >= 0.996 at every N: BENIGN, DOS, DDOS, PORT_SCAN, BRUTE_FORCE, BOTNET.

### Model comparison (RF vs XGBoost)
Tied on accuracy (~0.99 F1); **XGBoost ~15x faster** at inference (0.4 vs 6.3
microseconds/flow). Inference is not the bottleneck (packet capture is).

### Feature importance
`dest_port` and the per-source window features dominate -> the context features
drive early detection (ablation: remove them and N=1 F1 collapses to 0.438).

### Offline false-positive rate
**FPR = 0 at every threshold (0.50-0.95)** on CICIDS; detection 1.0 -> 0.9975.

## 2. Live results (lab demo, real attacks)

### Per-attack detection
| Attack (live) | Classified as | Max confidence | Blocked? |
|---|---|---|---|
| Port scan (nmap) | PORT_SCAN (correct) | 0.88 | yes |
| Brute force (hydra) | BRUTE_FORCE (correct) | 0.84 | yes |
| HTTP flood / DoS | DOS (correct) | 0.62 | yes (at 0.55) |
| Raw SYN flood (Scapy) | PORT_SCAN (wrong) | 0.37 | no |

### Containment latency
mean **2.9 ms**, max **17.9 ms**, min 0 ms -> every block in under 20 ms.

### Throughput
Processing throughput (full pipeline, measured by timing a replay): **~193 packets/sec** (7,267 packets in 37.6 s), about 52 flows/sec. The bottleneck is Scapy packet parsing and per-packet Python work, **not** the model (inference is ~microseconds/flow). This is the practical live-capture limit before packets drop, and motivates a compiled-language capture layer as future work.

### Live false-positive rate
At the 0.55 threshold needed to catch real attacks, **3 of 4 unique blocked IPs
were legitimate** (Google DNS 8.8.8.8, Cloudflare 162.159.61.3, one more). On
CICIDS, FPR was 0 at every threshold; on real traffic there is no single
threshold that both catches attacks and spares legitimate traffic with this model.

## 3. Key findings
1. **Classification transfers; calibration does not.** Correct attack labels
   live, but confidence collapses (0.4-0.9 vs ~0.99 offline), forcing the live
   threshold from 0.90 down to 0.55.
2. **That low threshold has a real false-positive cost** - it blocked legitimate
   internet services.
3. **Dataset coverage limits detection** - raw SYN floods are not recognized,
   because CICIDS's DoS class is built from HTTP-based DoS tools.

## 4. Figures
| Figure | Shows |
|---|---|
| member1_core_and_live/figures/accuracy_vs_n.png | macro-F1 vs N |
| member1_core_and_live/figures/per_class_f1.png | per-attack F1 vs N |
| member1_core_and_live/figures/model_comparison.png | RF vs XGBoost: F1 + speed |
| member1_core_and_live/figures/feature_importance.png | top features |
| member1_core_and_live/figures/threshold_tuning.png | offline FPR vs threshold |
| member1_core_and_live/figures/detection_latency.png | live containment latency |
| member1_core_and_live/figures/live_confidence.png | live confidence vs threshold |

## 5. Conclusion
The system works end to end: real attacks are classified and contained at the
firewall within milliseconds. But a model trained purely on CICIDS2017 is not
deployable as-is - it is under-confident on real traffic, and the threshold
needed to catch real attacks also blocks legitimate services. This motivates the
future work: training on real captured traffic, calibrating confidence, and
widening attack coverage.
