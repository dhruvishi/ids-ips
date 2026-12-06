# Early-Detection IPS: Catching Attacks From the First Packet

A real-time intrusion **prevention** system that classifies network flows from only their **first N packets** and blocks attackers automatically with the macOS `pf` firewall.

> Team project for an Honours *Advanced Computer Networks* course (2026).
> **My role: Member 2, offline modelling.** I built the CICIDS2017 training set, ran the early-detection N-sweep, compared Random Forest and XGBoost, and designed the feature-ablation study. The 6-class model I trained is the one the team deployed in the live attack demo.

**Research question:** *How early can an attack be reliably detected, and how fast can a live system contain it?*

![Macro-F1 vs packets observed](member2_offline_modeling/figures/accuracy_vs_n.png)

---

## Highlights

| | Result |
|---|---|
| Detection from the **first packet** | macro-F1 **0.998** (RF), **0.999** (XGBoost) on 6 classes |
| Early vs. full-flow | N = 1 is as accurate as waiting for the whole flow |
| Inference cost | **~1–2 µs per flow** (both models) |
| Live containment latency | mean **2.9 ms**, max 17.9 ms, from first packet to firewall block |
| Live demo | 3 of 4 real attack types detected and blocked with my model |

---

## My contribution: offline modelling

Full write-up: [`member2_offline_modeling/README.md`](member2_offline_modeling/README.md)

### 1. Dataset construction
I downloaded and processed the CICIDS2017 Monday, Tuesday and Friday captures. I extracted each day against its own label file, then merged them with Wednesday (DoS) into one **63,510-flow, 6-class** feature set. I capped each class per day to keep the classes balanced.

| Class | Source day | Flows |
|---|---|---|
| BENIGN | Mon, Tue, Wed, Fri | ~32,000 |
| DDOS | Fri | 10,000 |
| PORT_SCAN | Fri | 10,000 |
| BRUTE_FORCE (FTP + SSH Patator) | Tue | 5,439 |
| DOS | Wed | 4,833 |
| BOTNET | Fri | 1,228 |

### 2. Early-detection N-sweep (RF vs XGBoost)
I trained both models with the classifier seeing only the first **N = 1, 3, 5, 10, 20** packets, plus a full-flow baseline.

| N | RF macro-F1 | XGB macro-F1 |
|---|---|---|
| 1 | 0.998 | 0.999 |
| 3 | 0.999 | 0.999 |
| 5 | 0.999 | 0.999 |
| 10 | 0.999 | 1.000 |
| 20 | 0.999 | 1.000 |
| full flow | 0.999 | 0.999 |

Every attack class reached F1 ≥ 0.996 at every N. Full per-class table: [`results_table.md`](member2_offline_modeling/results_table.md).

<p>
  <img src="member2_offline_modeling/figures/per_class_f1_both.png" width="49%" alt="Per-class F1 vs N">
  <img src="member2_offline_modeling/figures/model_comparison.png" width="49%" alt="RF vs XGBoost">
</p>

### 3. Ablation: *why* does 1-packet detection work?
The feature-importance chart pointed at `dest_port` and the per-source sliding-window features. To test this, I retrained the model with those features removed:

| Features | N=1 | N=3 | N=5 | full |
|---|---|---|---|---|
| all | 0.998 | 0.999 | 0.999 | 0.999 |
| no `dest_port` | 0.964 | 0.999 | 0.999 | 0.999 |
| no source-window | 0.958 | 0.989 | 0.999 | 0.999 |
| packet features only | **0.438** | **0.914** | 0.998 | 0.997 |

**Finding:** 1-packet detection comes from *context*: the target port and what the sender has been doing in the last few seconds. Using only the flow's own packets, it takes about **5 packets** to match full-flow accuracy. That result is why the live system uses `early_n: 5`.

<p>
  <img src="member2_offline_modeling/figures/ablation.png" width="49%" alt="Ablation study">
  <img src="member2_offline_modeling/figures/feature_importance.png" width="49%" alt="Feature importance">
</p>

---

## How the whole system works

```
 Wi-Fi ─▶ capture (Scapy) ─▶ flow tracker (5-tuple + per-source windows)
       ─▶ feature extractor (fires at N packets) ─▶ classifier (RF / XGBoost)
       ─▶ decision engine (threshold, whitelist, repeat-offence, TTL)
       ─▶ response (pf blocklist table) ─▶ logging + Streamlit dashboard
```

- **Early decision.** Most ML-IDS work waits for a flow to finish before classifying it. This system decides after N packets, so it can catch floods and scans while they are still running.
- **Detection leads to action.** A confident, non-whitelisted detection adds the source to a `pf` block table, and the block expires automatically.
- **One feature module for training and deployment.** `ips.flow` and `ips.features` are shared by the offline trainer, the tests and the live pipeline. The model is trained on exactly the feature values it sees live, so there is no train/serve mismatch.
- **Scan awareness.** A port scan is many tiny, harmless-looking flows. The tracker keeps per-source sliding windows (distinct ports and hosts, new connections), which my ablation showed are key to early detection.

---

## Live evaluation

We ran the IPS on a victim Mac with my 6-class RF model, and a second Mac launched real attacks over an isolated hotspot.

| Attack | Classified as | Max confidence | Blocked? |
|---|---|---|---|
| Port scan (nmap) | PORT_SCAN ✅ | 0.88 | yes |
| SSH brute force (hydra) | BRUTE_FORCE ✅ | 0.84 | yes |
| HTTP flood / DoS | DOS ✅ | 0.62 | yes |
| Raw SYN flood (Scapy) | PORT_SCAN ❌ | 0.37 | no |

**What the dataset numbers hid:**
1. **Classification transfers; calibration does not.** The live attack labels were correct, but confidence fell from ~0.99 to 0.4–0.9, so the threshold had to come down to 0.55.
2. **That threshold costs false positives.** It also blocked legitimate services such as public DNS resolvers.
3. **Dataset coverage limits detection.** The CICIDS DoS class is built from HTTP-based tools, so the model did not recognise a raw SYN flood.

Details: [`docs/live_results.md`](docs/live_results.md) · [`docs/results_summary.md`](docs/results_summary.md)

---

## Limitations and future work

- The model protects a single host, not a whole network. An attacker who spoofs or rotates source IPs can evade source-based blocking.
- Pure-Python capture tops out at about **193 packets/s**. The model is not the bottleneck (it needs microseconds per flow); Scapy parsing is. A compiled capture layer is the obvious next step.
- CICIDS2017 is an "easy" dataset: one attacker and one tool per attack, on fixed ports. Future work: train on real captured traffic, calibrate confidence, and cover more attack types.

## Team

Built by a team of four:

- **Dhruvishi Amin**: offline modelling (Member 2)
- **Aditi Ilavajuthy**: core system and live prevention (Member 1)
- **Diya Nagaraj**: lab attack traffic
- **Disha Kurkuri**: generalisation testing (Member 4)

Original team repository: [ailavajuthy/ids-ips](https://github.com/ailavajuthy/ids-ips)
