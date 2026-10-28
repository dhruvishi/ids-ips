# Live evaluation results

Results from running the live intrusion-prevention system on a real private
network (phone hotspot): M2's CICIDS2017-trained model on the victim Mac, M3
launching real attacks from a second Mac. This is the live half of the
evaluation — the offline (dataset) results are in `member1_core_and_live/` and
`member2_offline_modeling/`.

## Setup
- **Victim** (running the IPS): macOS, `pf` firewall backend, `en0`, model
  `member2_offline_modeling/models/model_rf_N5.joblib` (6-class RF).
- **Attacker** (M3): second Mac on the same hotspot, `nmap` / `hydra` / Scapy.
- Decision engine: `repeat_offense: 1`, `block_ttl_seconds: 60`, victim + gateway
  whitelisted.

## Per-attack results

| Attack (live) | Classified as | Max live confidence | Blocked? |
|---|---|---|---|
| Port scan (nmap) | PORT_SCAN (correct) | 0.88 | yes |
| Brute force (hydra, SSH) | BRUTE_FORCE (correct) | 0.84 | yes |
| HTTP flood / DoS | DOS (correct) | 0.62 | yes (at threshold 0.55) |
| Raw SYN flood (Scapy) | PORT_SCAN (wrong) | 0.37 | no |

See `figures/live_confidence.png` for the confidence-vs-threshold chart.

## Containment latency
From the flow's first packet to the firewall block (`figures/live_summary.json`):

| metric | value |
|---|---|
| mean | 2.9 ms |
| max | 17.9 ms |
| min | 0.0 ms |

Containment is effectively instant — every block landed in under 20 ms, far
below the "within a second" goal.

## Key findings

The live test revealed three things the offline numbers (all ~0.99 F1, FPR=0) hid:

1. **Classification transfers; calibration does not.** The CICIDS-trained model
   labels every real attack type correctly, but its confidence collapses on real
   traffic (0.37-0.88 live vs ~0.99 on CICIDS). The live threshold had to drop
   from 0.90 to 0.55 to catch the real attacks.
2. **That low threshold has a real false-positive cost.** At 0.55 the system also
   blocked legitimate services - Google DNS (8.8.8.8), Cloudflare (162.159.61.3),
   and one other: 3 of 4 unique blocked IPs were benign. On CICIDS, FPR was 0 at
   every threshold; on real traffic no single threshold both catches attacks and
   spares legitimate traffic with this model.
3. **Dataset coverage limits what's detectable.** A raw packet-level SYN flood was
   not recognized as DoS (weakly mislabeled PORT_SCAN at 0.37), because CICIDS's
   DoS class is built from HTTP-based DoS tools. The model only generalizes to
   attack mechanisms represented in its training data.

## Conclusion

The system works end to end: real attacks are classified and contained at the
firewall within milliseconds. But a model trained purely on CICIDS2017 is not
deployable as-is - it is under-confident on real traffic, and the threshold
needed to catch real attacks also blocks legitimate services. This is why "99%
F1 on a dataset" does not equal "a working IPS," and it motivates the future
work: training on real captured traffic, calibrating confidence, and widening
attack coverage.
