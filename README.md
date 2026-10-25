# Early-detection IPS

A real-time intrusion **prevention** system for macOS. It classifies each
network flow from only its **first N packets** and automatically blocks
attackers with the macOS `pf` firewall — fast enough to stop an attack in
progress, careful enough not to block legitimate users.

Research question: *how early can attacks be reliably detected from the first
few packets, and how quickly can a live system detect and contain them?*

## Why this design

Two weaknesses in typical ML-IDS work, and how this addresses them:

- **Detection is usually too late.** Most systems wait until a flow finishes,
  compute stats over the whole thing, then classify. This one decides after N
  packets (N = 3/5/10/20 studied), so floods and scans are caught in the first
  packet or two.
- **Detection rarely leads to action.** This runs on live traffic and responds:
  a confident, non-whitelisted detection adds the source to a `pf` block table
  within ~a second, and the block auto-expires.

The one property that makes it trustworthy: **features are computed by a single
shared module** (`ips.flow` + `ips.features`), used identically by the offline
trainer, the test suite, and the live pipeline. A model is therefore trained on
exactly the feature values it will see live — the mismatch that silently breaks
many real-time IDS projects cannot happen here.

## Architecture

```
 Wi-Fi ─▶ capture (Scapy) ─▶ flow tracker (5-tuple + per-source windows)
       ─▶ feature extractor (fires at N packets) ─▶ classifier (RF/XGBoost)
       ─▶ decision engine (threshold, whitelist, repeat-offense, TTL)
       ─▶ response (pf blocklist table) ─▶ logging + Streamlit dashboard
```

Catching scans needs more than per-flow features: a port scan is many tiny,
harmless-looking flows. So the tracker also keeps **per-source sliding windows**
(distinct ports/hosts contacted and new connections in the last few seconds),
and short-flow attacks are scored at N=1 using that context.

## Install

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

## Offline: train the early-detection model

The project uses a **targeted subset** of CICIDS2017 (Mon=benign, Tue=brute
force, Wed=DoS, Fri=scan; skip Thu), ~30–35 GB, not the full 50 GB. Labels come
from the dataset's per-flow label CSVs, reconciled to extracted flows by
5-tuple. See the extraction-performance notes below for why this stays fast.

```bash
# 1) PCAP(s) + label CSV -> feature table. Per-class caps keep dev runs small.
python -m ips.cli extract \
    --pcaps /data/cicids/Wednesday.pcap /data/cicids/Friday.pcap \
    --labels /data/cicids/labels.csv \
    --cap BENIGN=50000 PORT_SCAN=20000 SYN_FLOOD=20000 \
    --out data/feats.csv

# 2) Train RF + XGBoost across the N-sweep; writes metrics + deployable models.
python -m ips.cli train --data data/feats.csv --out models/ \
    --n-sweep 3 5 10 20 --early-n 5

# 3) Figures: accuracy-vs-N curve, per-attack F1, model comparison, importance.
python scripts/gen_plots.py models/ results/
```

`extract` is built for the 30 GB subset: it reads packet headers only, stops
accumulating a flow once past the largest N, caps flows per class (with optional
`--stop-when-capped` early abort), and evicts idle flows so memory stays
bounded. Extraction is a one-time cost — training and plotting reread the cached
CSV in seconds. Expect minutes for a capped dev run, ~30–90 min once for the
full subset on a modern Mac.

## Try it without the dataset (synthetic)

```bash
python scripts/make_synthetic_pcaps.py          # -> tests/fixtures/*.pcap + labels.csv
python -m ips.cli extract --pcaps tests/fixtures/combined.pcap \
    --labels tests/fixtures/labels.csv --out data/feats.csv
python -m ips.cli train --data data/feats.csv --out models/ --early-n 5
python -m ips.cli replay --pcap tests/fixtures/combined.pcap \
    --model models/model_rf_N5.joblib --config config/config.yaml
```

`replay` runs the full live pipeline against a PCAP using the safe dry-run
blocker — no root, no `pf` — so you can see detection end-to-end anywhere.

## Live: detect and block on the victim Mac

```bash
# 1) Load the dedicated pf anchor + blocklist table (does NOT touch system config)
sudo ./pf/setup_pf.sh

# 2) Edit config/config.yaml: set capture.interface (e.g. en0), the whitelist
#    (router, DNS, teammates), and firewall.backend: pf

# 3) Run the live system (root required for sniffing + pfctl)
sudo python -m ips.cli run-live --iface en0 --model models/model_rf_N5.joblib \
    --config config/config.yaml

# 4) Watch the dashboard (separate terminal)
streamlit run dashboard/app.py -- --state logs/state.json

# 5) When finished
sudo ./pf/teardown_pf.sh
```

Latency and false-positive figures from a run:

```bash
python scripts/live_report.py logs/ results/ \
    --benign 192.168.50.20 192.168.50.21 192.168.50.22
```

## Lab setup and safety

Attacks go **only** between machines you own on an **isolated private network**
(a phone hotspot or a cheap travel router) — never campus/shared Wi-Fi (policy,
and client isolation usually blocks the attacks anyway). The scripts in
`attacks/` refuse any non-private target and require `I_OWN_THIS_NETWORK=yes`.

```bash
I_OWN_THIS_NETWORK=yes ./attacks/portscan.sh 192.168.50.10
I_OWN_THIS_NETWORK=yes ./attacks/synflood.sh 192.168.50.10 80 10
I_OWN_THIS_NETWORK=yes ./attacks/udpflood.sh 192.168.50.10 53 10
I_OWN_THIS_NETWORK=yes ./attacks/ssh_bruteforce.sh 192.168.50.10 testuser
I_OWN_THIS_NETWORK=yes python3 attacks/http_flood.py flood 192.168.50.10 8080 10
```

Tools come from Homebrew: `brew install nmap hping hydra`.

## Tests

```bash
pip install pytest && python -m pytest tests/ -q
```

The suite proves flow tracking, feature extraction (incl. offline/full
consistency), the decision engine, the blocker's TTL expiry, and a full replay
in which the attacker is blocked across every attack type while **no benign host
is ever blocked**.

## Layout

```
src/ips/     flow.py, features.py (shared core); extract.py, train.py, model.py
             (offline); capture via scapy_adapter.py; decision.py, blocker.py,
             pipeline.py, cli.py (live)
dashboard/   Streamlit live view
pf/          dedicated anchor + setup/teardown
attacks/     lab-only attack scripts + victim web server
scripts/     synthetic PCAPs, offline plots, live report
tests/       unit + integration tests and synthetic fixtures
docs/        report outline
```

## Limitations

Single-host protection (not network-wide); pure-Python capture throughput caps
the packets/sec it can handle before dropping; a small lab network; an attacker
who spoofs or rotates source IPs can evade source-based blocking. See
`docs/report_outline.md` for the full discussion and future work.
