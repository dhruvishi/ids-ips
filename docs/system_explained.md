# The system explained

A complete walkthrough of how this intrusion-prevention system works, from a
single network packet to an attacker being blocked at the firewall. Written to
be read top-to-bottom by someone new to the project.

## What this system is

A real-time intrusion **prevention** system for macOS. It classifies each
network flow from only its **first N packets** and automatically blocks the
attacker using the built-in `pf` firewall — fast enough to stop an attack in
progress, careful enough not to block legitimate users.

Research question: *how early can attacks be reliably detected from the first
few packets, and how fast can a live system detect and contain them?*

The design in one line: **one shared feature module turns packets into numbers,
and that same module is used in training and live** — so a model is trained on
byte-for-byte the features it sees in production.

---

## 1. Key concepts

**Packet.** All network traffic is packets — small chunks of data (a few hundred
to ~1500 bytes) with headers that say where they're going: the IP header
(source IP, destination IP, protocol) and the TCP/UDP header (source port,
destination port, and for TCP the flags SYN/ACK/RST/FIN that mark connection
stages).

**Scapy packet.** Scapy is a Python library that reads packets — from a saved
`.pcap` file or live off the network card — and exposes their header fields in
code (`pkt[IP].src`, `pkt[TCP].dport`, …). A "Scapy packet" is one packet as a
Python object.

**Flow.** A single packet means little; a *conversation* between two hosts does.
That conversation is a **flow**.

**5-tuple.** A flow is identified by five values that uniquely name the
conversation: source IP, destination IP, source port, destination port,
protocol. We **normalize direction** so both directions (A→B and B→A) map to the
same flow. Attacks have flow-level signatures: a flood is one flow with a huge
packet burst; a web request is a flow with a handshake and a data exchange.

**Sliding window.** Some attacks are invisible at the flow level. A port scan is
thousands of tiny flows — one packet each, to a different port — and each looks
harmless alone. So we also track, per source IP, everything it did in the last
few seconds (default 5s); old events "slide out" as time passes. This reveals
"this IP hit 400 ports on 1 host in 2 seconds" — a scan — even though every
individual flow is innocent.

---

## 2. The core engine

Three files turn raw packets into the numbers a model can judge.

**`src/ips/scapy_adapter.py`** — converts a raw Scapy packet into a tiny internal
record (`PacketInfo`: timestamp, src/dst IP, src/dst port, protocol, length, TCP
flags). This is the *only* place that touches Scapy, so everything downstream is
identical for a saved PCAP (training) and live traffic (production).

**`src/ips/flow.py`** — the flow tracker. As packets stream in it groups them by
5-tuple into flows, updates each flow's running stats, and fires when a flow
reaches **N packets** so it can be scored early. It also maintains the
**per-source sliding windows** that catch scans. Memory stays bounded: it keeps
only the first N packets per flow plus running aggregates, and evicts idle flows.

**`src/ips/features.py`** — when a flow hits N packets, this turns it into **26
numbers** (the model's input), in a fixed order so training and live never
disagree:

| Group | Features | What it captures |
|---|---|---|
| Packet size (4) | mean, min, max, variance | Floods are many tiny identical packets; real traffic varies |
| Inter-arrival time (4) | mean, min, max, variance | Floods are machine-gun fast and regular; humans are bursty |
| TCP flags (4) | SYN, ACK, RST, FIN counts | SYN floods are all SYNs; real connections handshake and close cleanly |
| Direction (3) | fwd / bwd packets, fwd:bwd ratio | Normal traffic is two-way; floods are one-way |
| Volume & timing (3) | packet count, byte count, duration | Overall size and speed of the flow |
| Addressing (3) | dest port, is_tcp, is_udp | The target port is very informative (22=SSH, 80=web…) |
| Source window (5) | distinct dst ports, distinct dst hosts, new connections, window packets, window SYNs | The scan/flood detectors — what flags a 1-packet scan flow |

```
raw packet ─(scapy_adapter)→ PacketInfo ─(flow.py)→ flow at N packets ─(features.py)→ 26 numbers
```

---

## 3. The offline pipeline — training the model

**`src/ips/extract.py`** — runs the engine over a capture and writes the training
data: a CSV with one row per flow (per milestone), the 26 features, and a label.
It streams the PCAP packet-by-packet, labels each flow by 5-tuple from the
CICIDS label CSV, and writes a row each time a flow reaches N = 1, 3, 5, 10, or
20 packets (plus a full-flow row). Three features make big files tractable:
- **early-stop** — only the first N packets are ever scored, so a 100k-packet
  flood doesn't cost 100k packets of work.
- **per-class caps** — stop collecting a class once it has N flows, keeping the
  dataset small and balanced (traffic is ~99% benign otherwise); `--stop-when-capped`
  aborts the read once every class is full.
- **idle eviction** — flows gone silent are written out and dropped from memory,
  so RAM stays bounded no matter the file size.

**`src/ips/train.py`** — the N-sweep trainer. It trains and evaluates models at
N = 3, 5, 10, 20, and full flow, so accuracy can be plotted against N (the
headline curve). It trains two models:
- **Random Forest** — hundreds of decision trees voting; robust, interpretable.
- **XGBoost** — boosted trees where each fixes the last one's mistakes; usually
  a touch more accurate.

Both are chosen because they are accurate on tabular features, **fast at
inference** (microseconds per flow — needed for live use), and interpretable.
Training both is a **comparison** (accuracy and speed), reported side by side;
one is deployed. It splits data into train/test, reports **F1** per attack type
and **macro-F1** overall, records inference speed, and extracts feature
importances. The deployed model is trained on **all milestone rows** so it has
seen flows the way the live system scores them.

**`src/ips/model.py`** — the model bundle: wraps a trained estimator together
with its class labels, its feature order, and its N, and exposes
`predict(vector) → (label, confidence)`. On load it **checks the saved feature
names match the current `features.py`** and refuses to load otherwise — the
guardrail that enforces the "offline == live" contract. `train.py` *produces*
bundles; `pipeline.py` *consumes* them; keeping this format in its own file is
why the live system never has to import the training code, and why one member's
model drops straight into another's pipeline.

```
PCAP ─(extract.py)→ feats.csv ─(train.py)→ models + metrics ─(model.py)→ a .joblib the live system loads
```

---

## 4. The live pipeline — detecting and blocking

**Capture.** Live, packets come off the Wi-Fi interface via Scapy's `sniff()`
(needs `sudo`). Two drivers share everything downstream: `run-live` sniffs the
real interface; `replay` feeds a saved PCAP through the *same* pipeline (no root,
safe for testing and demos).

**`src/ips/pipeline.py`** — the orchestrator. Per packet it: converts it, feeds
the flow tracker, and when a flow hits a milestone computes the 26 features and
calls `model.predict()`. It scores at **N=1** (catches short-flow scans with
near-zero latency) and **N=5** (richer stats for flows that grow). It measures
detection latency (`now − flow.start_ts`), logs events, and updates
`logs/state.json` for the dashboard.

**`src/ips/decision.py`** — the safety layer between "the model flagged it" and
"block them." For each classification it returns **ignore / alert / block** by
four rules: benign labels are ignored; **whitelisted** IPs (router, DNS,
teammates) are never blocked; confidence must clear a **threshold**; and a source
must reach a **repeat-offense** count before blocking. Blocks are remembered (no
re-blocking) and a source is reset when its block expires. This is what makes
auto-blocking safe to run.

**`src/ips/blocker.py`** — carries out the block through a pluggable interface:
- **`DryRunBlocker`** — records intent only ("would block …"); used by `replay`,
  the tests, and CI — runs anywhere, no root.
- **`PfBlocker`** — the real macOS backend; runs `pfctl -a ids_ips -t blocklist
  -T add <ip>` to drop the attacker's traffic.

Every block carries a **TTL**: a periodic `tick()` removes expired blocks
(`pfctl … -T delete`), so a mistaken block undoes itself and nobody is locked out
forever. The pluggable design is why the whole system is testable off a Mac.

**`src/ips/cli.py`** — the commands: `extract`, `train`, `run-live`, `replay`.
`run-live` and `replay` build the same `Pipeline`; only the packet source and the
blocker differ.

```
Wi-Fi ─capture→ flow.py ─features.py→ model.py ─decision.py→ blocker.py (pf) ─→ logs + dashboard
```

---

## 5. Supporting pieces

**Dashboard** (`dashboard/app.py`, `.streamlit/config.toml`) — a read-only
Streamlit page that reads `logs/state.json` every 2s and shows live metrics,
recent alerts/blocks (color-coded), and the current blocklist with expiry. It
never blocks anything itself; it's decoupled from the pipeline through that one
JSON file. The config file forces a high-contrast theme.

**Firewall** (`pf/ids.anchor`, `setup_pf.sh`, `teardown_pf.sh`) — `pf` is macOS's
built-in firewall. The anchor is a **dedicated, isolated sub-ruleset** so the
system's own firewall config is never modified. `ids.anchor` defines the
`<blocklist>` table and a rule that drops traffic to/from any address in it;
`setup_pf.sh` loads it and enables pf reference-counted; `teardown_pf.sh` flushes
and restores in one command. Blocking is just adding/removing IPs in that table.

**Attack tools** (`attacks/`) — lab tools to exercise the system: `nmap`
(port scan), `hping3` (SYN/UDP flood), `hydra` (SSH brute force), `http_flood.py`
(HTTP flood/slowloris), and `victim_webserver.py` (a target). Every script
**refuses to run unless the target is a private RFC1918 address and
`I_OWN_THIS_NETWORK=yes` is set** — enforcing "only your own isolated lab."

**Scripts** (`scripts/`):
- `make_synthetic_pcaps.py` — generates labeled synthetic captures so the whole
  system can be tested without the 30 GB real dataset (used by the tests and CI).
- `cicids_labels.py` — converts CICIDS2017 label CSVs into the 5-tuple→label
  format `extract.py` needs (`--group` collapses fine labels into families).
- `gen_plots.py` — offline figures (accuracy-vs-N, per-attack F1, model
  comparison, feature importance) from `metrics.json`.
- `live_report.py` — live figures (detection-latency distribution, false-positive
  summary) from the pipeline logs.
- `tune_decision.py` — sweeps the confidence threshold to choose a
  low-false-positive config.

**Tests + CI** (`tests/`, `.github/workflows/ci.yml`) — 34 tests cover flow
grouping and the sliding window, exact feature values, the decision engine's
logic, blocker TTL expiry, extraction labels, and a full replay where the
attacker is blocked and no benign host is. CI runs them on every push and PR, so
a change that breaks the engine is caught immediately.

---

## 6. End to end: how an attacker gets blocked

```
DoS SYN packet from 172.16.0.1
  → scapy_adapter → PacketInfo
  → flow tracker: new flow, reaches N=1
  → features.py: 26 numbers (very high src_window_syns, etc.)
  → model.predict() → ("DOS", 0.95)
  → decision engine: not benign, not whitelisted, 0.95 ≥ 0.90 → BLOCK
  → blocker: pfctl -t blocklist -T add 172.16.0.1   (dry-run: "would block")
  → logged, dashboard updated, latency = 0 ms
  → after block_ttl_seconds, tick() removes it — self-correcting
```

## 7. The complete map

```
OFFLINE:  PCAP ─ extract.py ─► feats.csv ─ train.py ─► model + metrics ─ gen_plots.py ─► figures
LIVE:     Wi-Fi ─ capture ─ flow.py ─ features.py ─ model.py ─ decision.py ─ blocker.py (pf) ─► logs ─► dashboard + live_report.py
TEST:     make_synthetic_pcaps.py ─► tests/ (34) ─► CI on every push
LAB:      attacks/ ─► real attacks at the victim to exercise the live system
SAFETY:   isolated pf anchor · RFC1918 guards · whitelist · confidence threshold · repeat-offense · auto-expiring TTL
```

The whole system: an engine that turns packets into 26 features, an offline
pipeline that trains and measures models on them, a live pipeline that uses a
model to detect and block attackers safely in real time, and the dashboard,
firewall, attack tools, tests, and CI around it — with the same feature code
offline and live.
