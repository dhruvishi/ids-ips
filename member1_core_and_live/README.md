# Aditi — Core system & live prevention

**Status: foundation complete; live system running.** I designed and built the entire
system that the rest of the project runs on — the shared flow/feature engine, the offline
training pipeline, and the live intrusion-prevention system — plus the repo, tests, and
tooling. Everyone else's work (M2's modeling, M3's lab, M4's evaluation) is built on top
of this.

- [x] Designed the architecture and built the **shared core**: flow tracker (5-tuple + per-source windows) and feature extractor
- [x] Built the **offline pipeline**: PCAP → feature-CSV extractor, RF/XGBoost N-sweep trainer, model bundle, plotting
- [x] Built the **live prevention system**: Scapy capture, decision engine, `pf` firewall responder, replay pipeline
- [x] Built the **dashboard**, the dedicated `pf` anchor + setup/teardown scripts, the lab attack scripts, and the synthetic-PCAP generator
- [x] Wrote the **34-test suite** and the **CICIDS2017 label converter**
- [x] Created and own the **GitHub repo** (structure, `.gitignore`, `pyproject.toml`, collaborator access, CI plan)
- [x] Produced the **first real result** and **verified live detection + blocking** on CICIDS traffic
- [x] Fixed the dashboard readability + theme; validated M2's model drops into the live pipeline with zero code changes

## What I built (this is the whole system)

Every other member's task calls into code I wrote. The one design decision the whole
project depends on: **one shared feature module** (`src/ips/flow.py` + `src/ips/features.py`)
is used identically by the offline trainer, the test suite, and the live pipeline — so a
model is trained on byte-for-byte the same features it sees live. This is the mismatch that
silently breaks most real-time IDS projects, and the architecture rules it out.

| Area | Files I wrote | What it does |
|---|---|---|
| **Shared core** | `src/ips/flow.py`, `src/ips/features.py` | Groups packets into flows by 5-tuple, tracks per-source sliding windows (catches scans), computes the 26 early-N features. Used by everyone. |
| **Offline** | `src/ips/extract.py`, `train.py`, `model.py`, `scapy_adapter.py` | PCAP → feature CSV (early-stop, per-class caps, idle eviction), RF/XGBoost sweep, feature-order-pinned model bundle. |
| **Live system** | `src/ips/pipeline.py`, `decision.py`, `blocker.py`, `cli.py` | Capture → classify → decide (threshold / whitelist / repeat-offense / auto-expiring TTL) → block via `pf`. Pluggable `PfBlocker` + safe `DryRunBlocker`. |
| **Response** | `pf/ids.anchor`, `pf/setup_pf.sh`, `pf/teardown_pf.sh` | Dedicated `pf` anchor + blocklist table; never touches the system firewall config. |
| **Dashboard** | `dashboard/app.py`, `.streamlit/config.toml` | Live Streamlit view of flows, alerts, and the blocklist. |
| **Tooling** | `scripts/cicids_labels.py`, `scripts/make_synthetic_pcaps.py`, `scripts/gen_plots.py`, `scripts/live_report.py` | Label conversion, labeled synthetic PCAPs, offline + live figures. |
| **Attacks** | `attacks/*.sh`, `attacks/http_flood.py`, `attacks/victim_webserver.py` | Lab-only attack scripts (RFC1918 guard) + target web server. |
| **Tests** | `tests/` (34 tests) | Flow tracking, feature values, decision engine, blocker TTL, full replay integration. |

## Architecture (my design)

```
Wi-Fi -> capture (Scapy) -> flow tracker (5-tuple + per-source windows)
     -> features (fire at N packets) -> classifier (RF / XGBoost)
     -> decision engine (threshold, whitelist, repeat-offense, auto-expiring block)
     -> response (pf blocklist) -> logging + live dashboard
```

The flow tracker, feature extractor, and model bundle are shared verbatim between the
offline (`train`) path and the live (`run-live` / `replay`) path.

## First result + live verification (what I ran)

- **Offline (my run):** trained on CICIDS2017 Wednesday; DoS is detected from the **first 3 packets** at macro-F1 ≈ **0.996**, equal to the full-flow baseline. This is the early-detection finding the whole project is built around.
- **Live pipeline, end-to-end on real traffic:** replayed the Wednesday capture through the live system; it detected and blocked a real DoS source (`172.16.0.1`) at **N = 1, 0 ms latency, confidence 0.95** — proving detection → decision → block works on actual attack traffic, not just on a held-out test set.
- **Firewall path verified:** confirmed the exact `pfctl -t blocklist -T add/delete` commands the system issues actually drop and restore traffic, and that blocks auto-expire via the TTL.
- **Integration:** loaded M2's 6-class model against my live pipeline — it runs with zero code changes, which validates the shared-feature contract I designed.

## Test suite

`pytest` → **34 tests**, covering the parts that silently break IDS projects:
flow direction-normalization and milestones, exact feature values, offline/full-flow
consistency, the decision engine's whitelist/threshold/repeat-offense logic, the blocker's
TTL expiry, and a full replay where the attacker is blocked and no benign host is.

## Files

| Path | What |
|---|---|
| `src/ips/` | The whole engine: flow, features, extract, train, model, pipeline, decision, blocker, cli, scapy adapter |
| `dashboard/app.py`, `.streamlit/config.toml` | Live dashboard + readable theme |
| `pf/` | Dedicated firewall anchor + setup/teardown |
| `scripts/` | Label converter, synthetic PCAPs, offline + live plotting |
| `attacks/` | Lab-only attack scripts + victim web server |
| `tests/` | 34-test suite |
| `config/config.yaml`, `pyproject.toml`, `.gitignore`, `requirements.txt` | Project config + packaging I set up |

## How to run the live system (my part)

    # install
    pip install -r requirements.txt && pip install -e .

    # verify everything (34 tests)
    python scripts/make_synthetic_pcaps.py && pytest -q

    # see the pipeline detect + block, no root needed (dry-run blocker)
    python -m ips.cli replay --pcap cic/pcaps/Wednesday-workingHours.pcap \
        --model member2_offline_modeling/models/model_rf_N5.joblib --config config/config.yaml

    # live on the victim Mac: load the firewall, then run
    sudo ./pf/setup_pf.sh
    sudo .venv/bin/python -m ips.cli run-live --iface en0 \
        --model member2_offline_modeling/models/model_rf_N5.joblib --config config/config.yaml
    streamlit run dashboard/app.py -- --state logs/state.json   # dashboard
    sudo ./pf/teardown_pf.sh                                     # cleanup
