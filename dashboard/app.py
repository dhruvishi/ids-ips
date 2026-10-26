#!/usr/bin/env python3
"""Live IPS dashboard (Streamlit).

Reads the state file the pipeline writes (logs/state.json) and shows active
flows, alerts as they happen, and the current blocklist with time-to-expiry.
It is read-only -- it never blocks anything itself.

Run (while the live system or a replay is running):
    streamlit run dashboard/app.py -- --state logs/state.json
"""

from __future__ import annotations

import argparse
import json
import os
import time

import pandas as pd
import streamlit as st


def parse_args():
    p = argparse.ArgumentParser()
    p.add_argument("--state", default="logs/state.json")
    # Streamlit passes its own args; ignore unknowns.
    args, _ = p.parse_known_args()
    return args


def load_state(path):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return None


def main():
    args = parse_args()
    st.set_page_config(page_title="IPS dashboard", layout="wide")
    st.title("Real-time IPS")
    st.caption(f"state: {os.path.abspath(args.state)}")

    auto = st.checkbox("Auto-refresh (2s)", value=True)
    placeholder = st.empty()

    def render():
        state = load_state(args.state)
        with placeholder.container():
            if not state:
                st.info("Waiting for the pipeline to write state... "
                        "start `run-live` or `replay`.")
                return
            age = time.time() - state.get("updated", 0)
            c1, c2, c3, c4 = st.columns(4)
            c1.metric("packets", f"{state.get('packets', 0):,}")
            c2.metric("flows scored", f"{state.get('flows_scored', 0):,}")
            c3.metric("active flows", f"{state.get('active_flows', 0):,}")
            c4.metric("blocked IPs", len(state.get("blocklist", [])))
            st.caption(f"state updated {age:.1f}s ago")

            left, right = st.columns([2, 1])
            events = state.get("recent_events", [])
            with left:
                st.subheader("Recent alerts & blocks")
                if events:
                    df = pd.DataFrame(events)
                    cols = [c for c in ["ts", "kind", "src_ip", "label",
                                        "confidence", "n", "detect_latency", "reason"]
                            if c in df.columns]
                    df = df[cols].iloc[::-1]  # newest first
                    st.dataframe(_style(df), use_container_width=True, height=420)
                else:
                    st.write("no events yet")
            with right:
                st.subheader("Blocklist")
                bl = state.get("blocklist", [])
                if bl:
                    now = time.time()
                    rows = [{"ip": b["ip"],
                             "expires in (s)": max(0, round(b["expires"] - now))}
                            for b in bl]
                    st.dataframe(pd.DataFrame(rows), use_container_width=True)
                else:
                    st.write("empty")

    def _style(df):
        def color(row):
            k = row.get("kind")
            if k == "block":
                s = "background-color: #fde2e2; color: #7f1d1d"   # light red, dark text
            elif k == "alert":
                s = "background-color: #fff4d6; color: #7a4a00"   # light amber, dark text
            else:
                s = "background-color: #ffffff; color: #111827"   # white, dark text
            return [s] * len(row)
        try:
            return df.style.apply(color, axis=1)
        except Exception:
            return df

    render()
    if auto:
        time.sleep(2)
        st.rerun()


if __name__ == "__main__":
    main()
