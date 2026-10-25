"""End-to-end extraction from synthetic PCAPs: labels and class signatures."""

import csv
import os

import pytest

from conftest import FIXTURES
from ips.extract import extract_to_csv, iter_feature_rows, load_labels

COMBINED = os.path.join(FIXTURES, "combined.pcap")
LABELS = os.path.join(FIXTURES, "labels.csv")

pytestmark = pytest.mark.skipif(
    not os.path.exists(COMBINED),
    reason="run scripts/make_synthetic_pcaps.py first",
)


@pytest.fixture(scope="module")
def rows():
    """Extract the combined PCAP once; share rows across the signature tests."""
    labels = load_labels(LABELS)
    return list(iter_feature_rows(COMBINED, labels=labels))


def test_labels_reconcile_to_flows(rows):
    found = {r["label"] for r in rows}
    # every attack class plus benign should appear
    assert {"BENIGN", "SYN_FLOOD", "PORT_SCAN", "UDP_FLOOD", "BRUTE_FORCE"} <= found


def test_portscan_has_high_distinct_ports(rows):
    scan = [r for r in rows if r["label"] == "PORT_SCAN"]
    # the per-source window should reveal many distinct ports for scan flows
    assert max(float(r["src_distinct_dst_ports"]) for r in scan) > 100


def test_synflood_is_syn_heavy_in_window(rows):
    flood = [r for r in rows if r["label"] == "SYN_FLOOD"]
    assert max(float(r["src_window_syns"]) for r in flood) > 50


def test_udpflood_is_udp(rows):
    udp = [r for r in rows if r["label"] == "UDP_FLOOD"]
    assert all(float(r["is_udp"]) == 1.0 for r in udp)


def test_per_class_caps_limit_flows():
    labels = load_labels(LABELS)
    rows = list(iter_feature_rows(COMBINED, labels=labels, caps={"PORT_SCAN": 10}))
    scan_flows = {(r["src_ip"], r["src_port"], r["dst_port"]) for r in rows if r["label"] == "PORT_SCAN"}
    assert len(scan_flows) <= 10


def test_extract_to_csv_writes_header_and_rows(tmp_path):
    out = tmp_path / "feats.csv"
    n = extract_to_csv([COMBINED], str(out), labels_path=LABELS)
    assert n > 0
    with open(out) as f:
        reader = csv.DictReader(f)
        first = next(reader)
    # feature columns present
    assert "src_distinct_dst_ports" in first and "pkt_size_mean" in first
