"""Integration: replay the combined PCAP through the live pipeline.

Requires a trained model (models/model_rf_N5.joblib). Asserts the attacker is
blocked across attack types and that no benign host is ever blocked -- the
false-positive property that matters as much as detection.
"""

import os

import pytest

from conftest import FIXTURES
from ips.blocker import DryRunBlocker
from ips.decision import DecisionEngine
from ips.model import ModelBundle
from ips.pipeline import Pipeline

MODEL = os.path.join(os.path.dirname(__file__), "..", "models", "model_rf_N5.joblib")
COMBINED = os.path.join(FIXTURES, "combined.pcap")

pytestmark = pytest.mark.skipif(
    not (os.path.exists(MODEL) and os.path.exists(COMBINED)),
    reason="train a model and generate fixtures first",
)

ATTACKER = "192.168.50.99"
BENIGN_HOSTS = {"192.168.50.20", "192.168.50.21", "192.168.50.22"}


@pytest.fixture(scope="module")
def pipe(tmp_path_factory):
    """Replay the combined PCAP once and share the result across tests."""
    from scapy.utils import PcapReader
    from ips.scapy_adapter import to_packet_info

    model = ModelBundle.load(MODEL)
    engine = DecisionEngine(confidence_threshold=0.90, repeat_offense=1,
                            whitelist=["127.0.0.1"], benign_labels=["BENIGN"])
    blocker = DryRunBlocker(default_ttl=300, verbose=False)
    p = Pipeline(model, engine, blocker, early_n=5, window=5.0,
                 log_dir=str(tmp_path_factory.mktemp("logs")))
    reader = PcapReader(COMBINED)
    try:
        for pkt in reader:
            pi = to_packet_info(pkt)
            if pi is not None:
                p.process(pi)
    finally:
        reader.close()
    return p


def test_attacker_is_blocked(pipe):
    blocked = {e.src_ip for e in pipe.events if e.kind == "block"}
    assert ATTACKER in blocked


def test_no_benign_host_is_blocked(pipe):
    blocked = {e.src_ip for e in pipe.events if e.kind == "block"}
    assert not (blocked & BENIGN_HOSTS), f"false positives: {blocked & BENIGN_HOSTS}"


def test_low_detection_latency(pipe):
    lats = [e.detect_latency for e in pipe.events
            if e.kind == "block" and e.detect_latency is not None]
    # every block should fire within a second of the flow's first packet
    assert lats and max(lats) < 1.0
