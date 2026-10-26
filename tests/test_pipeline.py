"""Integration: replay the combined PCAP through the live pipeline.

The model is trained *inside* the test from the synthetic fixtures, so this
test is self-contained: it never depends on whatever happens to be in models/
(which may be a real CICIDS model trained on different classes). Asserts the
attacker is blocked across attack types and that no benign host is ever blocked
-- the false-positive property that matters as much as detection.
"""

import os

import pytest

from conftest import FIXTURES
from ips.blocker import DryRunBlocker
from ips.decision import DecisionEngine
from ips.model import ModelBundle
from ips.pipeline import Pipeline

COMBINED = os.path.join(FIXTURES, "combined.pcap")
LABELS = os.path.join(FIXTURES, "labels.csv")

pytestmark = pytest.mark.skipif(
    not (os.path.exists(COMBINED) and os.path.exists(LABELS)),
    reason="run scripts/make_synthetic_pcaps.py first",
)

ATTACKER = "192.168.50.99"
BENIGN_HOSTS = {"192.168.50.20", "192.168.50.21", "192.168.50.22"}


def _train_synthetic_model() -> ModelBundle:
    """Train a small RF on the synthetic fixtures (all milestone rows, matching
    how the live pipeline scores), so the test owns its own model."""
    import pandas as pd
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.preprocessing import LabelEncoder

    from ips.extract import iter_feature_rows, load_labels
    from ips.features import FEATURE_NAMES

    rows = list(iter_feature_rows(COMBINED, labels=load_labels(LABELS)))
    df = pd.DataFrame(rows)
    df = df[df["n"].notna()]  # numeric milestone rows (drop full-flow baseline)
    X = df[FEATURE_NAMES].astype(float).to_numpy()
    le = LabelEncoder()
    y = le.fit_transform(df["label"].to_numpy())
    est = RandomForestClassifier(
        n_estimators=80, random_state=0, class_weight="balanced_subsample", n_jobs=-1
    )
    est.fit(X, y)
    return ModelBundle(estimator=est, classes=list(le.classes_),
                       feature_names=list(FEATURE_NAMES), n=5, model_type="rf")


@pytest.fixture(scope="module")
def pipe(tmp_path_factory):
    """Train a model on the fixtures, replay the combined PCAP once, share it."""
    from scapy.utils import PcapReader
    from ips.scapy_adapter import to_packet_info

    model = _train_synthetic_model()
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
