"""Feature computation: known values and offline/full consistency."""

from ips.features import FEATURE_NAMES, compute_features, vectorize
from ips.flow import Flow, PacketInfo, SYN, ACK, PSH


def mk(ts, sip, dip, sp, dp, proto=6, length=100, flags=None):
    return PacketInfo(ts, sip, dip, sp, dp, proto, length, flags)


def build_flow(lengths, flags_seq=None, dt=0.1, cap=20):
    flags_seq = flags_seq or [None] * len(lengths)
    f = Flow(mk(0.0, "10.0.0.1", "10.0.0.2", 1111, 80, length=lengths[0], flags=flags_seq[0]), cap=cap)
    for i in range(1, len(lengths)):
        f.add(mk(i * dt, "10.0.0.1", "10.0.0.2", 1111, 80, length=lengths[i], flags=flags_seq[i]))
    return f


def test_vector_order_and_completeness():
    f = build_flow([100, 200, 300])
    feats = compute_features(f, 3)
    assert set(feats) == set(FEATURE_NAMES)
    assert len(vectorize(feats)) == len(FEATURE_NAMES)


def test_size_and_count_stats():
    f = build_flow([100, 200, 300, 400, 500])
    feats = compute_features(f, 5)
    assert feats["pkt_size_mean"] == 300.0
    assert feats["pkt_size_min"] == 100.0
    assert feats["pkt_size_max"] == 500.0
    assert feats["pkt_count"] == 5.0
    assert feats["byte_count"] == 1500.0


def test_n_truncation_uses_first_n_only():
    f = build_flow([100, 200, 300, 400, 500])
    feats3 = compute_features(f, 3)
    assert feats3["pkt_count"] == 3.0
    assert feats3["byte_count"] == 600.0  # 100+200+300
    assert feats3["pkt_size_max"] == 300.0


def test_iat_stats():
    f = build_flow([100, 100, 100], dt=0.5)
    feats = compute_features(f, 3)
    assert abs(feats["iat_mean"] - 0.5) < 1e-9
    assert feats["iat_var"] == 0.0


def test_flag_counts():
    f = build_flow([60, 60, 60], flags_seq=[SYN, SYN | ACK, PSH | ACK])
    feats = compute_features(f, 3)
    assert feats["syn_count"] == 2.0  # SYN and SYN|ACK both set SYN bit
    assert feats["ack_count"] == 2.0
    assert feats["fin_count"] == 0.0


def test_full_flow_baseline_uses_aggregates():
    # cap smaller than flow length -> full baseline must use running aggregates
    f = build_flow([100] * 30, cap=20)
    full = compute_features(f, None)
    assert full["pkt_count"] == 30.0  # exact total, not capped at 20
    assert full["byte_count"] == 3000.0


def test_direction_ratio():
    f = Flow(mk(0, "10.0.0.1", "10.0.0.2", 1111, 80, length=100, flags=SYN), cap=20)
    f.add(mk(0.1, "10.0.0.2", "10.0.0.1", 80, 1111, length=100, flags=SYN | ACK))
    f.add(mk(0.2, "10.0.0.1", "10.0.0.2", 1111, 80, length=100, flags=ACK))
    feats = compute_features(f, 3)
    assert feats["fwd_packets"] == 2.0
    assert feats["bwd_packets"] == 1.0
    assert feats["fwd_bwd_ratio"] == 2.0
