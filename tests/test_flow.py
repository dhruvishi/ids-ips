"""Flow tracker: direction normalization, milestones, per-source windows."""

from ips.flow import FlowTracker, PacketInfo, flow_key, make_key, SYN, ACK


def mk(ts, sip, dip, sp, dp, proto=6, length=100, flags=None):
    return PacketInfo(ts, sip, dip, sp, dp, proto, length, flags)


def test_both_directions_share_one_key():
    fwd = mk(0, "10.0.0.1", "10.0.0.2", 1111, 80)
    bwd = mk(0, "10.0.0.2", "10.0.0.1", 80, 1111)
    assert flow_key(fwd) == flow_key(bwd)


def test_initiator_and_direction():
    tr = FlowTracker(milestones=[1, 3])
    tr.add_packet(mk(0.0, "10.0.0.1", "10.0.0.2", 1111, 80, flags=SYN))
    tr.add_packet(mk(0.1, "10.0.0.2", "10.0.0.1", 80, 1111, flags=ACK))
    tr.add_packet(mk(0.2, "10.0.0.1", "10.0.0.2", 1111, 80, flags=ACK))
    flow = tr.get(flow_key(mk(0, "10.0.0.1", "10.0.0.2", 1111, 80)))
    assert flow.initiator == ("10.0.0.1", 1111)
    assert flow.src_ip == "10.0.0.1"
    assert flow.fwd_packets == 2  # two packets from the initiator
    assert flow.bwd_packets == 1


def test_milestone_fires_once_each():
    tr = FlowTracker(milestones=[1, 3, 5])
    fired = []
    for i in range(6):
        fired += tr.add_packet(mk(i * 0.1, "10.0.0.1", "10.0.0.2", 1111, 80, flags=ACK))
    ms = sorted(m for _, m in fired)
    assert ms == [1, 3, 5]  # each milestone exactly once, 20 never reached


def test_short_flow_only_fires_small_milestone():
    tr = FlowTracker(milestones=[1, 3, 5])
    fired = tr.add_packet(mk(0.0, "10.0.0.9", "10.0.0.2", 2222, 22, flags=SYN))
    assert [m for _, m in fired] == [1]  # single-packet flow -> only N=1


def test_source_window_counts_distinct_ports():
    tr = FlowTracker(milestones=[1], window=5.0)
    # one source probes 50 ports within the window
    for i in range(50):
        tr.add_packet(mk(1000 + i * 0.01, "10.0.0.9", "10.0.0.2", 40000 + i, 1000 + i, flags=SYN))
    feats = tr.sources.features("10.0.0.9", 1000 + 49 * 0.01)
    assert feats["src_distinct_dst_ports"] == 50
    assert feats["src_distinct_dst_hosts"] == 1
    assert feats["src_window_syns"] == 50


def test_source_window_evicts_old_events():
    tr = FlowTracker(milestones=[1], window=5.0)
    tr.add_packet(mk(1000.0, "10.0.0.9", "10.0.0.2", 40000, 80, flags=SYN))
    # far in the future: the old event must have aged out of the window
    tr.add_packet(mk(1010.0, "10.0.0.9", "10.0.0.2", 40001, 81, flags=SYN))
    feats = tr.sources.features("10.0.0.9", 1010.0)
    assert feats["src_distinct_dst_ports"] == 1


def test_make_key_matches_flow_key():
    pkt = mk(0, "a", "b", 1, 2)
    assert make_key("a", 1, "b", 2, 6) == flow_key(pkt)
