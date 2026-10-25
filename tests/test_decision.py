"""Decision engine: thresholds, whitelist, repeat-offense."""

from ips.decision import DecisionEngine


def test_benign_is_ignored():
    e = DecisionEngine(confidence_threshold=0.9)
    v = e.evaluate("1.2.3.4", "BENIGN", 0.99)
    assert v.action == "ignore"


def test_whitelist_never_blocks():
    e = DecisionEngine(confidence_threshold=0.5, whitelist=["9.9.9.9"])
    v = e.evaluate("9.9.9.9", "SYN_FLOOD", 1.0)
    assert v.action == "ignore"
    assert v.reason == "whitelisted"


def test_below_threshold_alerts_not_blocks():
    e = DecisionEngine(confidence_threshold=0.9)
    v = e.evaluate("1.2.3.4", "PORT_SCAN", 0.80)
    assert v.action == "alert"


def test_repeat_offense_one_blocks_immediately():
    e = DecisionEngine(confidence_threshold=0.9, repeat_offense=1)
    v = e.evaluate("1.2.3.4", "SYN_FLOOD", 0.95)
    assert v.action == "block"


def test_repeat_offense_requires_multiple():
    e = DecisionEngine(confidence_threshold=0.9, repeat_offense=3)
    labels = [e.evaluate("1.2.3.4", "SYN_FLOOD", 0.95).action for _ in range(3)]
    assert labels == ["alert", "alert", "block"]


def test_second_block_is_reported_as_alert():
    e = DecisionEngine(confidence_threshold=0.9, repeat_offense=1)
    assert e.evaluate("1.2.3.4", "SYN_FLOOD", 0.95).action == "block"
    assert e.evaluate("1.2.3.4", "SYN_FLOOD", 0.95).action == "alert"  # already blocked


def test_reset_source_rearms():
    e = DecisionEngine(confidence_threshold=0.9, repeat_offense=1)
    e.evaluate("1.2.3.4", "SYN_FLOOD", 0.95)
    e.reset_source("1.2.3.4")
    assert e.evaluate("1.2.3.4", "SYN_FLOOD", 0.95).action == "block"
