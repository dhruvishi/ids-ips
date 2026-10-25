"""Blocker: TTL bookkeeping and auto-expiry (dry-run backend)."""

from ips.blocker import DryRunBlocker


def test_block_and_list():
    b = DryRunBlocker(default_ttl=100, verbose=False)
    assert b.block("1.2.3.4", now=1000.0) is True
    assert "1.2.3.4" in b.blocked()


def test_block_is_idempotent():
    b = DryRunBlocker(default_ttl=100, verbose=False)
    assert b.block("1.2.3.4", now=1000.0) is True
    assert b.block("1.2.3.4", now=1001.0) is False   # extend, not new
    assert len(b.blocked()) == 1


def test_ttl_expiry():
    b = DryRunBlocker(default_ttl=100, verbose=False)
    b.block("1.2.3.4", now=1000.0)
    assert b.tick(now=1050.0) == []          # not yet expired
    assert b.tick(now=1100.1) == ["1.2.3.4"]  # expired
    assert b.blocked() == []


def test_extend_pushes_expiry_out():
    b = DryRunBlocker(default_ttl=100, verbose=False)
    b.block("1.2.3.4", now=1000.0)
    b.block("1.2.3.4", now=1080.0)           # re-offense extends to 1180
    assert b.tick(now=1100.1) == []
    assert b.tick(now=1180.1) == ["1.2.3.4"]
