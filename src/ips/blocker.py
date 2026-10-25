"""Firewall response backends.

The decision engine only ever talks to the :class:`Blocker` interface, so the
same pipeline runs with a real macOS ``pf`` backend or a safe dry-run backend
(used in the test suite, in ``replay``, and for a no-touch live demo).

Blocks always carry a TTL. Expiry is bookkept in Python and enforced on
:meth:`tick`, because a ``pf`` table does not expire its own entries — so a
mistaken block always undoes itself.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
import time
from typing import Dict, List, Optional


class Blocker:
    """Base class: TTL bookkeeping + a log of actions. Subclasses do the I/O."""

    def __init__(self, default_ttl: float = 300.0):
        self.default_ttl = default_ttl
        self._expiry: Dict[str, float] = {}      # ip -> unix time it expires
        self.actions: List[dict] = []            # audit log (also surfaced to dashboard)

    # --- subclass hooks ---------------------------------------------------
    def _add(self, ip: str) -> None:  # pragma: no cover - overridden
        pass

    def _remove(self, ip: str) -> None:  # pragma: no cover - overridden
        pass

    # --- public API -------------------------------------------------------
    def block(self, ip: str, reason: str = "", ttl: Optional[float] = None,
              now: Optional[float] = None) -> bool:
        """Block ``ip`` until now+ttl. Returns True if newly blocked."""
        now = time.time() if now is None else now
        ttl = self.default_ttl if ttl is None else ttl
        new = ip not in self._expiry
        self._expiry[ip] = now + ttl
        if new:
            self._add(ip)
        self.actions.append({"ts": now, "action": "block" if new else "extend",
                             "ip": ip, "reason": reason, "expires": self._expiry[ip]})
        return new

    def tick(self, now: Optional[float] = None) -> List[str]:
        """Remove any expired blocks. Returns the IPs unblocked."""
        now = time.time() if now is None else now
        expired = [ip for ip, exp in self._expiry.items() if exp <= now]
        for ip in expired:
            del self._expiry[ip]
            self._remove(ip)
            self.actions.append({"ts": now, "action": "unblock", "ip": ip,
                                 "reason": "ttl-expired"})
        return expired

    def blocked(self) -> List[str]:
        return list(self._expiry.keys())

    def expiry(self) -> Dict[str, float]:
        return dict(self._expiry)


class DryRunBlocker(Blocker):
    """Does not touch any firewall; only records intent. Safe anywhere."""

    def __init__(self, default_ttl: float = 300.0, verbose: bool = True):
        super().__init__(default_ttl)
        self.verbose = verbose

    def _add(self, ip: str) -> None:
        if self.verbose:
            print(f"[dry-run] would block {ip}")

    def _remove(self, ip: str) -> None:
        if self.verbose:
            print(f"[dry-run] would unblock {ip}")


class PfBlocker(Blocker):
    """Real macOS pf backend.

    Adds/removes IPs in a dedicated pf table inside a dedicated anchor, so the
    system firewall config is never touched. Load the anchor first with
    pf/setup_pf.sh; this class only edits the table:

        pfctl -t <table> -T add <ip>
        pfctl -t <table> -T delete <ip>

    Requires root (sudo) and macOS.
    """

    def __init__(self, table: str = "blocklist", anchor: str = "ids_ips",
                 default_ttl: float = 300.0):
        super().__init__(default_ttl)
        self.table = table
        self.anchor = anchor
        if sys.platform != "darwin":
            raise RuntimeError(
                "PfBlocker only runs on macOS. Use backend: dry elsewhere "
                "(e.g. to develop or demo on Linux)."
            )
        if shutil.which("pfctl") is None:
            raise RuntimeError("pfctl not found; is this macOS with pf available?")

    def _pfctl(self, *args: str) -> None:
        # Table lives under our anchor: `pfctl -a <anchor> -t <table> -T <op> <ip>`
        cmd = ["pfctl", "-a", self.anchor, "-t", self.table, "-T", *args]
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(
                f"pfctl failed ({' '.join(cmd)}): {res.stderr.strip()}. "
                "Run with sudo and load pf/setup_pf.sh first."
            )

    def _add(self, ip: str) -> None:
        self._pfctl("add", ip)

    def _remove(self, ip: str) -> None:
        self._pfctl("delete", ip)


def make_blocker(cfg: dict) -> Blocker:
    """Build the blocker named by config['firewall']['backend']."""
    fw = cfg.get("firewall", {})
    ttl = float(cfg.get("decision", {}).get("block_ttl_seconds", 300))
    backend = fw.get("backend", "dry")
    if backend == "pf":
        return PfBlocker(table=fw.get("table", "blocklist"),
                         anchor=fw.get("anchor", "ids_ips"), default_ttl=ttl)
    return DryRunBlocker(default_ttl=ttl)
