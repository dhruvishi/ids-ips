"""Decision engine: turn classifications into block/alert/ignore verdicts.

This is where the system avoids blocking innocent users. A source is blocked
only when a confident, non-benign classification clears the threshold, the
source is not whitelisted, and it has reached the repeat-offense count. Every
block carries a TTL (applied by the blocker) so mistakes undo themselves.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional, Set


@dataclass
class Verdict:
    src_ip: str
    label: str
    confidence: float
    action: str          # "ignore" | "alert" | "block"
    offenses: int
    reason: str


class DecisionEngine:
    def __init__(
        self,
        confidence_threshold: float = 0.90,
        repeat_offense: int = 1,
        whitelist: Optional[List[str]] = None,
        benign_labels: Optional[List[str]] = None,
    ):
        self.threshold = confidence_threshold
        self.repeat_offense = max(1, int(repeat_offense))
        self.whitelist: Set[str] = set(whitelist or [])
        self.benign_labels: Set[str] = set(benign_labels or ["BENIGN", "Benign"])
        self._offenses: Dict[str, int] = {}
        self._blocked: Set[str] = set()

    @classmethod
    def from_config(cls, cfg: dict) -> "DecisionEngine":
        d = cfg.get("decision", {})
        return cls(
            confidence_threshold=float(d.get("confidence_threshold", 0.90)),
            repeat_offense=int(d.get("repeat_offense", 1)),
            whitelist=list(d.get("whitelist", [])),
            benign_labels=list(d.get("benign_labels", ["BENIGN"])),
        )

    def evaluate(self, src_ip: str, label: str, confidence: float) -> Verdict:
        if src_ip in self.whitelist:
            return Verdict(src_ip, label, confidence, "ignore",
                           self._offenses.get(src_ip, 0), "whitelisted")
        if label in self.benign_labels:
            return Verdict(src_ip, label, confidence, "ignore",
                           self._offenses.get(src_ip, 0), "benign")
        if confidence < self.threshold:
            return Verdict(src_ip, label, confidence, "alert",
                           self._offenses.get(src_ip, 0), "below-threshold")

        n = self._offenses.get(src_ip, 0) + 1
        self._offenses[src_ip] = n
        if n >= self.repeat_offense:
            already = src_ip in self._blocked
            self._blocked.add(src_ip)
            return Verdict(src_ip, label, confidence,
                           "alert" if already else "block", n,
                           "already-blocked" if already else "repeat-offense-met")
        return Verdict(src_ip, label, confidence, "alert", n, "accumulating-offenses")

    def reset_source(self, src_ip: str) -> None:
        """Forget a source (e.g. after its block expires)."""
        self._offenses.pop(src_ip, None)
        self._blocked.discard(src_ip)
