"""Minimal in-process metrics registry.

Owner role: IncidentWatch
"""

from __future__ import annotations

from collections import defaultdict
from typing import Dict


class Metrics:
    """Counters (monotonic) and gauges (last value wins)."""

    def __init__(self) -> None:
        self.counters: Dict[str, int] = defaultdict(int)
        self.gauges: Dict[str, float] = {}

    def inc(self, name: str, amount: int = 1) -> int:
        if amount < 0:
            raise ValueError("counters are monotonic; amount must be >= 0")
        self.counters[name] += amount
        return self.counters[name]

    def set(self, name: str, value: float) -> None:
        self.gauges[name] = float(value)

    def snapshot(self) -> Dict[str, Dict[str, float]]:
        return {"counters": dict(sorted(self.counters.items())), "gauges": dict(sorted(self.gauges.items()))}
