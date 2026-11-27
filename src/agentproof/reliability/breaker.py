"""Circuit breaker for flaky dependencies (closed -> open -> half-open).

Owner role: ReliabilityOps
"""

from __future__ import annotations

import time
from typing import Callable, TypeVar

T = TypeVar("T")


class CircuitOpenError(RuntimeError):
    pass


class CircuitBreaker:
    def __init__(self, failure_threshold: int = 3, reset_after: float = 30.0,
                 clock: Callable[[], float] = time.monotonic):
        self.failure_threshold = failure_threshold
        self.reset_after = reset_after
        self.clock = clock
        self.failures = 0
        self.state = "closed"
        self._opened_at = 0.0

    def call(self, fn: Callable[[], T]) -> T:
        if self.state == "open":
            if self.clock() - self._opened_at >= self.reset_after:
                self.state = "half-open"
            else:
                raise CircuitOpenError("circuit open; dependency temporarily disabled")
        try:
            result = fn()
        except Exception:
            self.failures += 1
            if self.state == "half-open" or self.failures >= self.failure_threshold:
                self.state = "open"
                self._opened_at = self.clock()
            raise
        self.failures = 0
        self.state = "closed"
        return result
