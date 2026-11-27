"""Retry with bounded exponential backoff.

Owner role: ReliabilityOps
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, List, Optional, Tuple, Type, TypeVar

T = TypeVar("T")


class RetryExhausted(RuntimeError):
    def __init__(self, attempts: int, last: BaseException):
        super().__init__(f"gave up after {attempts} attempts: {last!r}")
        self.attempts = attempts
        self.last = last


@dataclass(frozen=True)
class RetryPolicy:
    max_attempts: int = 3
    base_delay: float = 0.1
    factor: float = 2.0
    max_delay: float = 5.0
    retry_on: Tuple[Type[BaseException], ...] = (TimeoutError, ConnectionError)

    def __post_init__(self) -> None:
        if self.max_attempts < 1:
            raise ValueError("max_attempts must be >= 1")

    def delays(self) -> List[float]:
        """Backoff schedule between attempts (length ``max_attempts - 1``)."""
        return [min(self.base_delay * (self.factor ** i), self.max_delay) for i in range(self.max_attempts - 1)]


def retry_call(
    fn: Callable[[], T],
    policy: RetryPolicy = RetryPolicy(),
    sleep: Callable[[float], None] = lambda _s: None,
    on_retry: Optional[Callable[[int, BaseException], None]] = None,
) -> T:
    """Call ``fn`` until it succeeds or the policy is exhausted.

    Only exceptions listed in ``policy.retry_on`` are retried; anything else
    propagates immediately (fail fast on programming or policy errors).
    """
    delays = policy.delays()
    for attempt in range(1, policy.max_attempts + 1):
        try:
            return fn()
        except policy.retry_on as exc:  # type: ignore[misc]
            if attempt == policy.max_attempts:
                raise RetryExhausted(attempt, exc) from exc
            if on_retry:
                on_retry(attempt, exc)
            sleep(delays[attempt - 1])
    raise AssertionError("unreachable")  # pragma: no cover
