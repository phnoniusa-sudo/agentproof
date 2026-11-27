"""Reliability primitives: retries, idempotency, circuit breaking, checkpoints.

Owner role: ReliabilityOps

All primitives take injectable clocks/sleepers so they are deterministic in
tests and never block the lab on wall-clock time.
"""

from agentproof.reliability.retry import RetryPolicy, RetryExhausted, retry_call
from agentproof.reliability.idempotency import IdempotencyStore
from agentproof.reliability.breaker import CircuitBreaker, CircuitOpenError
from agentproof.reliability.checkpoint import Checkpoint

__all__ = [
    "RetryPolicy",
    "RetryExhausted",
    "retry_call",
    "IdempotencyStore",
    "CircuitBreaker",
    "CircuitOpenError",
    "Checkpoint",
]
