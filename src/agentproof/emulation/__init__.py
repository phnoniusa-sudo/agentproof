"""Synthetic telemetry generation and replay.

Owner role: EmulationRunner

Produces deterministic, clearly-synthetic log events: a benign baseline plus
the observable footprint of each descriptive scenario. All addresses come
from RFC 5737 documentation ranges, all domains from reserved ``.example``
names, and every event carries ``"synthetic": true``. Nothing is executed.
"""

from agentproof.emulation.telemetry import (
    CORPORATE_RANGE,
    UNTRUSTED_RANGE,
    TelemetryGenerator,
    read_jsonl,
    write_jsonl,
)

__all__ = ["CORPORATE_RANGE", "UNTRUSTED_RANGE", "TelemetryGenerator", "read_jsonl", "write_jsonl"]
