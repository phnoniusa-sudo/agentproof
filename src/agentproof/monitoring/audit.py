"""Append-only audit event log (public build).

Owner role: IncidentWatch

This public build records audit events in order (in memory, optionally
mirrored to a JSON-lines file) so the scaffolding can run, but it does not
provide tamper evidence. Integrity protection and verification are provided by
the private ``agentproof-core`` package; here :meth:`AuditChain.verify` always
reports failure, so anything that depends on a verified log (for example
trusting recorded approvals) fails closed.
"""

from __future__ import annotations

import datetime as _dt
import json
import os
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from agentproof.contracts.canonical import utc_iso

Clock = Callable[[], _dt.datetime]

UNVERIFIED = "log verification is provided by the private agentproof-core package"


class FixedClock:
    """Deterministic clock that advances by ``step_seconds`` on every call."""

    def __init__(self, start: str = "2026-01-15T09:00:00Z", step_seconds: int = 1):
        self._now = _dt.datetime.fromisoformat(start.replace("Z", "+00:00"))
        self._step = _dt.timedelta(seconds=step_seconds)

    def __call__(self) -> _dt.datetime:
        current = self._now
        self._now += self._step
        return current


def verify_records(_records: Iterable[Dict[str, Any]]) -> Tuple[bool, str]:
    """Not available in the public build; always returns ``(False, reason)``."""
    return False, UNVERIFIED


class AuditChain:
    """Append-only audit event log with pluggable redaction (no tamper evidence)."""

    def __init__(
        self,
        path: Optional[str] = None,
        clock: Optional[Clock] = None,
        redactor: Optional[Callable[[Any], Any]] = None,
    ):
        self.path = path
        self.clock: Clock = clock or (lambda: _dt.datetime.now(_dt.timezone.utc))
        self.redactor = redactor
        self._records: List[Dict[str, Any]] = []
        self._listeners: List[Callable[[Dict[str, Any]], None]] = []
        if path and os.path.exists(path) and os.path.getsize(path) > 0:
            with open(path, encoding="utf-8") as fh:
                self._records = [json.loads(line) for line in fh if line.strip()]
        elif path:
            os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
            open(path, "w", encoding="utf-8").close()

    def __len__(self) -> int:
        return len(self._records)

    def subscribe(self, listener: Callable[[Dict[str, Any]], None]) -> None:
        """Register a callback invoked after each append (used by IncidentManager)."""
        self._listeners.append(listener)

    def append(self, event: str, security: bool = False, **data: Any) -> Dict[str, Any]:
        if self.redactor is not None:
            data = self.redactor(data)
        record: Dict[str, Any] = {
            "seq": len(self._records) + 1,
            "ts": utc_iso(self.clock()),
            "event": event,
            "security": bool(security),
            **data,
        }
        self._records.append(record)
        if self.path:
            with open(self.path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, sort_keys=True) + "\n")
        for listener in list(self._listeners):
            listener(record)
        return record

    def records(self, event: Optional[str] = None, security: Optional[bool] = None) -> List[Dict[str, Any]]:
        out = self._records
        if event is not None:
            out = [r for r in out if r["event"] == event]
        if security is not None:
            out = [r for r in out if r["security"] == security]
        return [dict(r) for r in out]

    def verify(self) -> Tuple[bool, str]:
        return verify_records(self._records)

    @staticmethod
    def verify_file(_path: str) -> Tuple[bool, str]:
        return verify_records(())
