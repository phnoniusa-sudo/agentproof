"""Idempotency keys: run an operation at most once per key.

Owner role: ReliabilityOps
"""

from __future__ import annotations

import json
import os
from typing import Any, Callable, Dict, Optional

from agentproof.contracts.canonical import sha256_hex


class IdempotencyStore:
    """Caches results by key; optionally persisted to a JSON file.

    A key reused with *different* request content raises ``ValueError`` -
    that is a client bug, not a retry.
    """

    def __init__(self, path: Optional[str] = None):
        self.path = path
        self._data: Dict[str, Dict[str, Any]] = {}
        if path and os.path.exists(path):
            with open(path, encoding="utf-8") as fh:
                self._data = json.load(fh)

    def run_once(self, key: str, request: Any, fn: Callable[[], Any]) -> Any:
        fingerprint = sha256_hex(request)
        hit = self._data.get(key)
        if hit is not None:
            if hit["fingerprint"] != fingerprint:
                raise ValueError(f"idempotency key {key!r} reused with a different request")
            return hit["result"]
        result = fn()
        self._data[key] = {"fingerprint": fingerprint, "result": result}
        self._flush()
        return result

    def __contains__(self, key: str) -> bool:
        return key in self._data

    def _flush(self) -> None:
        if self.path:
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(self._data, fh, sort_keys=True, default=str)
            os.replace(tmp, self.path)
