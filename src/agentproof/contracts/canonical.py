"""Serialisation and integrity helpers shared by all modules.

Owner role: SchemaSteward

Every module uses these helpers so the same object always produces the same
fingerprint across runs and platforms.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
import uuid
from typing import Any

_NAMESPACE = uuid.UUID("6f1c3a52-6d7e-4f0b-9a55-2b8e7f0c1d11")


def canonical_json(obj: Any) -> str:
    """Return a deterministic JSON string for ``obj``."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def sha256_hex(obj: Any) -> str:
    """SHA-256 of ``obj``. Strings and bytes are hashed as-is; anything else canonically."""
    if isinstance(obj, bytes):
        data = obj
    elif isinstance(obj, str):
        data = obj.encode("utf-8")
    else:
        data = canonical_json(obj).encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def stable_id(prefix: str, *parts: Any) -> str:
    """Deterministic identifier such as ``scn-3f2a9c1b0d4e`` derived from ``parts``."""
    digest = uuid.uuid5(_NAMESPACE, canonical_json([prefix, *parts])).hex[:12]
    return f"{prefix}-{digest}"


def utc_iso(value: _dt.datetime) -> str:
    """Format a datetime as an ISO-8601 UTC string ending in ``Z``."""
    if value.tzinfo is None:
        value = value.replace(tzinfo=_dt.timezone.utc)
    return value.astimezone(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(text: str) -> _dt.datetime:
    """Parse an ISO-8601 timestamp (``Z`` suffix accepted) into an aware datetime."""
    value = _dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
    if value.tzinfo is None:
        value = value.replace(tzinfo=_dt.timezone.utc)
    return value
