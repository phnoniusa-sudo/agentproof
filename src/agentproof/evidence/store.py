"""Evidence store stub.

Owner role: EvidenceKeeper

The implementation lives in the private ``agentproof-core`` package.
"""

from __future__ import annotations

from typing import Any

from agentproof._private import PrivateComponentUnavailable


class EvidenceIntegrityError(Exception):
    """Raised when stored evidence fails verification."""


class EvidenceStore:
    def __init__(self, *_args: Any, **_kwargs: Any):
        raise PrivateComponentUnavailable("The evidence store")
