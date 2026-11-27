"""Detection-gap analysis stub.

Owner role: DetectGap

The implementation lives in the private ``agentproof-core`` package.
"""

from __future__ import annotations

from typing import Any

from agentproof._private import PrivateComponentUnavailable


class CoverageResult:
    """Placeholder for the per-technique coverage result type."""


class GapReport:
    """Placeholder for the gap report type."""


def analyze(*_args: Any, **_kwargs: Any) -> GapReport:
    raise PrivateComponentUnavailable("Detection-gap analysis")
