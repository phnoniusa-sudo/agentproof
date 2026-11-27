"""Detection-gap analysis (interface only).

Owner role: DetectGap

The coverage scoring implementation is provided by the private
``agentproof-core`` package. :func:`analyze` raises
:class:`agentproof._private.PrivateComponentUnavailable` in the public build.
"""

from agentproof.detectgap.analyzer import CoverageResult, GapReport, analyze

__all__ = ["CoverageResult", "GapReport", "analyze"]
