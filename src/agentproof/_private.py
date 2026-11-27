"""Markers for components that are not part of the public repository.

Owner role: Zion

Detection-gap scoring, the evidence store and its integrity format, audit-log
verification and the red-team probe suite are distributed separately in the
private ``agentproof-core`` package. The public modules keep their interfaces
and raise :class:`PrivateComponentUnavailable` when one of these is needed.
"""

from __future__ import annotations

CORE_PACKAGE = "agentproof-core"


class PrivateComponentUnavailable(RuntimeError):
    """Raised when a feature needs the private ``agentproof-core`` package."""

    def __init__(self, component: str):
        super().__init__(
            f"{component} is not included in the public agentproof repository; "
            f"it is provided by the private {CORE_PACKAGE} package."
        )
        self.component = component
