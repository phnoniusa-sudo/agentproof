"""Attack-surface model.

Owner role: SurfaceMapper

Builds a component / trust-boundary model from a declarative system
description and derives *exposures*: places where a technique from the
catalog is plausible given the component's type, inputs and capabilities.
"""

from agentproof.surface.model import AttackSurface, Component, Exposure, build_surface

__all__ = ["AttackSurface", "Component", "Exposure", "build_surface"]
