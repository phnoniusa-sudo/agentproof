"""Registry of agents, tools and models.

Owner role: RegistryKeeper

The gateway only routes calls from *active* agents to *active* tools that the
agent is explicitly bound to. Revoking an entry takes effect immediately.
"""

from agentproof.registry.store import Registry, RegistryError, default_registry

__all__ = ["Registry", "RegistryError", "default_registry"]
