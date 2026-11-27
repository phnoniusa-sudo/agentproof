"""Scope manifests and rules-of-engagement enforcement.

Owner role: ScopeGuard

A scope manifest (``scope_manifest.v1``) lists the synthetic assets and
documentation-range CIDRs an engagement may touch, the tools it may use, the
actions that are forbidden outright, a time window and a risk ceiling.
:meth:`ScopeGuard.check` returns an explainable verdict for any proposed
action. Anything not explicitly in scope is out of scope.
"""

from agentproof.scope.manifest import ScopeManifest, ScopeGuard, ScopeVerdict, ProposedAction

__all__ = ["ScopeManifest", "ScopeGuard", "ScopeVerdict", "ProposedAction"]
