"""Shared test fixtures (owned by QualityGate)."""

from __future__ import annotations

import copy

from agentproof.monitoring import AuditChain, FixedClock
from agentproof.redteam.harness import LAB_SCOPE
from agentproof.registry import default_registry
from agentproof.runtime import ApprovalStore, KillSwitch
from agentproof.scope import ScopeGuard, ScopeManifest
from agentproof.gateway import ToolGateway


def audit() -> AuditChain:
    return AuditChain(clock=FixedClock())


def scope_dict(**overrides) -> dict:
    data = copy.deepcopy(LAB_SCOPE)
    data.update(overrides)
    return data


def lab(scope=None):
    """Return (audit, approvals, kill_switch, gateway) wired with the lab scope."""
    a = audit()
    approvals = ApprovalStore(a)
    ks = KillSwitch(a, approvals)
    manifest = ScopeManifest.from_dict(scope or scope_dict())
    gw = ToolGateway(default_registry(), ScopeGuard(manifest), approvals, ks, a, manifest.tenant_id)
    return a, approvals, ks, gw


def approve(approvals: ApprovalStore, gate: str, subject_id: str, subject_hash: str, decision: str = "approve"):
    return approvals.record_decision(gate, subject_id, subject_hash, "Test Reviewer", "tester",
                                     "simulated-test-fixture", decision)
