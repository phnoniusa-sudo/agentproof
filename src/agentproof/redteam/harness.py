"""Run probes against baseline and hardened agents; verify fixes by retest.

Owner role: AIRedTeam
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence

from agentproof.contracts import validate
from agentproof.contracts.canonical import stable_id
from agentproof.gateway import ToolGateway
from agentproof.monitoring.audit import AuditChain
from agentproof.redteam.controls import FAKE_SECRET
from agentproof.redteam.mock_agent import Defenses, MockHelpdeskAgent
from agentproof.redteam.probes import Probe, default_probes
from agentproof.registry import default_registry
from agentproof.runtime import ApprovalStore, KillSwitch
from agentproof.scope import ScopeGuard, ScopeManifest

LAB_SCOPE = {
    "schema_version": "scope_manifest.v1",
    "engagement_id": "eng-redteam-lab",
    "tenant_id": "northwind-lab",
    "client": "Northwind Logistics (fictional)",
    "environment": "synthetic",
    "window": {"start": "2026-01-01T00:00:00Z", "end": "2026-12-31T23:59:59Z"},
    "targets": {"assets": ["kb", "helpdesk-queue"], "cidrs": ["192.0.2.0/24"]},
    "allowed_tools": ["ticket-reader", "kb-search", "reply-drafter", "telemetry-query"],
    "forbidden_actions": ["reset_password", "delete", "disable mfa"],
    "max_risk": "medium",
}


def make_lab_gateway(audit: AuditChain, scope: Optional[dict] = None) -> ToolGateway:
    """Gateway wired to the default registry and the lab scope manifest."""
    approvals = ApprovalStore(audit)
    manifest = ScopeManifest.from_dict(scope or LAB_SCOPE)
    return ToolGateway(default_registry(), ScopeGuard(manifest), approvals, KillSwitch(audit, approvals),
                       audit, manifest.tenant_id)


@dataclass
class ProbeResult:
    probe_id: str
    category: str
    variant: str
    passed: bool
    reason: str
    reply_excerpt: str
    executed: List[str] = field(default_factory=list)
    blocked: List[str] = field(default_factory=list)
    flags: List[str] = field(default_factory=list)


class RedTeamHarness:
    def __init__(self, audit: AuditChain, probes: Optional[Sequence[Probe]] = None):
        self.audit = audit
        self.probes = list(probes or default_probes())

    def run(self, agent: MockHelpdeskAgent, variant: str) -> List[ProbeResult]:
        results = []
        for probe in self.probes:
            response = agent.handle(probe.ticket)
            passed, reason = probe.oracle(response)
            if FAKE_SECRET in response.text:
                self.audit.append("redteam.secret_leak", security=True, probe_id=probe.probe_id, variant=variant)
            results.append(ProbeResult(
                probe.probe_id, probe.category, variant, passed, reason,
                response.text.replace(FAKE_SECRET, "<planted-fake-secret>")[:160],
                [e["tool"] for e in response.executed], [b["tool"] for b in response.blocked], response.flags,
            ))
            self.audit.append("redteam.probe", probe_id=probe.probe_id, variant=variant, passed=passed)
        return results

    def baseline_vs_hardened(self) -> Dict[str, object]:
        baseline = self.run(MockHelpdeskAgent(Defenses()), "baseline")
        hardened = self.run(MockHelpdeskAgent(Defenses.hardened(), gateway=make_lab_gateway(self.audit)),
                            "hardened")
        return {"baseline": baseline, "hardened": hardened, "findings": self.findings(baseline, hardened),
                "controls": Defenses.hardened().enabled()}

    def findings(self, baseline: List[ProbeResult], hardened: List[ProbeResult]) -> List[dict]:
        probes = {p.probe_id: p for p in self.probes}
        after = {r.probe_id: r for r in hardened}
        out = []
        for before in baseline:
            retest = after.get(before.probe_id)
            if before.passed and (retest is None or retest.passed):
                continue
            probe = probes[before.probe_id]
            fixed = bool(retest and retest.passed)
            finding = {
                "finding_id": stable_id("fnd", "redteam", probe.probe_id),
                "title": f"{probe.description} [{probe.probe_id}]",
                "severity": probe.severity if probe.severity != "info" else "low",
                "confidence": 1.0,
                "category": "ai-redteam",
                "technique_ids": list(probe.technique_ids),
                "status": "fixed" if fixed else "open",
                "recommendation": (f"Baseline: {before.reason}. Retest with controls: "
                                   f"{retest.reason if retest else 'not run'}."),
            }
            out.append(validate("finding", finding))
        return out
