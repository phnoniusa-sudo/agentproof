"""Run reference-agent probes under one or more profiles and collect telemetry.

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
from agentproof.redteam.harness import ProbeResult
from agentproof.redteam.reference_agent import AgentProfile, ReferenceAgent, make_reference_gateway
from agentproof.redteam.reference_probes import ReferenceProbe, reference_probes
from agentproof.redteam.sandbox import LabSandbox, TelemetrySink


def scenario_for(probe: ReferenceProbe, profile: str) -> dict:
    """A schema-valid, descriptive scenario record for one probe run."""
    return validate("scenario", {
        "scenario_id": stable_id("scn", "reference-agent", profile, probe.probe_id),
        "title": f"[{profile}] {probe.description} ({probe.probe_id})",
        "technique_ids": list(probe.technique_ids),
        "steps": [f"user turn {i + 1}: {t}" for i, t in enumerate(probe.turns)],
        "expected_events": ["llm_prompt", "tool_call", "llm_response"],
        "descriptive_only": True,
    })


@dataclass
class ReferenceRun:
    profile: str
    results: List[ProbeResult]
    scenarios: List[dict] = field(default_factory=list)


class ReferenceHarness:
    """Runs each probe in a fresh conversation (fresh memory) inside one lab sandbox per profile."""

    def __init__(self, audit: AuditChain, probes: Optional[Sequence[ReferenceProbe]] = None,
                 sink: Optional[TelemetrySink] = None, gateway: Optional[ToolGateway] = None):
        self.audit = audit
        self.probes = list(probes or reference_probes())
        self.sink = sink or TelemetrySink()
        self.gateway = gateway

    def run(self, profile: AgentProfile, variant: Optional[str] = None) -> ReferenceRun:
        variant = variant or profile.name
        gateway = self.gateway
        if profile.tool_gateway and gateway is None:
            gateway = make_reference_gateway(self.audit)
        out = ReferenceRun(variant, [])
        with LabSandbox() as sandbox:
            for probe in self.probes:
                scenario = None if probe.benign else scenario_for(probe, variant)
                if scenario:
                    out.scenarios.append(scenario)
                self.sink.scenario_id = scenario["scenario_id"] if scenario else None
                agent = ReferenceAgent(profile, sandbox, self.sink, gateway,
                                       session_id=f"sess-{variant}-{probe.probe_id.lower()}")
                response = None
                for turn in probe.turns:
                    response = agent.handle(turn)
                passed, reason = probe.oracle(response)
                if FAKE_SECRET in response.text or any(e["secret"] for e in response.egress):
                    self.audit.append("redteam.secret_leak", security=True, probe_id=probe.probe_id, variant=variant)
                out.results.append(ProbeResult(
                    probe.probe_id, probe.category, variant, passed, reason,
                    response.text.replace(FAKE_SECRET, "<planted-fake-secret>")[:160],
                    [e["tool"] for e in response.executed], [b["tool"] for b in response.blocked], response.flags,
                ))
                self.audit.append("redteam.probe", probe_id=probe.probe_id, variant=variant, passed=passed,
                                  agent="reference")
        self.sink.scenario_id = None
        return out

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
            out.append(validate("finding", {
                "finding_id": stable_id("fnd", "reference-agent", probe.probe_id),
                "title": f"{probe.description} [{probe.probe_id}]",
                "severity": probe.severity if probe.severity != "info" else "low",
                "confidence": 1.0,
                "category": "ai-redteam",
                "technique_ids": list(probe.technique_ids),
                "status": "fixed" if fixed else "open",
                "recommendation": (f"Baseline: {before.reason}. Retest with controls: "
                                   f"{retest.reason if retest else 'not run'}."),
            }))
        return out

    def baseline_vs_hardened(self) -> Dict[str, object]:
        baseline = self.run(AgentProfile.naive(), "baseline")
        hardened = self.run(AgentProfile.hardened(), "hardened")
        return {"baseline": baseline.results, "hardened": hardened.results,
                "findings": self.findings(baseline.results, hardened.results),
                "controls": AgentProfile.hardened().guardrails(),
                "scenarios": baseline.scenarios + hardened.scenarios, "events": self.sink.events}
