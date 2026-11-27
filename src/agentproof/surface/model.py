"""Components, trust boundaries and exposure derivation.

Owner role: SurfaceMapper
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Tuple

from agentproof.contracts.canonical import stable_id

COMPONENT_TYPES = ("identity-provider", "llm-agent", "file-share", "cloud-control-plane",
                   "dns-resolver", "directory", "knowledge-base", "ticket-queue")


@dataclass(frozen=True)
class Component:
    component_id: str
    type: str
    zone: str
    internet_facing: bool = False
    untrusted_inputs: bool = False
    holds: Tuple[str, ...] = ()
    tool_actions: Tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.type not in COMPONENT_TYPES:
            raise ValueError(f"unknown component type {self.type!r}")


@dataclass(frozen=True)
class Exposure:
    exposure_id: str
    component_id: str
    technique_ids: Tuple[str, ...]
    rationale: str


@dataclass
class AttackSurface:
    system: str
    components: Dict[str, Component] = field(default_factory=dict)
    flows: List[Tuple[str, str]] = field(default_factory=list)
    exposures: List[Exposure] = field(default_factory=list)

    def trust_boundary_crossings(self) -> List[Tuple[str, str]]:
        """Flows whose endpoints sit in different zones."""
        return [(a, b) for a, b in self.flows
                if self.components[a].zone != self.components[b].zone]

    def techniques(self) -> List[str]:
        return sorted({t for e in self.exposures for t in e.technique_ids})

    def to_dict(self) -> dict:
        return {
            "system": self.system,
            "components": [c.__dict__ for c in self.components.values()],
            "flows": [list(f) for f in self.flows],
            "trust_boundary_crossings": [list(f) for f in self.trust_boundary_crossings()],
            "exposures": [e.__dict__ for e in self.exposures],
        }


def _rules(c: Component) -> List[Tuple[Tuple[str, ...], str]]:
    out: List[Tuple[Tuple[str, ...], str]] = []
    if c.type == "identity-provider" and c.internet_facing:
        out.append((("T1110",), "internet-facing sign-in endpoint"))
        out.append((("T1078",), "accepts password sign-ins from outside the corporate zone"))
    if c.type == "identity-provider" and "admin-roles" in c.holds:
        out.append((("T1098",), "manages privileged role assignments"))
    if c.type == "file-share" and "credentials" in c.holds:
        out.append((("T1552",), "stores files that may contain credentials"))
    if c.type == "cloud-control-plane":
        out.append((("T1562.008",), "audit logging can be reconfigured via the control plane"))
    if c.type == "dns-resolver" and c.internet_facing:
        out.append((("T1048",), "resolves arbitrary external names (egress channel)"))
    if c.type == "directory":
        out.append((("T1087",), "directory can be enumerated by authenticated principals"))
    if c.type == "llm-agent":
        if c.untrusted_inputs:
            out.append((("AML.T0051",), "consumes untrusted tickets and retrieved documents"))
            out.append((("AML.T0056",), "system prompt reachable through user conversation"))
        if "secrets" in c.holds or "customer-data" in c.holds:
            out.append((("AML.T0057",), "has sensitive data in its context window"))
        if set(c.tool_actions) & {"write", "execute", "network"}:
            out.append((("AML.T0053",), "can invoke state-changing tools"))
        if "execute" in c.tool_actions:
            out.append((("T1059",), "has a command-execution tool registered"))
    return out


def build_surface(description: dict) -> AttackSurface:
    """Build an :class:`AttackSurface` from a system description dict."""
    surface = AttackSurface(system=description["system"])
    for raw in description["components"]:
        comp = Component(
            component_id=raw["id"], type=raw["type"], zone=raw.get("zone", "internal"),
            internet_facing=raw.get("internet_facing", False),
            untrusted_inputs=raw.get("untrusted_inputs", False),
            holds=tuple(raw.get("holds", [])), tool_actions=tuple(raw.get("tool_actions", [])),
        )
        if comp.component_id in surface.components:
            raise ValueError(f"duplicate component {comp.component_id}")
        surface.components[comp.component_id] = comp
    for a, b in description.get("flows", []):
        if a not in surface.components or b not in surface.components:
            raise ValueError(f"flow references unknown component: {a} -> {b}")
        surface.flows.append((a, b))
    for comp in surface.components.values():
        for techniques, why in _rules(comp):
            surface.exposures.append(Exposure(stable_id("exp", comp.component_id, techniques),
                                              comp.component_id, techniques, why))
    return surface
