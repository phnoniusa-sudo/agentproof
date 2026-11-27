"""Control catalog and framework roll-up.

Owner role: AIGPReport
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Mapping, Tuple

DISCLAIMER = ("Indicative mapping for discussion only. Not legal advice, not a conformity assessment and not "
              "a certification. EU AI Act obligations depend on the system's risk classification and role.")

FRAMEWORKS = ("NIST AI RMF 1.0", "ISO/IEC 42001:2023", "EU AI Act")


@dataclass(frozen=True)
class Control:
    control_id: str
    name: str
    owner: str
    refs: Mapping[str, Tuple[str, ...]]


CONTROLS: Tuple[Control, ...] = (
    Control("C-GW", "Default-deny zero-trust tool gateway", "GatewayWarden",
            {"NIST AI RMF 1.0": ("MEASURE 2.7",), "ISO/IEC 42001:2023": ("A.6.2.6",),
             "EU AI Act": ("Art. 15",)}),
    Control("C-HG", "Hash-bound human approval gates G1-G7", "RuntimeSupervisor",
            {"NIST AI RMF 1.0": ("GOVERN 3.2", "MAP 3.5"), "ISO/IEC 42001:2023": ("A.3.2", "A.9"),
             "EU AI Act": ("Art. 14",)}),
    Control("C-KS", "Kill switch with approval to resume", "RuntimeSupervisor",
            {"NIST AI RMF 1.0": ("MANAGE 2.4",), "ISO/IEC 42001:2023": ("A.6.2.6",),
             "EU AI Act": ("Art. 14",)}),
    Control("C-AU", "Tamper-evident append-only audit log", "IncidentWatch",
            {"NIST AI RMF 1.0": ("MANAGE 4.1",), "ISO/IEC 42001:2023": ("A.6.2.8",),
             "EU AI Act": ("Art. 12",)}),
    Control("C-EV", "Integrity-protected evidence with provenance", "EvidenceKeeper",
            {"NIST AI RMF 1.0": ("GOVERN 1.4",), "ISO/IEC 42001:2023": ("A.7.5",),
             "EU AI Act": ("Art. 11",)}),
    Control("C-RT", "Adversarial (red-team) testing with retest", "AIRedTeam",
            {"NIST AI RMF 1.0": ("MEASURE 2.7",), "ISO/IEC 42001:2023": ("A.6.2.4",),
             "EU AI Act": ("Art. 15",)}),
    Control("C-DG", "Measured detection coverage and gap tracking", "DetectGap",
            {"NIST AI RMF 1.0": ("MEASURE 1.1",), "ISO/IEC 42001:2023": ("A.6.2.6",),
             "EU AI Act": ("Art. 9",)}),
    Control("C-SC", "Written scope and rules of engagement", "ScopeGuard",
            {"NIST AI RMF 1.0": ("MAP 1.1",), "ISO/IEC 42001:2023": ("6.1",),
             "EU AI Act": ("Art. 9",)}),
    Control("C-TI", "Tenant isolation and cross-tenant leak checks", "TenantGuard",
            {"NIST AI RMF 1.0": ("MEASURE 2.10",), "ISO/IEC 42001:2023": ("A.7",),
             "EU AI Act": ("Art. 10",)}),
    Control("C-IR", "Incident detection and response hooks", "IncidentWatch",
            {"NIST AI RMF 1.0": ("MANAGE 4.3",), "ISO/IEC 42001:2023": ("10.2",),
             "EU AI Act": ("Art. 73",)}),
    Control("C-RG", "Inventory of agents, tools and models", "RegistryKeeper",
            {"NIST AI RMF 1.0": ("GOVERN 1.6",), "ISO/IEC 42001:2023": ("A.4.2",),
             "EU AI Act": ("Art. 11",)}),
)


def assess(facts: Mapping[str, Mapping[str, object]]) -> Dict[str, object]:
    """Roll up control evidence into per-framework reference status.

    ``facts`` maps control IDs to ``{"evidenced": bool, "detail": str}``.
    A framework reference is ``evidenced`` if any mapped control is evidenced
    in this run, otherwise ``not-evidenced``.
    """
    unknown = set(facts) - {c.control_id for c in CONTROLS}
    if unknown:
        raise KeyError(f"unknown control id(s): {sorted(unknown)}")
    controls: List[dict] = []
    frameworks: Dict[str, Dict[str, dict]] = {f: {} for f in FRAMEWORKS}
    for control in CONTROLS:
        fact = facts.get(control.control_id, {})
        evidenced = bool(fact.get("evidenced"))
        controls.append({"control_id": control.control_id, "name": control.name, "owner": control.owner,
                         "evidenced": evidenced, "detail": str(fact.get("detail", "not exercised in this run"))})
        for framework, refs in control.refs.items():
            for ref in refs:
                slot = frameworks[framework].setdefault(ref, {"ref": ref, "controls": [], "status": "not-evidenced"})
                slot["controls"].append(control.control_id)
                if evidenced:
                    slot["status"] = "evidenced"
    summary = {}
    for framework, refs in frameworks.items():
        total = len(refs)
        ok = sum(1 for r in refs.values() if r["status"] == "evidenced")
        summary[framework] = {"evidenced": ok, "total": total,
                              "refs": sorted(refs.values(), key=lambda r: r["ref"])}
    return {"disclaimer": DISCLAIMER, "controls": controls, "frameworks": summary,
            "controls_evidenced": sum(c["evidenced"] for c in controls), "controls_total": len(controls)}
