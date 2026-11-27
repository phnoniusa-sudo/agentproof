"""Reference-agent pipeline: probes -> agent -> telemetry -> Sigma -> gap report -> evidence.

Owner role: Zion

Used by ``agentproof run --agent reference`` (inside the gated engagement) and
by ``agentproof agent-lab`` (a standalone run that skips the engagement
gates but still writes a tamper-evident audit log and integrity-protected
evidence that ``agentproof agent-lab verify`` re-checks).
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence

from agentproof.contracts import is_valid
from agentproof.detectgap import GapReport, analyze
from agentproof.emulation import read_jsonl, write_jsonl
from agentproof.evidence import EvidenceStore
from agentproof.monitoring import AuditChain, FixedClock
from agentproof.redteam import FAKE_SECRET, Redactor
from agentproof.redteam.reference_agent import AgentProfile
from agentproof.redteam.reference_harness import ReferenceHarness
from agentproof.sigma import Alert, RuleSet
from agentproof.threatintel import TechniqueCatalog, default_catalog


@dataclass
class AgentDetection:
    alerts: List[Alert]
    report: GapReport

    def to_dict(self) -> Dict[str, Any]:
        data = self.report.to_dict()
        data["alerts"] = len(self.alerts)
        data["rules_fired"] = sorted({a.rule_id for a in self.alerts})
        return data


def evaluate_agent_telemetry(scenarios: Sequence[dict], events: Sequence[dict],
                             catalog: Optional[TechniqueCatalog] = None,
                             packs: Optional[Sequence[str]] = None) -> AgentDetection:
    """Replay agent telemetry through the Sigma packs (default: all) and analyse coverage."""
    rules = RuleSet.from_packs(packs)
    alerts = rules.evaluate(events)
    return AgentDetection(alerts, analyze(scenarios, events, alerts, catalog or default_catalog()))


def _write_json(path: str, obj: Any) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, indent=2, sort_keys=True, default=str)
        fh.write("\n")


def run_agent_lab(out_dir: str, profiles: Sequence[str] = ("naive", "hardened")) -> Dict[str, Any]:
    """Standalone end-to-end run of the reference agent. Returns a summary dict."""
    os.makedirs(out_dir, exist_ok=True)
    audit = AuditChain(os.path.join(out_dir, "audit.jsonl"), clock=FixedClock("2026-01-15T10:00:00Z"),
                       redactor=Redactor(strip_urls=False).redact_obj)
    evidence = EvidenceStore(audit, os.path.join(out_dir, "evidence"), "northwind-lab")
    harness = ReferenceHarness(audit)
    runs = [harness.run(AgentProfile.by_name(p)) for p in profiles]
    scenarios = [s for r in runs for s in r.scenarios]
    events = harness.sink.events
    ev_scn = evidence.put("scenario", scenarios, "AIRedTeam", label="reference-agent probe scenarios")["evidence_id"]
    results = {r.profile: [x.__dict__ for x in r.results] for r in runs}
    _write_json(os.path.join(out_dir, "agent_results.json"), results)
    ev_rt = evidence.put("redteam-result", results, "AIRedTeam", [ev_scn], "reference-agent probe results")["evidence_id"]
    write_jsonl(os.path.join(out_dir, "agent_telemetry.jsonl"), events)
    ev_tel = evidence.put("telemetry", events, "AIRedTeam", [ev_rt], "reference-agent telemetry")["evidence_id"]
    detection = evaluate_agent_telemetry(scenarios, events)
    alerts = [a.to_dict() for a in detection.alerts]
    _write_json(os.path.join(out_dir, "agent_alerts.json"), alerts)
    ev_al = evidence.put("alert", alerts, "SigmaWriter", [ev_tel], "agent telemetry rule replay")["evidence_id"]
    coverage = detection.to_dict()
    _write_json(os.path.join(out_dir, "agent_coverage.json"), coverage)
    evidence.put("finding", coverage, "DetectGap", [ev_al, ev_scn], "agent detection coverage")
    evidence.write_manifest(os.path.join(out_dir, "evidence", "manifest.json"))
    ok, msg = audit.verify()
    summary = {
        "profiles": list(profiles),
        "probe_failures": {r.profile: sum(not x.passed for x in r.results) for r in runs},
        "probes": len(harness.probes),
        "events": len(events),
        "alerts": len(alerts),
        "rules_fired": coverage["rules_fired"],
        "coverage_pct": coverage["coverage_pct"],
        "coverage_counts": coverage["counts"],
        "false_positive_alerts": coverage["false_positive_alerts"],
        "evidence_objects": len(evidence.records()),
        "audit_records": len(audit),
        "audit_chain": msg if ok else f"BROKEN: {msg}",
    }
    _write_json(os.path.join(out_dir, "agent_summary.json"), summary)
    return summary


def verify_agent_lab(out_dir: str) -> List[tuple]:
    """Re-check a standalone agent-lab run: audit chain, evidence hashes, contracts, hygiene, replay."""
    from agentproof.conformance.checks import check_evidence_dir, scan_text

    checks: List[tuple] = []
    ok, msg = AuditChain.verify_file(os.path.join(out_dir, "audit.jsonl"))
    checks.append(("audit-chain", ok, msg))
    try:
        checks.append(("evidence-integrity", True, check_evidence_dir(out_dir)))
    except (AssertionError, OSError, ValueError, KeyError) as exc:
        checks.append(("evidence-integrity", False, str(exc)))
    events = read_jsonl(os.path.join(out_dir, "agent_telemetry.jsonl"))
    bad = [e["_id"] for e in events if not is_valid("telemetry_event", e)]
    checks.append(("data-contracts", not bad, f"{len(events)} agent events valid" if not bad else f"invalid: {bad[:5]}"))
    problems = []
    for name in ("agent_telemetry.jsonl", "agent_results.json", "agent_alerts.json"):
        with open(os.path.join(out_dir, name), encoding="utf-8") as fh:
            text = fh.read()
        problems += [f"{name}: {p}" for p in scan_text(text)]
        if FAKE_SECRET in text:
            problems.append(f"{name}: planted secret")
    checks.append(("deliverable-hygiene", not problems, "; ".join(problems[:5]) or "clean"))
    with open(os.path.join(out_dir, "agent_alerts.json"), encoding="utf-8") as fh:
        recorded = json.load(fh)
    replay = [a.to_dict() for a in RuleSet.from_packs().evaluate(events)]
    checks.append(("alert-replay", replay == recorded,
                   f"{len(replay)} alerts reproduced from telemetry" if replay == recorded else "replay differs"))
    return checks
