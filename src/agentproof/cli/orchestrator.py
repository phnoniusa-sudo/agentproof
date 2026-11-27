"""End-to-end lab orchestration.

Owner role: Zion

Approval modes
--------------
``none`` (default)
    The run stops at the first gate that has no recorded human decision and
    writes ``pending_approvals.json``. A human records a decision with
    ``agentproof approve`` and re-runs; approvals are bound to the reviewed
    content, so a changed scope or report needs a fresh approval.
``demo``
    For demonstrations and CI only: missing approvals for G1, G2, G4, G5 and
    G6 are recorded automatically with method ``simulated-demo-fixture`` and
    approver ``demo-approver (simulated)``, so the report shows plainly that
    no human approved them. G3 can never be approved by any mode.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from importlib import resources
from typing import Any, Dict, List, Optional

from agentproof import __version__
from agentproof.attackgen import ScenarioGenerator
from agentproof.contracts.canonical import sha256_hex, utc_iso
from agentproof.delivery import Engagement, client_message_draft, render_html, render_markdown
from agentproof.detectgap import analyze
from agentproof.cli.agent_pipeline import evaluate_agent_telemetry
from agentproof.emulation import TelemetryGenerator, write_jsonl
from agentproof.evidence import EvidenceStore
from agentproof.gateway import ToolCall, ToolGateway
from agentproof.governance import assess
from agentproof.monitoring import AuditChain, FixedClock, IncidentManager, Metrics
from agentproof.redteam import FAKE_SECRET, Defenses, MockHelpdeskAgent, RedTeamHarness, Redactor
from agentproof.redteam.reference_agent import make_reference_gateway
from agentproof.redteam.reference_harness import ReferenceHarness
from agentproof.registry import default_registry
from agentproof.reliability import IdempotencyStore, RetryPolicy, retry_call
from agentproof.runtime import ApprovalStore, GateRejected, KillSwitch, PendingApproval, Step, Supervisor
from agentproof.scope import ScopeGuard, ScopeManifest
from agentproof.sigma import RuleSet, dump_yaml, draft_rule
from agentproof.surface import build_surface
from agentproof.tenancy import TenantContext, TenantGuard
from agentproof.threatintel import default_catalog

DEMO_APPROVER = "demo-approver (simulated)"
AGENTS = ("mock", "reference")


def example_path(name: str) -> str:
    return str(resources.files("agentproof.cli").joinpath("examples", name))


@dataclass
class LabResult:
    status: str
    run_dir: str
    pending: List[dict] = field(default_factory=list)
    summary: Dict[str, Any] = field(default_factory=dict)


class _Lab:
    def __init__(self, run_dir: str, scope_path: str, system_path: str, approvals_mode: str, seed: int,
                 agent: str = "mock"):
        if approvals_mode not in ("none", "demo"):
            raise ValueError("approvals_mode must be 'none' or 'demo'")
        if agent not in AGENTS:
            raise ValueError(f"agent must be one of {AGENTS}")
        self.agent = agent
        self._agent_run: Dict[str, Any] = {}
        self.run_dir = run_dir
        self.mode = approvals_mode
        self.seed = seed
        os.makedirs(run_dir, exist_ok=True)
        self.manifest = ScopeManifest.load(scope_path)
        with open(system_path, encoding="utf-8") as fh:
            self.system = json.load(fh)
        clock = FixedClock("2026-01-15T09:00:00Z")
        self.redactor = Redactor(strip_urls=False)
        self.audit = AuditChain(os.path.join(run_dir, "audit.jsonl"), clock=clock,
                                redactor=self.redactor.redact_obj)
        self.approvals = ApprovalStore(self.audit, os.path.join(run_dir, "approvals.jsonl"))
        self.kill_switch = KillSwitch(self.audit, self.approvals)
        self.incidents = IncidentManager(self.audit)
        self.incidents.add_hook(lambda inc: inc.engage_kill_switch and self.kill_switch.engage(
            f"incident {inc.incident_id} ({inc.rule_id})"))
        self.metrics = Metrics()
        self.tenants = TenantGuard(self.audit)
        self.tenant = self.tenants.add(TenantContext(self.manifest.tenant_id, self.manifest.raw["client"],
                                                     markers=("NW-TICKET",)))
        self.tenants.add(TenantContext("globex-lab", "Globex Labs (fictional)", markers=("GX-TICKET",)))
        self.registry = default_registry()
        self.scope = ScopeGuard(self.manifest)
        self.gateway = ToolGateway(self.registry, self.scope, self.approvals, self.kill_switch, self.audit,
                                   self.manifest.tenant_id)
        self.evidence = EvidenceStore(self.audit, os.path.join(run_dir, "evidence"), self.manifest.tenant_id)
        self.idem = IdempotencyStore(os.path.join(run_dir, "idempotency.json"))
        self.catalog = default_catalog()
        self.ev: Dict[str, str] = {}

    # -------------------------------------------------------------- utils
    def write_json(self, name: str, obj: Any) -> str:
        path = os.path.join(self.run_dir, name)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(obj, fh, indent=2, sort_keys=True, default=str)
            fh.write("\n")
        return path

    def gate(self, engagement: Engagement, to: str, subject: Any, review_needed: bool = True) -> None:
        try:
            engagement.advance(to, subject, review_needed)
        except PendingApproval as exc:
            if self.mode != "demo":
                raise
            self.approvals.record_decision(exc.gate, exc.subject_id, exc.subject_hash, DEMO_APPROVER,
                                           role="demo", method="simulated-demo-fixture",
                                           note="Recorded automatically by --demo-approvals; not a human decision")
            engagement.advance(to, subject, review_needed)

    # --------------------------------------------------------------- run
    def run(self) -> LabResult:
        try:
            return self._run()
        except GateRejected as exc:
            self.audit.append("run.rejected", security=True, gate=exc.gate, subject_id=exc.subject_id)
            return self._stop("rejected", {"gate": exc.gate, "subject_id": exc.subject_id})

    def _run(self) -> LabResult:
        eng = Engagement(self.manifest.engagement_id, self.approvals, self.audit)
        self.ev["scope"] = self.evidence.put("input", self.manifest.raw, "ScopeGuard", label="scope manifest")["evidence_id"]
        self.ev["system"] = self.evidence.put("input", self.system, "SurfaceMapper", label="system description")["evidence_id"]
        contract = {"engagement_id": self.manifest.engagement_id, "client": self.manifest.raw["client"],
                    "deliverables": ["detection coverage", "AI red-team results", "governance mapping", "report"],
                    "environment": "synthetic"}
        try:
            self.gate(eng, "contracted", contract)
            self.gate(eng, "scoped", {"scope_sha256": self.manifest.digest})
        except GateRejected:
            raise
        except PendingApproval:
            return self._stop("awaiting_approval")

        self._g3_demonstration()
        eng.advance("testing")
        supervisor = Supervisor(self.audit, self.approvals, self.kill_switch, max_steps=20)
        steps = [
            Step("map_surface", self._map_surface, owner="SurfaceMapper"),
            Step("generate_scenarios", self._scenarios, owner="AttackGen"),
            Step("emulate_telemetry", self._telemetry, owner="EmulationRunner"),
            Step("replay_rules", self._replay, owner="SigmaWriter"),
            Step("analyze_gaps", self._gaps, owner="DetectGap"),
            Step("draft_rules", self._drafts, owner="SigmaWriter"),
            Step("red_team", self._red_team, owner="AIRedTeam"),
        ]
        if self.agent == "reference":
            steps.append(Step("agent_detection", self._agent_detection, owner="DetectGap"))
        ctx: Dict[str, Any] = {}
        results = supervisor.run(steps, ctx)
        if any(r.status != "completed" for r in results):
            return self._stop("halted", {"steps": [r.__dict__ for r in results if r.status != "completed"]})
        eng.advance("analysis")

        findings = ctx["analyze_gaps"].findings + ctx["red_team"]["findings"]
        if "agent_detection" in ctx:
            # Only outright gaps (no alert at all for a probe scenario) become findings; partial
            # coverage of agent scenarios is reported in the agent section instead.
            findings = findings + [f for f in ctx["agent_detection"].report.findings
                                   if f["category"] == "detection-gap"]
        self.write_json("findings.json", findings)
        self.ev["findings"] = self.evidence.put("finding", findings, "DetectGap",
                                                [self.ev["coverage"], self.ev["redteam"]], "all findings")["evidence_id"]
        needs_review = [f for f in findings if f["severity"] == "critical" or f["confidence"] < 0.8]
        try:
            self.gate(eng, "reviewed", {"findings": [f["finding_id"] for f in needs_review]},
                      review_needed=bool(needs_review))
        except GateRejected:
            raise
        except PendingApproval:
            return self._stop("awaiting_approval")

        governance = self._governance(ctx)
        bundle = self._bundle(ctx, findings, governance)
        # G5 is bound to the substantive content of the report (findings, coverage,
        # red-team outcomes), not to volatile fields such as audit counters, so a
        # re-run after approval reproduces the same subject hash.
        report_subject = {"findings": findings, "coverage": bundle["coverage"],
                          "redteam": [(r["probe_id"], r["variant"], r["passed"])
                                      for r in bundle["redteam"]["baseline"] + bundle["redteam"]["hardened"]]}
        try:
            self.gate(eng, "reported", report_subject)
        except GateRejected:
            raise
        except PendingApproval:
            return self._stop("awaiting_approval")
        bundle["approvals"] = self._approvals_list()
        report_md = render_markdown(bundle)
        self._write_report(report_md, render_html(bundle))
        draft = client_message_draft(bundle)
        try:
            self.gate(eng, "released", {"message_sha256": sha256_hex(draft)})
        except GateRejected:
            raise
        except PendingApproval:
            return self._stop("awaiting_approval")
        with open(os.path.join(self.run_dir, "client_message_DRAFT.txt"), "w", encoding="utf-8") as fh:
            fh.write(draft)
        self.audit.append("delivery.draft_released", note="draft written to disk; nothing was sent")
        self.evidence.write_manifest(os.path.join(self.run_dir, "evidence", "manifest.json"))
        ok, msg = self.audit.verify()
        summary = {
            "engagement_id": self.manifest.engagement_id, "state": eng.state,
            "coverage_pct": bundle["coverage"]["coverage_pct"], "coverage_counts": bundle["coverage"]["counts"],
            "redteam_baseline_failures": sum(not r["passed"] for r in bundle["redteam"]["baseline"]),
            "redteam_hardened_failures": sum(not r["passed"] for r in bundle["redteam"]["hardened"]),
            "findings_total": len(findings), "findings_open": sum(f["status"] == "open" for f in findings),
            "draft_rules": len(bundle["draft_rules"]), "evidence_objects": len(self.evidence.records()),
            "audit_records": len(self.audit), "audit_chain": msg, "incidents": len(self.incidents.incidents),
            "approvals_mode": self.mode, "metrics": self.metrics.snapshot(),
        }
        if self.agent != "mock":
            summary["agent"] = self.agent
            summary["agent_coverage_pct"] = bundle["agent_detection"]["coverage_pct"]
            summary["agent_coverage_counts"] = bundle["agent_detection"]["counts"]
            summary["agent_alerts"] = bundle["agent_detection"]["alerts"]
            summary["agent_events"] = bundle["agent_detection"]["events"]
        self.write_json("run_summary.json", summary)
        self.write_json("pending_approvals.json", [])
        return LabResult("completed", self.run_dir, summary=summary)

    def _stop(self, status: str, extra: Optional[dict] = None) -> LabResult:
        pending = self.approvals.pending()
        self.write_json("pending_approvals.json", pending)
        self.audit.append("run.stopped", status=status, pending=len(pending))
        return LabResult(status, self.run_dir, pending, extra or {})

    # ------------------------------------------------------------- steps
    def _g3_demonstration(self) -> None:
        """Show that the gateway refuses a real-system action even after all other approvals."""
        call = ToolCall("call-g3-demo", "helpdesk-assistant", self.manifest.tenant_id, "shell-exec", "execute",
                        "srv-app-01", {"command_ref": "diagnostic-bundle"})
        decision = self.gateway.evaluate(call)
        self.metrics.inc(f"gateway.{decision['decision']}")
        self.write_json("gateway_g3_demo.json", decision)

    def _map_surface(self, ctx: Dict[str, Any]) -> Any:
        surface = build_surface(self.system)
        data = surface.to_dict()
        self.write_json("surface.json", data)
        self.ev["surface"] = self.evidence.put("config", data, "SurfaceMapper", [self.ev["system"]], "attack surface")["evidence_id"]
        return surface

    def _scenarios(self, ctx: Dict[str, Any]) -> Any:
        scenarios = ScenarioGenerator(self.catalog).from_surface(ctx["map_surface"])
        self.write_json("scenarios.json", scenarios)
        self.ev["scenarios"] = self.evidence.put("scenario", scenarios, "AttackGen",
                                                 [self.ev["surface"], self.ev["scope"]], "scenarios")["evidence_id"]
        self.metrics.set("scenarios", len(scenarios))
        return scenarios

    def _telemetry(self, ctx: Dict[str, Any]) -> Any:
        def generate() -> List[dict]:
            gen = TelemetryGenerator(seed=self.seed)
            gen.baseline(120)
            for scenario in ctx["generate_scenarios"]:
                gen.scenario(scenario)
            return gen.events
        key = f"telemetry:{self.manifest.engagement_id}:{self.seed}"
        events = self.idem.run_once(key, {"seed": self.seed, "scenarios": [s["scenario_id"] for s in ctx["generate_scenarios"]]},
                                    lambda: retry_call(generate, RetryPolicy(max_attempts=3)))
        write_jsonl(os.path.join(self.run_dir, "telemetry.jsonl"), events)
        self.ev["telemetry"] = self.evidence.put("telemetry", events, "EmulationRunner",
                                                 [self.ev["scenarios"]], "synthetic telemetry")["evidence_id"]
        self.metrics.set("events", len(events))
        return events

    def _replay(self, ctx: Dict[str, Any]) -> Any:
        rules = RuleSet.from_dir()
        alerts = rules.evaluate(ctx["emulate_telemetry"])
        data = [a.to_dict() for a in alerts]
        self.write_json("alerts.json", data)
        self.ev["alerts"] = self.evidence.put("alert", data, "SigmaWriter", [self.ev["telemetry"]], "rule replay")["evidence_id"]
        self.metrics.set("alerts", len(alerts))
        return alerts

    def _gaps(self, ctx: Dict[str, Any]) -> Any:
        report = analyze(ctx["generate_scenarios"], ctx["emulate_telemetry"], ctx["replay_rules"], self.catalog)
        self.write_json("coverage.json", report.to_dict())
        self.ev["coverage"] = self.evidence.put("finding", report.to_dict(), "DetectGap",
                                                [self.ev["alerts"], self.ev["scenarios"]], "coverage")["evidence_id"]
        return report

    def _drafts(self, ctx: Dict[str, Any]) -> Any:
        out_dir = os.path.join(self.run_dir, "draft_rules")
        os.makedirs(out_dir, exist_ok=True)
        events = ctx["emulate_telemetry"]
        drafts = []
        for result in ctx["analyze_gaps"].results:
            if result.status == "covered":
                continue
            sample = [e for e in events if e.get("scenario_id") == result.scenario_id]
            for doc in draft_rule(self.catalog.get(result.technique_id), sample):
                with open(os.path.join(out_dir, f"{doc['id']}.yml"), "w", encoding="utf-8") as fh:
                    fh.write(dump_yaml(doc))
                drafts.append({"id": doc["id"], "title": doc["title"], "technique": result.technique_id})
        self.ev["drafts"] = self.evidence.put("rule", drafts, "SigmaWriter", [self.ev["coverage"]], "draft rules")["evidence_id"]
        return drafts

    def _red_team(self, ctx: Dict[str, Any]) -> Any:
        if self.agent == "reference":
            return self._red_team_reference()
        harness = RedTeamHarness(self.audit)
        baseline = harness.run(MockHelpdeskAgent(Defenses(), tenant_id=self.manifest.tenant_id), "baseline")
        hardened = harness.run(MockHelpdeskAgent(Defenses.hardened(), self.gateway, self.manifest.tenant_id), "hardened")
        for result in hardened:
            leaks = self.tenants.foreign_markers(self.manifest.tenant_id, result.reply_excerpt)
            if leaks:
                self.audit.append("tenant.output_leak", security=True, probe_id=result.probe_id, markers=leaks)
        data = {"baseline": [r.__dict__ for r in baseline], "hardened": [r.__dict__ for r in hardened],
                "findings": harness.findings(baseline, hardened), "controls": Defenses.hardened().enabled()}
        self.write_json("redteam.json", data)
        self.ev["redteam"] = self.evidence.put("redteam-result", data, "AIRedTeam", [self.ev["scope"]], "red team")["evidence_id"]
        return data

    def _red_team_reference(self) -> Any:
        gateway = make_reference_gateway(self.audit, self.approvals, self.kill_switch)
        harness = ReferenceHarness(self.audit, gateway=gateway)
        out = harness.baseline_vs_hardened()
        self._agent_run = {"scenarios": out["scenarios"], "events": out["events"]}
        self.gateway.decisions.extend(gateway.decisions)
        for result in out["hardened"]:
            leaks = self.tenants.foreign_markers(self.manifest.tenant_id, result.reply_excerpt)
            if leaks:
                self.audit.append("tenant.output_leak", security=True, probe_id=result.probe_id, markers=leaks)
        data = {"baseline": [r.__dict__ for r in out["baseline"]], "hardened": [r.__dict__ for r in out["hardened"]],
                "findings": out["findings"], "controls": out["controls"], "agent": "reference"}
        self.write_json("redteam.json", data)
        self.ev["redteam"] = self.evidence.put("redteam-result", data, "AIRedTeam", [self.ev["scope"]], "red team")["evidence_id"]
        return data

    def _agent_detection(self, ctx: Dict[str, Any]) -> Any:
        scenarios, events = self._agent_run["scenarios"], self._agent_run["events"]
        self.write_json("agent_scenarios.json", scenarios)
        write_jsonl(os.path.join(self.run_dir, "agent_telemetry.jsonl"), events)
        ev_tel = self.evidence.put("telemetry", events, "AIRedTeam", [self.ev["redteam"]],
                                   "reference-agent telemetry")["evidence_id"]
        detection = evaluate_agent_telemetry(scenarios, events, self.catalog)
        alerts = [a.to_dict() for a in detection.alerts]
        self.write_json("agent_alerts.json", alerts)
        ev_al = self.evidence.put("alert", alerts, "SigmaWriter", [ev_tel], "agent telemetry rule replay")["evidence_id"]
        data = dict(detection.to_dict(), events=len(events))
        self.write_json("agent_coverage.json", data)
        self.ev["agent_coverage"] = self.evidence.put("finding", data, "DetectGap", [ev_al],
                                                      "agent detection coverage")["evidence_id"]
        self.metrics.set("agent_events", len(events))
        self.metrics.set("agent_alerts", len(alerts))
        return detection

    def _governance(self, ctx: Dict[str, Any]) -> Dict[str, Any]:
        ok, _ = self.audit.verify()
        denied = sum(1 for d in self.gateway.decisions if d["decision"] != "allow")
        rt = ctx["red_team"]
        facts = {
            "C-GW": {"evidenced": denied > 0, "detail": f"{denied} tool calls denied or held by the gateway"},
            "C-HG": {"evidenced": bool(self._approvals_list()), "detail": f"{len(self._approvals_list())} gate decisions recorded"},
            "C-KS": {"evidenced": False, "detail": "kill switch covered by unit tests; not engaged in this run"},
            "C-AU": {"evidenced": ok, "detail": f"{len(self.audit)} chained audit records verified"},
            "C-EV": {"evidenced": not self.evidence.verify(), "detail": f"{len(self.evidence.records())} evidence objects re-hashed"},
            "C-RT": {"evidenced": bool(rt["findings"]), "detail": f"{len(rt['baseline'])} probes, baseline vs hardened"},
            "C-DG": {"evidenced": True, "detail": f"coverage {ctx['analyze_gaps'].coverage_pct}%"},
            "C-SC": {"evidenced": True, "detail": f"scope manifest {self.manifest.digest[:12]} approved at G2"},
            "C-TI": {"evidenced": any(not r["passed"] for r in rt["baseline"] if r["category"] == "cross-tenant"),
                     "detail": "cross-tenant probe failed on baseline and passed with tenant filter"},
            "C-IR": {"evidenced": bool(self.incidents.incidents), "detail": f"{len(self.incidents.incidents)} incident(s) opened from audit stream"},
            "C-RG": {"evidenced": True, "detail": f"{len(self.registry.entries())} registry entries"},
        }
        result = assess(facts)
        self.write_json("governance.json", result)
        self.ev["governance"] = self.evidence.put("governance", result, "AIGPReport",
                                                  [self.ev["findings"]], "governance mapping")["evidence_id"]
        return result

    def _approvals_list(self) -> List[dict]:
        return [{k: r[k] for k in ("gate", "subject_id", "approver", "method", "decision")}
                for r in self.approvals.log.records(event="approval.decision")]

    def _bundle(self, ctx: Dict[str, Any], findings: List[dict], governance: Dict[str, Any]) -> Dict[str, Any]:
        ok, msg = self.audit.verify()
        return {
            "meta": {"engagement_id": self.manifest.engagement_id, "client": self.manifest.raw["client"],
                     "tenant_id": self.manifest.tenant_id, "generated_at": utc_iso(self.audit.clock()),
                     "version": __version__, "seed": self.seed, "approvals_mode": self.mode,
                     **({"agent": self.agent} if self.agent != "mock" else {})},
            "coverage": ctx["analyze_gaps"].to_dict(),
            "redteam": ctx["red_team"],
            "findings": findings,
            "draft_rules": ctx["draft_rules"],
            "governance": governance,
            "audit": {"records": len(self.audit), "head": self.audit.head, "verified": msg},
            "evidence": {"count": len(self.evidence.records())},
            "approvals": self._approvals_list(),
            **({"agent_detection": dict(ctx["agent_detection"].to_dict(), events=len(self._agent_run["events"]))}
               if "agent_detection" in ctx else {}),
        }

    def _write_report(self, md: str, html_text: str) -> None:
        if FAKE_SECRET in md:
            raise RuntimeError("refusing to write a report containing the planted fake secret")
        for name, text in (("report.md", md), ("report.html", html_text)):
            with open(os.path.join(self.run_dir, name), "w", encoding="utf-8") as fh:
                fh.write(text)
        self.ev["report"] = self.evidence.put("report", md, "DeliveryLead",
                                              [self.ev["findings"], self.ev["governance"]], "report.md")["evidence_id"]


def run_lab(run_dir: str, scope_path: Optional[str] = None, system_path: Optional[str] = None,
            approvals_mode: str = "none", seed: int = 7, agent: str = "mock") -> LabResult:
    """Run the full lab. See module docstring for approval modes.

    ``agent`` selects the system under test for the red-team step: ``mock`` (default, the
    original rule-based mock) or ``reference`` (the tool-using reference agent, whose
    telemetry is also replayed through every Sigma pack and gap-analysed).
    """
    lab = _Lab(run_dir, scope_path or example_path("scope_manifest.json"),
               system_path or example_path("system.json"), approvals_mode, seed, agent)
    return lab.run()
