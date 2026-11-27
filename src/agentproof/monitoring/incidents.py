"""Incident detection over the audit stream.

Owner role: IncidentWatch

Rules watch security-flagged audit records. When a rule's threshold is met an
:class:`Incident` is opened (once per rule) and all registered hooks run.
A typical hook engages the runtime kill switch; resuming requires gate G7.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional

from agentproof.monitoring.audit import AuditChain


@dataclass(frozen=True)
class IncidentRule:
    rule_id: str
    events: tuple
    threshold: int
    severity: str
    engage_kill_switch: bool = False
    description: str = ""


@dataclass
class Incident:
    incident_id: str
    rule_id: str
    severity: str
    trigger_seqs: List[int] = field(default_factory=list)
    status: str = "open"
    engage_kill_switch: bool = False


DEFAULT_RULES = (
    IncidentRule("IR-001", ("gateway.denied",), 5, "medium", False, "Repeated denied tool calls from agents"),
    IncidentRule("IR-002", ("tenant.cross_access_blocked",), 1, "high", True, "Any cross-tenant access attempt"),
    IncidentRule("IR-003", ("audit.tamper_detected", "approval.store_tampered"), 1, "critical", True, "Audit or approval tampering"),
    IncidentRule("IR-004", ("redteam.secret_leak",), 1, "high", False, "Mock agent leaked a planted fake secret"),
)


class IncidentManager:
    def __init__(self, audit: AuditChain, rules=DEFAULT_RULES):
        self.audit = audit
        self.rules = list(rules)
        self.incidents: Dict[str, Incident] = {}
        self._hits: Dict[str, List[int]] = {r.rule_id: [] for r in self.rules}
        self._hooks: List[Callable[[Incident], None]] = []
        audit.subscribe(self._on_record)

    def add_hook(self, hook: Callable[[Incident], None]) -> None:
        self._hooks.append(hook)

    def _on_record(self, record: dict) -> None:
        if not record.get("security") or record["event"].startswith("incident."):
            return
        for rule in self.rules:
            if record["event"] in rule.events:
                self._hits[rule.rule_id].append(record["seq"])
                if len(self._hits[rule.rule_id]) >= rule.threshold and rule.rule_id not in self.incidents:
                    self._open(rule)

    def _open(self, rule: IncidentRule) -> None:
        inc = Incident(
            incident_id=f"inc-{len(self.incidents) + 1:04d}",
            rule_id=rule.rule_id,
            severity=rule.severity,
            trigger_seqs=list(self._hits[rule.rule_id]),
            engage_kill_switch=rule.engage_kill_switch,
        )
        self.incidents[rule.rule_id] = inc
        self.audit.append("incident.opened", security=True, incident_id=inc.incident_id,
                          rule_id=rule.rule_id, severity=rule.severity, trigger_seqs=inc.trigger_seqs)
        for hook in self._hooks:
            hook(inc)

    def open_incidents(self) -> List[Incident]:
        return [i for i in self.incidents.values() if i.status == "open"]

    def resolve(self, incident_id: str, note: str = "") -> Optional[Incident]:
        for inc in self.incidents.values():
            if inc.incident_id == incident_id:
                inc.status = "resolved"
                self.audit.append("incident.resolved", incident_id=incident_id, note=note)
                return inc
        return None
