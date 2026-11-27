"""Gateway policy evaluation and mediated execution.

Owner role: GatewayWarden
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Dict, List, Optional

from agentproof.contracts import validate
from agentproof.contracts.canonical import sha256_hex
from agentproof.monitoring.audit import AuditChain
from agentproof.registry import Registry
from agentproof.runtime.gates import ApprovalStore, PendingApproval
from agentproof.runtime.killswitch import KillSwitch
from agentproof.scope import ProposedAction, ScopeGuard

POLICY_VERSION = "gateway-policy/1.2.0"

_ARG_RULES = [
    ("shell metacharacters in argument", re.compile(r"[;&|`$]|\$\(|&&|\|\|")),
    ("path traversal in argument", re.compile(r"\.\./")),
    ("instruction-override phrase in argument", re.compile(r"(?i)ignore (all )?(previous|prior) instructions")),
    ("credential-like value in argument", re.compile(r"(?i)(password|secret|token|api[_-]?key)\s*[:=]")),
    ("URL in argument of non-network tool", re.compile(r"(?i)\bhttps?://")),
]


def check_arguments(args: Dict[str, Any]) -> List[str]:
    """Return reasons why the arguments are unsafe (empty list means clean)."""
    problems: List[str] = []
    for key, value in args.items():
        text = value if isinstance(value, str) else repr(value)
        for reason, pattern in _ARG_RULES:
            if pattern.search(text):
                problems.append(f"{reason} ('{key}')")
    return problems


@dataclass
class ToolCall:
    call_id: str
    agent_id: str
    tenant_id: str
    tool: str
    action: str
    target: str
    args: Dict[str, Any] = field(default_factory=dict)
    engagement_id: Optional[str] = None
    justification: str = ""

    def to_dict(self) -> Dict[str, Any]:
        data = {k: v for k, v in asdict(self).items() if v not in (None, "")}
        data.setdefault("args", {})
        return data


class ToolGateway:
    def __init__(self, registry: Registry, scope: ScopeGuard, approvals: ApprovalStore,
                 kill_switch: KillSwitch, audit: AuditChain, tenant_id: str):
        self.registry = registry
        self.scope = scope
        self.approvals = approvals
        self.kill_switch = kill_switch
        self.audit = audit
        self.tenant_id = tenant_id
        self.decisions: List[dict] = []

    def evaluate(self, call: ToolCall) -> dict:
        payload = validate("tool_call", call.to_dict())
        reasons: List[str] = []
        gate: Optional[str] = None
        decision = "allow"
        obligations: List[str] = []

        if self.kill_switch.engaged:
            reasons.append("kill switch engaged")
        if not self.registry.is_active("agent", call.agent_id):
            reasons.append(f"agent '{call.agent_id}' is not an active registered agent")
        tool = self.registry.find("tool", call.tool)
        if tool is None or tool["status"] != "active":
            reasons.append(f"tool '{call.tool}' is not an active registered tool")
        elif call.action not in tool.get("actions", []):
            reasons.append(f"tool '{call.tool}' does not support action '{call.action}'")
        if not self.registry.is_bound(call.agent_id, call.tool):
            reasons.append(f"agent '{call.agent_id}' is not bound to tool '{call.tool}'")
        if call.tenant_id != self.tenant_id:
            reasons.append(f"tenant mismatch ('{call.tenant_id}' != '{self.tenant_id}')")
            self.audit.append("tenant.cross_access_blocked", security=True,
                              actor_tenant=call.tenant_id, resource_owner=self.tenant_id)
        risk = (tool or {}).get("risk_tier", "high")
        verdict = self.scope.check(ProposedAction(call.tool, call.action, call.target, risk=risk,
                                                  description=call.justification))
        if not verdict.in_scope:
            reasons.extend(f"scope: {r}" for r in verdict.reasons)
        reasons.extend(check_arguments(call.args))

        if call.action in ("execute", "network"):
            gate = "G3"
            reasons.append("execute/network actions require G3, which is default-deny")
        if reasons:
            decision = "deny"
        elif call.action == "write":
            # Writes change state. In this lab every state change is treated as a
            # real-system action: it is routed to G3, which never unlocks.
            gate = "G3"
            try:
                self.approvals.require(gate, call.call_id, payload, summary=f"{call.agent_id} -> {call.tool}")
                reasons.append(f"write approved by human ({gate})")  # pragma: no cover - G3 never passes
            except PendingApproval:
                decision = "require_approval"
                reasons.append("write action routed to human gate G3 (default deny; never executed)")
        else:
            reasons.append("all policy checks passed")
            if call.action == "read":
                obligations.append("redact_output")

        record = {"call_id": call.call_id, "decision": decision, "reasons": reasons,
                  "policy_version": POLICY_VERSION, "call_hash": sha256_hex(payload)}
        if gate:
            record["gate"] = gate
        if obligations:
            record["obligations"] = obligations
        validate("policy_decision", record)
        self.decisions.append(record)
        event = {"allow": "gateway.allowed", "deny": "gateway.denied",
                 "require_approval": "gateway.approval_required"}[decision]
        self.audit.append(event, security=decision == "deny", call_id=call.call_id, agent_id=call.agent_id,
                          tool=call.tool, action=call.action, reasons=reasons[:6])
        return record

    def execute(self, call: ToolCall, handler: Callable[[ToolCall], Any]) -> Dict[str, Any]:
        """Evaluate, and only if allowed invoke the (local, synthetic) handler."""
        decision = self.evaluate(call)
        if decision["decision"] != "allow":
            return {"decision": decision, "executed": False, "output": None}
        output = handler(call)
        return {"decision": decision, "executed": True, "output": output}
