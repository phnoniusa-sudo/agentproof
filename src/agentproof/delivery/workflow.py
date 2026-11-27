"""Gate-guarded engagement state machine.

Owner role: DeliveryLead
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from agentproof.monitoring.audit import AuditChain
from agentproof.runtime.gates import ApprovalStore

STATES = ("intake", "contracted", "scoped", "testing", "analysis", "reviewed", "reported", "released")

# (from, to) -> gate required (None = no gate)
TRANSITIONS: Dict[Tuple[str, str], Optional[str]] = {
    ("intake", "contracted"): "G1",
    ("contracted", "scoped"): "G2",
    ("scoped", "testing"): None,
    ("testing", "analysis"): None,
    ("analysis", "reviewed"): "G4",
    ("reviewed", "reported"): "G5",
    ("reported", "released"): "G6",
}


class InvalidTransition(RuntimeError):
    pass


class Engagement:
    def __init__(self, engagement_id: str, approvals: ApprovalStore, audit: AuditChain):
        self.engagement_id = engagement_id
        self.approvals = approvals
        self.audit = audit
        self.state = "intake"
        self.history: List[str] = ["intake"]

    def advance(self, to: str, subject: Any = None, review_needed: bool = True) -> str:
        """Move to ``to``; raises PendingApproval if the guarding gate is not approved.

        G4 is conditional: when no finding needs human review the orchestrator
        passes ``review_needed=False`` and the skip is recorded in the audit log.
        """
        key = (self.state, to)
        if key not in TRANSITIONS:
            raise InvalidTransition(f"cannot move from {self.state!r} to {to!r}")
        gate = TRANSITIONS[key]
        if gate == "G4" and not review_needed:
            self.audit.append("gate.not_required", gate=gate, engagement_id=self.engagement_id,
                              reason="no critical or low-confidence findings")
            gate = None
        if gate:
            self.approvals.require(gate, f"{self.engagement_id}:{gate}", subject if subject is not None else {},
                                   summary=f"{self.engagement_id}: {self.state} -> {to}")
        self.audit.append("engagement.transition", engagement_id=self.engagement_id,
                          from_state=self.state, to_state=to, gate=gate)
        self.state = to
        self.history.append(to)
        return to

    def next_state(self) -> Optional[str]:
        for (src, dst) in TRANSITIONS:
            if src == self.state:
                return dst
        return None
