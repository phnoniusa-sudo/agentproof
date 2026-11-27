"""Human approval gates G1-G7.

Owner role: RuntimeSupervisor
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from agentproof.contracts import validate
from agentproof.contracts.canonical import sha256_hex
from agentproof.monitoring.audit import AuditChain

GATES: Dict[str, str] = {
    "G1": "Engagement contract approval",
    "G2": "Scope and rules-of-engagement approval",
    "G3": "Any action on a real system (default deny; no executor exists)",
    "G4": "Review of critical or low-confidence findings",
    "G5": "Final report sign-off",
    "G6": "Client communication release (drafts only; the lab never sends)",
    "G7": "Resume after kill switch / incident",
}

APPROVAL_METHODS = ("human-cli", "simulated-demo-fixture", "simulated-test-fixture")


class PendingApproval(Exception):
    def __init__(self, gate: str, subject_id: str, subject_hash: str, reason: str):
        super().__init__(f"{gate} pending for {subject_id}: {reason}")
        self.gate = gate
        self.subject_id = subject_id
        self.subject_hash = subject_hash
        self.reason = reason


class GateRejected(PendingApproval):
    pass


class ApprovalStore:
    """Read/write access to approval decisions.

    ``require`` is the only call runtime code makes. ``record_decision`` is
    meant for human-facing entry points (the ``approve`` CLI command) and
    clearly labelled fixtures; every record states its ``method``.
    """

    def __init__(self, audit: AuditChain, path: Optional[str] = None, clock=None):
        self.audit = audit
        self.log = AuditChain(path=path, clock=clock or audit.clock)
        self._pending: Dict[tuple, dict] = {}

    # ---------------------------------------------------------------- read
    def _trusted_records(self) -> List[dict]:
        ok, msg = self.log.verify()
        if not ok:
            self.audit.append("approval.store_tampered", security=True, detail=msg)
            return []
        return self.log.records(event="approval.decision")

    def find(self, gate: str, subject_id: str, subject_hash: str) -> Optional[dict]:
        for rec in reversed(self._trusted_records()):
            if (rec["gate"], rec["subject_id"], rec["subject_hash"]) == (gate, subject_id, subject_hash):
                return rec
        return None

    def pending(self) -> List[dict]:
        decided = {(r["gate"], r["subject_id"], r["subject_hash"]) for r in self._trusted_records()}
        return [p for k, p in self._pending.items() if k not in decided]

    def require(self, gate: str, subject_id: str, subject: Any, summary: str = "") -> dict:
        """Return the approval record, or raise :class:`PendingApproval`."""
        if gate not in GATES:
            raise ValueError(f"unknown gate {gate!r}")
        digest = sha256_hex(subject)
        rec = self.find(gate, subject_id, digest)
        if gate == "G3":
            self.audit.append("gate.blocked", security=True, gate=gate, subject_id=subject_id,
                              reason="G3 is default-deny; no real-system executor exists")
            raise PendingApproval(gate, subject_id, digest, "real-system actions are never executed")
        if rec and rec["decision"] == "approve":
            self.audit.append("gate.passed", gate=gate, subject_id=subject_id, subject_hash=digest,
                              approver=rec["approver"], method=rec["method"], approval_seq=rec["seq"])
            return rec
        if rec and rec["decision"] == "reject":
            self.audit.append("gate.rejected", security=True, gate=gate, subject_id=subject_id)
            raise GateRejected(gate, subject_id, digest, "rejected by approver")
        self._pending[(gate, subject_id, digest)] = {
            "gate": gate, "gate_name": GATES[gate], "subject_id": subject_id,
            "subject_hash": digest, "summary": summary[:300],
        }
        self.audit.append("gate.pending", gate=gate, subject_id=subject_id, subject_hash=digest)
        raise PendingApproval(gate, subject_id, digest, "awaiting human approval")

    # --------------------------------------------------------------- write
    def record_decision(self, gate: str, subject_id: str, subject_hash: str, approver: str,
                        role: str, method: str, decision: str = "approve", note: str = "") -> dict:
        record = {"gate": gate, "subject_id": subject_id, "subject_hash": subject_hash,
                  "decision": decision, "approver": approver, "role": role, "method": method}
        if note:
            record["note"] = note
        validate("approval_record", record)
        if gate not in GATES:
            raise ValueError(f"unknown gate {gate!r}")
        entry = self.log.append("approval.decision", **record)
        self.audit.append("approval.recorded", gate=gate, subject_id=subject_id, decision=decision,
                          approver=approver, method=method, approval_seq=entry["seq"])
        return entry
