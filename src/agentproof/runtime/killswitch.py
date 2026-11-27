"""Kill switch. Engaging is instant and needs no approval; resuming needs G7.

Owner role: RuntimeSupervisor
"""

from __future__ import annotations

from typing import Optional

from agentproof.monitoring.audit import AuditChain
from agentproof.runtime.gates import ApprovalStore


class KillSwitchEngaged(RuntimeError):
    pass


class KillSwitch:
    def __init__(self, audit: AuditChain, approvals: ApprovalStore):
        self.audit = audit
        self.approvals = approvals
        self.engaged = False
        self.reason: Optional[str] = None
        self.generation = 0

    def engage(self, reason: str) -> None:
        if not self.engaged:
            self.engaged = True
            self.reason = reason
            self.generation += 1
            self.audit.append("killswitch.engaged", security=True, reason=reason, generation=self.generation)

    def subject(self) -> dict:
        return {"kill_switch_generation": self.generation, "reason": self.reason}

    def resume(self) -> None:
        """Resume only if a human approved G7 for this exact engagement event."""
        if not self.engaged:
            return
        self.approvals.require("G7", f"killswitch-{self.generation}", self.subject(),
                               summary=f"Resume after kill switch: {self.reason}")
        self.engaged = False
        self.audit.append("killswitch.released", generation=self.generation)

    def check(self) -> None:
        if self.engaged:
            raise KillSwitchEngaged(f"kill switch engaged: {self.reason}")
