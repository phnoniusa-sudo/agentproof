"""Agent runtime: supervisor, human approval gates G1-G7, kill switch.

Owner role: RuntimeSupervisor

* Approvals are bound to the exact subject a human reviewed. Changing the
  subject after approval invalidates the approval.
* Approval records live in their own tamper-evident log. If that log fails
  verification, *no* approval is trusted.
* G3 (action on a real system) is default-deny and can never be unlocked:
  the lab has no real-system executor.
* The kill switch halts the supervisor; resuming requires a G7 approval.
"""

from agentproof.runtime.gates import (
    GATES,
    APPROVAL_METHODS,
    ApprovalStore,
    PendingApproval,
    GateRejected,
)
from agentproof.runtime.killswitch import KillSwitch, KillSwitchEngaged
from agentproof.runtime.supervisor import AutonomyLevel, Step, StepResult, Supervisor, BudgetExceeded

__all__ = [
    "GATES",
    "APPROVAL_METHODS",
    "ApprovalStore",
    "PendingApproval",
    "GateRejected",
    "KillSwitch",
    "KillSwitchEngaged",
    "AutonomyLevel",
    "Step",
    "StepResult",
    "Supervisor",
    "BudgetExceeded",
]
