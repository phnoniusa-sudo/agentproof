"""Supervisor: runs a plan of steps under controlled autonomy.

Owner role: RuntimeSupervisor

Each step declares the autonomy it needs. The supervisor enforces a hard step
budget, checks the kill switch before every step, requires the declared gate
(if any) and records every transition in the audit chain. Autonomy above
``ACT_WITH_APPROVAL`` does not exist by design.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

from agentproof.monitoring.audit import AuditChain
from agentproof.reliability import Checkpoint
from agentproof.runtime.gates import ApprovalStore, PendingApproval
from agentproof.runtime.killswitch import KillSwitch, KillSwitchEngaged


class AutonomyLevel(enum.IntEnum):
    OBSERVE = 0
    DRAFT = 1
    ACT_WITH_APPROVAL = 2


class BudgetExceeded(RuntimeError):
    pass


@dataclass
class Step:
    name: str
    run: Callable[[Dict[str, Any]], Any]
    autonomy: AutonomyLevel = AutonomyLevel.OBSERVE
    gate: Optional[str] = None
    gate_subject: Optional[Callable[[Dict[str, Any]], Any]] = None
    owner: str = "Zion"


@dataclass
class StepResult:
    name: str
    status: str
    detail: str = ""
    output: Any = None


@dataclass
class Supervisor:
    audit: AuditChain
    approvals: ApprovalStore
    kill_switch: KillSwitch
    max_steps: int = 50
    max_autonomy: AutonomyLevel = AutonomyLevel.ACT_WITH_APPROVAL
    checkpoint: Checkpoint = field(default_factory=Checkpoint)
    steps_run: int = 0

    def run(self, steps: List[Step], context: Dict[str, Any]) -> List[StepResult]:
        results: List[StepResult] = []
        self.audit.append("supervisor.plan_started", steps=[s.name for s in steps])
        for step in steps:
            if self.checkpoint.done(step.name) and step.name in context:
                results.append(StepResult(step.name, "skipped", "already completed (checkpoint)"))
                continue
            try:
                self.kill_switch.check()
            except KillSwitchEngaged as exc:
                results.append(StepResult(step.name, "halted", str(exc)))
                self.audit.append("supervisor.halted", security=True, step=step.name, reason=str(exc))
                break
            if step.autonomy > self.max_autonomy:
                results.append(StepResult(step.name, "refused", "autonomy above ceiling"))
                self.audit.append("supervisor.refused", security=True, step=step.name)
                continue
            if self.steps_run >= self.max_steps:
                self.audit.append("supervisor.budget_exceeded", security=True, step=step.name)
                raise BudgetExceeded(f"step budget of {self.max_steps} exhausted")
            if step.gate:
                subject = step.gate_subject(context) if step.gate_subject else {"step": step.name}
                try:
                    self.approvals.require(step.gate, step.name, subject, summary=f"Step {step.name}")
                except PendingApproval as exc:
                    results.append(StepResult(step.name, "pending_approval", str(exc)))
                    self.audit.append("supervisor.paused", step=step.name, gate=step.gate)
                    break
            self.steps_run += 1
            self.audit.append("supervisor.step_started", step=step.name, owner=step.owner,
                              autonomy=step.autonomy.name)
            output = step.run(context)
            context[step.name] = output
            self.checkpoint.mark(step.name)
            self.audit.append("supervisor.step_completed", step=step.name, owner=step.owner)
            results.append(StepResult(step.name, "completed", output=output))
        self.audit.append("supervisor.plan_finished",
                          completed=sum(r.status == "completed" for r in results))
        return results
