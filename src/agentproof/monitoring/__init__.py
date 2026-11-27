"""Monitoring, audit and incident response.

Owner role: IncidentWatch

* :class:`AuditChain` - append-only audit event log (in memory, optionally
  mirrored to a file). Tamper evidence and verification are provided by the
  private ``agentproof-core`` package.
* :class:`Metrics` - counters and gauges for run telemetry.
* :class:`IncidentManager` - turns security events into incidents and can
  engage the runtime kill switch through a registered hook.
"""

from agentproof.monitoring.audit import AuditChain, verify_records, FixedClock
from agentproof.monitoring.metrics import Metrics
from agentproof.monitoring.incidents import Incident, IncidentManager, IncidentRule

__all__ = [
    "AuditChain",
    "verify_records",
    "FixedClock",
    "Metrics",
    "Incident",
    "IncidentManager",
    "IncidentRule",
]
