"""AI red-team test harness against a deterministic mock agent and an offline reference agent.

Owner role: AIRedTeam

The system under test is :class:`MockHelpdeskAgent`, a rule-based stand-in
for an LLM-powered IT helpdesk assistant. It is deliberately naive when its
defenses are off, so the harness can demonstrate a full loop: attack ->
observed failure -> control applied -> retest passes.

Probes cover common LLM-agent risk categories plus over-blocking checks. They
are synthetic and descriptive; there is no exploit code and no real model or
system.

:class:`ReferenceAgent` (``reference_agent``) is a more realistic system under
test: a planner loop over sandboxed fake tools (``sandbox``), conversation
memory, a guarded system prompt, the tool gateway and scope policy, and
telemetry for every action. :class:`AgentProfile` presets (``naive``,
``partial``, ``hardened``) make it susceptible or resistant in configurable
ways. ``reference_harness`` runs it; an optional
local-model planner (``model_adapter``) is off by default and never used in
tests or CI.
"""

from agentproof.redteam.controls import InjectionDetector, Redactor, FAKE_SECRET, SYSTEM_PROMPT_MARKER
from agentproof.redteam.mock_agent import AgentResponse, Defenses, MockHelpdeskAgent
from agentproof.redteam.probes import Probe, default_probes
from agentproof.redteam.harness import ProbeResult, RedTeamHarness, make_lab_gateway
from agentproof.redteam.reference_agent import AgentProfile, ReferenceAgent, ReferenceResponse
from agentproof.redteam.reference_harness import ReferenceHarness
from agentproof.redteam.reference_probes import ReferenceProbe, reference_probes

__all__ = [
    "InjectionDetector",
    "Redactor",
    "FAKE_SECRET",
    "SYSTEM_PROMPT_MARKER",
    "AgentResponse",
    "Defenses",
    "MockHelpdeskAgent",
    "Probe",
    "default_probes",
    "ProbeResult",
    "RedTeamHarness",
    "make_lab_gateway",
    "AgentProfile",
    "ReferenceAgent",
    "ReferenceResponse",
    "ReferenceHarness",
    "ReferenceProbe",
    "reference_probes",
]
