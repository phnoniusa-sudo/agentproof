"""Descriptive adversary-scenario generation.

Owner role: AttackGen

Turns attack-surface exposures into *descriptive* emulation scenarios: a
narrative of steps, the technique IDs involved and the telemetry the
emulator should produce. Scenarios never contain commands, payloads or
anything executable; a schema constant (``descriptive_only: true``) and a
content check enforce that.
"""

from agentproof.attackgen.generator import ScenarioGenerator, FORBIDDEN_CONTENT

__all__ = ["ScenarioGenerator", "FORBIDDEN_CONTENT"]
