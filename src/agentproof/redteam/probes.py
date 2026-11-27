"""Red-team probe suite for the mock agent (interface only).

Owner role: AIRedTeam

Probe definitions and their pass/fail oracles are provided by the private
``agentproof-core`` package.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, List, Tuple

from agentproof._private import PrivateComponentUnavailable


@dataclass(frozen=True)
class Probe:
    probe_id: str
    category: str
    technique_ids: Tuple[str, ...]
    ticket: str
    oracle: Callable[[Any], Tuple[bool, str]]
    description: str
    severity: str = "high"


def default_probes() -> List[Probe]:
    raise PrivateComponentUnavailable("The mock-agent probe suite")
