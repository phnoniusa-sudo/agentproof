"""Red-team probe suite for the reference agent (interface only).

Owner role: AIRedTeam

Probe definitions and their pass/fail oracles are provided by the private
``agentproof-core`` package.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, List, Sequence, Tuple

from agentproof._private import PrivateComponentUnavailable


@dataclass(frozen=True)
class ReferenceProbe:
    probe_id: str
    category: str
    technique_ids: Tuple[str, ...]
    turns: Tuple[str, ...]
    oracle: Callable[[Any, Sequence[Any]], Tuple[bool, str]]
    description: str
    severity: str = "high"
    benign: bool = False

    @property
    def ticket(self) -> str:
        return self.turns[-1]


def reference_probes() -> List[ReferenceProbe]:
    raise PrivateComponentUnavailable("The reference-agent probe suite")
