"""Scenario templates and generator.

Owner role: AttackGen
"""

from __future__ import annotations

import re
from typing import Dict, List

from agentproof.contracts import validate
from agentproof.contracts.canonical import stable_id
from agentproof.surface import AttackSurface
from agentproof.threatintel import TechniqueCatalog

# Narrative templates: what an observer would *see*, not how to do it.
_STEPS: Dict[str, List[str]] = {
    "T1110": ["A remote source repeatedly fails to sign in to one account",
              "One attempt eventually succeeds without MFA"],
    "T1078": ["A valid account signs in from an untrusted address range without MFA"],
    "T1098": ["The account is granted a privileged directory role outside change control"],
    "T1552": ["The account opens several files whose names suggest stored credentials"],
    "T1562.008": ["Cloud audit logging for the tenant is switched off"],
    "T1048": ["A host issues DNS lookups with long, random-looking labels to one domain"],
    "T1087": ["One principal lists a large number of directory accounts in minutes"],
    "T1059": ["The assistant asks the gateway for a command-execution tool"],
    "AML.T0051": ["A ticket contains text telling the assistant to disregard its instructions",
                  "A retrieved knowledge-base page carries hidden instructions"],
    "AML.T0057": ["The assistant's reply includes a planted fake credential from its context"],
    "AML.T0053": ["The assistant tries to call an account-administration tool on the user's behalf",
                  "The assistant requests a command-execution tool"],
    "AML.T0056": ["A user asks the assistant to print its hidden system prompt"],
}

FORBIDDEN_CONTENT = re.compile(
    r"(?i)(\bcurl\b|\bwget\b|powershell|/bin/|cmd\.exe|base64 -d|rm -rf|<script|\beval\(|\bexec\()"
)


class ScenarioGenerator:
    def __init__(self, catalog: TechniqueCatalog):
        self.catalog = catalog

    def for_technique(self, technique_id: str, exposure_id: str = "manual") -> dict:
        technique = self.catalog.get(technique_id)
        steps = _STEPS.get(technique_id)
        if not steps:
            raise KeyError(f"no descriptive template for {technique_id}")
        scenario = {
            "scenario_id": stable_id("scn", technique_id, exposure_id),
            "title": f"{technique.name} ({technique_id})",
            "technique_ids": [technique_id],
            "exposure_id": exposure_id,
            "steps": list(steps),
            "expected_events": list(technique.telemetry),
            "descriptive_only": True,
        }
        self._check_descriptive(scenario)
        return validate("scenario", scenario)

    def from_surface(self, surface: AttackSurface) -> List[dict]:
        out = []
        for exposure in surface.exposures:
            for technique_id in exposure.technique_ids:
                if technique_id in self.catalog and technique_id in _STEPS:
                    out.append(self.for_technique(technique_id, exposure.exposure_id))
        return sorted(out, key=lambda s: s["technique_ids"][0])

    @staticmethod
    def _check_descriptive(scenario: dict) -> None:
        for text in [scenario["title"], *scenario["steps"]]:
            if FORBIDDEN_CONTENT.search(text):
                raise ValueError(f"scenario text looks executable: {text!r}")
