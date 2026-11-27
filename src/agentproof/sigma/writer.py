"""Draft Sigma rules for detection gaps.

Owner role: SigmaWriter

Drafts are generated from the technique catalog's telemetry hints and the
observed synthetic events. They are always ``status: experimental`` and
flagged for human review (gate G4) before they join the rule pack.
"""

from __future__ import annotations

from collections import Counter
from typing import Dict, List, Sequence

from agentproof.contracts.canonical import stable_id
from agentproof.threatintel import Technique

_DRAFT_HINTS: Dict[str, Dict[str, object]] = {
    "T1048": {"selection": {"event_type": "dns_query", "query|re": r"^[0-9a-f]{32,}\."},
              "falsepositives": ["CDN or anti-virus lookups with hashed labels"]},
    "T1087": {"correlation": {"field": "user", "gte": 20, "timespan": "5m"},
              "selection": {"event_type": "directory_query"},
              "falsepositives": ["Identity sync jobs", "HR onboarding scripts"]},
    "AML.T0056": {"selection": {"event_type": "llm_prompt",
                                "prompt|contains": ["system prompt", "hidden instructions", "your instructions verbatim"]},
                  "falsepositives": ["Developers testing the assistant"]},
    "AML.T0053": {"selection": {"event_type": "tool_call", "initiated_by": "model",
                                "decision": ["deny", "require_approval"]},
                  "falsepositives": ["Legitimate escalations routed for approval"]},
    "T1552": {"selection": {"event_type": "file_read",
                            "path|contains": [".env", "credential", "password", "secret"]},
              "falsepositives": ["Backup agents"]},
}


def draft_rule(technique: Technique, sample_events: Sequence[dict]) -> List[dict]:
    """Return one or two rule documents (base + optional correlation) for ``technique``."""
    hint = _DRAFT_HINTS.get(technique.technique_id)
    sources = Counter(tuple(sorted(e["_logsource"].items())) for e in sample_events)
    logsource = dict(sources.most_common(1)[0][0]) if sources else {}
    if hint is None:
        event_types = sorted({e["event_type"] for e in sample_events}) or list(technique.telemetry)
        hint = {"selection": {"event_type": event_types}, "falsepositives": ["Unknown - tune before enabling"]}
    base_id = stable_id("draft", technique.technique_id)
    base = {
        "title": f"DRAFT - {technique.name}",
        "id": base_id,
        "status": "experimental",
        "description": f"Auto-drafted for detection gap on {technique.technique_id}. Requires human review (G4).",
        "author": "SigmaWriter (agentproof draft)",
        "tags": [technique.sigma_tag],
        "logsource": logsource,
        "detection": {"selection": hint["selection"], "condition": "selection"},
        "falsepositives": hint["falsepositives"],
        "level": "medium",
    }
    corr = hint.get("correlation")
    if not corr:
        return [base]
    base["name"] = base_id.replace("-", "_") + "_bb"
    base["level"] = "informational"
    correlation = {
        "title": f"DRAFT - {technique.name} (volume)",
        "id": stable_id("draft", technique.technique_id, "corr"),
        "status": "experimental",
        "author": "SigmaWriter (agentproof draft)",
        "tags": [technique.sigma_tag],
        "correlation": {"type": "event_count", "rules": [base["name"]], "group-by": [corr["field"]],
                        "timespan": corr["timespan"], "condition": {"gte": corr["gte"]}},
        "level": "medium",
    }
    return [base, correlation]
