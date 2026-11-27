"""Technique catalog (MITRE ATT&CK and MITRE ATLAS references).

Owner role: ThreatIntel

A small, curated, *descriptive* catalog: technique IDs, names, tactics, the
telemetry that would reveal them and defensive notes. It contains no
procedures or payloads. IDs and names reflect the public ATT&CK / ATLAS
knowledge bases at the time of writing; verify against the current releases
before relying on them.
"""

from agentproof.threatintel.catalog import Technique, TechniqueCatalog, default_catalog

__all__ = ["Technique", "TechniqueCatalog", "default_catalog"]
