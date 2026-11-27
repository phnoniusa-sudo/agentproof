"""Evidence store (interface only).

Owner role: EvidenceKeeper

The evidence store and its integrity format are provided by the private
``agentproof-core`` package.
"""

from agentproof.evidence.store import EvidenceIntegrityError, EvidenceStore

__all__ = ["EvidenceIntegrityError", "EvidenceStore"]
