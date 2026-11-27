"""Governance mapping (NIST AI RMF, ISO/IEC 42001, EU AI Act).

Owner role: AIGPReport

Maps the lab's technical controls to framework references and rolls up which
references are *evidenced by this run*. The mapping is indicative, prepared
for discussion with auditors and counsel; it is not legal advice, a
conformity assessment or a certification.
"""

from agentproof.governance.mapping import CONTROLS, FRAMEWORKS, Control, assess, DISCLAIMER

__all__ = ["CONTROLS", "FRAMEWORKS", "Control", "assess", "DISCLAIMER"]
