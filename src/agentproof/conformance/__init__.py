"""Run conformance checks (the lab verifying its own output).

Owner role: QualityGate

:func:`verify_run` re-checks a finished run directory independently of the
code that produced it: data-contract validity of every record, documentation-only IP addresses,
absence of the planted fake secret in deliverables, and that every draft rule
loads in the Sigma engine. Audit, approval and evidence integrity checks need
the private ``agentproof-core`` package and report as failed without it.
"""

from agentproof.conformance.checks import CheckResult, check_evidence_dir, verify_run, scan_text

__all__ = ["CheckResult", "check_evidence_dir", "verify_run", "scan_text"]
