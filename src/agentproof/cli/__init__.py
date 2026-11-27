"""Orchestration, integration and the command-line interface.

Owner role: Zion

:func:`run_lab` wires every module into one engagement: scope -> approvals ->
surface -> scenarios -> telemetry -> rule replay -> gap analysis -> draft
rules -> AI red team -> governance -> report -> conformance-ready bundle.
"""

from agentproof.cli.orchestrator import LabResult, run_lab, example_path

__all__ = ["LabResult", "run_lab", "example_path"]
