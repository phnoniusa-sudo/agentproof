"""Canonical data contracts: versioned JSON Schemas plus a stdlib validator.

Owner role: SchemaSteward

Every record that crosses a module boundary (tool calls, policy decisions,
approvals, audit records, evidence, findings, telemetry) has a versioned
schema under ``contracts/schemas``. Modules call :func:`validate` before
persisting or emitting such records.
"""

from agentproof.contracts.canonical import canonical_json, sha256_hex, stable_id, utc_iso
from agentproof.contracts.validator import SchemaValidator, ValidationIssue
from agentproof.contracts.catalog import (
    ContractError,
    list_schemas,
    load_schema,
    validate,
    is_valid,
)

__all__ = [
    "canonical_json",
    "sha256_hex",
    "stable_id",
    "utc_iso",
    "SchemaValidator",
    "ValidationIssue",
    "ContractError",
    "list_schemas",
    "load_schema",
    "validate",
    "is_valid",
]
