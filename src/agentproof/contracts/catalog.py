"""Schema catalog: load versioned schemas shipped with the package.

Owner role: SchemaSteward

Schemas are stored as ``<name>.v<major>.json``. ``validate("tool_call", obj)``
uses the newest major version unless a version is pinned.
"""

from __future__ import annotations

import json
import re
from functools import lru_cache
from importlib import resources
from typing import Any, Dict, List, Optional, Tuple

from agentproof.contracts.validator import SchemaValidator, ValidationIssue

_FILE = re.compile(r"^(?P<name>[a-z_]+)\.v(?P<major>\d+)\.json$")


class ContractError(ValueError):
    """Raised when a record violates its data contract."""

    def __init__(self, schema: str, issues: List[ValidationIssue]):
        self.schema = schema
        self.issues = issues
        detail = "; ".join(f"{i.path or '/'}: {i.message}" for i in issues[:5])
        super().__init__(f"{schema} contract violation: {detail}")


def _schema_files() -> Dict[Tuple[str, int], str]:
    found: Dict[Tuple[str, int], str] = {}
    for entry in resources.files("agentproof.contracts").joinpath("schemas").iterdir():
        m = _FILE.match(entry.name)
        if m:
            found[(m.group("name"), int(m.group("major")))] = entry.name
    return found


def list_schemas() -> List[str]:
    """Return ``name.vN`` identifiers for every shipped schema."""
    return sorted(f"{n}.v{v}" for n, v in _schema_files())


@lru_cache(maxsize=None)
def load_schema(name: str, version: Optional[int] = None) -> Dict[str, Any]:
    files = _schema_files()
    versions = sorted(v for (n, v) in files if n == name)
    if not versions:
        raise KeyError(f"unknown schema {name!r}")
    major = version if version is not None else versions[-1]
    if (name, major) not in files:
        raise KeyError(f"schema {name!r} has no version {major}")
    text = resources.files("agentproof.contracts").joinpath("schemas", files[(name, major)]).read_text("utf-8")
    return json.loads(text)


def validate(name: str, instance: Any, version: Optional[int] = None) -> Any:
    """Validate ``instance`` and return it unchanged, or raise :class:`ContractError`."""
    issues = SchemaValidator(load_schema(name, version)).issues(instance)
    if issues:
        raise ContractError(f"{name}.v{version or 'latest'}", issues)
    return instance


def is_valid(name: str, instance: Any, version: Optional[int] = None) -> bool:
    return SchemaValidator(load_schema(name, version)).is_valid(instance)
