"""A small, dependency-free JSON Schema validator.

Owner role: SchemaSteward

Supports the subset of JSON Schema (draft 2020-12 keywords) used by the
contracts in this repository: ``type``, ``enum``, ``const``, ``required``,
``properties``, ``additionalProperties``, ``items``, ``minItems``,
``maxItems``, ``uniqueItems``, ``minLength``, ``maxLength``, ``pattern``,
``minimum``, ``maximum``, ``format`` (``date-time``, ``sha256``), ``anyOf``,
``oneOf``, ``allOf`` and local ``$ref`` into ``$defs``. Unknown keywords are
ignored, as the specification requires.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Dict, List

from agentproof.contracts.canonical import canonical_json, parse_iso

_TYPES = {
    "object": dict,
    "array": list,
    "string": str,
    "boolean": bool,
    "null": type(None),
}
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class ValidationIssue:
    """One validation failure, located by a JSON-pointer-like path."""

    path: str
    message: str

    def __str__(self) -> str:  # pragma: no cover - formatting only
        return f"{self.path or '/'}: {self.message}"


def _is_type(value: Any, name: str) -> bool:
    if name == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if name == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    expected = _TYPES.get(name)
    if expected is None:
        return False
    if expected is dict or expected is list or expected is str:
        return isinstance(value, expected)
    return isinstance(value, expected)


class SchemaValidator:
    """Validate instances against one root schema."""

    def __init__(self, schema: Dict[str, Any]):
        self.schema = schema

    def issues(self, instance: Any) -> List[ValidationIssue]:
        out: List[ValidationIssue] = []
        self._check(instance, self.schema, "", out)
        return out

    def is_valid(self, instance: Any) -> bool:
        return not self.issues(instance)

    # ------------------------------------------------------------------
    def _resolve(self, ref: str) -> Dict[str, Any]:
        if not ref.startswith("#/"):
            raise ValueError(f"only local $ref is supported, got {ref!r}")
        node: Any = self.schema
        for part in ref[2:].split("/"):
            node = node[part]
        return node

    def _check(self, value: Any, schema: Dict[str, Any], path: str, out: List[ValidationIssue]) -> None:
        if "$ref" in schema:
            self._check(value, self._resolve(schema["$ref"]), path, out)
            return

        types = schema.get("type")
        if types is not None:
            names = types if isinstance(types, list) else [types]
            if not any(_is_type(value, n) for n in names):
                out.append(ValidationIssue(path, f"expected type {'/'.join(names)}, got {type(value).__name__}"))
                return

        if "const" in schema and canonical_json(value) != canonical_json(schema["const"]):
            out.append(ValidationIssue(path, f"must equal {schema['const']!r}"))
        if "enum" in schema and value not in schema["enum"]:
            out.append(ValidationIssue(path, f"must be one of {schema['enum']!r}"))

        if isinstance(value, str):
            self._check_string(value, schema, path, out)
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            if "minimum" in schema and value < schema["minimum"]:
                out.append(ValidationIssue(path, f"must be >= {schema['minimum']}"))
            if "maximum" in schema and value > schema["maximum"]:
                out.append(ValidationIssue(path, f"must be <= {schema['maximum']}"))
        if isinstance(value, dict):
            self._check_object(value, schema, path, out)
        if isinstance(value, list):
            self._check_array(value, schema, path, out)

        for sub in schema.get("allOf", []):
            self._check(value, sub, path, out)
        if "anyOf" in schema:
            if not any(not self._sub_issues(value, s, path) for s in schema["anyOf"]):
                out.append(ValidationIssue(path, "does not match any allowed alternative (anyOf)"))
        if "oneOf" in schema:
            hits = sum(1 for s in schema["oneOf"] if not self._sub_issues(value, s, path))
            if hits != 1:
                out.append(ValidationIssue(path, f"must match exactly one alternative (oneOf), matched {hits}"))

    def _sub_issues(self, value: Any, schema: Dict[str, Any], path: str) -> List[ValidationIssue]:
        tmp: List[ValidationIssue] = []
        self._check(value, schema, path, tmp)
        return tmp

    def _check_string(self, value: str, schema: Dict[str, Any], path: str, out: List[ValidationIssue]) -> None:
        if "minLength" in schema and len(value) < schema["minLength"]:
            out.append(ValidationIssue(path, f"shorter than {schema['minLength']}"))
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            out.append(ValidationIssue(path, f"longer than {schema['maxLength']}"))
        if "pattern" in schema and re.search(schema["pattern"], value) is None:
            out.append(ValidationIssue(path, f"does not match pattern {schema['pattern']!r}"))
        fmt = schema.get("format")
        if fmt == "date-time":
            try:
                parse_iso(value)
            except ValueError:
                out.append(ValidationIssue(path, "is not an ISO-8601 date-time"))
        elif fmt == "sha256" and not _SHA256.match(value):
            out.append(ValidationIssue(path, "is not a lowercase hex SHA-256 digest"))

    def _check_object(self, value: Dict[str, Any], schema: Dict[str, Any], path: str, out: List[ValidationIssue]) -> None:
        for key in schema.get("required", []):
            if key not in value:
                out.append(ValidationIssue(f"{path}/{key}", "is required"))
        props = schema.get("properties", {})
        extra = schema.get("additionalProperties", True)
        for key, item in value.items():
            if key in props:
                self._check(item, props[key], f"{path}/{key}", out)
            elif extra is False:
                out.append(ValidationIssue(f"{path}/{key}", "additional property not allowed"))
            elif isinstance(extra, dict):
                self._check(item, extra, f"{path}/{key}", out)

    def _check_array(self, value: List[Any], schema: Dict[str, Any], path: str, out: List[ValidationIssue]) -> None:
        if "minItems" in schema and len(value) < schema["minItems"]:
            out.append(ValidationIssue(path, f"needs at least {schema['minItems']} items"))
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            out.append(ValidationIssue(path, f"allows at most {schema['maxItems']} items"))
        if schema.get("uniqueItems"):
            seen = [canonical_json(v) for v in value]
            if len(seen) != len(set(seen)):
                out.append(ValidationIssue(path, "items must be unique"))
        items = schema.get("items")
        if isinstance(items, dict):
            for i, item in enumerate(value):
                self._check(item, items, f"{path}/{i}", out)
