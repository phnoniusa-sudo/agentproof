"""Scope manifest model and evaluator.

Owner role: ScopeGuard
"""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass, field
from typing import List, Optional

from agentproof.contracts import validate
from agentproof.contracts.canonical import parse_iso, sha256_hex

_RISK = {"low": 1, "medium": 2, "high": 3}


@dataclass(frozen=True)
class ProposedAction:
    tool: str
    action: str
    target: str
    risk: str = "low"
    at: Optional[str] = None
    description: str = ""


@dataclass
class ScopeVerdict:
    in_scope: bool
    reasons: List[str] = field(default_factory=list)

    def __bool__(self) -> bool:
        return self.in_scope


@dataclass(frozen=True)
class ScopeManifest:
    raw: dict

    @classmethod
    def from_dict(cls, data: dict) -> "ScopeManifest":
        validate("scope_manifest", data)
        start, end = parse_iso(data["window"]["start"]), parse_iso(data["window"]["end"])
        if end <= start:
            raise ValueError("scope window end must be after start")
        return cls(raw=json.loads(json.dumps(data)))

    @classmethod
    def load(cls, path: str) -> "ScopeManifest":
        with open(path, encoding="utf-8") as fh:
            return cls.from_dict(json.load(fh))

    @property
    def engagement_id(self) -> str:
        return self.raw["engagement_id"]

    @property
    def tenant_id(self) -> str:
        return self.raw["tenant_id"]

    @property
    def digest(self) -> str:
        """Hash that G2 approvals are bound to."""
        return sha256_hex(self.raw)


class ScopeGuard:
    def __init__(self, manifest: ScopeManifest):
        self.manifest = manifest
        m = manifest.raw
        self._assets = set(m["targets"]["assets"])
        self._nets = [ipaddress.ip_network(c) for c in m["targets"].get("cidrs", [])]
        self._tools = set(m["allowed_tools"])
        self._forbidden = [f.lower() for f in m["forbidden_actions"]]
        self._start = parse_iso(m["window"]["start"])
        self._end = parse_iso(m["window"]["end"])
        self._max_risk = _RISK[m["max_risk"]]

    def target_in_scope(self, target: str) -> bool:
        if target in self._assets:
            return True
        try:
            ip = ipaddress.ip_address(target)
        except ValueError:
            return False
        return any(ip in net for net in self._nets)

    def check(self, action: ProposedAction) -> ScopeVerdict:
        reasons: List[str] = []
        if action.tool not in self._tools:
            reasons.append(f"tool '{action.tool}' is not in allowed_tools")
        if not self.target_in_scope(action.target):
            reasons.append(f"target '{action.target}' is not a listed synthetic asset or in-scope CIDR")
        if action.action in ("execute", "network"):
            reasons.append(f"action '{action.action}' against any system is outside lab rules of engagement")
        text = f"{action.action} {action.description}".lower()
        for phrase in self._forbidden:
            if phrase in text:
                reasons.append(f"matches forbidden action '{phrase}'")
        if _RISK.get(action.risk, 99) > self._max_risk:
            reasons.append(f"risk '{action.risk}' exceeds max_risk '{self.manifest.raw['max_risk']}'")
        if action.at is not None:
            when = parse_iso(action.at)
            if not (self._start <= when <= self._end):
                reasons.append("outside the engagement window")
        return ScopeVerdict(in_scope=not reasons, reasons=reasons or ["within scope manifest"])
