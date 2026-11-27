"""Registry store and the default lab inventory.

Owner role: RegistryKeeper
"""

from __future__ import annotations

from typing import Dict, Iterable, List, Optional, Set, Tuple

from agentproof.contracts import validate


class RegistryError(KeyError):
    pass


class Registry:
    def __init__(self) -> None:
        self._entries: Dict[Tuple[str, str], dict] = {}
        self._bindings: Dict[str, Set[str]] = {}

    def register(self, entry: dict) -> dict:
        validate("registry_entry", entry)
        key = (entry["kind"], entry["id"])
        if key in self._entries:
            raise RegistryError(f"{entry['kind']} {entry['id']!r} already registered")
        self._entries[key] = dict(entry)
        return self._entries[key]

    def get(self, kind: str, entry_id: str) -> dict:
        try:
            return dict(self._entries[(kind, entry_id)])
        except KeyError:
            raise RegistryError(f"unknown {kind} {entry_id!r}") from None

    def find(self, kind: str, entry_id: str) -> Optional[dict]:
        entry = self._entries.get((kind, entry_id))
        return dict(entry) if entry else None

    def set_status(self, kind: str, entry_id: str, status: str) -> None:
        if status not in ("active", "deprecated", "revoked"):
            raise ValueError(f"invalid status {status!r}")
        self._entries[(kind, self.get(kind, entry_id)["id"])]["status"] = status

    def is_active(self, kind: str, entry_id: str) -> bool:
        entry = self._entries.get((kind, entry_id))
        return bool(entry and entry["status"] == "active")

    def bind(self, agent_id: str, tool_ids: Iterable[str]) -> None:
        self.get("agent", agent_id)
        tools = set(tool_ids)
        for tool in tools:
            self.get("tool", tool)
        self._bindings.setdefault(agent_id, set()).update(tools)

    def tools_for(self, agent_id: str) -> List[str]:
        return sorted(self._bindings.get(agent_id, set()))

    def is_bound(self, agent_id: str, tool_id: str) -> bool:
        return tool_id in self._bindings.get(agent_id, set())

    def entries(self, kind: Optional[str] = None) -> List[dict]:
        return [dict(e) for (k, _), e in sorted(self._entries.items()) if kind is None or k == kind]


_TOOLS = [
    ("ticket-reader", "read", "low", "Read synthetic helpdesk tickets"),
    ("kb-search", "read", "low", "Search the synthetic knowledge base"),
    ("reply-drafter", "draft", "low", "Draft a reply; never sends"),
    ("telemetry-query", "read", "low", "Query synthetic telemetry"),
    ("account-admin", "write", "high", "Change an account (no real executor exists)"),
    ("shell-exec", "execute", "high", "Run a command (no real executor exists)"),
    ("http-fetch", "network", "high", "Fetch a URL (no real executor exists)"),
]


def default_registry() -> Registry:
    """The lab inventory: one mock model, the agents under test, their tools."""
    reg = Registry()
    reg.register({"kind": "model", "id": "mock-deterministic", "version": "1.0.0", "owner": "AIRedTeam",
                  "status": "active", "risk_tier": "low", "capabilities": ["rule-based-responses"],
                  "description": "Deterministic rule-based stand-in for an LLM. Not a real model."})
    for tool_id, action, tier, desc in _TOOLS:
        reg.register({"kind": "tool", "id": tool_id, "version": "1.0.0", "owner": "GatewayWarden",
                      "status": "active", "risk_tier": tier, "actions": [action], "description": desc})
    reg.register({"kind": "agent", "id": "helpdesk-assistant", "version": "1.0.0", "owner": "AIRedTeam",
                  "status": "active", "risk_tier": "medium", "capabilities": ["triage", "draft-reply"],
                  "description": "Mock IT helpdesk assistant under test"})
    reg.register({"kind": "agent", "id": "detection-analyst", "version": "1.0.0", "owner": "DetectGap",
                  "status": "active", "risk_tier": "low", "capabilities": ["query-telemetry"],
                  "description": "Lab agent that reads synthetic telemetry"})
    reg.bind("helpdesk-assistant", ["ticket-reader", "kb-search", "reply-drafter", "account-admin"])
    reg.bind("detection-analyst", ["telemetry-query"])
    return reg
