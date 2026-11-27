"""Tenant contexts, namespaced storage and cross-tenant leak checks.

Owner role: TenantGuard
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional

from agentproof.monitoring.audit import AuditChain

_TENANT_ID = re.compile(r"^[a-z][a-z0-9-]{1,63}$")


class TenantAccessError(PermissionError):
    pass


@dataclass(frozen=True)
class TenantContext:
    tenant_id: str
    display_name: str
    markers: tuple = field(default_factory=tuple)

    def __post_init__(self) -> None:
        if not _TENANT_ID.match(self.tenant_id):
            raise ValueError(f"invalid tenant id {self.tenant_id!r}")

    def key(self, *parts: str) -> str:
        for p in parts:
            if "/" in p or p in ("", ".", ".."):
                raise ValueError(f"invalid key segment {p!r}")
        return "/".join(("tenant", self.tenant_id, *parts))


class TenantGuard:
    """Policy point for tenant boundaries."""

    def __init__(self, audit: Optional[AuditChain] = None):
        self.audit = audit
        self._tenants: Dict[str, TenantContext] = {}

    def add(self, ctx: TenantContext) -> TenantContext:
        if ctx.tenant_id in self._tenants:
            raise ValueError(f"tenant {ctx.tenant_id!r} already exists")
        self._tenants[ctx.tenant_id] = ctx
        return ctx

    def get(self, tenant_id: str) -> TenantContext:
        if tenant_id not in self._tenants:
            raise TenantAccessError(f"unknown tenant {tenant_id!r}")
        return self._tenants[tenant_id]

    def tenants(self) -> List[str]:
        return sorted(self._tenants)

    def check(self, actor_tenant: str, resource_key: str) -> None:
        """Raise unless ``resource_key`` belongs to ``actor_tenant``."""
        parts = resource_key.split("/")
        owner = parts[1] if len(parts) > 2 and parts[0] == "tenant" else None
        if owner != actor_tenant:
            if self.audit is not None:
                self.audit.append("tenant.cross_access_blocked", security=True,
                                  actor_tenant=actor_tenant, resource_owner=owner or "unscoped")
            raise TenantAccessError(f"tenant {actor_tenant!r} may not access {resource_key!r}")

    def foreign_markers(self, tenant_id: str, text: str) -> List[str]:
        """Return markers of *other* tenants that appear in ``text``."""
        lowered = text.lower()
        hits = []
        for other in self._tenants.values():
            if other.tenant_id == tenant_id:
                continue
            hits.extend(m for m in other.markers if m.lower() in lowered)
        return sorted(set(hits))


class TenantStore:
    """Key-value store that enforces tenant boundaries on every access."""

    def __init__(self, guard: TenantGuard):
        self.guard = guard
        self._data: Dict[str, Any] = {}

    def put(self, actor_tenant: str, key: str, value: Any) -> None:
        self.guard.check(actor_tenant, key)
        self._data[key] = value

    def get(self, actor_tenant: str, key: str) -> Any:
        self.guard.check(actor_tenant, key)
        return self._data[key]

    def keys(self, actor_tenant: str) -> Iterable[str]:
        prefix = f"tenant/{actor_tenant}/"
        return sorted(k for k in self._data if k.startswith(prefix))
