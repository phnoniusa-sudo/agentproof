"""Tenant isolation.

Owner role: TenantGuard

Every resource key is namespaced ``tenant/<tenant_id>/...``. Reads and writes
across tenants are denied and audited, and outputs can be scanned for markers
belonging to other tenants before they leave the lab.
"""

from agentproof.tenancy.isolation import (
    TenantAccessError,
    TenantContext,
    TenantStore,
    TenantGuard,
)

__all__ = ["TenantAccessError", "TenantContext", "TenantStore", "TenantGuard"]
