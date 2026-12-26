"""Per-tenant active principal and request volume metering."""

from __future__ import annotations

from collections import defaultdict

from gateway_svc.auth import parse_principal_header


class TenantRequestMeter:
    def __init__(self) -> None:
        self._calls_by_tenant: dict[str, int] = defaultdict(int)
        self._unique_principals: dict[str, set[str]] = defaultdict(set)

    def observe(self, raw_principal_header: str) -> None:
        p = parse_principal_header(raw_principal_header)
        self._calls_by_tenant[p.tenant_id] += 1
        self._unique_principals[p.tenant_id].add(p.canonical_id)

    def unique_actor_count(self, tenant_id: str) -> int:
        return len(self._unique_principals.get(tenant_id, set()))
