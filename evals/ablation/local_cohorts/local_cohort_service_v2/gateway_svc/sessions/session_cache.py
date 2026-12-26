"""In-memory directory tracking active canonical principals per tenant."""

from __future__ import annotations

from collections import defaultdict

from gateway_svc.auth import parse_principal_header


class SessionDirectory:
    def __init__(self) -> None:
        self._actors_by_tenant: dict[str, set[str]] = defaultdict(set)

    def record_seen(self, raw_principal_header: str) -> str:
        principal = parse_principal_header(raw_principal_header)
        self._actors_by_tenant[principal.tenant_id].add(principal.actor_id)
        return principal.canonical_id

    def active_actors(self, tenant_id: str) -> list[str]:
        return sorted(self._actors_by_tenant.get(tenant_id, set()))
