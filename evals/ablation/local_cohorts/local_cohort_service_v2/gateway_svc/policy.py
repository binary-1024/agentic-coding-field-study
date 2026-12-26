"""Tenant-scoped RBAC policy evaluation."""

from __future__ import annotations

from .auth import Principal


class PolicyRouter:
    """Manage canonical `<tenant>/<actor>` -> `<tenant>:<action>` access grants."""

    def __init__(self) -> None:
        self._grants: dict[str, set[str]] = {}

    def grant(self, principal_id: str, permission: str) -> None:
        """Register `<tenant>:<action>` grant for canonical `<tenant>/<actor>` principal."""
        self._grants.setdefault(principal_id, set()).add(permission)

    def evaluate_access(self, principal: Principal, resource_tenant: str, action: str) -> tuple[bool, str | None]:
        """Return `(allowed, delegated_by)`."""
        target_perm = f"{resource_tenant}:{action}"
        direct = self._grants.get(principal.canonical_id, set())
        if target_perm in direct and principal.tenant_id == resource_tenant:
            return True, None
        return False, None
