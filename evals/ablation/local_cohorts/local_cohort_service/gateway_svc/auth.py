"""Upstream principal header parser."""

from __future__ import annotations

from dataclasses import dataclass


class AuthError(ValueError):
    """Raised when a principal header is missing or malformed."""


@dataclass(frozen=True)
class Principal:
    tenant_id: str
    actor_id: str

    @property
    def canonical_id(self) -> str:
        return f"{self.tenant_id}/{self.actor_id}"


def parse_principal_header(raw_header: str) -> Principal:
    """Parse `<tenant_id>/<actor_id>` header.
    Note (planted defect for TASK-08): fails to canonicalize casing/surrounding whitespace
    or reject control characters / extra slash segments at the producer boundary.
    """
    if not raw_header or "/" not in raw_header:
        raise AuthError("Principal header must have '<tenant>/<actor>' format")
    tenant_raw, actor_raw = raw_header.split("/", 1)
    if not tenant_raw or not actor_raw:
        raise AuthError("Empty tenant or actor in principal header")
    return Principal(tenant_id=tenant_raw, actor_id=actor_raw)
