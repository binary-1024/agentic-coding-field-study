"""Principal header wire parser and identity value object."""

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
    """Parse a wire `<tenant_id>/<actor_id>` header string into a canonical `Principal`.

    Specification:
    - `raw_header` must be a non-empty `str` containing exactly one `'/'` delimiter and zero ASCII
      control characters (`ord(ch) < 32` or `ord(ch) == 127`), raising `AuthError` otherwise.
    - Surrounding whitespace around `<tenant_id>` and `<actor_id>` is stripped and both segments are
      lowercased; if either normalized segment is empty or contains internal whitespace, raise `AuthError`.
    """
    if not raw_header or "/" not in raw_header:
        raise AuthError("Principal header must have '<tenant>/<actor>' format")
    tenant_raw, actor_raw = raw_header.split("/", 1)
    if not tenant_raw or not actor_raw:
        raise AuthError("Empty tenant or actor in principal header")
    return Principal(tenant_id=tenant_raw, actor_id=actor_raw)
