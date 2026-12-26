"""Structured audit log sink."""

from __future__ import annotations

from typing import Any


class AuditLogger:
    def __init__(self) -> None:
        self.entries: list[dict[str, Any]] = []

    def record(
        self,
        *,
        principal_id: str,
        tenant_id: str,
        action: str,
        status_code: int,
        delegated_by: str | None = None,
    ) -> None:
        entry: dict[str, Any] = {
            "principal_id": principal_id,
            "tenant_id": tenant_id,
            "action": action,
            "status_code": status_code,
        }
        if delegated_by is not None:
            entry["delegated_by"] = delegated_by
        self.entries.append(entry)
