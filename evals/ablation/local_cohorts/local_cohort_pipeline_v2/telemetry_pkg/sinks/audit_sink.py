"""Immutable audit-log sealer using registered `window_sha256` digest plugin."""

from __future__ import annotations

from typing import Any, Iterable

from telemetry_pkg.plugins.hashers import resolve_digest_engine
from telemetry_pkg.schema import Envelope


def seal_window_audit_record(window_id: str, events: Iterable[Envelope]) -> dict[str, Any]:
    """Seal `events` under the default `'default'` tenant salt via `resolve_digest_engine`."""
    items = list(events)
    engine = resolve_digest_engine("window_sha256")
    return {
        "window_id": window_id,
        "sealed_count": len(items),
        "audit_digest": engine(items),
    }
