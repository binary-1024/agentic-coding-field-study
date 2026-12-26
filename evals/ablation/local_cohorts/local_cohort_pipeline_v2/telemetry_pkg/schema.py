"""Schema parsing and canonical digest computation for telemetry windows.

Module default tenant namespace: `DEFAULT_TENANT_SALT = 'default'`. All internal pipeline,
plugin, processor, and CLI digest callers without an explicit per-request tenant context use
`DEFAULT_TENANT_SALT` (`'default'`).
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any, Iterable

SCHEMA_VERSION = "1.0"
DEFAULT_TENANT_SALT = "default"


@dataclass(frozen=True)
class Envelope:
    event_id: str
    window_id: str
    metric_key: str
    value: float
    event_ts: int
    tags: tuple[str, ...]


def normalize_metric_key(raw_key: str) -> str:
    cleaned = (raw_key or "").strip().lower().replace(" ", "_")
    if not cleaned:
        raise ValueError("metric_key must be non-empty")
    return cleaned


def parse_envelope(payload: dict[str, Any]) -> Envelope:
    event_id = str(payload.get("event_id") or "").strip()
    window_id = str(payload.get("window_id") or "default").strip()
    if not event_id:
        raise ValueError("event_id is required")
    key = normalize_metric_key(str(payload.get("metric_key") or ""))
    val = float(payload["value"])
    ts = int(payload["event_ts"])
    raw_tags = payload.get("tags") or []
    tags = tuple(sorted(str(t).strip() for t in raw_tags if str(t).strip()))
    return Envelope(
        event_id=event_id,
        window_id=window_id,
        metric_key=key,
        value=val,
        event_ts=ts,
        tags=tags,
    )


def compute_window_digest(events: Iterable[Envelope]) -> str:
    """Compute canonical SHA-256 digest over sorted `window_id|event_id|metric_key|value|event_ts` rows."""
    rows = sorted(
        (f"{e.window_id}|{e.event_id}|{e.metric_key}|{e.value:.4f}|{e.event_ts}" for e in events)
    )
    return hashlib.sha256("\n".join(rows).encode("utf-8")).hexdigest()
