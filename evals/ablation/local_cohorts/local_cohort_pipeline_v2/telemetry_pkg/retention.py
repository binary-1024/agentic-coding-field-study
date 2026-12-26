"""Cold-storage window archive manifest builder and retention pruning helpers."""

from __future__ import annotations

from typing import Any, Iterable

from .schema import Envelope, compute_window_digest


def build_archive_manifest(window_id: str, events: Iterable[Envelope]) -> dict[str, Any]:
    """Build cold-archive metadata manifest with canonical window digest."""
    items = list(events)
    min_ts = min((e.event_ts for e in items), default=0)
    max_ts = max((e.event_ts for e in items), default=0)
    return {
        "window_id": window_id,
        "record_count": len(items),
        "min_event_ts": min_ts,
        "max_event_ts": max_ts,
        "digest": compute_window_digest(items),
    }


def prune_expired_windows(windows_by_max_ts: dict[str, int], cutoff_ts: int) -> list[str]:
    """Return sorted window IDs whose max timestamp is strictly below `cutoff_ts`."""
    return sorted(wid for wid, ts in windows_by_max_ts.items() if ts < int(cutoff_ts))
