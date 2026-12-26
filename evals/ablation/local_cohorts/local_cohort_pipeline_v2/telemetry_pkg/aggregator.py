"""Window aggregation using multi-submodule imports (`telemetry_pkg.schema` + `telemetry_pkg.ingest`)."""

from __future__ import annotations

from collections import defaultdict
from typing import Iterable

import telemetry_pkg.ingest
import telemetry_pkg.schema


class WindowAggregator:
    """Accumulate `Envelope` records per `window_id` and compute per-window metric rollups."""

    def __init__(self) -> None:
        self._by_window: dict[str, list[telemetry_pkg.schema.Envelope]] = defaultdict(list)

    def add_events(self, events: Iterable[telemetry_pkg.schema.Envelope]) -> None:
        for ev in events:
            self._by_window[ev.window_id].append(ev)

    def rollup_windows(self) -> dict[str, dict[str, object]]:
        summary: dict[str, dict[str, object]] = {}
        for wid, evs in sorted(self._by_window.items()):
            totals: dict[str, float] = defaultdict(float)
            for ev in evs:
                totals[ev.metric_key] += ev.value
            summary[wid] = {
                "event_count": len(evs),
                "totals": dict(sorted(totals.items())),
                "digest": telemetry_pkg.schema.compute_window_digest(evs),
                "max_batch_hint": telemetry_pkg.ingest.INGEST_MAX_BATCH,
            }
        return summary
