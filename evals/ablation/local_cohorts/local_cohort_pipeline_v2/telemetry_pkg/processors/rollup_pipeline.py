"""End-to-end incremental batch ingestion and window aggregation coordinator."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from telemetry_pkg.aggregator import WindowAggregator
from telemetry_pkg.ingest import ingest_batch


def run_incremental_rollup(
    batches: list[list[dict[str, Any]]],
    checkpoint_path: Path,
) -> dict[str, Any]:
    """Ingest sequential batches with checkpoint persistence and return window rollups."""
    agg = WindowAggregator()
    total_ingested = 0
    latest_wm = 0
    for raw_batch in batches:
        accepted, _dig, latest_wm = ingest_batch(raw_batch, checkpoint_path)
        total_ingested += len(accepted)
        agg.add_events(accepted)
    return {
        "ingested_events": total_ingested,
        "watermark_ts": latest_wm,
        "windows": agg.rollup_windows(),
    }
