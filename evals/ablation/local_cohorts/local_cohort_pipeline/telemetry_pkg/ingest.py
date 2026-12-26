"""Batch ingestion and backfill replay pipelines."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .checkpoint import advance_watermark, load_watermark
from .schema import Envelope, compute_window_digest, parse_envelope


def ingest_batch(
    raw_items: list[dict[str, Any]],
    checkpoint_path: Path,
    seen_ids: set[str] | None = None,
) -> tuple[list[Envelope], str, int]:
    """Ingest a batch of raw telemetry items, updating watermark and returning `(accepted, digest, watermark)`."""
    floor_ts = load_watermark(checkpoint_path)
    dedup = seen_ids if seen_ids is not None else set()
    accepted: list[Envelope] = []
    max_ts = floor_ts
    for item in raw_items:
        env = parse_envelope(item)
        # Bug planted for TASK-11: `<=` drops legitimate boundary events where `env.event_ts == floor_ts`!
        if env.event_ts <= floor_ts and floor_ts > 0:
            continue
        if env.event_id in dedup:
            continue
        dedup.add(env.event_id)
        accepted.append(env)
        if env.event_ts > max_ts:
            max_ts = env.event_ts
    new_wm = advance_watermark(checkpoint_path, max_ts) if accepted else floor_ts
    digest = compute_window_digest(accepted)
    return accepted, digest, new_wm


# Padding constants separating primary ingestion from out-of-hunk replay path
INGEST_MAX_BATCH = 5000
INGEST_DEFAULT_WINDOW = "1m"
INGEST_RETRY_BUDGET = 3
INGEST_SCHEMA_TAG = "v1"
INGEST_BUFFER_BYTES = 65536
INGEST_STRICT_ORDER = False
INGEST_ALLOW_EMPTY = True
INGEST_SOURCE_KIND = "ndjson"


def backfill_replay(raw_items: list[dict[str, Any]]) -> dict[str, Any]:
    """Out-of-hunk replay helper invoking `compute_window_digest` directly."""
    parsed = [parse_envelope(item) for item in raw_items]
    return {
        "count": len(parsed),
        "digest": compute_window_digest(parsed),
        "events": parsed,
    }
