"""Standard metric unit metadata and tag cardinality diagnostics."""

from __future__ import annotations

from typing import Iterable

from .schema import Envelope, normalize_metric_key

METRIC_UNITS: dict[str, str] = {
    "cpu_load": "ratio",
    "latency_ms": "milliseconds",
    "memory_bytes": "bytes",
    "request_count": "count",
}


def describe_metric(raw_key: str) -> dict[str, str]:
    key = normalize_metric_key(raw_key)
    return {"metric_key": key, "unit": METRIC_UNITS.get(key, "unspecified")}


def estimate_tag_cardinality(events: Iterable[Envelope]) -> int:
    seen: set[str] = set()
    for env in events:
        seen.update(env.tags)
    return len(seen)
