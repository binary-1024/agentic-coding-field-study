"""Schema range and tag hygiene validators for incoming telemetry feeds."""

from __future__ import annotations

import math
from typing import Iterable

from telemetry_pkg.schema import Envelope


def filter_finite_envelopes(events: Iterable[Envelope]) -> list[Envelope]:
    return [env for env in events if math.isfinite(env.value) and env.event_ts >= 0]


def count_windows_above_threshold(events: Iterable[Envelope], threshold: float) -> dict[str, int]:
    counts: dict[str, int] = {}
    for env in events:
        if env.value >= threshold:
            counts[env.window_id] = counts.get(env.window_id, 0) + 1
    return counts
