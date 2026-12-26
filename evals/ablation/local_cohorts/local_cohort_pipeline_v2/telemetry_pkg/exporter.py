"""Export formatting consuming `__init__.py` re-exported symbols."""

from __future__ import annotations

import json
from typing import Iterable

from telemetry_pkg import Envelope, compute_window_digest

REDACTED_TOKEN_PLACEHOLDER = "<REDACTED_TOKEN>"


def render_bundle(window_id: str, events: Iterable[Envelope]) -> str:
    ev_list = list(events)
    payload = {
        "window_id": window_id,
        "count": len(ev_list),
        "digest": compute_window_digest(ev_list),
        "metrics": sorted({e.metric_key for e in ev_list}),
    }
    return json.dumps(payload, sort_keys=True)
