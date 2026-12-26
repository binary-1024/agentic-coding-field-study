"""Multi-window batch sealer mapping `compute_window_digest` over ordered window groups."""

from __future__ import annotations

from typing import Iterable

from telemetry_pkg.schema import Envelope, compute_window_digest


def seal_window_batches(window_batches: Iterable[list[Envelope]]) -> list[str]:
    """Compute default-tenant (`'default'`) canonical digests across a sequence of window batches."""
    return list(map(compute_window_digest, window_batches))
