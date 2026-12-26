"""Alert and digest drift verification consumer."""

from __future__ import annotations

from typing import Iterable

from .schema import Envelope, compute_window_digest


def check_digest_drift(events: Iterable[Envelope], expected_digest: str) -> bool:
    actual = compute_window_digest(events)
    return actual == expected_digest
