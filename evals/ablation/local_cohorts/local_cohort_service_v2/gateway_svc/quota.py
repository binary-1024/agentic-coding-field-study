"""Sliding-window per-principal quota tracker."""

from __future__ import annotations

from collections import defaultdict


class SlidingWindowQuota:
    """Track per-principal request timestamps within a rolling `window_seconds` duration."""

    def __init__(self, limit: int, window_seconds: int = 60) -> None:
        self.limit = int(limit)
        self.window_seconds = int(window_seconds)
        self._hits: dict[str, list[int]] = defaultdict(list)

    def consume(self, principal_key: str, now_ts: int) -> bool:
        bucket = self._hits[principal_key]
        cutoff = int(now_ts) - self.window_seconds
        active = [ts for ts in bucket if ts >= cutoff]
        self._hits[principal_key] = active
        if len(active) >= self.limit:
            return False
        active.append(int(now_ts))
        return True

    def used(self, principal_key: str) -> int:
        return len(self._hits.get(principal_key, []))
