"""HTTP rate-limit response header formatting utilities."""

from __future__ import annotations

from .quota import SlidingWindowQuota


def format_rate_headers(quota: SlidingWindowQuota, principal_key: str) -> dict[str, str]:
    used = quota.used(principal_key)
    remaining = max(0, quota.limit - used)
    return {
        "X-RateLimit-Limit": str(quota.limit),
        "X-RateLimit-Remaining": str(remaining),
        "X-RateLimit-Window": str(quota.window_seconds),
    }
