"""Endpoint path routing helpers for `gateway_svc`."""

from __future__ import annotations

DEFAULT_MAX_PAYLOAD_BYTES = 1048576

ROUTE_ACTION_MAP: dict[str, str] = {
    "GET /v1/orders": "orders.read",
    "POST /v1/orders": "orders.write",
    "GET /v1/metrics": "metrics.read",
    "POST /v1/metrics/export": "metrics.export",
}


def resolve_route_action(method: str, path: str) -> str | None:
    key = f"{method.strip().upper()} {path.strip()}"
    return ROUTE_ACTION_MAP.get(key)
