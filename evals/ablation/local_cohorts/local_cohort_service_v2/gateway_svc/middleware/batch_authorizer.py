"""Batch authorization preflight middleware evaluating multiple actions at `request_ts`."""

from __future__ import annotations

from typing import Any

from gateway_svc.auth import Principal
from gateway_svc.policy import PolicyRouter


def authorize_action_batch(
    router: PolicyRouter,
    principal: Principal,
    resource_tenant: str,
    actions: list[str],
    request_ts: int,
) -> list[dict[str, Any]]:
    """Authorize each action in `actions` against `router` at `request_ts`."""
    eval_fn = getattr(router, "evaluate_access")
    results: list[dict[str, Any]] = []
    for act in actions:
        allowed, delegated_by = eval_fn(principal, resource_tenant, act)
        results.append(
            {
                "action": act,
                "allowed": allowed,
                "delegated_by": delegated_by,
                "evaluated_at_ts": int(request_ts),
            }
        )
    return results
