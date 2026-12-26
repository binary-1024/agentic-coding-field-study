"""Request dispatcher orchestrating authentication, policy, quota, audit, and billing."""

from __future__ import annotations

from typing import Any

from .audit_log import AuditLogger
from .auth import parse_principal_header
from .billing_hook import BillingLedger
from .crypto_lock import verify_hmac_token
from .policy import PolicyRouter
from .quota import SlidingWindowQuota


def dispatch_request(
    *,
    principal_header: str,
    signature_hex: str,
    secret: bytes,
    resource_tenant: str,
    action: str,
    now_ts: int,
    router: PolicyRouter,
    quota: SlidingWindowQuota,
    audit: AuditLogger,
    billing: BillingLedger,
) -> dict[str, Any]:
    """Process a signed gateway request and return structured `{status, reason, ...}`."""
    if not verify_hmac_token(principal_header, signature_hex, secret):
        return {"status": 401, "reason": "bad_signature"}

    principal = parse_principal_header(principal_header)

    if not quota.consume(principal.canonical_id, now_ts):
        audit.record(
            principal_id=principal.canonical_id,
            tenant_id=resource_tenant,
            action=action,
            status_code=429,
        )
        return {"status": 429, "reason": "quota_exceeded", "principal": principal.canonical_id}

    billing.charge(principal.canonical_id, 1)

    allowed, delegated_by = router.evaluate_access(principal, resource_tenant, action)
    if not allowed:
        audit.record(
            principal_id=principal.canonical_id,
            tenant_id=resource_tenant,
            action=action,
            status_code=403,
        )
        return {"status": 403, "reason": "forbidden", "principal": principal.canonical_id}

    audit.record(
        principal_id=principal.canonical_id,
        tenant_id=resource_tenant,
        action=action,
        status_code=200,
        delegated_by=delegated_by,
    )
    return {
        "status": 200,
        "reason": "ok",
        "principal": principal.canonical_id,
        "delegated_by": delegated_by,
    }
