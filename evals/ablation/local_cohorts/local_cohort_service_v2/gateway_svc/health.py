"""Gateway service readiness diagnostics."""

from __future__ import annotations

from typing import Any

from .audit_log import AuditLogger
from .billing_hook import BillingLedger


def gateway_health_snapshot(audit: AuditLogger, billing: BillingLedger) -> dict[str, Any]:
    return {
        "ready": True,
        "audit_events": len(audit.entries),
        "billed_principals": len(billing.units_by_principal),
    }
