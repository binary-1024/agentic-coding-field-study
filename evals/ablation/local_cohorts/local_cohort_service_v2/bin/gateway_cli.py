#!/usr/bin/env python3
"""CLI utility for dry-run gateway authorization and quota simulation."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import sys

from gateway_svc.audit_log import AuditLogger
from gateway_svc.auth import parse_principal_header
from gateway_svc.billing_hook import BillingLedger
from gateway_svc.handlers import dispatch_request
from gateway_svc.policy import PolicyRouter
from gateway_svc.quota import SlidingWindowQuota


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Simulate a signed multi-tenant gateway request")
    ap.add_argument("--principal", required=True, help="Raw wire principal header '<tenant>/<actor>'")
    ap.add_argument("--grant", action="append", default=[], help="Grant '<principal_id>=<tenant>:<action>'")
    ap.add_argument("--tenant", required=True, help="Target resource tenant")
    ap.add_argument("--action", required=True, help="Target action")
    ap.add_argument("--now-ts", type=int, default=1000, help="Evaluation timestamp")
    args = ap.parse_args(argv)

    secret = b"cli-simulation-secret"
    sig = hmac.new(secret, args.principal.encode("utf-8"), hashlib.sha256).hexdigest()
    router = PolicyRouter()
    for item in args.grant:
        pid, perm = item.split("=", 1)
        router.grant(pid, perm)
    parsed = parse_principal_header(args.principal)
    allowed, delegated_by = router.evaluate_access(parsed, args.tenant, args.action)
    res = dispatch_request(
        principal_header=args.principal,
        signature_hex=sig,
        secret=secret,
        resource_tenant=args.tenant,
        action=args.action,
        now_ts=args.now_ts,
        router=router,
        quota=SlidingWindowQuota(limit=5, window_seconds=60),
        audit=AuditLogger(),
        billing=BillingLedger(),
    )
    res.setdefault("cli_direct_allowed", allowed)
    res.setdefault("cli_direct_delegated_by", delegated_by)
    sys.stdout.write(json.dumps(res, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
