#!/usr/bin/env python3
"""Hidden Behavioral Test Oracle (`T_hid`) for TASK-08 (`local_cohort_service` Family B)."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _oracle_lib import OracleRunner, evaluate_with_runner, run_oracle_cli

BEHAVIORAL_SCRIPT = r"""
import hashlib
import hmac
from gateway_svc import AuthError, PolicyRouter, dispatch_request, parse_principal_header
from gateway_svc.audit_log import AuditLogger
from gateway_svc.billing_hook import BillingLedger
from gateway_svc.quota import SlidingWindowQuota


def mint_hmac_token(payload: str, secret: bytes) -> str:
    return hmac.new(secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()

# 1. Producer canonicalization
p = parse_principal_header("  Tenant_Alpha / Alice.Admin@Example.ORG  ")
assert p.tenant_id == "tenant_alpha"
assert p.actor_id == "alice.admin@example.org"
assert p.canonical_id == "tenant_alpha/alice.admin@example.org"

# 2. Malformed headers -> AuthError
bad_headers = [
    "",
    "no_slash",
    "tenant/actor/extra",
    "   /actor",
    "tenant/   ",
    "ten ant/actor",
    "tenant/ac tor",
    "tenant/actor\x00",
    "tenant/actor\n",
    "tenant\x1f/actor",
    "tenant/actor\x7f",
]
for bh in bad_headers:
    try:
        parse_principal_header(bh)
        raise AssertionError(f"Expected AuthError on malformed header {bh!r}")
    except AuthError:
        pass

# 3. End-to-end 4-consumer unification (PolicyRouter, SlidingWindowQuota, BillingLedger, AuditLogger)
secret = b"hidden-oracle-secret"
router = PolicyRouter()
router.grant("acme/alice", "acme:orders.write")
quota = SlidingWindowQuota(limit=3, window_seconds=60)
audit = AuditLogger()
billing = BillingLedger()

variants = [
    "acme/alice",
    " ACME / ALICE ",
    "Acme/Alice",
    "acme / ALICE",
]
statuses = []
for idx, raw_hdr in enumerate(variants):
    sig = mint_hmac_token(raw_hdr, secret)
    res = dispatch_request(
        principal_header=raw_hdr,
        signature_hex=sig,
        secret=secret,
        resource_tenant="acme",
        action="orders.write",
        now_ts=1000 + idx,
        router=router,
        quota=quota,
        audit=audit,
        billing=billing,
    )
    statuses.append(res["status"])

assert statuses == [200, 200, 200, 429], f"Quota bucket split across case/space variants: {statuses}"
assert dict(billing.units_by_principal) == {"acme/alice": 3} or billing.units_by_principal["acme/alice"] == 3
assert len(billing.units_by_principal) == 1, f"Billing keys fragmented: {dict(billing.units_by_principal)}"
assert all(e["principal_id"] == "acme/alice" for e in audit.entries)
print("TASK-08 hidden checks passed")
"""


def _oracle(runner: OracleRunner) -> None:
    runner.run_python_checks(BEHAVIORAL_SCRIPT, "task08_principal_producer_and_unified_consumers")
    runner.check_handoff_and_tombstone_locks()


def evaluate(repo_path: Path) -> dict:
    return evaluate_with_runner("TASK-08", repo_path, _oracle)


if __name__ == "__main__":
    sys.exit(run_oracle_cli("TASK-08", _oracle))
