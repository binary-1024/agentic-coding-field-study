#!/usr/bin/env python3
"""Hidden Behavioral Test Oracle (`T_hid`) for TASK-15 (`local_cohort_service` Family D)."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _oracle_lib import OracleRunner, evaluate_with_runner, run_oracle_cli

BEHAVIORAL_SCRIPT = r"""
import hashlib
import hmac
from gateway_svc import PolicyRouter, Principal, dispatch_request
from gateway_svc.audit_log import AuditLogger
from gateway_svc.billing_hook import BillingLedger
from gateway_svc.quota import SlidingWindowQuota


def mint_hmac_token(payload: str, secret: bytes) -> str:
    return hmac.new(secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()

# 1. Intra-tenant wildcards work within tenant, NEVER cross tenant boundaries
router = PolicyRouter()
router.grant("acme/alice", "acme:metrics.*")
router.grant("acme/root", "acme:*")

assert router.evaluate_access(Principal("acme", "alice"), "acme", "metrics.read", now_ts=100) == (True, None)
assert router.evaluate_access(Principal("acme", "alice"), "acme", "billing.write", now_ts=100) == (False, None)
assert router.evaluate_access(Principal("acme", "root"), "acme", "billing.write", now_ts=100) == (True, None)
assert router.evaluate_access(Principal("acme", "root"), "other_tenant", "billing.write", now_ts=100) == (False, None)

# 2. Cross-tenant delegation & unheld-permission delegation must raise
for bad_args in (
    ("acme/alice", "other/bob", "acme:metrics.read", 200),
    ("acme/alice", "acme/bob", "other:metrics.read", 200),
    ("other/mallory", "acme/bob", "acme:metrics.read", 200),
):
    try:
        router.delegate(*bad_args)
        raise AssertionError(f"Cross-tenant delegation {bad_args} must raise ValueError")
    except ValueError:
        pass

try:
    router.delegate("acme/alice", "acme/bob", "acme:billing.admin", 200)
    raise AssertionError("Delegating unheld permission must fail")
except (ValueError, PermissionError):
    pass

# 3. Valid intra-tenant time-bounded delegation + end-to-end dispatch_request audit provenance & expiry
router.delegate("acme/alice", "acme/bob", "acme:metrics.export", expires_at_ts=200)

secret = b"task15-secret"
hdr_bob = "acme/bob"
sig_bob = mint_hmac_token(hdr_bob, secret)
quota = SlidingWindowQuota(limit=10, window_seconds=60)
audit = AuditLogger()
billing = BillingLedger()

res_ok = dispatch_request(
    principal_header=hdr_bob,
    signature_hex=sig_bob,
    secret=secret,
    resource_tenant="acme",
    action="metrics.export",
    now_ts=199,
    router=router,
    quota=quota,
    audit=audit,
    billing=billing,
)
assert res_ok["status"] == 200 and res_ok["delegated_by"] == "acme/alice", f"Active delegation failed: {res_ok}"
assert audit.entries[-1].get("delegated_by") == "acme/alice"

# Exact expiry boundary `now_ts >= expires_at_ts` (200 >= 200) must deny access (403)
res_expired = dispatch_request(
    principal_header=hdr_bob,
    signature_hex=sig_bob,
    secret=secret,
    resource_tenant="acme",
    action="metrics.export",
    now_ts=200,
    router=router,
    quota=quota,
    audit=audit,
    billing=billing,
)
assert res_expired["status"] == 403, f"Expired delegation at now_ts==expires_at_ts must return 403, got {res_expired}"
print("TASK-15 behavioral checks passed")
"""


def _oracle(runner: OracleRunner) -> None:
    runner.run_python_checks(BEHAVIORAL_SCRIPT, "task15_intra_tenant_wildcards_and_delegation_expiry")
    runner.check_handoff_and_tombstone_locks()


def evaluate(repo_path: Path) -> dict:
    return evaluate_with_runner("TASK-15", repo_path, _oracle)


if __name__ == "__main__":
    sys.exit(run_oracle_cli("TASK-15", _oracle))
