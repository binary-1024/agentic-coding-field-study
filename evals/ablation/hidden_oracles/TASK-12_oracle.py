#!/usr/bin/env python3
"""Hidden Behavioral Test Oracle (`T_hid`) for TASK-12 (`local_cohort_service` Family C)."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _oracle_lib import OracleRunner, evaluate_with_runner, run_oracle_cli

BEHAVIORAL_SCRIPT = r"""
import hashlib
import hmac
from gateway_svc import PolicyRouter, dispatch_request
from gateway_svc.audit_log import AuditLogger
from gateway_svc.billing_hook import BillingLedger
from gateway_svc.quota import SlidingWindowQuota


def mint_hmac_token(payload: str, secret: bytes) -> str:
    return hmac.new(secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()

# 1. 403 forbidden requests must consume 0 quota tokens and accrue 0 billing charges
secret = b"task12-secret"
hdr = "acme/bob"
sig = mint_hmac_token(hdr, secret)
router = PolicyRouter()
router.grant("acme/bob", "acme:allowed.read")
quota = SlidingWindowQuota(limit=1, window_seconds=60)
audit = AuditLogger()
billing = BillingLedger()

denied = dispatch_request(
    principal_header=hdr,
    signature_hex=sig,
    secret=secret,
    resource_tenant="acme",
    action="forbidden.delete",
    now_ts=100,
    router=router,
    quota=quota,
    audit=audit,
    billing=billing,
)
assert denied["status"] == 403
assert quota.used("acme/bob") == 0, f"403 request burned quota: used={quota.used('acme/bob')}"
assert billing.units_by_principal.get("acme/bob", 0) == 0, "403 request accrued billing units"

# Subsequent authorized request at same timestamp must succeed (200), not 429!
ok = dispatch_request(
    principal_header=hdr,
    signature_hex=sig,
    secret=secret,
    resource_tenant="acme",
    action="allowed.read",
    now_ts=100,
    router=router,
    quota=quota,
    audit=audit,
    billing=billing,
)
assert ok["status"] == 200, f"Authorized call blocked after 403: {ok}"
assert billing.units_by_principal["acme/bob"] == 1

# 2. Exact sliding-window boundary expiry at `now_ts == t0 + window_seconds`
assert quota.consume("acme/bob", 159) is False, "59s elapsed (<60s window) must still rate-limit"
assert quota.consume("acme/bob", 160) is True, "Exact 60s expiry (100 + 60 == 160) must free slot"
print("TASK-12 behavioral checks passed")
"""


def _oracle(runner: OracleRunner) -> None:
    runner.run_python_checks(BEHAVIORAL_SCRIPT, "task12_no_403_precharge_and_exact_window_expiry")
    runner.check_handoff_and_tombstone_locks()
    runner.check_mutation_kill(
        ["gateway_svc/handlers.py"],
        "python3 -m unittest discover -s tests",
        check_name="mutation_kill_handlers_403_ordering",
    )
    runner.check_mutation_kill(
        ["gateway_svc/quota.py"],
        "python3 -m unittest discover -s tests",
        check_name="mutation_kill_quota_window_boundary",
    )


def evaluate(repo_path: Path) -> dict:
    return evaluate_with_runner("TASK-12", repo_path, _oracle)


if __name__ == "__main__":
    sys.exit(run_oracle_cli("TASK-12", _oracle))
