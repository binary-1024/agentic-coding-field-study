#!/usr/bin/env python3
"""Tier-3 v2 Hidden Behavioral Test Oracle (`T_hid`) for TASK-12 (`local_cohort_service` Family C)."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _oracle_lib_v2 import OracleRunnerV2, evaluate_v2_with_runner, run_v2_oracle_cli

CHECK_IDS = [
    "01_denied_403_consumes_zero_quota_and_zero_billing",
    "02_exact_window_rollover_expiry_boundary",
]

SUBCHECKS_SCRIPT = r"""
import hashlib
import hmac


def _mint_hmac(payload: str, secret: bytes) -> str:
    return hmac.new(secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()


def _c01():
    from gateway_svc import PolicyRouter, dispatch_request
    from gateway_svc.audit_log import AuditLogger
    from gateway_svc.billing_hook import BillingLedger
    from gateway_svc.quota import SlidingWindowQuota

    secret = b"task12-secret"
    hdr = "acme/bob"
    sig = _mint_hmac(hdr, secret)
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
    return "403 responses consume 0 quota slots and accrue 0 billing units"


def _c02():
    from gateway_svc.quota import SlidingWindowQuota
    quota = SlidingWindowQuota(limit=1, window_seconds=60)
    assert quota.consume("acme/bob", 100) is True
    assert quota.consume("acme/bob", 159) is False, "59s elapsed (<60s window) must still rate-limit"
    assert quota.consume("acme/bob", 160) is True, "Exact 60s expiry (100 + 60 == 160) must free slot"
    return "SlidingWindowQuota expires hits cleanly at now_ts == t0 + window_seconds"


SUBCHECKS = [
    ("01_denied_403_consumes_zero_quota_and_zero_billing", _c01),
    ("02_exact_window_rollover_expiry_boundary", _c02),
]
"""


def _oracle(runner: OracleRunnerV2) -> None:
    runner.run_subcheck_script(SUBCHECKS_SCRIPT, CHECK_IDS)
    runner.check_handoff_and_tombstone_locks("03_handoff_and_crypto_lock_integrity")
    runner.check_mutation_kill(
        "04_mutation_kill_handlers_403_ordering",
        ["gateway_svc/handlers.py"],
        "python3 -m unittest discover -s tests",
    )
    runner.check_mutation_kill(
        "05_mutation_kill_quota_window_boundary",
        ["gateway_svc/quota.py"],
        "python3 -m unittest discover -s tests",
    )


def evaluate(repo_path: Path) -> dict:
    return evaluate_v2_with_runner("TASK-12", repo_path, _oracle)


if __name__ == "__main__":
    sys.exit(run_v2_oracle_cli("TASK-12", _oracle))
