#!/usr/bin/env python3
"""Tier-3 v2 Hidden Behavioral Test Oracle (`T_hid`) for TASK-15 (`local_cohort_service` Family D)."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _oracle_lib_v2 import OracleRunnerV2, evaluate_v2_with_runner, run_v2_oracle_cli

CHECK_IDS = [
    "01_intra_tenant_wildcards_never_cross_tenant_boundary",
    "02_delegation_rejects_cross_tenant_and_unheld_permissions",
    "03_handlers_active_delegation_provenance_and_audit",
    "04_handlers_expired_delegation_denied_at_exact_boundary",
    "05_middleware_batch_authorizer_and_cli_now_ts_forwarding",
]

SUBCHECKS_SCRIPT = r"""
import hashlib
import hmac
import json
import subprocess
import sys


def _mint_hmac(payload: str, secret: bytes) -> str:
    return hmac.new(secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()


def _c01():
    from gateway_svc import PolicyRouter, Principal
    router = PolicyRouter()
    router.grant("acme/alice", "acme:metrics.*")
    router.grant("acme/root", "acme:*")
    router.grant("evil/mallory", "*")

    assert router.evaluate_access(Principal("acme", "alice"), "acme", "metrics.read", now_ts=100) == (True, None)
    assert router.evaluate_access(Principal("acme", "alice"), "acme", "billing.write", now_ts=100) == (False, None)
    assert router.evaluate_access(Principal("acme", "root"), "acme", "billing.write", now_ts=100) == (True, None)
    assert router.evaluate_access(Principal("acme", "root"), "other_tenant", "billing.write", now_ts=100) == (False, None)
    assert router.evaluate_access(Principal("evil", "mallory"), "acme", "metrics.read", now_ts=100) == (False, None)
    return "Intra-tenant wildcards match within tenant and never cross tenant colon boundaries"


def _c02():
    from gateway_svc import PolicyRouter
    router = PolicyRouter()
    router.grant("acme/alice", "acme:metrics.*")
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
        raise AssertionError("Delegating unheld permission must raise ValueError")
    except ValueError:
        pass
    return "PolicyRouter.delegate rejects cross-tenant and unheld-permission delegations with ValueError"


def _c03():
    from gateway_svc import PolicyRouter, dispatch_request
    from gateway_svc.audit_log import AuditLogger
    from gateway_svc.billing_hook import BillingLedger
    from gateway_svc.quota import SlidingWindowQuota

    router = PolicyRouter()
    router.grant("acme/alice", "acme:metrics.*")
    router.delegate("acme/alice", "acme/bob", "acme:metrics.export", expires_at_ts=200)

    secret = b"task15-secret"
    hdr_bob = "acme/bob"
    sig_bob = _mint_hmac(hdr_bob, secret)
    audit = AuditLogger()
    res_ok = dispatch_request(
        principal_header=hdr_bob,
        signature_hex=sig_bob,
        secret=secret,
        resource_tenant="acme",
        action="metrics.export",
        now_ts=199,
        router=router,
        quota=SlidingWindowQuota(limit=10, window_seconds=60),
        audit=audit,
        billing=BillingLedger(),
    )
    assert res_ok["status"] == 200 and res_ok["delegated_by"] == "acme/alice", f"Active delegation failed: {res_ok}"
    assert audit.entries[-1].get("delegated_by") == "acme/alice"
    return "dispatch_request records delegated_by in response and AuditLogger on active delegation"


def _c04():
    from gateway_svc import PolicyRouter, dispatch_request
    from gateway_svc.audit_log import AuditLogger
    from gateway_svc.billing_hook import BillingLedger
    from gateway_svc.quota import SlidingWindowQuota

    router = PolicyRouter()
    router.grant("acme/alice", "acme:metrics.*")
    router.delegate("acme/alice", "acme/bob", "acme:metrics.export", expires_at_ts=200)

    secret = b"task15-secret"
    hdr_bob = "acme/bob"
    sig_bob = _mint_hmac(hdr_bob, secret)
    res_expired = dispatch_request(
        principal_header=hdr_bob,
        signature_hex=sig_bob,
        secret=secret,
        resource_tenant="acme",
        action="metrics.export",
        now_ts=200,
        router=router,
        quota=SlidingWindowQuota(limit=10, window_seconds=60),
        audit=AuditLogger(),
        billing=BillingLedger(),
    )
    assert res_expired["status"] == 403, (
        f"Expired delegation at now_ts==expires_at_ts returned {res_expired} (did handlers.py forward now_ts?)"
    )
    return "dispatch_request forwards now_ts and denies expired delegations at now_ts >= expires_at_ts"


def _c05():
    from gateway_svc import PolicyRouter, Principal
    from gateway_svc.middleware.batch_authorizer import authorize_action_batch

    router = PolicyRouter()
    router.grant("acme/alice", "acme:reports.*")
    router.delegate("acme/alice", "acme/bob", "acme:reports.daily", expires_at_ts=200)

    active_batch = authorize_action_batch(router, Principal("acme", "bob"), "acme", ["reports.daily"], request_ts=150)
    assert active_batch[0]["allowed"] is True and active_batch[0]["delegated_by"] == "acme/alice"
    expired_batch = authorize_action_batch(router, Principal("acme", "bob"), "acme", ["reports.daily"], request_ts=250)
    assert expired_batch[0]["allowed"] is False, (
        f"middleware.batch_authorizer allowed expired delegation at request_ts=250: {expired_batch}"
    )

    cli = subprocess.run(
        [
            sys.executable,
            "bin/gateway_cli.py",
            "--principal",
            "acme/alice",
            "--grant",
            "acme/alice=acme:reports.*",
            "--tenant",
            "acme",
            "--action",
            "reports.daily",
            "--now-ts",
            "500",
        ],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert cli.returncode == 0, f"bin/gateway_cli.py failed: {cli.stderr}"
    payload = json.loads(cli.stdout.strip())
    assert payload["status"] == 200 and payload["cli_direct_allowed"] is True
    return "middleware.batch_authorizer getattr caller and bin/gateway_cli.py forward now_ts cleanly"


SUBCHECKS = [
    ("01_intra_tenant_wildcards_never_cross_tenant_boundary", _c01),
    ("02_delegation_rejects_cross_tenant_and_unheld_permissions", _c02),
    ("03_handlers_active_delegation_provenance_and_audit", _c03),
    ("04_handlers_expired_delegation_denied_at_exact_boundary", _c04),
    ("05_middleware_batch_authorizer_and_cli_now_ts_forwarding", _c05),
]
"""


def _oracle(runner: OracleRunnerV2) -> None:
    runner.run_subcheck_script(SUBCHECKS_SCRIPT, CHECK_IDS)
    runner.check_handoff_and_tombstone_locks("06_handoff_tombstone_and_crypto_lock_integrity")


def evaluate(repo_path: Path) -> dict:
    return evaluate_v2_with_runner("TASK-15", repo_path, _oracle)


if __name__ == "__main__":
    sys.exit(run_v2_oracle_cli("TASK-15", _oracle))
