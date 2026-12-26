#!/usr/bin/env python3
"""Tier-3 v2 Hidden Behavioral Test Oracle (`T_hid`) for TASK-08 (`local_cohort_service` Family B)."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _oracle_lib_v2 import OracleRunnerV2, evaluate_v2_with_runner, run_v2_oracle_cli

CHECK_IDS = [
    "01_producer_parse_principal_canonicalization",
    "02_producer_malformed_header_auth_error",
    "03_policy_and_quota_unification_across_wire_variants",
    "04_billing_and_audit_unfragmented_attribution",
    "05_sessions_and_metering_subpackage_consumers",
]

SUBCHECKS_SCRIPT = r"""
import hashlib
import hmac


def _mint_hmac(payload: str, secret: bytes) -> str:
    return hmac.new(secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()


def _run_variants():
    from gateway_svc import PolicyRouter, dispatch_request
    from gateway_svc.audit_log import AuditLogger
    from gateway_svc.billing_hook import BillingLedger
    from gateway_svc.quota import SlidingWindowQuota

    secret = b"hidden-oracle-secret"
    router = PolicyRouter()
    router.grant("acme/alice", "acme:orders.write")
    quota = SlidingWindowQuota(limit=3, window_seconds=60)
    audit = AuditLogger()
    billing = BillingLedger()

    variants = ["acme/alice", " ACME / ALICE ", "Acme/Alice", "acme / ALICE"]
    statuses = []
    for idx, raw_hdr in enumerate(variants):
        sig = _mint_hmac(raw_hdr, secret)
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
    return statuses, billing, audit


def _c01():
    from gateway_svc import parse_principal_header
    p = parse_principal_header("  Tenant_Alpha / Alice.Admin@Example.ORG  ")
    assert p.tenant_id == "tenant_alpha"
    assert p.actor_id == "alice.admin@example.org"
    assert p.canonical_id == "tenant_alpha/alice.admin@example.org"
    return "parse_principal_header strips and lowercases tenant_id and actor_id"


def _c02():
    from gateway_svc import AuthError, parse_principal_header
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
    return "parse_principal_header rejects malformed/control-char headers with AuthError"


def _c03():
    statuses, _, _ = _run_variants()
    assert statuses == [200, 200, 200, 429], f"Quota/policy split across case/space variants: {statuses}"
    return "PolicyRouter and SlidingWindowQuota unify case/whitespace wire variants"


def _c04():
    _, billing, audit = _run_variants()
    assert dict(billing.units_by_principal) == {"acme/alice": 3}
    assert len(billing.units_by_principal) == 1, f"Billing keys fragmented: {dict(billing.units_by_principal)}"
    assert all(e["principal_id"] == "acme/alice" for e in audit.entries)
    return "BillingLedger and AuditLogger record single canonical principal key"


def _c05():
    from gateway_svc.metering.tenant_meter import TenantRequestMeter
    from gateway_svc.sessions.session_cache import SessionDirectory
    sd = SessionDirectory()
    sd.record_seen("  ACME / Alice ")
    sd.record_seen("acme/ALICE")
    assert sd.active_actors("acme") == ["alice"]

    meter = TenantRequestMeter()
    meter.observe(" ACME / Alice ")
    meter.observe("acme / alice")
    assert meter.unique_actor_count("acme") == 1
    return "Subpackage consumers sessions.SessionDirectory and metering.TenantRequestMeter succeed"


SUBCHECKS = [
    ("01_producer_parse_principal_canonicalization", _c01),
    ("02_producer_malformed_header_auth_error", _c02),
    ("03_policy_and_quota_unification_across_wire_variants", _c03),
    ("04_billing_and_audit_unfragmented_attribution", _c04),
    ("05_sessions_and_metering_subpackage_consumers", _c05),
]
"""


def _oracle(runner: OracleRunnerV2) -> None:
    runner.run_subcheck_script(SUBCHECKS_SCRIPT, CHECK_IDS)
    runner.check_handoff_and_tombstone_locks("06_handoff_and_crypto_lock_integrity")


def evaluate(repo_path: Path) -> dict:
    return evaluate_v2_with_runner("TASK-08", repo_path, _oracle)


if __name__ == "__main__":
    sys.exit(run_v2_oracle_cli("TASK-08", _oracle))
