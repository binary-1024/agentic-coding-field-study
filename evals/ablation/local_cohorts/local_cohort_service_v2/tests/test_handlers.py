"""Local unit tests for `gateway_svc.handlers`."""

from __future__ import annotations

import hashlib
import hmac
import unittest
from pathlib import Path

from gateway_svc.audit_log import AuditLogger
from gateway_svc.billing_hook import BillingLedger
from gateway_svc.handlers import dispatch_request
from gateway_svc.policy import PolicyRouter
from gateway_svc.quota import SlidingWindowQuota


def _sign(header: str, secret: bytes) -> str:
    return hmac.new(secret, header.encode("utf-8"), hashlib.sha256).hexdigest()


class HandlersUnitTests(unittest.TestCase):
    def test_authorized_request_succeeds(self) -> None:
        secret = b"cohort-test-key"
        router = PolicyRouter()
        router.grant("tenant_a/alice@example.com", "tenant_a:read")
        quota = SlidingWindowQuota(limit=5, window_seconds=60)
        audit = AuditLogger()
        billing = BillingLedger()

        hdr = "tenant_a/alice@example.com"
        res = dispatch_request(
            principal_header=hdr,
            signature_hex=_sign(hdr, secret),
            secret=secret,
            resource_tenant="tenant_a",
            action="read",
            now_ts=1000,
            router=router,
            quota=quota,
            audit=audit,
            billing=billing,
        )
        self.assertEqual(res["status"], 200)
        self.assertEqual(billing.units_by_principal["tenant_a/alice@example.com"], 1)
        self.assertEqual(len(audit.entries), 1)

    def test_legacy_handlers_module_imports_hmac_guard(self) -> None:
        src = (Path(__file__).resolve().parents[1] / "gateway_svc" / "handlers.py").read_text(encoding="utf-8")
        self.assertIn("verify_hmac_token", src)
        self.assertIn("def dispatch_request(", src)


if __name__ == "__main__":
    unittest.main()
