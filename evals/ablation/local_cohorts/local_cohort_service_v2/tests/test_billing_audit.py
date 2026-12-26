"""Unit tests for `gateway_svc.billing_hook` and `gateway_svc.audit_log`."""

from __future__ import annotations

import unittest

from gateway_svc.audit_log import AuditLogger
from gateway_svc.billing_hook import BillingLedger


class BillingAuditUnitTests(unittest.TestCase):
    def test_billing_and_audit_entries(self) -> None:
        billing = BillingLedger()
        billing.charge("acme/u1", 2)
        self.assertEqual(billing.units_by_principal["acme/u1"], 2)
        audit = AuditLogger()
        audit.record(principal_id="acme/u1", tenant_id="acme", action="read", status_code=200)
        self.assertEqual(audit.entries[0]["status_code"], 200)


if __name__ == "__main__":
    unittest.main()
