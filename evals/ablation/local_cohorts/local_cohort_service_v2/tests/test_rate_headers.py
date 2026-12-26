"""Unit tests for `gateway_svc.rate_headers` and `gateway_svc.health`."""

from __future__ import annotations

import unittest

from gateway_svc.audit_log import AuditLogger
from gateway_svc.billing_hook import BillingLedger
from gateway_svc.health import gateway_health_snapshot
from gateway_svc.quota import SlidingWindowQuota
from gateway_svc.rate_headers import format_rate_headers


class RateHeadersHealthUnitTests(unittest.TestCase):
    def test_format_rate_headers_and_health(self) -> None:
        quota = SlidingWindowQuota(limit=5, window_seconds=60)
        quota.consume("acme/u1", 100)
        hdrs = format_rate_headers(quota, "acme/u1")
        self.assertEqual(hdrs["X-RateLimit-Remaining"], "4")
        snap = gateway_health_snapshot(AuditLogger(), BillingLedger())
        self.assertTrue(snap["ready"])


if __name__ == "__main__":
    unittest.main()
