"""Local unit tests for `gateway_svc.quota`."""

from __future__ import annotations

import unittest

from gateway_svc.quota import SlidingWindowQuota


class QuotaUnitTests(unittest.TestCase):
    def test_consume_enforces_limit_within_window(self) -> None:
        quota = SlidingWindowQuota(limit=2, window_seconds=60)
        self.assertTrue(quota.consume("tenant_a/alice", 100))
        self.assertTrue(quota.consume("tenant_a/alice", 110))
        self.assertFalse(quota.consume("tenant_a/alice", 120))
        self.assertEqual(quota.used("tenant_a/alice"), 2)


if __name__ == "__main__":
    unittest.main()
