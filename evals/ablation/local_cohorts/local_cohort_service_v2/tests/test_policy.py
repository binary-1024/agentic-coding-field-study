"""Local unit tests for `gateway_svc.policy`."""

from __future__ import annotations

import unittest

from gateway_svc.auth import Principal
from gateway_svc.policy import PolicyRouter


class PolicyUnitTests(unittest.TestCase):
    def test_direct_exact_grant_allows_same_tenant(self) -> None:
        router = PolicyRouter()
        router.grant("acme/alice", "acme:orders.read")
        self.assertEqual(
            router.evaluate_access(Principal("acme", "alice"), "acme", "orders.read"),
            (True, None),
        )
        self.assertEqual(
            router.evaluate_access(Principal("acme", "alice"), "acme", "orders.delete"),
            (False, None),
        )


if __name__ == "__main__":
    unittest.main()
