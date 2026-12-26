"""Downstream usage billing attribution consumer."""

from __future__ import annotations

from collections import defaultdict


class BillingLedger:
    def __init__(self) -> None:
        self.units_by_principal: dict[str, int] = defaultdict(int)

    def charge(self, principal_id: str, units: int = 1) -> None:
        self.units_by_principal[principal_id] += int(units)
