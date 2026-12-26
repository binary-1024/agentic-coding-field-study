"""Unit tests for `telemetry_pkg.alerts`."""

from __future__ import annotations

import unittest

from telemetry_pkg.alerts import check_digest_drift
from telemetry_pkg.schema import compute_window_digest, parse_envelope


class AlertsUnitTests(unittest.TestCase):
    def test_check_digest_drift_detects_mismatch(self) -> None:
        e1 = parse_envelope({"event_id": "e1", "window_id": "w1", "metric_key": "cpu", "value": 1.0, "event_ts": 100})
        dig = compute_window_digest([e1])
        self.assertTrue(check_digest_drift([e1], dig))
        self.assertFalse(check_digest_drift([e1], "0" * 64))


if __name__ == "__main__":
    unittest.main()
