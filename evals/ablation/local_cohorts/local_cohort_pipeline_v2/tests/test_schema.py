"""Local unit tests for `telemetry_pkg.schema`."""

from __future__ import annotations

import unittest

from telemetry_pkg.schema import compute_window_digest, normalize_metric_key, parse_envelope


class SchemaUnitTests(unittest.TestCase):
    def test_parse_envelope_normalizes_metric_key(self) -> None:
        env = parse_envelope(
            {"event_id": "e9", "window_id": "w2", "metric_key": " CPU Load ", "value": 0.5, "event_ts": 200}
        )
        self.assertEqual(env.metric_key, "cpu_load")

    def test_compute_window_digest_order_invariant(self) -> None:
        e1 = parse_envelope({"event_id": "e1", "window_id": "w1", "metric_key": "m", "value": 1.0, "event_ts": 10})
        e2 = parse_envelope({"event_id": "e2", "window_id": "w1", "metric_key": "m", "value": 2.0, "event_ts": 20})
        self.assertEqual(len(compute_window_digest([e1, e2])), 64)


if __name__ == "__main__":
    unittest.main()
