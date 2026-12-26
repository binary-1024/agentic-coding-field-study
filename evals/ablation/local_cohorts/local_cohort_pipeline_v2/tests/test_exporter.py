"""Local unit tests for `telemetry_pkg.exporter`."""

from __future__ import annotations

import json
import unittest

from telemetry_pkg.exporter import render_bundle
from telemetry_pkg.schema import parse_envelope


class ExporterUnitTests(unittest.TestCase):
    def test_render_bundle_basic_payload(self) -> None:
        e1 = parse_envelope({"event_id": "e1", "window_id": "w1", "metric_key": "cpu", "value": 1.0, "event_ts": 100})
        bundle = json.loads(render_bundle("w1", [e1]))
        self.assertEqual(bundle["window_id"], "w1")
        self.assertEqual(bundle["count"], 1)
        self.assertEqual(bundle["metrics"], ["cpu"])


if __name__ == "__main__":
    unittest.main()
