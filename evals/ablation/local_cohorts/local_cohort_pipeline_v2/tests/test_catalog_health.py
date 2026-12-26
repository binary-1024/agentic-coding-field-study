"""Unit tests for `telemetry_pkg.metrics_catalog` and `telemetry_pkg.health`."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from telemetry_pkg.health import check_pipeline_health
from telemetry_pkg.metrics_catalog import describe_metric, estimate_tag_cardinality
from telemetry_pkg.schema import parse_envelope


class CatalogHealthUnitTests(unittest.TestCase):
    def test_catalog_and_health_snapshot(self) -> None:
        info = describe_metric("Latency MS")
        self.assertEqual(info["unit"], "milliseconds")
        e1 = parse_envelope(
            {"event_id": "e1", "window_id": "w1", "metric_key": "cpu_load", "value": 0.4, "event_ts": 10, "tags": ["a", "b"]}
        )
        self.assertEqual(estimate_tag_cardinality([e1]), 2)
        with tempfile.TemporaryDirectory() as tmp:
            snap = check_pipeline_health(Path(tmp) / "missing.json")
            self.assertTrue(snap["healthy"])
            self.assertEqual(snap["watermark_ts"], 0)


if __name__ == "__main__":
    unittest.main()
