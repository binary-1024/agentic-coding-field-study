"""Public unit tests for `local_cohort_pipeline`."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from telemetry_pkg import ingest_batch, parse_envelope
from telemetry_pkg.exporter import render_bundle


class PipelinePublicTests(unittest.TestCase):
    def test_parse_and_ingest_basic_window(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cp = Path(tmp) / "wm.json"
            items = [
                {"event_id": "e1", "window_id": "w1", "metric_key": "Latency MS", "value": 12.5, "event_ts": 100},
                {"event_id": "e2", "window_id": "w1", "metric_key": "latency_ms", "value": 7.5, "event_ts": 105},
            ]
            accepted, digest, wm = ingest_batch(items, cp)
            self.assertEqual(len(accepted), 2)
            self.assertEqual(wm, 105)
            bundle = json.loads(render_bundle("w1", accepted))
            self.assertEqual(bundle["digest"], digest)
            self.assertEqual(bundle["metrics"], ["latency_ms"])

    def test_parse_envelope_normalizes_metric_key(self) -> None:
        env = parse_envelope(
            {"event_id": "e9", "window_id": "w2", "metric_key": " CPU Load ", "value": 0.5, "event_ts": 200}
        )
        self.assertEqual(env.metric_key, "cpu_load")


if __name__ == "__main__":
    unittest.main()
