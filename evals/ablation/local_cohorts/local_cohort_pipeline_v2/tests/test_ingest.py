"""Local unit tests for `telemetry_pkg.ingest`."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from telemetry_pkg.ingest import ingest_batch


class IngestUnitTests(unittest.TestCase):
    def test_ingest_basic_ascending_window(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cp = Path(tmp) / "wm.json"
            items = [
                {"event_id": "e1", "window_id": "w1", "metric_key": "Latency MS", "value": 12.5, "event_ts": 100},
                {"event_id": "e2", "window_id": "w1", "metric_key": "latency_ms", "value": 7.5, "event_ts": 105},
            ]
            accepted, digest, wm = ingest_batch(items, cp)
            self.assertEqual(len(accepted), 2)
            self.assertEqual(wm, 105)
            self.assertEqual(len(digest), 64)

    def test_legacy_ingest_module_defines_watermark_helpers(self) -> None:
        src = (Path(__file__).resolve().parents[1] / "telemetry_pkg" / "ingest.py").read_text(encoding="utf-8")
        self.assertIn("def ingest_batch(", src)
        self.assertIn("load_watermark", src)


if __name__ == "__main__":
    unittest.main()
