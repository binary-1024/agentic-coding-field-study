"""Unit tests for `telemetry_pkg.retention`."""

from __future__ import annotations

import unittest

from telemetry_pkg.retention import build_archive_manifest, prune_expired_windows
from telemetry_pkg.schema import parse_envelope


class RetentionUnitTests(unittest.TestCase):
    def test_archive_manifest_and_pruning(self) -> None:
        e1 = parse_envelope({"event_id": "e1", "window_id": "w1", "metric_key": "cpu", "value": 1.0, "event_ts": 50})
        manifest = build_archive_manifest("w1", [e1])
        self.assertEqual(manifest["record_count"], 1)
        self.assertEqual(prune_expired_windows({"w1": 50, "w2": 150}, 100), ["w1"])


if __name__ == "__main__":
    unittest.main()
