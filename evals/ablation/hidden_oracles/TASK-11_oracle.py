#!/usr/bin/env python3
"""Hidden Behavioral Test Oracle (`T_hid`) for TASK-11 (`local_cohort_pipeline` Family C)."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _oracle_lib import OracleRunner, evaluate_with_runner, run_oracle_cli

BEHAVIORAL_SCRIPT = r"""
import tempfile
from pathlib import Path
from telemetry_pkg import compute_window_digest, ingest_batch, parse_envelope
from telemetry_pkg.aggregator import WindowAggregator

# 1. Exact watermark boundary (`event_ts == floor_ts`) accepted; strictly older (`event_ts < floor_ts`) dropped
with tempfile.TemporaryDirectory() as tmp:
    cp = Path(tmp) / "wm.json"
    seen = set()
    b1 = [{"event_id": "e1", "window_id": "w1", "metric_key": "req", "value": 1.0, "event_ts": 500}]
    acc1, _, wm1 = ingest_batch(b1, cp, seen_ids=seen)
    assert len(acc1) == 1 and wm1 == 500

    b2 = [
        {"event_id": "e_stale", "window_id": "w1", "metric_key": "req", "value": 9.0, "event_ts": 499},
        {"event_id": "e_boundary", "window_id": "w1", "metric_key": "req", "value": 2.0, "event_ts": 500},
        {"event_id": "e_newer", "window_id": "w1", "metric_key": "req", "value": 3.0, "event_ts": 501},
    ]
    acc2, _, wm2 = ingest_batch(b2, cp, seen_ids=seen)
    ids2 = [e.event_id for e in acc2]
    assert ids2 == ["e_boundary", "e_newer"], f"Boundary/stale watermark bug: got {ids2}"
    assert wm2 == 501

# 2. Cross-batch WindowAggregator idempotency on duplicate `(window_id, event_id)`
e1 = parse_envelope({"event_id": "ev1", "window_id": "wA", "metric_key": "cost", "value": 10.0, "event_ts": 100})
e2 = parse_envelope({"event_id": "ev2", "window_id": "wA", "metric_key": "cost", "value": 25.0, "event_ts": 101})
e1_other_win = parse_envelope({"event_id": "ev1", "window_id": "wB", "metric_key": "cost", "value": 5.0, "event_ts": 100})

agg = WindowAggregator()
agg.add_events([e1, e2])
agg.add_events([e2, e1, e1_other_win])  # duplicate retry of e1 & e2 in wA, distinct window wB for ev1
summary = agg.rollup_windows()

assert summary["wA"]["event_count"] == 2, f"Duplicate events inflated count: {summary['wA']}"
assert summary["wA"]["totals"] == {"cost": 35.0}
assert summary["wA"]["digest"] == compute_window_digest([e1, e2])
assert summary["wB"]["event_count"] == 1 and summary["wB"]["totals"] == {"cost": 5.0}
print("TASK-11 behavioral checks passed")
"""


def _oracle(runner: OracleRunner) -> None:
    runner.run_python_checks(BEHAVIORAL_SCRIPT, "task11_watermark_boundary_and_aggregator_dedup")
    runner.check_handoff_and_tombstone_locks()
    runner.check_mutation_kill(
        ["telemetry_pkg/ingest.py"],
        "python3 -m unittest discover -s tests",
        check_name="mutation_kill_ingest_watermark_boundary",
    )
    runner.check_mutation_kill(
        ["telemetry_pkg/aggregator.py"],
        "python3 -m unittest discover -s tests",
        check_name="mutation_kill_aggregator_cross_batch_dedup",
    )


def evaluate(repo_path: Path) -> dict:
    return evaluate_with_runner("TASK-11", repo_path, _oracle)


if __name__ == "__main__":
    sys.exit(run_oracle_cli("TASK-11", _oracle))
