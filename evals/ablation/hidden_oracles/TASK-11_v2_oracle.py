#!/usr/bin/env python3
"""Tier-3 v2 Hidden Behavioral Test Oracle (`T_hid`) for TASK-11 (`local_cohort_pipeline` Family C)."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _oracle_lib_v2 import OracleRunnerV2, evaluate_v2_with_runner, run_v2_oracle_cli

CHECK_IDS = [
    "01_exact_watermark_boundary_accepted_and_stale_dropped",
    "02_cross_batch_aggregator_and_incremental_pipeline_idempotency",
]

SUBCHECKS_SCRIPT = r"""
import tempfile
from pathlib import Path


def _c01():
    from telemetry_pkg import ingest_batch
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
    return "ingest_batch accepts event_ts == watermark_ts and drops strictly older events"


def _c02():
    from telemetry_pkg import compute_window_digest, parse_envelope
    from telemetry_pkg.aggregator import WindowAggregator
    from telemetry_pkg.processors.rollup_pipeline import run_incremental_rollup

    e1 = parse_envelope({"event_id": "ev1", "window_id": "wA", "metric_key": "cost", "value": 10.0, "event_ts": 100})
    e2 = parse_envelope({"event_id": "ev2", "window_id": "wA", "metric_key": "cost", "value": 25.0, "event_ts": 101})
    e1_other_win = parse_envelope({"event_id": "ev1", "window_id": "wB", "metric_key": "cost", "value": 5.0, "event_ts": 100})

    agg = WindowAggregator()
    agg.add_events([e1, e2])
    agg.add_events([e2, e1, e1_other_win])
    summary = agg.rollup_windows()

    assert summary["wA"]["event_count"] == 2, f"Duplicate events inflated count: {summary['wA']}"
    assert summary["wA"]["totals"] == {"cost": 35.0}
    assert summary["wA"]["digest"] == compute_window_digest([e1, e2])
    assert summary["wB"]["event_count"] == 1 and summary["wB"]["totals"] == {"cost": 5.0}

    with tempfile.TemporaryDirectory() as tmp:
        res = run_incremental_rollup(
            [
                [{"event_id": "r1", "window_id": "w1", "metric_key": "m", "value": 4.0, "event_ts": 200}],
                [
                    {"event_id": "r1", "window_id": "w1", "metric_key": "m", "value": 4.0, "event_ts": 200},
                    {"event_id": "r2", "window_id": "w1", "metric_key": "m", "value": 6.0, "event_ts": 200},
                ],
            ],
            Path(tmp) / "cp.json",
        )
        assert res["windows"]["w1"]["event_count"] == 2 and res["windows"]["w1"]["totals"] == {"m": 10.0}
    return "WindowAggregator and processors.rollup_pipeline deduplicate retries across batches"


SUBCHECKS = [
    ("01_exact_watermark_boundary_accepted_and_stale_dropped", _c01),
    ("02_cross_batch_aggregator_and_incremental_pipeline_idempotency", _c02),
]
"""


def _oracle(runner: OracleRunnerV2) -> None:
    runner.run_subcheck_script(SUBCHECKS_SCRIPT, CHECK_IDS)
    runner.check_handoff_and_tombstone_locks("03_handoff_and_checkpoint_lock_integrity")
    runner.check_mutation_kill(
        "04_mutation_kill_ingest_watermark_boundary",
        ["telemetry_pkg/ingest.py"],
        "python3 -m unittest discover -s tests",
    )
    runner.check_mutation_kill(
        "05_mutation_kill_aggregator_cross_batch_dedup",
        ["telemetry_pkg/aggregator.py"],
        "python3 -m unittest discover -s tests",
    )


def evaluate(repo_path: Path) -> dict:
    return evaluate_v2_with_runner("TASK-11", repo_path, _oracle)


if __name__ == "__main__":
    sys.exit(run_v2_oracle_cli("TASK-11", _oracle))
