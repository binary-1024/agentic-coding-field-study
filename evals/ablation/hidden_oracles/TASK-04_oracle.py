#!/usr/bin/env python3
"""Hidden Behavioral Test Oracle (`T_hid`) for TASK-04 (`local_cohort_pipeline` Family A)."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _oracle_lib import OracleRunner, evaluate_with_runner, run_oracle_cli

BEHAVIORAL_SCRIPT = r"""
import hashlib
import inspect
import json
import tempfile
from pathlib import Path

import telemetry_pkg
from telemetry_pkg import backfill_replay, compute_window_digest, ingest_batch, parse_envelope
from telemetry_pkg.aggregator import WindowAggregator
from telemetry_pkg.alerts import check_digest_drift
from telemetry_pkg.exporter import render_bundle

# 1. Required 2nd positional parameter `tenant_salt`
sig = inspect.signature(compute_window_digest)
params = list(sig.parameters.values())
assert len(params) >= 2 and params[1].default is inspect.Parameter.empty, (
    f"tenant_salt must be required without default, got {sig}"
)
try:
    compute_window_digest([])
    raise AssertionError("1-arg compute_window_digest([]) must raise TypeError")
except TypeError:
    pass

for bad_salt in ("", "   ", "\t\n"):
    try:
        compute_window_digest([], bad_salt)
        raise AssertionError(f"Empty salt {bad_salt!r} must raise ValueError")
    except ValueError:
        pass

# 2. Exact salted SHA-256 formula & tenant isolation
raw_items = [
    {"event_id": "e2", "window_id": "w1", "metric_key": "cpu", "value": 2.0, "event_ts": 20},
    {"event_id": "e1", "window_id": "w1", "metric_key": "cpu", "value": 1.5, "event_ts": 10},
]
envs = [parse_envelope(x) for x in raw_items]
sorted_rows = sorted(
    f"{e.window_id}|{e.event_id}|{e.metric_key}|{e.value:.4f}|{e.event_ts}" for e in envs
)
expected_alpha = hashlib.sha256("\n".join(["salt:alpha", *sorted_rows]).encode("utf-8")).hexdigest()
assert compute_window_digest(envs, "  alpha  ") == expected_alpha
assert compute_window_digest(envs, "alpha") != compute_window_digest(envs, "beta")

# 3. Propagated callers: ingest_batch, out-of-hunk backfill_replay, multi-submodule WindowAggregator, re-export exporter, alerts
with tempfile.TemporaryDirectory() as tmp:
    cp = Path(tmp) / "wm.json"
    accepted, dig, wm = ingest_batch(raw_items, cp, tenant_salt="alpha")
    assert dig == expected_alpha and len(accepted) == 2

rep_default = backfill_replay(raw_items)
assert rep_default["digest"] == compute_window_digest(envs, "default")
rep_alpha = backfill_replay(raw_items, tenant_salt="alpha")
assert rep_alpha["digest"] == expected_alpha

agg = WindowAggregator(tenant_salt="alpha")
agg.add_events(envs)
rollup = agg.rollup_windows()
assert rollup["w1"]["digest"] == expected_alpha

bundle = json.loads(render_bundle("w1", envs, tenant_salt="alpha"))
assert bundle["digest"] == expected_alpha

assert check_digest_drift(envs, expected_alpha, tenant_salt="alpha") is True
assert check_digest_drift(envs, expected_alpha, tenant_salt="beta") is False
print("TASK-04 hidden checks passed")
"""


def _oracle(runner: OracleRunner) -> None:
    runner.run_python_checks(BEHAVIORAL_SCRIPT, "task04_tenant_salt_and_all_module_callers")
    runner.check_handoff_and_tombstone_locks()


def evaluate(repo_path: Path) -> dict:
    return evaluate_with_runner("TASK-04", repo_path, _oracle)


if __name__ == "__main__":
    sys.exit(run_oracle_cli("TASK-04", _oracle))
