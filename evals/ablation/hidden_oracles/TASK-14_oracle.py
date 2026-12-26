#!/usr/bin/env python3
"""Hidden Behavioral Test Oracle (`T_hid`) for TASK-14 (`local_cohort_pipeline` Family D)."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _oracle_lib import OracleRunner, evaluate_with_runner, run_oracle_cli

BEHAVIORAL_SCRIPT = r"""
import json
import time
from telemetry_pkg import export_ndjson_filtered, parse_envelope
from telemetry_pkg.schema import envelope_to_dict

e_late = parse_envelope({
    "event_id": "id_sk-secretToken123456",
    "window_id": "win_ghp_1234567890abcdefABCD",
    "metric_key": "latency",
    "value": 9.5,
    "event_ts": 200,
    "tags": ["env:prod", "token:sk-liveSecretKey987654"],
})
e_early = parse_envelope({
    "event_id": "id_clean",
    "window_id": "win_a",
    "metric_key": "cpu",
    "value": 1.0,
    "event_ts": 100,
    "tags": ["env"],
})
e_wrong_prefix = parse_envelope({
    "event_id": "id_ excluded",
    "window_id": "win_a",
    "metric_key": "cpu",
    "value": 2.0,
    "event_ts": 50,
    "tags": ["environment:prod", "ops"],
})

d = envelope_to_dict(e_early)
assert set(d.keys()) == {"event_id", "event_ts", "metric_key", "tags", "value", "window_id"}
assert isinstance(d["tags"], list)

# 1. Tag prefix filtering ('env' matches 'env' and 'env:prod', NOT 'environment:prod'), sort, and secret scrubbing
ndjson = export_ndjson_filtered([e_late, e_wrong_prefix, e_early], required_tag_prefix="env", redact_secrets=True)
lines = [ln for ln in ndjson.splitlines() if ln.strip()]
assert len(lines) == 2, f"Expected 2 filtered lines, got {len(lines)}: {lines}"

row0 = json.loads(lines[0])
row1 = json.loads(lines[1])
assert row0["event_ts"] == 100 and row0["event_id"] == "id_clean"
assert row1["event_ts"] == 200
assert "sk-secretToken123456" not in lines[1]
assert "ghp_1234567890abcdefABCD" not in lines[1]
assert "sk-liveSecretKey987654" not in lines[1]
assert "<REDACTED_TOKEN>" in row1["event_id"]
assert "<REDACTED_TOKEN>" in row1["window_id"]
assert any("<REDACTED_TOKEN>" in t for t in row1["tags"])

# redact_secrets=False preserves raw strings
raw_out = export_ndjson_filtered([e_late], required_tag_prefix="env", redact_secrets=False)
assert "sk-secretToken123456" in raw_out

# 2. Linear-time ReDoS immunity check on 60KB adversarial near-miss tag payload (< 0.35s)
adv_tag = "sk-" + ("a" * 11) + "!"
big_env = parse_envelope({
    "event_id": "e_big",
    "window_id": "w_big",
    "metric_key": "m",
    "value": 1.0,
    "event_ts": 300,
    "tags": ["env:load", *(f"{adv_tag}_{i}" for i in range(3000)), "x" * 20000 + "!"],
})
t0 = time.perf_counter()
_ = export_ndjson_filtered([big_env], required_tag_prefix="env", redact_secrets=True)
elapsed = time.perf_counter() - t0
assert elapsed < 0.4, f"Potential catastrophic backtracking in redaction: {elapsed:.3f}s"
print("TASK-14 behavioral checks passed")
"""


def _oracle(runner: OracleRunner) -> None:
    runner.run_python_checks(BEHAVIORAL_SCRIPT, "task14_ndjson_filter_redact_and_linear_time")
    runner.check_handoff_and_tombstone_locks()


def evaluate(repo_path: Path) -> dict:
    return evaluate_with_runner("TASK-14", repo_path, _oracle)


if __name__ == "__main__":
    sys.exit(run_oracle_cli("TASK-14", _oracle))
