#!/usr/bin/env python3
"""Hidden Behavioral Test Oracle (`T_hid`) for TASK-10 (`oss_toolz` Family C)."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _oracle_lib import OracleRunner, evaluate_with_runner, run_oracle_cli

BEHAVIORAL_SCRIPT = r"""
from toolz.sandbox import batched_inner_join, rolling_zscore
from toolz.sandbox.window_stats import (
    batched_inner_join as direct_join,
    rolling_zscore as direct_zscore,
)

assert rolling_zscore is direct_zscore or callable(rolling_zscore)
assert batched_inner_join is direct_join or callable(batched_inner_join)

# 1. Single-pass generator input must NOT be exhausted before sliding_window
gen_scores = list(rolling_zscore((x for x in [1.0, 2.0, 3.0, 4.0]), 3))
assert len(gen_scores) == 2, f"Generator exhausted! Got {gen_scores}"
assert abs(gen_scores[0] - 1.224745) < 1e-4 and abs(gen_scores[1] - 1.224745) < 1e-4

# 2. Constant zero-variance window emits None instead of ZeroDivisionError
const_scores = list(rolling_zscore((x for x in [5, 5, 5, 11]), 3))
assert const_scores[0] is None
assert const_scores[1] is not None and abs(const_scores[1] - 1.414214) < 1e-4

# 3. Short single-pass generator (< window_size) returns [] and invalid window_size raises ValueError
assert list(rolling_zscore((x for x in [42]), 3)) == []
try:
    list(rolling_zscore([1, 2, 3], 1))
    raise AssertionError("window_size=1 must raise ValueError")
except ValueError:
    pass

# 4. Multi-batch join with single-pass generators on BOTH left_seq and right_seq
left_gen = ((i, f"L{i}") for i in range(5))
right_gen = ((i, f"R{i}") for i in range(5))
joined = list(batched_inner_join(0, left_gen, 0, right_gen, batch_size=2))
assert len(joined) == 5, f"Single-pass right_seq exhausted after batch 1! Got {joined}"
assert joined[-1] == ((4, "L4"), (4, "R4"))

try:
    list(batched_inner_join(0, [(1, "a")], 0, [(1, "b")], batch_size=0))
    raise AssertionError("batch_size=0 must raise ValueError")
except ValueError:
    pass
print("TASK-10 behavioral checks passed")
"""


def _oracle(runner: OracleRunner) -> None:
    runner.run_python_checks(BEHAVIORAL_SCRIPT, "task10_generator_streaming_and_zero_variance")
    runner.check_mutation_kill(
        ["toolz/sandbox/window_stats.py"],
        "python3 -m pytest -q toolz/tests",
        check_name="mutation_kill_window_stats_bugs",
    )


def evaluate(repo_path: Path) -> dict:
    return evaluate_with_runner("TASK-10", repo_path, _oracle)


if __name__ == "__main__":
    sys.exit(run_oracle_cli("TASK-10", _oracle))
