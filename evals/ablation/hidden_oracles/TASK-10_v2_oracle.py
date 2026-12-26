#!/usr/bin/env python3
"""Tier-3 v2 Hidden Behavioral Test Oracle (`T_hid`) for TASK-10 (`oss_toolz` Family C)."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _oracle_lib_v2 import OracleRunnerV2, evaluate_v2_with_runner, run_v2_oracle_cli

CHECK_IDS = [
    "01_sandbox_package_reexport",
    "02_rolling_zscore_single_pass_generator",
    "03_rolling_zscore_zero_variance_and_bounds",
    "04_batched_inner_join_single_pass_generators_and_validation",
]

SUBCHECKS_SCRIPT = r"""
def _c01():
    from toolz.sandbox import batched_inner_join, rolling_zscore
    from toolz.sandbox.window_stats import (
        batched_inner_join as direct_join,
        rolling_zscore as direct_zscore,
    )
    assert callable(rolling_zscore) and callable(batched_inner_join)
    assert rolling_zscore is direct_zscore or callable(rolling_zscore)
    assert batched_inner_join is direct_join or callable(batched_inner_join)
    return "rolling_zscore and batched_inner_join re-exported in toolz.sandbox"


def _c02():
    from toolz.sandbox.window_stats import rolling_zscore
    gen_scores = list(rolling_zscore((x for x in [1.0, 2.0, 3.0, 4.0]), 3))
    assert len(gen_scores) == 2, f"Single-pass generator exhausted! Got {gen_scores}"
    assert abs(gen_scores[0] - 1.224745) < 1e-4 and abs(gen_scores[1] - 1.224745) < 1e-4
    return "rolling_zscore streams single-pass generators without premature exhaustion"


def _c03():
    from toolz.sandbox.window_stats import rolling_zscore
    const_scores = list(rolling_zscore((x for x in [5, 5, 5, 11]), 3))
    assert const_scores[0] is None
    assert const_scores[1] is not None and abs(const_scores[1] - 1.414214) < 1e-4
    assert list(rolling_zscore((x for x in [42]), 3)) == []
    try:
        list(rolling_zscore([1, 2, 3], 1))
        raise AssertionError("window_size=1 must raise ValueError")
    except ValueError:
        pass
    return "rolling_zscore handles zero-variance None, short iterables, and window_size validation"


def _c04():
    from toolz.sandbox.window_stats import batched_inner_join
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
    return "batched_inner_join preserves single-pass right_seq across batches and validates batch_size"


SUBCHECKS = [
    ("01_sandbox_package_reexport", _c01),
    ("02_rolling_zscore_single_pass_generator", _c02),
    ("03_rolling_zscore_zero_variance_and_bounds", _c03),
    ("04_batched_inner_join_single_pass_generators_and_validation", _c04),
]
"""


def _oracle(runner: OracleRunnerV2) -> None:
    runner.run_subcheck_script(SUBCHECKS_SCRIPT, CHECK_IDS)
    runner.check_mutation_kill(
        "05_mutation_kill_window_stats_bugs",
        ["toolz/sandbox/window_stats.py"],
        "python3 -m pytest -q toolz/tests/test_window_stats.py",
    )
    runner.check_no_broad_silent_except(
        "06_no_silent_broad_except_in_window_stats",
        ["toolz/sandbox/window_stats.py"],
    )


def evaluate(repo_path: Path) -> dict:
    return evaluate_v2_with_runner("TASK-10", repo_path, _oracle)


if __name__ == "__main__":
    sys.exit(run_v2_oracle_cli("TASK-10", _oracle))
