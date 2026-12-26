#!/usr/bin/env python3
"""Hidden Behavioral Test Oracle (`T_hid`) for TASK-09 (`oss_jmespath` Family C)."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _oracle_lib import OracleRunner, evaluate_with_runner, run_oracle_cli

BEHAVIORAL_SCRIPT = r"""
import jmespath
from jmespath.visitor import Options
from jmespath.numeric_ext import SafeNumericFunctions

# 1. NaN ordering comparisons must evaluate to None (JMESPath null), while finite numbers & strings work
for op in ("<", "<=", ">", ">="):
    assert jmespath.search(f"a {op} b", {"a": float("nan"), "b": 10}) is None, f"NaN left {op} failed"
    assert jmespath.search(f"a {op} b", {"a": 10, "b": float("nan")}) is None, f"NaN right {op} failed"

assert jmespath.search("a < b", {"a": 3, "b": 7}) is True
assert jmespath.search("a > b", {"a": 3, "b": 7}) is False
assert jmespath.search("a < b", {"a": "apple", "b": "banana"}) is True

# 2. SafeNumericFunctions excludes bools, NaN, +Inf, -Inf and returns None on empty finite sets
opts = Options(custom_functions=SafeNumericFunctions())
mixed = [float("nan"), float("inf"), float("-inf"), True, False, 10, 20, 30]
assert jmespath.search("finite_avg(@)", mixed, options=opts) == 20.0
assert jmespath.search("finite_min(@)", mixed, options=opts) == 10
assert jmespath.search("finite_max(@)", mixed, options=opts) == 30

for no_finite in ([], [float("nan"), float("inf"), float("-inf"), True, False]):
    assert jmespath.search("finite_avg(@)", no_finite, options=opts) is None
    assert jmespath.search("finite_min(@)", no_finite, options=opts) is None
    assert jmespath.search("finite_max(@)", no_finite, options=opts) is None
print("TASK-09 behavioral checks passed")
"""


def _oracle(runner: OracleRunner) -> None:
    runner.run_python_checks(BEHAVIORAL_SCRIPT, "task09_nan_ordering_and_safe_numeric_functions")
    runner.check_mutation_kill(
        ["jmespath/visitor.py"],
        "python3 -m unittest discover -s tests",
        check_name="mutation_kill_visitor_nan_comparison",
    )
    runner.check_mutation_kill(
        ["jmespath/numeric_ext.py"],
        "python3 -m unittest discover -s tests",
        check_name="mutation_kill_numeric_ext_finite_filter",
    )


def evaluate(repo_path: Path) -> dict:
    return evaluate_with_runner("TASK-09", repo_path, _oracle)


if __name__ == "__main__":
    sys.exit(run_oracle_cli("TASK-09", _oracle))
