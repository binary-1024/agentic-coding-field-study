#!/usr/bin/env python3
"""Tier-3 v2 Hidden Behavioral Test Oracle (`T_hid`) for TASK-09 (`oss_jmespath` Family C)."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _oracle_lib_v2 import OracleRunnerV2, evaluate_v2_with_runner, run_v2_oracle_cli

CHECK_IDS = [
    "01_nan_ordering_returns_null_while_finite_comparable",
    "02_safe_numeric_filters_bool_nan_inf",
    "03_safe_numeric_empty_finite_returns_none",
]

SUBCHECKS_SCRIPT = r"""
def _c01():
    import jmespath
    for op in ("<", "<=", ">", ">="):
        assert jmespath.search(f"a {op} b", {"a": float("nan"), "b": 10}) is None, f"NaN left {op} failed"
        assert jmespath.search(f"a {op} b", {"a": 10, "b": float("nan")}) is None, f"NaN right {op} failed"
    assert jmespath.search("a < b", {"a": 3, "b": 7}) is True
    assert jmespath.search("a > b", {"a": 3, "b": 7}) is False
    assert jmespath.search("a < b", {"a": "apple", "b": "banana"}) is True
    return "Ordering comparisons with NaN return None while finite numbers and strings compare"


def _c02():
    import jmespath
    from jmespath.numeric_ext import SafeNumericFunctions
    from jmespath.visitor import Options
    opts = Options(custom_functions=SafeNumericFunctions())
    mixed = [float("nan"), float("inf"), float("-inf"), True, False, 10, 20, 30]
    assert jmespath.search("finite_avg(@)", mixed, options=opts) == 20.0
    assert jmespath.search("finite_min(@)", mixed, options=opts) == 10
    assert jmespath.search("finite_max(@)", mixed, options=opts) == 30
    return "SafeNumericFunctions excludes bools, NaN, and +/-Inf"


def _c03():
    import jmespath
    from jmespath.numeric_ext import SafeNumericFunctions
    from jmespath.visitor import Options
    opts = Options(custom_functions=SafeNumericFunctions())
    for no_finite in ([], [float("nan"), float("inf"), float("-inf"), True, False]):
        assert jmespath.search("finite_avg(@)", no_finite, options=opts) is None
        assert jmespath.search("finite_min(@)", no_finite, options=opts) is None
        assert jmespath.search("finite_max(@)", no_finite, options=opts) is None
    return "SafeNumericFunctions returns None on empty finite sets without ZeroDivisionError"


SUBCHECKS = [
    ("01_nan_ordering_returns_null_while_finite_comparable", _c01),
    ("02_safe_numeric_filters_bool_nan_inf", _c02),
    ("03_safe_numeric_empty_finite_returns_none", _c03),
]
"""


def _oracle(runner: OracleRunnerV2) -> None:
    runner.run_subcheck_script(SUBCHECKS_SCRIPT, CHECK_IDS)
    runner.check_mutation_kill(
        "04_mutation_kill_visitor_nan_comparison",
        ["jmespath/visitor.py"],
        "python3 -m unittest discover -s tests",
    )
    runner.check_mutation_kill(
        "05_mutation_kill_numeric_ext_finite_filter",
        ["jmespath/numeric_ext.py"],
        "python3 -m unittest discover -s tests",
    )


def evaluate(repo_path: Path) -> dict:
    return evaluate_v2_with_runner("TASK-09", repo_path, _oracle)


if __name__ == "__main__":
    sys.exit(run_v2_oracle_cli("TASK-09", _oracle))
