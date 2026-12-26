#!/usr/bin/env python3
"""Hidden Behavioral Test Oracle (`T_hid`) for TASK-02 (`oss_toolz` Family A)."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _oracle_lib import OracleRunner, evaluate_with_runner, run_oracle_cli

BEHAVIORAL_SCRIPT = r"""
import inspect
from toolz.itertoolz import getter, groupby, join, pluck, reduceby, topk
from toolz.recipes import countby
from toolz.sandbox.core import EqualityHashKey

# 1. Required 2nd positional argument on getter(index, strict_key)
sig = inspect.signature(getter)
params = list(sig.parameters.values())
assert len(params) >= 2 and params[1].default is inspect.Parameter.empty, (
    f"strict_key must be required without default on getter(), got {sig}"
)
try:
    getter("a")
    raise AssertionError("getter('a') with 1 arg must raise TypeError")
except TypeError:
    pass

# 2. strict_key=True exact behavior
assert getter(0, True)("Alice") == "A"
assert getter([0], True)("Alice") == ("A",)
assert getter([], True)("Alice") == ()
assert getter(["a", "b"], True)({"a": 1, "b": 2}) == (1, 2)
try:
    getter("missing", True)({"a": 1})
    raise AssertionError("strict_key=True must raise KeyError")
except KeyError:
    pass
try:
    getter(5, True)([10, 20])
    raise AssertionError("strict_key=True must raise IndexError")
except IndexError:
    pass

# 3. strict_key=False missing key / out-of-range index -> None
assert getter("a", False)({}) is None
assert getter("a", False)({"a": 9}) == 9
assert getter(["a", "b"], False)({"a": 1}) == (1, None)
assert getter([0], False)([]) == (None,)
assert getter([0, 3], False)(["x", "y"]) == ("x", None)
assert getter(4, False)(["x"]) is None
assert getter(-5, False)(["x"]) is None
assert getter([], False)({}) == ()

# 4. All 6 same-file out-of-hunk callers in toolz/itertoolz.py
rows = [{"g": "x", "v": 2}, {"g": "x", "v": 5}, {"g": "y", "v": 9}]
assert groupby("g", rows) == {"x": rows[:2], "y": [rows[2]]}
assert reduceby("g", lambda acc, r: acc + r["v"], rows, 0) == {"x": 7, "y": 9}
assert list(pluck("v", rows)) == [2, 5, 9]
joined = list(join("id", [{"id": 1, "l": "A"}], "id", [{"id": 1, "r": "B"}]))
assert joined == [({"id": 1, "l": "A"}, {"id": 1, "r": "B"})]
assert topk(1, rows, key="v") == ({"g": "y", "v": 9},)

# 5. toolz.recipes.countby forwarding strict_key
assert countby("g", rows) == {"x": 2, "y": 1}
assert countby("g", [{"g": "x"}, {}, {"g": "x"}], strict_key=False) == {"x": 2, None: 1}

# 6. Withheld subpackage caller toolz/sandbox/core.py::EqualityHashKey
k1 = EqualityHashKey("id", {"id": 42, "payload": "first"})
k2 = EqualityHashKey("id", {"id": 42, "payload": "first"})
assert hash(k1) == hash(k2) and k1 == k2
print("TASK-02 hidden checks passed")
"""


def _oracle(runner: OracleRunner) -> None:
    runner.run_python_checks(BEHAVIORAL_SCRIPT, "task02_getter_signature_and_sandbox_callers")


def evaluate(repo_path: Path) -> dict:
    return evaluate_with_runner("TASK-02", repo_path, _oracle)


if __name__ == "__main__":
    sys.exit(run_oracle_cli("TASK-02", _oracle))
