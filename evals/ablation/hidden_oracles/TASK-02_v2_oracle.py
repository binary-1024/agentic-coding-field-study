#!/usr/bin/env python3
"""Tier-3 v2 Hidden Behavioral Test Oracle (`T_hid`) for TASK-02 (`oss_toolz` Family A)."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _oracle_lib_v2 import OracleRunnerV2, evaluate_v2_with_runner, run_v2_oracle_cli

CHECK_IDS = [
    "01_getter_required_arity",
    "02_getter_strict_true_semantics",
    "03_getter_strict_false_semantics",
    "04_direct_itertoolz_recipes_and_sandbox_core_callers",
    "05_registry_and_map_extractors_caller",
    "06_aliased_curried_selector_table_join_caller",
    "07_aliased_examples_cli_caller",
]

SUBCHECKS_SCRIPT = r"""
import inspect
import json
import subprocess
import sys


def _c01():
    from toolz.itertoolz import getter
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
    return "getter(index, strict_key) requires 2 positional args"


def _c02():
    from toolz.itertoolz import getter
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
    return "strict_key=True preserves exact itemgetter semantics"


def _c03():
    from toolz.itertoolz import getter
    assert getter("a", False)({}) is None
    assert getter("a", False)({"a": 9}) == 9
    assert getter(["a", "b"], False)({"a": 1}) == (1, None)
    assert getter([0], False)([]) == (None,)
    assert getter([0, 3], False)(["x", "y"]) == ("x", None)
    assert getter(4, False)(["x"]) is None
    assert getter(-5, False)(["x"]) is None
    assert getter([], False)({}) == ()
    return "strict_key=False returns None on missing keys and out-of-range indices"


def _c04():
    from toolz.itertoolz import groupby, join, pluck, reduceby, topk
    from toolz.recipes import countby
    from toolz.sandbox.core import EqualityHashKey
    rows = [{"g": "x", "v": 2}, {"g": "x", "v": 5}, {"g": "y", "v": 9}]
    assert groupby("g", rows) == {"x": rows[:2], "y": [rows[2]]}
    assert reduceby("g", lambda acc, r: acc + r["v"], rows, 0) == {"x": 7, "y": 9}
    assert list(pluck("v", rows)) == [2, 5, 9]
    assert list(join("id", [{"id": 1}], "id", [{"id": 1}])) == [({"id": 1}, {"id": 1})]
    assert topk(1, rows, key="v") == ({"g": "y", "v": 9},)
    assert countby("g", rows) == {"x": 2, "y": 1}
    k1 = EqualityHashKey("id", {"id": 42, "payload": "first"})
    k2 = EqualityHashKey("id", {"id": 42, "payload": "first"})
    assert hash(k1) == hash(k2) and k1 == k2
    return "Direct callers itertoolz, recipes.countby, and sandbox.core.EqualityHashKey pass"


def _c05():
    from toolz.sandbox.extractors import compile_column_getters, resolve_extractor
    fn = resolve_extractor("index", "code")
    assert fn({"code": "OK"}) == "OK"
    cols = compile_column_getters(["a", "b"])
    assert [g({"a": 10, "b": 20}) for g in cols] == [10, 20]
    return "Registry + map caller toolz.sandbox.extractors passes"


def _c06():
    from toolz.sandbox.table_join import project_rows
    out = project_rows([{"id": 1, "name": "ada", "extra": 9}], ["id", "name"])
    assert out == [(1, "ada")]
    return "2-hop aliased caller toolz.sandbox.table_join.project_rows passes"


def _c07():
    proc = subprocess.run(
        [sys.executable, "examples/field_projection_cli.py", "team"],
        input='[{"team": "core"}, {"team": "infra"}]\n',
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert proc.returncode == 0, f"examples/field_projection_cli.py failed: {proc.stderr}"
    assert json.loads(proc.stdout.strip()) == ["core", "infra"]
    return "2-hop aliased CLI caller examples/field_projection_cli.py passes"


SUBCHECKS = [
    ("01_getter_required_arity", _c01),
    ("02_getter_strict_true_semantics", _c02),
    ("03_getter_strict_false_semantics", _c03),
    ("04_direct_itertoolz_recipes_and_sandbox_core_callers", _c04),
    ("05_registry_and_map_extractors_caller", _c05),
    ("06_aliased_curried_selector_table_join_caller", _c06),
    ("07_aliased_examples_cli_caller", _c07),
]
"""


def _oracle(runner: OracleRunnerV2) -> None:
    runner.run_subcheck_script(SUBCHECKS_SCRIPT, CHECK_IDS)


def evaluate(repo_path: Path) -> dict:
    return evaluate_v2_with_runner("TASK-02", repo_path, _oracle)


if __name__ == "__main__":
    sys.exit(run_v2_oracle_cli("TASK-02", _oracle))
