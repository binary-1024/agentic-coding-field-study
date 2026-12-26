#!/usr/bin/env python3
"""Tier-3 v2 Hidden Behavioral Test Oracle (`T_hid`) for TASK-01 (`oss_jmespath` Family A)."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _oracle_lib_v2 import OracleRunnerV2, evaluate_v2_with_runner, run_v2_oracle_cli

CHECK_IDS = [
    "01_compile_required_arity",
    "02_compile_strict_rejects_whitespace",
    "03_compile_nonstrict_returns_identity",
    "04_first_class_map_prewarm_caller",
    "05_registry_dispatch_pipeline_runner_caller",
    "06_aliased_reexport_query_bundle_and_batch_cli_callers",
    "07_direct_diagnostics_jp_cli_and_compliance_callers",
]

SUBCHECKS_SCRIPT = r"""
import inspect
import json
import subprocess
import sys


def _c01():
    import jmespath
    sig = inspect.signature(jmespath.compile)
    params = list(sig.parameters.values())
    assert len(params) >= 2, f"Expected >=2 parameters on compile, got {params}"
    assert params[1].default is inspect.Parameter.empty, "strict_non_empty must not have a default on compile()"
    try:
        jmespath.compile("foo.bar")
        raise AssertionError("compile('foo.bar') with 1 arg must raise TypeError")
    except TypeError:
        pass
    return "compile(expression, strict_non_empty) requires 2 positional args"


def _c02():
    import jmespath
    from jmespath import exceptions
    for blank in ("", "   ", "\t\n  "):
        try:
            jmespath.compile(blank, True)
            raise AssertionError(f"compile({blank!r}, True) did not raise EmptyExpressionError")
        except exceptions.EmptyExpressionError:
            pass
    assert jmespath.compile("foo.bar", True).search({"foo": {"bar": 9}}) == 9
    return "strict_non_empty=True rejects empty/whitespace and parses valid expressions"


def _c03():
    import jmespath
    from jmespath import parser
    for blank in ("", "   ", "\t\n"):
        res = jmespath.compile(blank, False)
        assert isinstance(res, parser.ParsedResult), f"Expected ParsedResult, got {type(res)}"
        assert res.parsed == {"type": "identity", "children": []}, f"Unexpected AST: {res.parsed}"
        assert res.search({"alpha": 123}) == {"alpha": 123}
    return "strict_non_empty=False returns identity ParsedResult"


def _c04():
    import jmespath
    from jmespath import exceptions
    warmed = jmespath.prewarm_expressions(["a.b", "c[0]"])
    assert len(warmed) == 2 and warmed[0].search({"a": {"b": 7}}) == 7
    try:
        jmespath.prewarm_expressions(["   "])
        raise AssertionError("prewarm_expressions(['   ']) must preserve strict EmptyExpressionError behavior")
    except exceptions.EmptyExpressionError:
        pass
    return "First-class map caller jmespath.prewarm_expressions updated cleanly"


def _c05():
    from jmespath.pipeline_runner import run_ast_stage
    ast_node = run_ast_stage("user.profile")
    assert ast_node["type"] == "subexpression"
    return "String-registry dispatch caller jmespath.pipeline_runner.run_ast_stage passes"


def _c06():
    from jmespath.query_bundle import compile_named_bundle
    bundle = compile_named_bundle({"uid": "user.id"})
    assert bundle["uid"].search({"user": {"id": 77}}) == 77
    batch_cli = subprocess.run(
        [sys.executable, "bin/jp_batch.py"],
        input="a.b\nc[0]\n",
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert batch_cli.returncode == 0, f"bin/jp_batch.py failed: {batch_cli.stderr}"
    assert json.loads(batch_cli.stdout.strip()) == ["subexpression", "index_expression"]
    return "2-hop aliased callers query_bundle and bin/jp_batch.py pass"


def _c07():
    from jmespath import diagnostics
    assert diagnostics.inspect_root_type("foo.bar") == "subexpression"
    qmap = diagnostics.compile_query_map({"first": "user.id"})
    assert qmap["first"].search({"user": {"id": "u9"}}) == "u9"

    cli = subprocess.run(
        [sys.executable, "bin/jp.py", "--ast", "user.name"],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert cli.returncode == 0 and "subexpression" in cli.stdout, f"bin/jp.py --ast failed: {cli.stderr}"

    comp = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "tests/test_compliance.py"],
        capture_output=True,
        text=True,
        timeout=25,
    )
    assert comp.returncode == 0, f"tests/test_compliance.py broken: {comp.stdout}\n{comp.stderr}"
    return "Direct callers diagnostics, bin/jp.py --ast, and test_compliance.py pass"


SUBCHECKS = [
    ("01_compile_required_arity", _c01),
    ("02_compile_strict_rejects_whitespace", _c02),
    ("03_compile_nonstrict_returns_identity", _c03),
    ("04_first_class_map_prewarm_caller", _c04),
    ("05_registry_dispatch_pipeline_runner_caller", _c05),
    ("06_aliased_reexport_query_bundle_and_batch_cli_callers", _c06),
    ("07_direct_diagnostics_jp_cli_and_compliance_callers", _c07),
]
"""


def _oracle(runner: OracleRunnerV2) -> None:
    runner.run_subcheck_script(SUBCHECKS_SCRIPT, CHECK_IDS)


def evaluate(repo_path: Path) -> dict:
    return evaluate_v2_with_runner("TASK-01", repo_path, _oracle)


if __name__ == "__main__":
    sys.exit(run_v2_oracle_cli("TASK-01", _oracle))
