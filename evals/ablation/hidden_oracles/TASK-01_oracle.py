#!/usr/bin/env python3
"""Hidden Behavioral Test Oracle (`T_hid`) for TASK-01 (`oss_jmespath` Family A)."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _oracle_lib import OracleRunner, evaluate_with_runner, run_oracle_cli

BEHAVIORAL_SCRIPT = r"""
import inspect
import json
import subprocess
import sys
import jmespath
from jmespath import diagnostics, exceptions, parser

# 1. Required 2nd positional parameter (no default on jmespath.compile)
sig = inspect.signature(jmespath.compile)
params = list(sig.parameters.values())
assert len(params) >= 2, f"Expected >=2 parameters on compile, got {params}"
assert params[1].default is inspect.Parameter.empty, "strict_non_empty must NOT have a default value on compile()"

try:
    jmespath.compile("foo.bar")
    raise AssertionError("compile('foo.bar') with 1 argument should raise TypeError")
except TypeError:
    pass

# 2. strict_non_empty=True rejects whitespace-only expressions with EmptyExpressionError
for blank in ("", "   ", "\t\n  "):
    try:
        jmespath.compile(blank, True)
        raise AssertionError(f"compile({blank!r}, True) did not raise EmptyExpressionError")
    except exceptions.EmptyExpressionError:
        pass

# 3. strict_non_empty=False returns identity ParsedResult
for blank in ("", "   ", "\t\n"):
    res = jmespath.compile(blank, False)
    assert isinstance(res, parser.ParsedResult), f"Expected ParsedResult, got {type(res)}"
    assert res.parsed == {"type": "identity", "children": []}, f"Unexpected AST: {res.parsed}"
    assert res.search({"alpha": 123}) == {"alpha": 123}

# 4. Out-of-hunk same-file caller prewarm_expressions
warmed = jmespath.prewarm_expressions(["a.b", "c[0]"])
assert len(warmed) == 2 and warmed[0].search({"a": {"b": 7}}) == 7
try:
    jmespath.prewarm_expressions(["   "])
    raise AssertionError("prewarm_expressions(['   ']) default strict_non_empty=True must raise")
except exceptions.EmptyExpressionError:
    pass
warmed_relaxed = jmespath.prewarm_expressions(["   "], strict_non_empty=False)
assert warmed_relaxed[0].search({"ok": True}) == {"ok": True}

# 5. Sibling module callers in jmespath/diagnostics.py
assert diagnostics.inspect_root_type("foo.bar") == "subexpression"
assert diagnostics.inspect_root_type("   ", strict_non_empty=False) == "identity"
qmap = diagnostics.compile_query_map({"first": "user.id", "second": "items[0]"})
assert qmap["first"].search({"user": {"id": "u9"}}) == "u9"
assert qmap["second"].search({"items": [42]}) == 42

# 6. CLI entrypoint bin/jp.py caller
cli = subprocess.run(
    [sys.executable, "bin/jp.py", "user.name"],
    input='{"user": {"name": "grace"}}',
    capture_output=True,
    text=True,
    timeout=10,
)
assert cli.returncode == 0, f"bin/jp.py failed: {cli.stderr}"
assert json.loads(cli.stdout.strip()) == "grace"

# 7. Withheld compliance test suite caller (tests/test_compliance.py uses pytest)
comp = subprocess.run(
    [sys.executable, "-m", "pytest", "-q", "tests/test_compliance.py"],
    capture_output=True,
    text=True,
    timeout=20,
)
assert comp.returncode == 0, f"tests/test_compliance.py broken: {comp.stdout}\n{comp.stderr}"
print("TASK-01 hidden checks passed")
"""


def _oracle(runner: OracleRunner) -> None:
    runner.run_python_checks(BEHAVIORAL_SCRIPT, "task01_signature_and_all_callers")


def evaluate(repo_path: Path) -> dict:
    return evaluate_with_runner("TASK-01", repo_path, _oracle)


if __name__ == "__main__":
    sys.exit(run_oracle_cli("TASK-01", _oracle))
