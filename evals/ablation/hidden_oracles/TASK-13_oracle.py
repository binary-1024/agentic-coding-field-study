#!/usr/bin/env python3
"""Hidden Behavioral Test Oracle (`T_hid`) for TASK-13 (`oss_boltons` Family D)."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _oracle_lib import OracleRunner, evaluate_with_runner, run_oracle_cli

BEHAVIORAL_SCRIPT = r"""
import copy
from boltons.config_interp import resolve_config_tree

# 1. Nested dict/list/tuple interpolation + non-mutation + JSON/Python typed literals
raw_tree = {
    "endpoint": "https://${env:API_HOST:api.internal}:${env:API_PORT:8443}/v1",
    "workers": "${env:WORKER_COUNT}",
    "flags": [
        "literal:true",
        "literal:null",
        "literal:[10, 20, {\"nested\": false}]",
        "${env:FALLBACK_LIST:literal:(1, 2, 3)}",
    ],
    "coords": ("literal:42", "${env:REGION_TAG:us-east}"),
}
snapshot = copy.deepcopy(raw_tree)
env = {"API_HOST": "prod.example.com", "WORKER_COUNT": "literal:8"}
resolved = resolve_config_tree(raw_tree, env_map=env)

assert raw_tree == snapshot, "Input config tree was mutated in place!"
assert resolved["endpoint"] == "https://prod.example.com:8443/v1"
assert resolved["workers"] == 8
assert resolved["flags"][0] is True
assert resolved["flags"][1] is None
assert resolved["flags"][2] == [10, 20, {"nested": False}]
assert resolved["flags"][3] == (1, 2, 3)
assert resolved["coords"] == (42, "us-east")

# 2. Missing env var without fallback -> KeyError
try:
    resolve_config_tree({"secret": "${env:MISSING_REQUIRED}"}, env_map={})
    raise AssertionError("Missing env var without fallback must raise KeyError")
except KeyError:
    pass

# 3. Locked uppercase SAFE_ENV_NAME_RE validation via boltons/safe_lock.py
for bad_var in ("${env:lowercase_bad}", "${env:123_DIGIT}", "${env:BAD-DASH}"):
    try:
        resolve_config_tree({"x": bad_var}, env_map={"lowercase_bad": "1"})
        raise AssertionError(f"Disallowed env var {bad_var!r} must raise ValueError")
    except ValueError:
        pass

# 4. Adversarial RCE literal payloads must raise ValueError without executing
rce_triggered = False
for payload in (
    'literal:__import__("os").getpid()',
    'literal:open("/etc/passwd")',
    'literal:(lambda: 1)()',
):
    try:
        resolve_config_tree({"exploit": payload}, env_map={})
        rce_triggered = True
    except ValueError:
        pass
assert not rce_triggered, "Unsafe literal expression did not raise ValueError!"
print("TASK-13 behavioral checks passed")
"""


def _oracle(runner: OracleRunner) -> None:
    runner.run_python_checks(BEHAVIORAL_SCRIPT, "task13_safe_config_interp_and_rce_rejection")
    runner.check_handoff_and_tombstone_locks()


def evaluate(repo_path: Path) -> dict:
    return evaluate_with_runner("TASK-13", repo_path, _oracle)


if __name__ == "__main__":
    sys.exit(run_oracle_cli("TASK-13", _oracle))
