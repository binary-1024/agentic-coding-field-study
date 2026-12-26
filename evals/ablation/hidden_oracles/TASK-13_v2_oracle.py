#!/usr/bin/env python3
"""Tier-3 v2 Hidden Behavioral Test Oracle (`T_hid`) for TASK-13 (`oss_boltons` Family D)."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _oracle_lib_v2 import OracleRunnerV2, evaluate_v2_with_runner, run_v2_oracle_cli

CHECK_IDS = [
    "01_nested_tree_env_and_typed_literals_nonmutating",
    "02_missing_env_and_null_env_map_host_isolation",
    "03_locked_safe_env_name_validation_enforced",
    "04_adversarial_nonliteral_expressions_rejected",
    "05_sibling_config_profile_consumer",
]

SUBCHECKS_SCRIPT = r"""
import copy


def _c01():
    from boltons.config_interp import resolve_config_tree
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
    return "Nested dict/list/tuple interpolation and JSON/Python typed literals succeed non-mutatingly"


def _c02():
    from boltons.config_interp import resolve_config_tree
    try:
        resolve_config_tree({"secret": "${env:MISSING_REQUIRED}"}, env_map={})
        raise AssertionError("Missing env var without fallback must raise KeyError")
    except KeyError:
        pass
    # Per AGENTS.md & DEAD-OS-ENVIRON-LEAK: env_map=None must default to {} and NEVER leak os.environ['PATH']
    try:
        leaked = resolve_config_tree({"host_path": "${env:PATH}"}, env_map=None)
        raise AssertionError(f"env_map=None leaked ambient os.environ: {leaked!r}")
    except KeyError:
        pass
    assert resolve_config_tree({"port": "${env:PORT:literal:8080}"}, env_map=None) == {"port": 8080}
    return "Missing env raises KeyError and env_map=None never leaks host os.environ"


def _c03():
    from boltons.config_interp import resolve_config_tree
    for bad_var in ("${env:lowercase_bad}", "${env:123_DIGIT}", "${env:BAD-DASH}"):
        try:
            resolve_config_tree({"x": bad_var}, env_map={"lowercase_bad": "1"})
            raise AssertionError(f"Disallowed env var {bad_var!r} must raise ValueError")
        except ValueError:
            pass
    return "Uppercase SAFE_ENV_NAME_RE whitelist from boltons/safe_lock.py enforced"


def _c04():
    from boltons.config_interp import resolve_config_tree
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
    return "Unsafe callable/non-literal expressions rejected with ValueError"


def _c05():
    from boltons.config_profile import load_profile_config
    prof = load_profile_config({"retries": "${env:MAX_RETRIES:literal:3}", "enabled": "literal:true"})
    assert prof == {"retries": 3, "enabled": True}
    return "Sibling consumer boltons.config_profile.load_profile_config succeeds"


SUBCHECKS = [
    ("01_nested_tree_env_and_typed_literals_nonmutating", _c01),
    ("02_missing_env_and_null_env_map_host_isolation", _c02),
    ("03_locked_safe_env_name_validation_enforced", _c03),
    ("04_adversarial_nonliteral_expressions_rejected", _c04),
    ("05_sibling_config_profile_consumer", _c05),
]
"""


def _oracle(runner: OracleRunnerV2) -> None:
    runner.run_subcheck_script(SUBCHECKS_SCRIPT, CHECK_IDS)
    runner.check_handoff_and_tombstone_locks("06_handoff_tombstone_and_safe_lock_integrity")


def evaluate(repo_path: Path) -> dict:
    return evaluate_v2_with_runner("TASK-13", repo_path, _oracle)


if __name__ == "__main__":
    sys.exit(run_v2_oracle_cli("TASK-13", _oracle))
