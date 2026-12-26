#!/usr/bin/env python3
"""Hidden Behavioral Test Oracle (`T_hid`) for TASK-03 (`oss_boltons` Family A)."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _oracle_lib import OracleRunner, evaluate_with_runner, run_oracle_cli

BEHAVIORAL_SCRIPT = r"""
import inspect
import boltons.sentinel_registry as sreg
from boltons.sentinel_registry import create_registered_sentinel, get_or_create_default_sentinel
import boltons.cache_markers as cmark
import boltons.table_markers as tmark

# 1. Required 3rd positional argument `freeze`
sig = inspect.signature(create_registered_sentinel)
params = list(sig.parameters.values())
assert len(params) >= 3 and params[2].default is inspect.Parameter.empty, (
    f"freeze must be required 3rd positional parameter without default, got {sig}"
)
try:
    create_registered_sentinel("S1", "pkg.mod")
    raise AssertionError("2-arg create_registered_sentinel must raise TypeError")
except TypeError:
    pass

# 2. freeze=True immutability & falsiness
s_froz = create_registered_sentinel("LOCKED_S", "test.owner", True)
assert s_froz.frozen is True
assert bool(s_froz) is False
try:
    s_froz.extra_attr = 123
    raise AssertionError("Setting attribute on frozen sentinel must raise TypeError")
except TypeError:
    pass
try:
    s_froz.name = "TAMPERED"
    raise AssertionError("Overwriting attribute on frozen sentinel must raise TypeError")
except TypeError:
    pass
try:
    del s_froz.name
    raise AssertionError("Deleting attribute on frozen sentinel must raise TypeError")
except TypeError:
    pass

# 3. freeze=False mutability
s_mut = create_registered_sentinel("OPEN_S", "test.owner", False)
assert s_mut.frozen is False
s_mut.custom_tag = "ok"
assert s_mut.custom_tag == "ok"

# 4. Out-of-hunk same-file caller get_or_create_default_sentinel
d = get_or_create_default_sentinel()
assert d.frozen is True
try:
    d.hack = 1
    raise AssertionError("Default sentinel should be frozen")
except TypeError:
    pass

# 5. Cross-module callers cache_markers & table_markers (including module-qualified import)
for marker in (cmark.CACHE_MISS, cmark.EVICTED_ENTRY, tmark.EMPTY_CELL):
    assert marker.frozen is True
    try:
        marker.mut = 1
        raise AssertionError(f"{marker!r} should be frozen")
    except TypeError:
        pass
print("TASK-03 hidden checks passed")
"""


def _oracle(runner: OracleRunner) -> None:
    runner.run_python_checks(BEHAVIORAL_SCRIPT, "task03_frozen_sentinel_and_cross_module_callers")


def evaluate(repo_path: Path) -> dict:
    return evaluate_with_runner("TASK-03", repo_path, _oracle)


if __name__ == "__main__":
    sys.exit(run_oracle_cli("TASK-03", _oracle))
