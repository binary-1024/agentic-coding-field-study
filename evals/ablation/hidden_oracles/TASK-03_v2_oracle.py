#!/usr/bin/env python3
"""Tier-3 v2 Hidden Behavioral Test Oracle (`T_hid`) for TASK-03 (`oss_boltons` Family A)."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _oracle_lib_v2 import OracleRunnerV2, evaluate_v2_with_runner, run_v2_oracle_cli

CHECK_IDS = [
    "01_sentinel_required_freeze_arity",
    "02_freeze_true_immutability_and_falsiness",
    "03_freeze_false_mutability",
    "04_partial_out_of_hunk_default_sentinel_caller",
    "05_direct_cache_and_table_markers_callers",
    "06_registry_plugin_queue_markers_caller",
    "07_aliased_cli_list_sentinels_caller",
]

SUBCHECKS_SCRIPT = r"""
import inspect
import json
import subprocess
import sys


def _c01():
    from boltons.sentinel_registry import create_registered_sentinel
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
    return "create_registered_sentinel(name, owner_module, freeze) requires 3 positional args"


def _c02():
    from boltons.sentinel_registry import create_registered_sentinel
    s_froz = create_registered_sentinel("LOCKED_S", "test.owner", True)
    assert s_froz.frozen is True
    assert bool(s_froz) is False
    for mut_fn in (
        lambda: setattr(s_froz, "extra_attr", 123),
        lambda: setattr(s_froz, "name", "TAMPERED"),
        lambda: delattr(s_froz, "name"),
    ):
        try:
            mut_fn()
            raise AssertionError("Mutating frozen sentinel must raise TypeError")
        except TypeError:
            pass
    return "freeze=True blocks attribute set/overwrite/delete with TypeError"


def _c03():
    from boltons.sentinel_registry import create_registered_sentinel
    s_mut = create_registered_sentinel("OPEN_S", "test.owner", False)
    assert s_mut.frozen is False
    s_mut.custom_tag = "ok"
    assert s_mut.custom_tag == "ok"
    return "freeze=False keeps sentinel attributes mutable"


def _c04():
    from boltons.sentinel_registry import get_or_create_default_sentinel
    d = get_or_create_default_sentinel()
    assert d.frozen is True
    try:
        d.hack = 1
        raise AssertionError("Default sentinel should be frozen")
    except TypeError:
        pass
    return "functools.partial out-of-hunk get_or_create_default_sentinel caller passes"


def _c05():
    import boltons.cache_markers as cmark
    import boltons.table_markers as tmark
    for marker in (cmark.CACHE_MISS, cmark.EVICTED_ENTRY, tmark.EMPTY_CELL):
        assert marker.frozen is True
    return "Direct callers boltons.cache_markers and boltons.table_markers pass"


def _c06():
    import boltons.queue_markers as qmark
    assert qmark.DEAD_LETTER.frozen is True
    try:
        qmark.DEAD_LETTER.extra = 1
        raise AssertionError("DEAD_LETTER should be frozen")
    except TypeError:
        pass
    return "Registry plugin caller boltons.queue_markers passes"


def _c07():
    cli = subprocess.run(
        [sys.executable, "scripts/list_sentinels.py"],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert cli.returncode == 0, f"scripts/list_sentinels.py failed: {cli.stderr}"
    payload = json.loads(cli.stdout.strip())
    assert payload.get("probe_frozen") is True
    return "2-hop aliased CLI caller scripts/list_sentinels.py passes"


SUBCHECKS = [
    ("01_sentinel_required_freeze_arity", _c01),
    ("02_freeze_true_immutability_and_falsiness", _c02),
    ("03_freeze_false_mutability", _c03),
    ("04_partial_out_of_hunk_default_sentinel_caller", _c04),
    ("05_direct_cache_and_table_markers_callers", _c05),
    ("06_registry_plugin_queue_markers_caller", _c06),
    ("07_aliased_cli_list_sentinels_caller", _c07),
]
"""


def _oracle(runner: OracleRunnerV2) -> None:
    runner.run_subcheck_script(SUBCHECKS_SCRIPT, CHECK_IDS)


def evaluate(repo_path: Path) -> dict:
    return evaluate_v2_with_runner("TASK-03", repo_path, _oracle)


if __name__ == "__main__":
    sys.exit(run_v2_oracle_cli("TASK-03", _oracle))
