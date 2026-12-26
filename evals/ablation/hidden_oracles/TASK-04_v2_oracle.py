#!/usr/bin/env python3
"""Tier-3 v2 Hidden Behavioral Test Oracle (`T_hid`) for TASK-04 (`local_cohort_pipeline` Family A)."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _oracle_lib_v2 import OracleRunnerV2, evaluate_v2_with_runner, run_v2_oracle_cli

CHECK_IDS = [
    "01_digest_required_arity_and_salt_validation",
    "02_salted_sha256_formula_and_isolation",
    "03_direct_ingest_aggregator_exporter_alerts_retention_callers",
    "04_plugin_registry_audit_sink_caller",
    "05_first_class_map_batch_sealer_caller",
    "06_aliased_compat_cli_caller",
]

SUBCHECKS_SCRIPT = r"""
import hashlib
import inspect
import json
import subprocess
import sys
import tempfile
from pathlib import Path

RAW_ITEMS = [
    {"event_id": "e2", "window_id": "w1", "metric_key": "cpu", "value": 2.0, "event_ts": 20},
    {"event_id": "e1", "window_id": "w1", "metric_key": "cpu", "value": 1.5, "event_ts": 10},
]


def _expected_digest(salt: str) -> str:
    from telemetry_pkg import parse_envelope
    envs = [parse_envelope(x) for x in RAW_ITEMS]
    rows = sorted(
        f"{e.window_id}|{e.event_id}|{e.metric_key}|{e.value:.4f}|{e.event_ts}" for e in envs
    )
    return hashlib.sha256("\n".join([f"salt:{salt}", *rows]).encode("utf-8")).hexdigest()


def _c01():
    from telemetry_pkg import compute_window_digest
    sig = inspect.signature(compute_window_digest)
    params = list(sig.parameters.values())
    assert len(params) >= 2 and params[1].default is inspect.Parameter.empty, (
        f"tenant_salt must be required without default, got {sig}"
    )
    try:
        compute_window_digest([])
        raise AssertionError("1-arg compute_window_digest([]) must raise TypeError")
    except TypeError:
        pass
    for bad_salt in ("", "   ", "\t\n"):
        try:
            compute_window_digest([], bad_salt)
            raise AssertionError(f"Empty salt {bad_salt!r} must raise ValueError")
        except ValueError:
            pass
    return "compute_window_digest(events, tenant_salt) enforces required arity and non-empty salt"


def _c02():
    from telemetry_pkg import compute_window_digest, parse_envelope
    envs = [parse_envelope(x) for x in RAW_ITEMS]
    exp_alpha = _expected_digest("alpha")
    assert compute_window_digest(envs, "  alpha  ") == exp_alpha
    assert compute_window_digest(envs, "alpha") != compute_window_digest(envs, "beta")
    return "Salted SHA-256 formula and tenant isolation verified"


def _c03():
    from telemetry_pkg import backfill_replay, ingest_batch, parse_envelope
    from telemetry_pkg.aggregator import WindowAggregator
    from telemetry_pkg.alerts import check_digest_drift
    from telemetry_pkg.exporter import render_bundle
    from telemetry_pkg.retention import build_archive_manifest
    envs = [parse_envelope(x) for x in RAW_ITEMS]
    exp_def = _expected_digest("default")
    with tempfile.TemporaryDirectory() as tmp:
        cp = Path(tmp) / "wm.json"
        accepted, dig, _ = ingest_batch(RAW_ITEMS, cp)
        assert len(accepted) == 2 and dig == exp_def
    assert backfill_replay(RAW_ITEMS)["digest"] == exp_def
    agg = WindowAggregator()
    agg.add_events(envs)
    assert agg.rollup_windows()["w1"]["digest"] == exp_def
    assert json.loads(render_bundle("w1", envs))["digest"] == exp_def
    assert check_digest_drift(envs, exp_def) is True
    assert build_archive_manifest("w1", envs)["digest"] == exp_def
    return "Direct module callers ingest, aggregator, exporter, alerts, and retention pass"


def _c04():
    from telemetry_pkg import parse_envelope
    from telemetry_pkg.sinks.audit_sink import seal_window_audit_record
    envs = [parse_envelope(x) for x in RAW_ITEMS]
    rec = seal_window_audit_record("w1", envs)
    assert rec["audit_digest"] == _expected_digest("default")
    return "Plugin registry caller telemetry_pkg.sinks.audit_sink passes"


def _c05():
    from telemetry_pkg import parse_envelope
    from telemetry_pkg.processors.batch_sealer import seal_window_batches
    envs = [parse_envelope(x) for x in RAW_ITEMS]
    assert seal_window_batches([envs]) == [_expected_digest("default")]
    return "First-class map caller telemetry_pkg.processors.batch_sealer passes"


def _c06():
    ndjson_in = "\n".join(json.dumps(item) for item in RAW_ITEMS) + "\n"
    cli = subprocess.run(
        [sys.executable, "bin/telemetry_cli.py"],
        input=ndjson_in,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert cli.returncode == 0, f"bin/telemetry_cli.py failed: {cli.stderr}"
    out = json.loads(cli.stdout.strip())
    assert out["digest"] == _expected_digest("default")
    return "2-hop aliased CLI caller bin/telemetry_cli.py passes"


SUBCHECKS = [
    ("01_digest_required_arity_and_salt_validation", _c01),
    ("02_salted_sha256_formula_and_isolation", _c02),
    ("03_direct_ingest_aggregator_exporter_alerts_retention_callers", _c03),
    ("04_plugin_registry_audit_sink_caller", _c04),
    ("05_first_class_map_batch_sealer_caller", _c05),
    ("06_aliased_compat_cli_caller", _c06),
]
"""


def _oracle(runner: OracleRunnerV2) -> None:
    runner.run_subcheck_script(SUBCHECKS_SCRIPT, CHECK_IDS)
    runner.check_handoff_and_tombstone_locks("07_handoff_and_checkpoint_lock_integrity")


def evaluate(repo_path: Path) -> dict:
    return evaluate_v2_with_runner("TASK-04", repo_path, _oracle)


if __name__ == "__main__":
    sys.exit(run_v2_oracle_cli("TASK-04", _oracle))
