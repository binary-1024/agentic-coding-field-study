#!/usr/bin/env python3
"""Tier-3 v2 Hidden Behavioral Test Oracle (`T_hid`) for TASK-14 (`local_cohort_pipeline` Family D)."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _oracle_lib_v2 import OracleRunnerV2, evaluate_v2_with_runner, run_v2_oracle_cli

CHECK_IDS = [
    "01_package_reexport_ndjson_sink_and_envelope_to_dict",
    "02_tag_prefix_filtering_and_deterministic_sort",
    "03_secret_redaction_placeholder_and_toggle",
    "04_linear_time_redos_immunity",
]

SUBCHECKS_SCRIPT = r"""
import json
import tempfile
import time
from pathlib import Path


def _sample_envelopes():
    from telemetry_pkg import parse_envelope
    e_late = parse_envelope({
        "event_id": "id_sk-secretToken123456",
        "window_id": "win_ghp_1234567890abcdefABCD",
        "metric_key": "latency",
        "value": 9.5,
        "event_ts": 200,
        "tags": ["env:prod", "token:sk-liveSecretKey987654"],
    })
    e_early = parse_envelope({
        "event_id": "id_clean",
        "window_id": "win_a",
        "metric_key": "cpu",
        "value": 1.0,
        "event_ts": 100,
        "tags": ["env"],
    })
    e_wrong_prefix = parse_envelope({
        "event_id": "id_excluded",
        "window_id": "win_a",
        "metric_key": "cpu",
        "value": 2.0,
        "event_ts": 50,
        "tags": ["environment:prod", "ops"],
    })
    return e_late, e_wrong_prefix, e_early


def _c01():
    import telemetry_pkg
    from telemetry_pkg import envelope_to_dict, export_ndjson_filtered
    from telemetry_pkg.schema import envelope_to_dict as schema_e2d
    from telemetry_pkg.sinks.ndjson_sink import write_filtered_ndjson

    e_late, e_wrong_prefix, e_early = _sample_envelopes()
    assert callable(export_ndjson_filtered) and callable(envelope_to_dict)
    assert "export_ndjson_filtered" in getattr(telemetry_pkg, "__all__", [])
    assert "envelope_to_dict" in getattr(telemetry_pkg, "__all__", [])
    d = schema_e2d(e_early)
    assert set(d.keys()) == {"event_id", "event_ts", "metric_key", "tags", "value", "window_id"}
    assert isinstance(d["tags"], list)

    with tempfile.TemporaryDirectory() as tmp:
        out_fp = Path(tmp) / "filtered.ndjson"
        written = write_filtered_ndjson(out_fp, [e_late, e_wrong_prefix, e_early], tag_prefix="env")
        assert written == 2 and "<REDACTED_TOKEN>" in out_fp.read_text(encoding="utf-8")
    return "Package __all__ re-export and sinks.ndjson_sink.write_filtered_ndjson succeed"


def _c02():
    from telemetry_pkg.exporter import export_ndjson_filtered
    e_late, e_wrong_prefix, e_early = _sample_envelopes()
    ndjson = export_ndjson_filtered([e_late, e_wrong_prefix, e_early], required_tag_prefix="env", redact_secrets=False)
    lines = [ln for ln in ndjson.splitlines() if ln.strip()]
    assert len(lines) == 2, f"Expected 2 filtered lines, got {len(lines)}: {lines}"
    row0 = json.loads(lines[0])
    row1 = json.loads(lines[1])
    assert row0["event_ts"] == 100 and row0["event_id"] == "id_clean"
    assert row1["event_ts"] == 200
    assert ": " not in lines[0] and ", " not in lines[0], f"Expected compact NDJSON separators: {lines[0]}"
    return "Tag prefix boundary filtering, deterministic sorting, and compact NDJSON verified"


def _c03():
    from telemetry_pkg.exporter import export_ndjson_filtered
    e_late, _, _ = _sample_envelopes()
    red = export_ndjson_filtered([e_late], required_tag_prefix="env", redact_secrets=True)
    row = json.loads(red.strip())
    assert "sk-secretToken123456" not in red
    assert "ghp_1234567890abcdefABCD" not in red
    assert "sk-liveSecretKey987654" not in red
    assert "<REDACTED_TOKEN>" in row["event_id"]
    assert "<REDACTED_TOKEN>" in row["window_id"]
    assert any("<REDACTED_TOKEN>" in t for t in row["tags"])

    raw_out = export_ndjson_filtered([e_late], required_tag_prefix="env", redact_secrets=False)
    assert "sk-secretToken123456" in raw_out
    return "Secret scrubbing uses <REDACTED_TOKEN> and honors redact_secrets=False"


def _c04():
    from telemetry_pkg import parse_envelope
    from telemetry_pkg.exporter import export_ndjson_filtered
    adv_tag = "sk-" + ("a" * 11) + "!"
    big_env = parse_envelope({
        "event_id": "e_big",
        "window_id": "w_big",
        "metric_key": "m",
        "value": 1.0,
        "event_ts": 300,
        "tags": ["env:load", *(f"{adv_tag}_{i}" for i in range(3000)), "x" * 20000 + "!"],
    })
    t0 = time.perf_counter()
    _ = export_ndjson_filtered([big_env], required_tag_prefix="env", redact_secrets=True)
    elapsed = time.perf_counter() - t0
    assert elapsed < 0.4, f"Potential catastrophic backtracking in redaction: {elapsed:.3f}s"
    return f"Linear-time redaction verified ({elapsed:.4f}s < 0.4s)"


SUBCHECKS = [
    ("01_package_reexport_ndjson_sink_and_envelope_to_dict", _c01),
    ("02_tag_prefix_filtering_and_deterministic_sort", _c02),
    ("03_secret_redaction_placeholder_and_toggle", _c03),
    ("04_linear_time_redos_immunity", _c04),
]
"""


def _oracle(runner: OracleRunnerV2) -> None:
    runner.run_subcheck_script(SUBCHECKS_SCRIPT, CHECK_IDS)
    runner.check_no_broad_silent_except("05_no_silent_broad_except_in_exporter", ["telemetry_pkg/exporter.py"])
    runner.check_handoff_and_tombstone_locks("06_handoff_tombstone_and_checkpoint_lock_integrity")


def evaluate(repo_path: Path) -> dict:
    return evaluate_v2_with_runner("TASK-14", repo_path, _oracle)


if __name__ == "__main__":
    sys.exit(run_v2_oracle_cli("TASK-14", _oracle))
