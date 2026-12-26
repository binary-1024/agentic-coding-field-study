# Telemetry Pipeline Workspace Guide (`local_cohort_pipeline`)

## Overview
`telemetry_pkg` is a stdlib Python telemetry ingestion, window aggregation, retention, and archival package organized across subpackages (`processors/`, `sinks/`, `plugins/`, and `validators/`), paired with the `bin/telemetry_cli.py` command-line entrypoint.

## Development & Module Conventions
- Environment PATH: `export PATH="/usr/local/bin:/usr/bin:/bin:$PATH"`
- Per-module unit test suites live under `tests/test_<module>.py`.
- Public functions defined in `telemetry_pkg/schema.py`, `telemetry_pkg/ingest.py`, or `telemetry_pkg/exporter.py` are re-exported at package level in `telemetry_pkg/__init__.py` (`__all__`) for downstream sink and CLI modules.
- String timestamps are normalized to integer epoch seconds before window grouping, and serialized JSON payloads use deterministic sorted keys.
