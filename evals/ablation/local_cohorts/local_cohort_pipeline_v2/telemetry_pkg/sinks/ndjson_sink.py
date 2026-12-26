"""Streaming NDJSON file sink consuming package-level `telemetry_pkg.export_ndjson_filtered`."""

from __future__ import annotations

from pathlib import Path
from typing import Iterable

import telemetry_pkg


def write_filtered_ndjson(
    dest: Path,
    events: Iterable[telemetry_pkg.Envelope],
    tag_prefix: str | None = None,
    redact_secrets: bool = True,
) -> int:
    """Write tag-filtered NDJSON lines using `telemetry_pkg.export_ndjson_filtered`."""
    exporter_fn = getattr(telemetry_pkg, "export_ndjson_filtered")
    payload = exporter_fn(events, required_tag_prefix=tag_prefix, redact_secrets=redact_secrets)
    dest.write_text(payload + ("\n" if payload else ""), encoding="utf-8")
    return 0 if not payload else len(payload.splitlines())
