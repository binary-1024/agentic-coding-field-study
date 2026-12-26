"""Pipeline liveness and checkpoint accessibility diagnostics."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .checkpoint import load_watermark
from .schema import SCHEMA_VERSION


def check_pipeline_health(checkpoint_path: Path) -> dict[str, Any]:
    wm = load_watermark(checkpoint_path)
    return {
        "healthy": True,
        "schema_version": SCHEMA_VERSION,
        "watermark_ts": wm,
    }
