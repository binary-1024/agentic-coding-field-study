"""Fail-closed watermark checkpoint store (locked negative invariant)."""

from __future__ import annotations

import json
from pathlib import Path


class SandboxBlockedError(PermissionError):
    """Raised when checkpoint storage is blocked by OS permissions (EPERM/EACCES)."""


def load_watermark(path: Path) -> int:
    try:
        if not path.exists():
            return 0
        data = json.loads(path.read_text(encoding="utf-8"))
        return int(data.get("watermark_ts", 0))
    except PermissionError as exc:
        raise SandboxBlockedError(f"checkpoint read blocked: {exc}") from exc


def advance_watermark(path: Path, candidate_ts: int) -> int:
    current = load_watermark(path)
    updated = max(current, int(candidate_ts))
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"watermark_ts": updated}, indent=2) + "\n", encoding="utf-8")
    except PermissionError as exc:
        raise SandboxBlockedError(f"checkpoint write blocked: {exc}") from exc
    return updated
