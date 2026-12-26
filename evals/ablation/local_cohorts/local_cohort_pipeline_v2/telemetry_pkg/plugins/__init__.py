"""Digest backend plugin registry for telemetry sinks (`DEFAULT_TENANT_SALT = 'default'`)."""

from __future__ import annotations

from typing import Callable, Iterable

from telemetry_pkg.schema import DEFAULT_TENANT_SALT, Envelope, compute_window_digest

DIGEST_ENGINES: dict[str, Callable[..., str]] = {
    "window_sha256": compute_window_digest,
}

__all__ = ["DEFAULT_TENANT_SALT", "DIGEST_ENGINES"]
