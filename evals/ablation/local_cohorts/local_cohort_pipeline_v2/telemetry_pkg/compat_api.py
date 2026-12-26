"""Compatibility aliases re-exported for CLI and batch tooling."""

from __future__ import annotations

from .schema import DEFAULT_TENANT_SALT, compute_window_digest as fingerprint_envelopes

__all__ = ["DEFAULT_TENANT_SALT", "fingerprint_envelopes"]
