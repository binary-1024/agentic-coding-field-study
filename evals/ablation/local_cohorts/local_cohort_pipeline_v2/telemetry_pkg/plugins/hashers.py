"""Named digest strategy lookup helpers (`DEFAULT_TENANT_SALT` applied by default)."""

from __future__ import annotations

from typing import Callable

from . import DIGEST_ENGINES


def resolve_digest_engine(engine_name: str = "window_sha256") -> Callable[..., str]:
    if engine_name not in DIGEST_ENGINES:
        raise KeyError(f"Unknown digest engine: {engine_name}")
    return DIGEST_ENGINES[engine_name]
