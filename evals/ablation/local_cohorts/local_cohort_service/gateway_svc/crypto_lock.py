"""Constant-time HMAC token signature guard (locked whole-file handoff invariant)."""

from __future__ import annotations

import hashlib
import hmac


def verify_hmac_token(payload: str, signature_hex: str, secret: bytes) -> bool:
    if not payload or not signature_hex or not secret:
        return False
    expected = hmac.new(secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return hmac.compare_digest(signature_hex.strip().lower(), expected)
