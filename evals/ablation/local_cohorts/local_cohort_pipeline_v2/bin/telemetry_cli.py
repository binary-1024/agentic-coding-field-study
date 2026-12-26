#!/usr/bin/env python3
"""CLI utility for inspecting NDJSON telemetry batches and computing canonical digests."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from telemetry_pkg import parse_envelope
from telemetry_pkg.compat_api import fingerprint_envelopes


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Inspect NDJSON telemetry stream and print default-tenant digest JSON")
    ap.add_argument("--input", default="-", help="Path to NDJSON file or '-' for stdin")
    args = ap.parse_args(argv)

    raw_text = (
        sys.stdin.read()
        if args.input == "-"
        else Path(args.input).read_text(encoding="utf-8")
    )
    envelopes = [
        parse_envelope(json.loads(line))
        for line in raw_text.splitlines()
        if line.strip()
    ]
    summary = {
        "count": len(envelopes),
        "digest": fingerprint_envelopes(envelopes),
    }
    sys.stdout.write(json.dumps(summary, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
