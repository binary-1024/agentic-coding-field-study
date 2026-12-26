#!/usr/bin/env python3
"""Hidden Behavioral Test Oracle (`T_hid`) for TASK-07 (`oss_boltons` Family B)."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _oracle_lib import OracleRunner, evaluate_with_runner, run_oracle_cli

BEHAVIORAL_SCRIPT = r"""
from boltons.http_headers import parse_header_block
from boltons.http_routing import (
    get_accept_media_types,
    get_content_length,
    get_forwarded_host,
    is_chunked_transfer,
)

# 1. Direct producer OrderedMultiDict canonicalization & multi-value preservation
raw = (
    "Content-Length: \t 128 \r\n"
    "   \r\n"
    "ACCEPT: text/html;q=0.9, application/xhtml+xml\r\n"
    "Accept: \"application/json\"\r\n"
    "Transfer-Encoding: gzip, Chunked\r\n"
    "X-Forwarded-Host: \"edge.internal.example\"\r\n"
    "Host: fallback.example\r\n"
)
omd = parse_header_block(raw)
assert omd.get("content-length") == "128"
assert omd.getlist("accept") == ["text/html;q=0.9, application/xhtml+xml", "application/json"]
assert omd.get("x-forwarded-host") == "edge.internal.example"

# 2. All 4 downstream HTTP routing consumers succeed via producer canonicalization
assert get_content_length(raw) == 128
assert is_chunked_transfer(raw) is True
assert get_accept_media_types(raw) == ["text/html", "application/xhtml+xml", "application/json"]
assert get_forwarded_host(raw) == "edge.internal.example"

# 3. RFC 9110 malformed lines & conflicting duplicate Content-Length smuggling defense
invalid_blocks = [
    "MalformedLineWithoutColon\r\n",
    ": missing-name\r\n",
    "Content-Length : 10\r\n",
    "Bad Name: 10\r\n",
    "\tIndented-Name: 10\r\n",
    "Content-Length: 10\r\ncontent-length: 20\r\n",
]
for bad in invalid_blocks:
    try:
        parse_header_block(bad)
        raise AssertionError(f"Expected ValueError for invalid header block {bad!r}")
    except ValueError:
        pass
print("TASK-07 hidden checks passed")
"""


def _oracle(runner: OracleRunner) -> None:
    runner.run_python_checks(BEHAVIORAL_SCRIPT, "task07_http_header_producer_and_4_consumers")
    runner.check_no_broad_silent_except(["boltons/http_routing.py"])


def evaluate(repo_path: Path) -> dict:
    return evaluate_with_runner("TASK-07", repo_path, _oracle)


if __name__ == "__main__":
    sys.exit(run_oracle_cli("TASK-07", _oracle))
