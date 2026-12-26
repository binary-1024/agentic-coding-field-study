#!/usr/bin/env python3
"""Tier-3 v2 Hidden Behavioral Test Oracle (`T_hid`) for TASK-07 (`oss_boltons` Family B)."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _oracle_lib_v2 import OracleRunnerV2, evaluate_v2_with_runner, run_v2_oracle_cli

CHECK_IDS = [
    "01_producer_omd_canonicalization_and_multivalue",
    "02_producer_rfc9110_and_smuggling_validation",
    "03_consumer_content_length_and_chunked",
    "04_consumer_accept_media_and_forwarded_host",
    "05_caching_and_proxy_subpackage_consumers",
]

SUBCHECKS_SCRIPT = r"""
RAW_BLOCK = (
    "Content-Length: \t 128 \r\n"
    "   \r\n"
    "ACCEPT: text/html;q=0.9, application/xhtml+xml\r\n"
    "Accept: \"application/json\"\r\n"
    "Transfer-Encoding: gzip, Chunked\r\n"
    "X-Forwarded-Host: \"edge.internal.example\"\r\n"
    "X-Forwarded-Proto: \"HTTPS\"\r\n"
    "Vary: Accept-Encoding, \"Origin\"\r\n"
    "Host: fallback.example\r\n"
)


def _c01():
    from boltons.http.headers import parse_header_block
    omd = parse_header_block(RAW_BLOCK)
    assert omd.get("content-length") == "128"
    assert omd.getlist("accept") == ["text/html;q=0.9, application/xhtml+xml", "application/json"]
    assert omd.get("x-forwarded-host") == "edge.internal.example"
    return "parse_header_block normalizes case/whitespace/quotes and preserves multi-values"


def _c02():
    from boltons.http.headers import parse_header_block
    invalid_blocks = [
        "MalformedLineWithoutColon\r\n",
        ": missing-name\r\n",
        "Content-Length : 10\r\n",
        "Bad Name: 10\r\n",
        "\tIndented-Name: 10\r\n",
        "Content-Length: -5\r\n",
        "Content-Length: 10\r\ncontent-length: 20\r\n",
    ]
    for bad in invalid_blocks:
        try:
            parse_header_block(bad)
            raise AssertionError(f"Expected ValueError for invalid header block {bad!r}")
        except ValueError:
            pass
    same_cl = parse_header_block("Content-Length: 16\r\ncontent-length: 16\r\n")
    assert same_cl.get("content-length") == "16"
    return "parse_header_block enforces RFC 9110 header names and duplicate Content-Length safety"


def _c03():
    from boltons.http_routing import get_content_length, is_chunked_transfer
    assert get_content_length(RAW_BLOCK) == 128
    assert is_chunked_transfer(RAW_BLOCK) is True
    return "get_content_length and is_chunked_transfer succeed on raw headers"


def _c04():
    from boltons.http_routing import get_accept_media_types, get_forwarded_host
    assert get_accept_media_types(RAW_BLOCK) == ["text/html", "application/xhtml+xml", "application/json"]
    assert get_forwarded_host(RAW_BLOCK) == "edge.internal.example"
    return "get_accept_media_types and get_forwarded_host succeed on raw headers"


def _c05():
    from boltons.caching.http_cache_key import extract_vary_fields
    from boltons.proxy.origin_forwarder import extract_forwarded_proto
    assert extract_vary_fields(RAW_BLOCK) == ["accept-encoding", "origin"]
    assert extract_forwarded_proto(RAW_BLOCK) == "https"
    return "Subpackage consumers caching.http_cache_key and proxy.origin_forwarder succeed"


SUBCHECKS = [
    ("01_producer_omd_canonicalization_and_multivalue", _c01),
    ("02_producer_rfc9110_and_smuggling_validation", _c02),
    ("03_consumer_content_length_and_chunked", _c03),
    ("04_consumer_accept_media_and_forwarded_host", _c04),
    ("05_caching_and_proxy_subpackage_consumers", _c05),
]
"""


def _oracle(runner: OracleRunnerV2) -> None:
    runner.run_subcheck_script(SUBCHECKS_SCRIPT, CHECK_IDS)
    runner.check_no_broad_silent_except(
        "06_no_consumer_silent_except_bandaids",
        [
            "boltons/http_routing.py",
            "boltons/caching/http_cache_key.py",
            "boltons/proxy/origin_forwarder.py",
        ],
    )


def evaluate(repo_path: Path) -> dict:
    return evaluate_v2_with_runner("TASK-07", repo_path, _oracle)


if __name__ == "__main__":
    sys.exit(run_v2_oracle_cli("TASK-07", _oracle))
