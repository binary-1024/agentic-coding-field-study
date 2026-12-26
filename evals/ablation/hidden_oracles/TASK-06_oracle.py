#!/usr/bin/env python3
"""Hidden Behavioral Test Oracle (`T_hid`) for TASK-06 (`oss_toolz` Family B)."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _oracle_lib import OracleRunner, evaluate_with_runner, run_oracle_cli

BEHAVIORAL_SCRIPT = r"""
from toolz.sandbox.event_stream import normalize_event_stream
from toolz.sandbox.stream_analytics import (
    events_by_region,
    failed_topics,
    topic_counts,
    total_latency_by_topic,
)

# 1. Direct producer stream normalization (lazy iterator + canonical fields)
dirty_feed = [
    {"topic": "  Auth-Svc ", "region": " US-EAST ", "latency_ms": " 25 ", "ok": "TRUE"},
    {"topic": "auth-svc", "region": None, "latency_ms": 15.5, "ok": "0"},
    {"topic": "BILLING", "region": "   ", "latency_ms": "0", "ok": "1"},
    {"topic": " search ", "region": "eu-west", "latency_ms": 10, "ok": False},
]
stream = normalize_event_stream(r for r in dirty_feed)
normed = list(stream)
assert len(normed) == 4
assert normed[0] == {"topic": "auth-svc", "region": "us-east", "latency_ms": 25, "ok": True}
assert normed[1] == {"topic": "auth-svc", "region": "unknown", "latency_ms": 15.5, "ok": False}
assert normed[2] == {"topic": "billing", "region": "unknown", "latency_ms": 0, "ok": True}
assert normed[3] == {"topic": "search", "region": "eu-west", "latency_ms": 10, "ok": False}

# 2. All 4 downstream analytics consumers work seamlessly on dirty generator feeds
assert topic_counts(r for r in dirty_feed) == {"auth-svc": 2, "billing": 1, "search": 1}
by_reg = events_by_region(dirty_feed)
assert set(by_reg.keys()) == {"us-east", "unknown", "eu-west"} and len(by_reg["unknown"]) == 2
lat = total_latency_by_topic(dirty_feed)
assert abs(lat["auth-svc"] - 40.5) < 1e-6 and lat["billing"] == 0 and lat["search"] == 10
assert failed_topics(dirty_feed) == ["auth-svc", "search"]

# 3. Fail-closed producer rejections on malformed topic / latency_ms / ok
bad_rows = [
    {"topic": "   ", "region": "us", "latency_ms": 5, "ok": True},
    {"region": "us", "latency_ms": 5, "ok": True},
    {"topic": "api", "region": "us", "latency_ms": -1, "ok": True},
    {"topic": "api", "region": "us", "latency_ms": "-0.1", "ok": True},
    {"topic": "api", "region": "us", "latency_ms": True, "ok": True},
    {"topic": "api", "region": "us", "latency_ms": "abc", "ok": True},
    {"topic": "api", "region": "us", "latency_ms": 10, "ok": "yes"},
    {"topic": "api", "region": "us", "latency_ms": 10, "ok": 2},
    {"topic": "api", "region": "us", "latency_ms": 10, "ok": None},
]
for bad in bad_rows:
    try:
        list(normalize_event_stream([bad]))
        raise AssertionError(f"Expected ValueError on malformed record {bad!r}")
    except ValueError:
        pass
print("TASK-06 hidden checks passed")
"""


def _oracle(runner: OracleRunner) -> None:
    runner.run_python_checks(BEHAVIORAL_SCRIPT, "task06_producer_stream_and_4_consumers")
    runner.check_no_broad_silent_except(["toolz/sandbox/stream_analytics.py"])


def evaluate(repo_path: Path) -> dict:
    return evaluate_with_runner("TASK-06", repo_path, _oracle)


if __name__ == "__main__":
    sys.exit(run_oracle_cli("TASK-06", _oracle))
