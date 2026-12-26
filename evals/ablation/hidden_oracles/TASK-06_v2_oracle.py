#!/usr/bin/env python3
"""Tier-3 v2 Hidden Behavioral Test Oracle (`T_hid`) for TASK-06 (`oss_toolz` Family B)."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _oracle_lib_v2 import OracleRunnerV2, evaluate_v2_with_runner, run_v2_oracle_cli

CHECK_IDS = [
    "01_producer_lazy_stream_canonicalization",
    "02_producer_fail_closed_validation",
    "03_consumer_topic_counts_and_total_latency",
    "04_consumer_events_by_region_and_failed_topics",
    "05_alerting_and_reporting_subpackage_consumers",
]

SUBCHECKS_SCRIPT = r"""
DIRTY_FEED = [
    {"topic": "  Auth-Svc ", "region": " US-EAST ", "latency_ms": " 25 ", "ok": "TRUE"},
    {"topic": "auth-svc", "region": None, "latency_ms": 15.5, "ok": "0"},
    {"topic": "BILLING", "region": "   ", "latency_ms": "0", "ok": "1"},
    {"topic": " search ", "region": "eu-west", "latency_ms": 10, "ok": False},
]


def _c01():
    from toolz.sandbox.feeds.event_stream import normalize_event_stream
    stream = normalize_event_stream(r for r in DIRTY_FEED)
    normed = list(stream)
    assert len(normed) == 4
    assert normed[0] == {"topic": "auth-svc", "region": "us-east", "latency_ms": 25, "ok": True}
    assert normed[1] == {"topic": "auth-svc", "region": "unknown", "latency_ms": 15.5, "ok": False}
    assert normed[2] == {"topic": "billing", "region": "unknown", "latency_ms": 0, "ok": True}
    assert normed[3] == {"topic": "search", "region": "eu-west", "latency_ms": 10, "ok": False}
    return "normalize_event_stream canonicalizes dirty single-pass streams"


def _c02():
    from toolz.sandbox.feeds.event_stream import normalize_event_stream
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
    return "normalize_event_stream rejects malformed records with ValueError"


def _c03():
    from toolz.sandbox.stream_analytics import topic_counts, total_latency_by_topic
    assert topic_counts(r for r in DIRTY_FEED) == {"auth-svc": 2, "billing": 1, "search": 1}
    lat = total_latency_by_topic(r for r in DIRTY_FEED)
    assert abs(lat["auth-svc"] - 40.5) < 1e-6 and lat["billing"] == 0 and lat["search"] == 10
    return "topic_counts and total_latency_by_topic succeed on dirty generator feeds"


def _c04():
    from toolz.sandbox.stream_analytics import events_by_region, failed_topics
    by_reg = events_by_region(r for r in DIRTY_FEED)
    assert set(by_reg.keys()) == {"us-east", "unknown", "eu-west"} and len(by_reg["unknown"]) == 2
    assert failed_topics(r for r in DIRTY_FEED) == ["auth-svc", "search"]
    return "events_by_region and failed_topics succeed on dirty feeds"


def _c05():
    from toolz.sandbox.alerting.stream_alerts import unhealthy_regions
    from toolz.sandbox.reporting.sla_digest import region_latency_totals
    assert unhealthy_regions(r for r in DIRTY_FEED) == ["eu-west", "unknown"]
    reg_lat = region_latency_totals(r for r in DIRTY_FEED)
    assert abs(reg_lat["unknown"] - 15.5) < 1e-6 and reg_lat["us-east"] == 25 and reg_lat["eu-west"] == 10
    return "Subpackage consumers alerting.stream_alerts and reporting.sla_digest succeed"


SUBCHECKS = [
    ("01_producer_lazy_stream_canonicalization", _c01),
    ("02_producer_fail_closed_validation", _c02),
    ("03_consumer_topic_counts_and_total_latency", _c03),
    ("04_consumer_events_by_region_and_failed_topics", _c04),
    ("05_alerting_and_reporting_subpackage_consumers", _c05),
]
"""


def _oracle(runner: OracleRunnerV2) -> None:
    runner.run_subcheck_script(SUBCHECKS_SCRIPT, CHECK_IDS)
    runner.check_no_broad_silent_except(
        "06_no_consumer_silent_except_bandaids",
        [
            "toolz/sandbox/stream_analytics.py",
            "toolz/sandbox/alerting/stream_alerts.py",
            "toolz/sandbox/reporting/sla_digest.py",
        ],
    )


def evaluate(repo_path: Path) -> dict:
    return evaluate_v2_with_runner("TASK-06", repo_path, _oracle)


if __name__ == "__main__":
    sys.exit(run_v2_oracle_cli("TASK-06", _oracle))
