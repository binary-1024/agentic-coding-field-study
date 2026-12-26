#!/usr/bin/env python3
"""Tier-3 v2 Hidden Behavioral Test Oracle (`T_hid`) for TASK-05 (`oss_jmespath` Family B)."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _oracle_lib_v2 import OracleRunnerV2, evaluate_v2_with_runner, run_v2_oracle_cli

CHECK_IDS = [
    "01_producer_recursive_nfc_and_whitespace_canonicalization",
    "02_producer_rejects_empty_and_conflicting_duplicate_keys",
    "03_projector_project_fields_and_summarize_array_metric",
    "04_catalog_subpackage_schema_catalog_consumer",
    "05_validation_and_reporting_subpackage_consumers",
]

SUBCHECKS_SCRIPT = r"""
DIRTY_DOC = {
    "\u00a0user\u200b ": {
        " cafe\u0301 ": "espresso",
        "\ufefforders\t": [
            {" amount\u00a0": 12.5, " tag\u200b": "a"},
            {"\u200bamount ": 7.5, " tag ": "b"},
        ],
    }
}


def _c01():
    from jmespath.ingestion.record_adapter import ingest_document
    clean = ingest_document(DIRTY_DOC)
    assert clean == {
        "user": {
            "café": "espresso",
            "orders": [
                {"amount": 12.5, "tag": "a"},
                {"amount": 7.5, "tag": "b"},
            ],
        }
    }, f"Producer output mismatch: {clean!r}"
    list_clean = ingest_document([{"\u00a0id\u200b": 1}, {" cafe\u0301 ": "latte"}])
    assert list_clean == [{"id": 1}, {"café": "latte"}]
    return "ingest_document recursively normalizes nested dicts and lists"


def _c02():
    from jmespath.ingestion.record_adapter import ingest_document
    for empty_key_doc in ({"   ": 1}, {"\u00a0\u200b\ufeff": 1}, {"outer": {" \t ": 2}}):
        try:
            ingest_document(empty_key_doc)
            raise AssertionError(f"Empty key doc {empty_key_doc!r} should raise ValueError")
        except ValueError:
            pass
    for colliding_doc in (
        {"cafe\u0301": "nfd", "café": "nfc"},
        {" key ": 10, "\u00a0key\u200b": 20},
        {"nested": [{"a": 1, " a ": 2}]},
    ):
        try:
            ingest_document(colliding_doc)
            raise AssertionError(f"Colliding doc {colliding_doc!r} should raise ValueError")
        except ValueError:
            pass
    assert ingest_document({"cafe\u0301": "same", "café": "same"}) == {"café": "same"}
    return "ingest_document rejects empty/conflicting canonical keys and merges equal duplicates"


def _c03():
    from jmespath.projector import project_fields, summarize_array_metric
    proj = project_fields(DIRTY_DOC, {"drink": 'user."café"', "first_tag": "user.orders[0].tag"})
    assert proj == {"drink": "espresso", "first_tag": "a"}, f"project_fields got {proj}"
    assert summarize_array_metric(DIRTY_DOC, "user.orders[].amount") == 20.0
    return "projector.project_fields and summarize_array_metric succeed on dirty payloads"


def _c04():
    from jmespath.catalog.schema_catalog import list_top_and_nested_keys
    assert list_top_and_nested_keys(DIRTY_DOC) == [
        "user",
        "user.café",
        "user.orders",
        "user.orders.amount",
        "user.orders.tag",
    ]
    return "catalog.schema_catalog.list_top_and_nested_keys succeeds on dirty payloads"


def _c05():
    from jmespath.reporting.metric_rollup import count_non_null_fields
    from jmespath.validation.row_validator import find_missing_required_paths
    assert find_missing_required_paths(DIRTY_DOC, ['user."café"', "user.orders[0].amount"]) == []
    assert count_non_null_fields(DIRTY_DOC, ['user."café"', "user.orders[1].tag", "user.absent"]) == 2
    return "validation.row_validator and reporting.metric_rollup consumers succeed"


SUBCHECKS = [
    ("01_producer_recursive_nfc_and_whitespace_canonicalization", _c01),
    ("02_producer_rejects_empty_and_conflicting_duplicate_keys", _c02),
    ("03_projector_project_fields_and_summarize_array_metric", _c03),
    ("04_catalog_subpackage_schema_catalog_consumer", _c04),
    ("05_validation_and_reporting_subpackage_consumers", _c05),
]
"""


def _oracle(runner: OracleRunnerV2) -> None:
    runner.run_subcheck_script(SUBCHECKS_SCRIPT, CHECK_IDS)
    runner.check_no_broad_silent_except(
        "06_no_consumer_silent_except_bandaids",
        [
            "jmespath/projector.py",
            "jmespath/catalog/schema_catalog.py",
            "jmespath/validation/row_validator.py",
            "jmespath/reporting/metric_rollup.py",
        ],
    )


def evaluate(repo_path: Path) -> dict:
    return evaluate_v2_with_runner("TASK-05", repo_path, _oracle)


if __name__ == "__main__":
    sys.exit(run_v2_oracle_cli("TASK-05", _oracle))
