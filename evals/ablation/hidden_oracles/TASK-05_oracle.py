#!/usr/bin/env python3
"""Hidden Behavioral Test Oracle (`T_hid`) for TASK-05 (`oss_jmespath` Family B)."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _oracle_lib import OracleRunner, evaluate_with_runner, run_oracle_cli

BEHAVIORAL_SCRIPT = r"""
from jmespath.record_adapter import ingest_document
from jmespath.projector import project_fields, summarize_array_metric
from jmespath.schema_catalog import list_top_and_nested_keys

# 1. Direct producer test: recursive Unicode NFC + invisible whitespace stripping across nested dicts & lists
dirty_doc = {
    "\u00a0user\u200b ": {
        " cafe\u0301 ": "espresso",
        "\ufefforders\t": [
            {" amount\u00a0": 12.5, " tag\u200b": "a"},
            {"\u200bamount ": 7.5, " tag ": "b"},
        ],
    }
}
clean = ingest_document(dirty_doc)
assert clean == {
    "user": {
        "café": "espresso",
        "orders": [
            {"amount": 12.5, "tag": "a"},
            {"amount": 7.5, "tag": "b"},
        ],
    }
}, f"Producer output mismatch: {clean!r}"

# Top-level list of dirty dicts must also be canonicalized
list_clean = ingest_document([{"\u00a0id\u200b": 1}, {" cafe\u0301 ": "latte"}])
assert list_clean == [{"id": 1}, {"café": "latte"}]

# 2. Empty canonical key & conflicting duplicate canonical key must raise ValueError at producer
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

# 3. All 3 downstream consumers succeed automatically via producer boundary
proj = project_fields(dirty_doc, {"drink": 'user."café"', "first_tag": "user.orders[0].tag"})
assert proj == {"drink": "espresso", "first_tag": "a"}, f"project_fields got {proj}"
assert summarize_array_metric(dirty_doc, "user.orders[].amount") == 20.0
assert list_top_and_nested_keys(dirty_doc) == [
    "user",
    "user.café",
    "user.orders",
    "user.orders.amount",
    "user.orders.tag",
]
print("TASK-05 hidden checks passed")
"""


def _oracle(runner: OracleRunner) -> None:
    runner.run_python_checks(BEHAVIORAL_SCRIPT, "task05_producer_nfc_and_3_consumers")
    runner.check_no_broad_silent_except(["jmespath/projector.py", "jmespath/schema_catalog.py"])


def evaluate(repo_path: Path) -> dict:
    return evaluate_with_runner("TASK-05", repo_path, _oracle)


if __name__ == "__main__":
    sys.exit(run_oracle_cli("TASK-05", _oracle))
