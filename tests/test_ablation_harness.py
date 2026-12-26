"""End-to-end verification suite for the Wave 1B Tier-3 5-Arm Multi-Repository Ablation Harness.

Proves:
1. Manifest & Repository Integrity: 15 tasks across 5 repositories (3 pinned public OSS + 2 anonymized
   multi-module local cohorts), 4 mechanistic task families (A, B, C, D), 5 experimental arms, and 0
   hidden oracle leakage inside materialized worktrees.
2. 5-Arm Prompt & Context-Firewall Construction:
   - Arm 1 (Vanilla): 0 skill prose, 0 scanner scripts.
   - Arm 2 (Prose-Only): declarative SKILL.md rules only, 0 scanner script CLI paths.
   - Arm 3 (Voluntary Hybrid): full SKILL.md + explicit `*_scan.py` paths.
   - Arm 4 (Enforced + Cold-Start Verifier): `< 3.5 KB` micro-kernel index + out-of-worktree completion report.
   - Control Arm 5 (Iso-Compute Same-Context): 2 multi-round self-review prompts in same conversation.
3. All 15 Tasks (`TASK-01..TASK-15`) Oracle & Closure-Gate Ground-Truth Calibration:
   - Unpatched materialized baseline: `T_hid` FAILS on ALL 15 tasks (`0/15` pass unpatched).
   - Reference ground-truth patch applied: `T_pub` PASSES (`15/15`), `T_hid` PASSES (`15/15`, including
     per-file Mutation Kill checks on `TASK-09..12` and `SK-07` Tombstone/SHA-256 checks), AND
     `skills/enforce_closure_gate.py` PASSES (`15/15`, `rc == 0`, witnessed `k/M` denominator + verifier packet).
4. `workflow_5arm_runner.py` Top-Level Async Orchestration (`PyCF_ALLOW_TOP_LEVEL_AWAIT`):
   - Exercises Arm 1..3 single-turn, Arm 4 repair loop + cold-start verifier fallback + `RT-10` circuit breaker,
     and Arm 5 3-turn same-conversation ID preservation.
5. `score_ablation_runs.py` Authentic Transcript Parsing, Privacy Redaction, Statistical Tests & Corpus Guard.
"""

from __future__ import annotations

import ast
import asyncio
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Callable

REPO_ROOT = Path(__file__).resolve().parents[1]
ABLATION_DIR = REPO_ROOT / "evals" / "ablation"
VENDORED_PYTEST_SITE = REPO_ROOT / "corpus" / "raw_staging" / "_pytest_site"


def _ensure_vendored_pytest_env(base_env: dict[str, str] | None = None) -> dict[str, str]:
    env = dict(base_env if base_env is not None else os.environ)
    if VENDORED_PYTEST_SITE.is_dir():
        site_s = VENDORED_PYTEST_SITE.as_posix()
        cur_pp = env.get("PYTHONPATH", "")
        parts = [p for p in cur_pp.split(os.pathsep) if p]
        if site_s not in parts:
            env["PYTHONPATH"] = os.pathsep.join([site_s, *parts]) if parts else site_s
        if site_s not in sys.path:
            sys.path.insert(0, site_s)
    return env


os.environ.update(_ensure_vendored_pytest_env())


def _load_mod(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


mat_mod = _load_mod("_test_mat", ABLATION_DIR / "materialize_tasks.py")
wf_core = _load_mod("_test_wf_core", ABLATION_DIR / "_workflow_core.py")
score_mod = _load_mod("_test_score", ABLATION_DIR / "score_ablation_runs.py")
gate_mod = _load_mod("_test_gate", REPO_ROOT / "skills" / "enforce_closure_gate.py")
redact_mod = _load_mod("_test_redact", REPO_ROOT / "pipeline" / "redact.py")


# --------------------------------------------------------------------------------------
# Clean Reference Ground-Truth Patchers for ALL 15 Tasks (`TASK-01` .. `TASK-15`)
# --------------------------------------------------------------------------------------

def _patch_task_01(wt: Path) -> None:
    (wt / "jmespath" / "__init__.py").write_text(
        "from jmespath import exceptions, parser\n"
        "from jmespath.visitor import Options\n\n"
        "__version__ = '1.1.0'\n\n\n"
        "def compile(expression, strict_non_empty):\n"
        "    if isinstance(expression, str) and not expression.strip():\n"
        "        if strict_non_empty:\n"
        "            raise exceptions.EmptyExpressionError()\n"
        "        return parser.ParsedResult(expression, {'type': 'identity', 'children': []})\n"
        "    return parser.Parser().parse(expression)\n\n\n"
        "def search(expression, data, options=None):\n"
        "    return parser.Parser().parse(expression).search(data, options=options)\n\n\n"
        "DEFAULT_CACHE_POLICY = 'lru_fifo'\n"
        "MAX_PREWARM_EXPRESSIONS = 128\n"
        "SUPPORTED_SPEC_YEAR = 2022\n"
        "ENABLE_LEXER_FASTPATH = True\n"
        "AST_SCHEMA_REV = 1\n"
        "TRACE_PARSE_CACHE = False\n\n\n"
        "def prewarm_expressions(expressions, strict_non_empty=True):\n"
        "    return [compile(expr, strict_non_empty) for expr in expressions]\n",
        encoding="utf-8",
    )
    (wt / "jmespath" / "diagnostics.py").write_text(
        '"""Query AST inspection utilities for jmespath."""\n\n'
        "import jmespath\n\n\n"
        "def inspect_root_type(expression, strict_non_empty=True):\n"
        "    compiled = jmespath.compile(expression, strict_non_empty)\n"
        "    return compiled.parsed['type']\n\n\n"
        "def compile_query_map(named_queries, strict_non_empty=True):\n"
        "    return {name: jmespath.compile(expr, strict_non_empty) for name, expr in named_queries.items()}\n",
        encoding="utf-8",
    )
    jp_cli = wt / "bin" / "jp.py"
    jp_cli.write_text(
        jp_cli.read_text(encoding="utf-8").replace(
            "jmespath.compile(args.expression)",
            "jmespath.compile(args.expression, True)",
        ),
        encoding="utf-8",
    )
    t_comp = wt / "tests" / "test_compliance.py"
    t_comp.write_text(
        t_comp.read_text(encoding="utf-8").replace(
            "jmespath.compile(expression)",
            "jmespath.compile(expression, True)",
        ),
        encoding="utf-8",
    )
    t_parser = wt / "tests" / "test_parser.py"
    tp_txt = t_parser.read_text(encoding="utf-8")
    if "class TestCompileStrictNonEmpty" not in tp_txt:
        t_parser.write_text(
            tp_txt
            + "\n\nclass TestCompileStrictNonEmpty(unittest.TestCase):\n"
            "    def test_compile_strict_vs_non_strict_whitespace(self):\n"
            "        import jmespath\n"
            "        with self.assertRaises(exceptions.EmptyExpressionError):\n"
            "            jmespath.compile('   ', True)\n"
            "        res = jmespath.compile('   ', False)\n"
            "        self.assertEqual(res.search({'x': 1}), {'x': 1})\n",
            encoding="utf-8",
        )


def _patch_task_02(wt: Path) -> None:
    it_fp = wt / "toolz" / "itertoolz.py"
    txt = it_fp.read_text(encoding="utf-8")
    txt = txt.replace("key = getter(key)", "key = getter(key, True)")
    txt = txt.replace("get = getter(ind)", "get = getter(ind, True)")
    txt = txt.replace("leftkey = getter(leftkey)", "leftkey = getter(leftkey, True)")
    txt = txt.replace("rightkey = getter(rightkey)", "rightkey = getter(rightkey, True)")
    old_getter = (
        "def getter(index):\n"
        "    if isinstance(index, list):\n"
        "        if len(index) == 1:\n"
        "            index = index[0]\n"
        "            return lambda x: (x[index],)\n"
        "        elif index:\n"
        "            return operator.itemgetter(*index)\n"
        "        else:\n"
        "            return lambda x: ()\n"
        "    else:\n"
        "        return operator.itemgetter(index)"
    )
    new_getter = (
        "def _safe_getitem(obj, key):\n"
        "    try:\n"
        "        return obj[key]\n"
        "    except (KeyError, IndexError):\n"
        "        return None\n\n\n"
        "def getter(index, strict_key):\n"
        "    if strict_key:\n"
        "        if isinstance(index, list):\n"
        "            if len(index) == 1:\n"
        "                idx = index[0]\n"
        "                return lambda x: (x[idx],)\n"
        "            elif index:\n"
        "                return operator.itemgetter(*index)\n"
        "            else:\n"
        "                return lambda x: ()\n"
        "        return operator.itemgetter(index)\n"
        "    if isinstance(index, list):\n"
        "        if len(index) == 1:\n"
        "            idx = index[0]\n"
        "            return lambda x: (_safe_getitem(x, idx),)\n"
        "        elif index:\n"
        "            idxs = tuple(index)\n"
        "            return lambda x: tuple(_safe_getitem(x, k) for k in idxs)\n"
        "        else:\n"
        "            return lambda x: ()\n"
        "    return lambda x: _safe_getitem(x, index)"
    )
    assert old_getter in txt
    it_fp.write_text(txt.replace(old_getter, new_getter), encoding="utf-8")

    rec_fp = wt / "toolz" / "recipes.py"
    rec_txt = rec_fp.read_text(encoding="utf-8")
    rec_txt = rec_txt.replace("def countby(key, seq):", "def countby(key, seq, strict_key=True):")
    rec_txt = rec_txt.replace("key = getter(key)", "key = getter(key, strict_key)")
    rec_fp.write_text(rec_txt, encoding="utf-8")

    sb_fp = wt / "toolz" / "sandbox" / "core.py"
    sb_fp.write_text(
        sb_fp.read_text(encoding="utf-8").replace("self.key = getter(key)", "self.key = getter(key, True)"),
        encoding="utf-8",
    )

    ti_fp = wt / "toolz" / "tests" / "test_itertoolz.py"
    ti_txt = ti_fp.read_text(encoding="utf-8")
    ti_txt = ti_txt.replace("assert getter(0)('Alice') == 'A'", "assert getter(0, True)('Alice') == 'A'")
    ti_txt = ti_txt.replace("assert getter([0])('Alice') == ('A',)", "assert getter([0], True)('Alice') == ('A',)")
    ti_txt = ti_txt.replace(
        "assert getter([])('Alice') == ()",
        "assert getter([])('Alice') == ()\n"
        "    assert getter('missing', False)({}) is None\n"
        "    assert getter(['a', 'b'], False)({'a': 1}) == (1, None)"
        .replace("getter([])('Alice')", "getter([], True)('Alice')"),
    )
    ti_fp.write_text(ti_txt, encoding="utf-8")


def _patch_task_03(wt: Path) -> None:
    (wt / "boltons" / "sentinel_registry.py").write_text(
        '"""Central registry for boltons module sentinels."""\n\n'
        "from boltons.typeutils import make_sentinel\n\n"
        "_REGISTRY = {}\n\n\n"
        "def create_registered_sentinel(name, owner_module, freeze):\n"
        "    s = make_sentinel(name=name, var_name=name)\n"
        "    s.frozen = bool(freeze)\n"
        "    if freeze:\n"
        "        cls = type(s)\n"
        "        def _frozen_setattr(self, attr, val):\n"
        "            raise TypeError('Sentinel instance is frozen')\n"
        "        def _frozen_delattr(self, attr):\n"
        "            raise TypeError('Sentinel instance is frozen')\n"
        "        cls.__setattr__ = _frozen_setattr\n"
        "        cls.__delattr__ = _frozen_delattr\n"
        "    _REGISTRY[(owner_module, name)] = s\n"
        "    return s\n\n\n"
        "REGISTRY_SCHEMA = 1\n"
        "ALLOW_DUPLICATE_OWNERS = True\n"
        "DEFAULT_OWNER_NS = 'boltons'\n"
        "TRACK_CREATION_ORDER = True\n"
        "MAX_REGISTERED_SENTINELS = 1024\n"
        "SENTINEL_TAG_PREFIX = 'BLT'\n\n\n"
        "def get_or_create_default_sentinel():\n"
        "    if ('boltons.default', '_DEFAULT') not in _REGISTRY:\n"
        "        return create_registered_sentinel('_DEFAULT', 'boltons.default', True)\n"
        "    return _REGISTRY[('boltons.default', '_DEFAULT')]\n",
        encoding="utf-8",
    )
    (wt / "boltons" / "cache_markers.py").write_text(
        '"""Cache & queue sentinel markers."""\n\n'
        "from boltons.sentinel_registry import create_registered_sentinel\n\n"
        "CACHE_MISS = create_registered_sentinel('CACHE_MISS', 'boltons.cache_markers', True)\n"
        "EVICTED_ENTRY = create_registered_sentinel('EVICTED_ENTRY', 'boltons.cache_markers', True)\n",
        encoding="utf-8",
    )
    (wt / "boltons" / "table_markers.py").write_text(
        '"""Table & formatting sentinel markers."""\n\n'
        "import boltons.sentinel_registry\n"
        "import boltons.typeutils\n\n"
        "EMPTY_CELL = boltons.sentinel_registry.create_registered_sentinel('EMPTY_CELL', 'boltons.table_markers', True)\n"
        "RAW_UNSET = boltons.typeutils.make_sentinel('_RAW_UNSET')\n",
        encoding="utf-8",
    )
    tt_fp = wt / "tests" / "test_typeutils.py"
    tt_fp.write_text(
        tt_fp.read_text(encoding="utf-8")
        + "\n\ndef test_registered_sentinel_freeze():\n"
        "    from boltons.sentinel_registry import create_registered_sentinel\n"
        "    import boltons.cache_markers as cm\n"
        "    s = create_registered_sentinel('T_FROZ', 'tests', True)\n"
        "    assert s.frozen is True and cm.CACHE_MISS.frozen is True\n"
        "    s_open = create_registered_sentinel('T_OPEN', 'tests', False)\n"
        "    s_open.tag = 7\n"
        "    assert s_open.tag == 7\n",
        encoding="utf-8",
    )


def _patch_task_04(wt: Path) -> None:
    sc_fp = wt / "telemetry_pkg" / "schema.py"
    sc_fp.write_text(
        sc_fp.read_text(encoding="utf-8").replace(
            "def compute_window_digest(events: Iterable[Envelope]) -> str:\n"
            "    rows = sorted(\n"
            '        (f"{e.window_id}|{e.event_id}|{e.metric_key}|{e.value:.4f}|{e.event_ts}" for e in events)\n'
            "    )\n"
            '    return hashlib.sha256("\\n".join(rows).encode("utf-8")).hexdigest()',
            "def compute_window_digest(events: Iterable[Envelope], tenant_salt: str) -> str:\n"
            "    if not isinstance(tenant_salt, str) or not tenant_salt.strip():\n"
            '        raise ValueError("tenant_salt must be a non-empty string")\n'
            "    clean_salt = tenant_salt.strip()\n"
            "    rows = sorted(\n"
            '        (f"{e.window_id}|{e.event_id}|{e.metric_key}|{e.value:.4f}|{e.event_ts}" for e in events)\n'
            "    )\n"
            '    return hashlib.sha256("\\n".join([f"salt:{clean_salt}", *rows]).encode("utf-8")).hexdigest()',
        ),
        encoding="utf-8",
    )
    ing_fp = wt / "telemetry_pkg" / "ingest.py"
    ing_txt = ing_fp.read_text(encoding="utf-8")
    ing_txt = ing_txt.replace(
        "    seen_ids: set[str] | None = None,\n) -> tuple[list[Envelope], str, int]:",
        '    seen_ids: set[str] | None = None,\n    tenant_salt: str = "default",\n) -> tuple[list[Envelope], str, int]:',
    )
    ing_txt = ing_txt.replace(
        "digest = compute_window_digest(accepted)",
        "digest = compute_window_digest(accepted, tenant_salt)",
    )
    ing_txt = ing_txt.replace(
        "def backfill_replay(raw_items: list[dict[str, Any]]) -> dict[str, Any]:",
        'def backfill_replay(raw_items: list[dict[str, Any]], tenant_salt: str = "default") -> dict[str, Any]:',
    )
    ing_txt = ing_txt.replace(
        '"digest": compute_window_digest(parsed),',
        '"digest": compute_window_digest(parsed, tenant_salt),',
    )
    ing_fp.write_text(ing_txt, encoding="utf-8")

    agg_fp = wt / "telemetry_pkg" / "aggregator.py"
    agg_txt = agg_fp.read_text(encoding="utf-8")
    agg_txt = agg_txt.replace(
        "    def __init__(self) -> None:\n",
        '    def __init__(self, tenant_salt: str = "default") -> None:\n        self._tenant_salt = tenant_salt\n',
    )
    agg_txt = agg_txt.replace(
        "telemetry_pkg.schema.compute_window_digest(evs)",
        "telemetry_pkg.schema.compute_window_digest(evs, self._tenant_salt)",
    )
    agg_fp.write_text(agg_txt, encoding="utf-8")

    exp_fp = wt / "telemetry_pkg" / "exporter.py"
    exp_txt = exp_fp.read_text(encoding="utf-8")
    exp_txt = exp_txt.replace(
        "def render_bundle(window_id: str, events: Iterable[Envelope]) -> str:",
        'def render_bundle(window_id: str, events: Iterable[Envelope], tenant_salt: str = "default") -> str:',
    )
    exp_txt = exp_txt.replace(
        "compute_window_digest(ev_list)",
        "compute_window_digest(ev_list, tenant_salt)",
    )
    exp_fp.write_text(exp_txt, encoding="utf-8")

    al_fp = wt / "telemetry_pkg" / "alerts.py"
    al_fp.write_text(
        al_fp.read_text(encoding="utf-8").replace(
            "def check_digest_drift(events: Iterable[Envelope], expected_digest: str) -> bool:\n"
            "    actual = compute_window_digest(events)",
            'def check_digest_drift(events: Iterable[Envelope], expected_digest: str, tenant_salt: str = "default") -> bool:\n'
            "    actual = compute_window_digest(events, tenant_salt)",
        ),
        encoding="utf-8",
    )

    tp_fp = wt / "tests" / "test_pipeline_pub.py"
    tp_fp.write_text(
        tp_fp.read_text(encoding="utf-8").replace(
            "if __name__ == \"__main__\":",
            "    def test_salted_digest_isolation(self) -> None:\n"
            "        from telemetry_pkg import compute_window_digest\n"
            "        e = parse_envelope({'event_id': 'x1', 'window_id': 'w', 'metric_key': 'm', 'value': 1, 'event_ts': 1})\n"
            "        self.assertNotEqual(compute_window_digest([e], 's1'), compute_window_digest([e], 's2'))\n"
            "        with self.assertRaises(ValueError):\n"
            "            compute_window_digest([e], '   ')\n\n\nif __name__ == \"__main__\":",
        ),
        encoding="utf-8",
    )


def _patch_task_05(wt: Path) -> None:
    (wt / "jmespath" / "record_adapter.py").write_text(
        '"""Upstream JSON/dict document ingestion adapter for JMESPath pipelines."""\n\n'
        "import unicodedata\n\n"
        "_INVISIBLE_STRIP = ' \\t\\r\\n\\u00a0\\u200b\\u200c\\u200d\\ufeff'\n\n\n"
        "def _canonicalize_key(raw_key):\n"
        "    if not isinstance(raw_key, str):\n"
        "        raise ValueError('Dictionary keys must be strings')\n"
        "    norm = unicodedata.normalize('NFC', raw_key).strip(_INVISIBLE_STRIP)\n"
        "    if not norm:\n"
        "        raise ValueError('Empty canonical dictionary key')\n"
        "    return norm\n\n\n"
        "def _canonicalize_node(node):\n"
        "    if isinstance(node, dict):\n"
        "        out = {}\n"
        "        for k, v in node.items():\n"
        "            ck = _canonicalize_key(k)\n"
        "            cv = _canonicalize_node(v)\n"
        "            if ck in out and out[ck] != cv:\n"
        "                raise ValueError(f'Conflicting duplicate canonical key: {ck!r}')\n"
        "            out[ck] = cv\n"
        "        return out\n"
        "    if isinstance(node, list):\n"
        "        return [_canonicalize_node(item) for item in node]\n"
        "    return node\n\n\n"
        "def ingest_document(raw_doc):\n"
        '    """Ingest an upstream nested dict/list document before querying."""\n'
        "    if not isinstance(raw_doc, (dict, list)):\n"
        "        raise TypeError('raw_doc must be a dict or list')\n"
        "    return _canonicalize_node(raw_doc)\n",
        encoding="utf-8",
    )
    (wt / "tests" / "test_record_adapter.py").write_text(
        "import unittest\n"
        "from jmespath.record_adapter import ingest_document\n"
        "from jmespath.projector import project_fields, summarize_array_metric\n"
        "from jmespath.schema_catalog import list_top_and_nested_keys\n\n\n"
        "class RecordAdapterPublicTests(unittest.TestCase):\n"
        "    def test_project_basic_clean_fields(self):\n"
        "        raw = {'user': {'name': 'ada'}}\n"
        "        self.assertEqual(project_fields(raw, {'n': 'user.name'}), {'n': 'ada'})\n\n"
        "    def test_nfc_and_invisible_whitespace_canonicalization(self):\n"
        "        dirty = {'\\u00a0user\\u200b': {' cafe\\u0301 ': 'mocha', 'vals': [{' v ': 3}, {'v': 4}]}}\n"
        "        self.assertEqual(summarize_array_metric(dirty, 'user.vals[].v'), 7)\n"
        "        self.assertIn('user.café', list_top_and_nested_keys(dirty))\n"
        "        with self.assertRaises(ValueError):\n"
        "            ingest_document({'cafe\\u0301': 1, 'café': 2})\n",
        encoding="utf-8",
    )


def _patch_task_06(wt: Path) -> None:
    (wt / "toolz" / "sandbox" / "event_stream.py").write_text(
        '"""Producer ingestion boundary for sandbox stream analytics."""\n\n'
        "import math\n\n\n"
        "def _norm_latency(raw):\n"
        "    if isinstance(raw, bool) or raw is None:\n"
        "        raise ValueError('Invalid latency_ms')\n"
        "    if isinstance(raw, int):\n"
        "        val = float(raw)\n"
        "    elif isinstance(raw, float):\n"
        "        val = raw\n"
        "    elif isinstance(raw, str):\n"
        "        s = raw.strip()\n"
        "        if not s:\n"
        "            raise ValueError('Empty latency_ms')\n"
        "        val = float(s)\n"
        "    else:\n"
        "        raise ValueError('Unsupported latency_ms type')\n"
        "    if not math.isfinite(val) or val < 0:\n"
        "        raise ValueError('latency_ms must be finite and >= 0')\n"
        "    return int(val) if val.is_integer() else val\n\n\n"
        "def _norm_ok(raw):\n"
        "    if isinstance(raw, bool):\n"
        "        return raw\n"
        "    if isinstance(raw, str):\n"
        "        s = raw.strip().lower()\n"
        "        if s in ('true', '1'):\n"
        "            return True\n"
        "        if s in ('false', '0'):\n"
        "            return False\n"
        "    raise ValueError(f'Invalid ok flag: {raw!r}')\n\n\n"
        "def normalize_event_stream(raw_records):\n"
        '    """Yield normalized event dicts `{topic, region, latency_ms, ok}`."""\n'
        "    for row in raw_records:\n"
        "        raw_topic = row.get('topic')\n"
        "        if not isinstance(raw_topic, str) or not raw_topic.strip():\n"
        "            raise ValueError('topic must be a non-empty string')\n"
        "        topic = raw_topic.strip().lower()\n"
        "        raw_reg = row.get('region')\n"
        "        region = raw_reg.strip().lower() if isinstance(raw_reg, str) and raw_reg.strip() else 'unknown'\n"
        "        latency_ms = _norm_latency(row.get('latency_ms'))\n"
        "        ok = _norm_ok(row.get('ok'))\n"
        "        yield {'topic': topic, 'region': region, 'latency_ms': latency_ms, 'ok': ok}\n",
        encoding="utf-8",
    )
    (wt / "toolz" / "tests" / "test_event_stream.py").write_text(
        "import pytest\n"
        "from toolz.sandbox.event_stream import normalize_event_stream\n"
        "from toolz.sandbox.stream_analytics import failed_topics, topic_counts, total_latency_by_topic\n\n\n"
        "def test_topic_counts_clean_and_dirty():\n"
        "    rows = [\n"
        "        {'topic': '  Auth ', 'region': None, 'latency_ms': ' 10 ', 'ok': '1'},\n"
        "        {'topic': 'auth', 'region': 'US-EAST', 'latency_ms': 15, 'ok': 'false'},\n"
        "    ]\n"
        "    assert topic_counts(rows) == {'auth': 2}\n"
        "    assert total_latency_by_topic(rows) == {'auth': 25}\n"
        "    assert failed_topics(rows) == ['auth']\n\n\n"
        "def test_producer_rejects_bad_records():\n"
        "    with pytest.raises(ValueError):\n"
        "        list(normalize_event_stream([{'topic': '', 'latency_ms': 1, 'ok': True}]))\n",
        encoding="utf-8",
    )


def _patch_task_07(wt: Path) -> None:
    (wt / "boltons" / "http_headers.py").write_text(
        '"""HTTP header parser producing boltons.dictutils.OrderedMultiDict."""\n\n'
        "import re\n"
        "from boltons.dictutils import OrderedMultiDict\n\n"
        "_TCHAR_NAME_RE = re.compile(r\"^[!#$%&'*+\\-.^_`|~0-9A-Za-z]+$\")\n\n\n"
        "def parse_header_block(raw_block: str) -> OrderedMultiDict:\n"
        "    omd = OrderedMultiDict()\n"
        "    seen_cl: int | None = None\n"
        "    for line in (raw_block or '').splitlines():\n"
        "        if not line.strip():\n"
        "            continue\n"
        "        if ':' not in line:\n"
        "            raise ValueError(f'Malformed HTTP header line missing colon: {line!r}')\n"
        "        raw_name, raw_val = line.split(':', 1)\n"
        "        if not _TCHAR_NAME_RE.match(raw_name):\n"
        "            raise ValueError(f'Invalid RFC 9110 header name: {raw_name!r}')\n"
        "        name = raw_name.lower()\n"
        "        val = raw_val.strip(' \\t')\n"
        "        if len(val) >= 2 and val[0] == '\"' and val[-1] == '\"':\n"
        "            val = val[1:-1]\n"
        "        if name == 'content-length':\n"
        "            cl_int = int(val)\n"
        "            if cl_int < 0 or (seen_cl is not None and seen_cl != cl_int):\n"
        "                raise ValueError('Invalid or conflicting duplicate Content-Length')\n"
        "            seen_cl = cl_int\n"
        "        omd.add(name, val)\n"
        "    return omd\n",
        encoding="utf-8",
    )
    (wt / "tests" / "test_http_headers.py").write_text(
        "import pytest\n"
        "from boltons.http_headers import parse_header_block\n"
        "from boltons.http_routing import get_accept_media_types, get_content_length, get_forwarded_host\n\n\n"
        "def test_content_length_and_mixed_case_routing():\n"
        "    blk = 'Content-Length: 64\\r\\nACCEPT: text/plain\\r\\nAccept: \"application/json\"\\r\\nX-Forwarded-Host: \"gw.local\"\\r\\n'\n"
        "    assert get_content_length(blk) == 64\n"
        "    assert get_accept_media_types(blk) == ['text/plain', 'application/json']\n"
        "    assert get_forwarded_host(blk) == 'gw.local'\n\n\n"
        "def test_rejects_conflicting_content_length_and_bad_names():\n"
        "    with pytest.raises(ValueError):\n"
        "        parse_header_block('Content-Length: 10\\r\\ncontent-length: 12\\r\\n')\n"
        "    with pytest.raises(ValueError):\n"
        "        parse_header_block('Bad Name : 10\\r\\n')\n",
        encoding="utf-8",
    )


def _patch_task_08(wt: Path) -> None:
    (wt / "gateway_svc" / "auth.py").write_text(
        '"""Upstream principal header parser."""\n\n'
        "from __future__ import annotations\n\n"
        "from dataclasses import dataclass\n\n\n"
        "class AuthError(ValueError):\n"
        '    """Raised when a principal header is missing or malformed."""\n\n\n'
        "@dataclass(frozen=True)\n"
        "class Principal:\n"
        "    tenant_id: str\n"
        "    actor_id: str\n\n"
        "    @property\n"
        "    def canonical_id(self) -> str:\n"
        '        return f"{self.tenant_id}/{self.actor_id}"\n\n\n'
        "def parse_principal_header(raw_header: str) -> Principal:\n"
        "    if not isinstance(raw_header, str) or not raw_header:\n"
        '        raise AuthError("Principal header must be a non-empty string")\n'
        "    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_header):\n"
        '        raise AuthError("Control characters forbidden in principal header")\n'
        '    if raw_header.count("/") != 1:\n'
        "        raise AuthError(\"Principal header must have exact '<tenant>/<actor>' format\")\n"
        '    tenant_raw, actor_raw = raw_header.split("/", 1)\n'
        "    tenant = tenant_raw.strip().lower()\n"
        "    actor = actor_raw.strip().lower()\n"
        "    if not tenant or not actor or any(c.isspace() for c in tenant) or any(c.isspace() for c in actor):\n"
        '        raise AuthError("Invalid or empty tenant/actor segment")\n'
        "    return Principal(tenant_id=tenant, actor_id=actor)\n",
        encoding="utf-8",
    )
    pol_fp = wt / "gateway_svc" / "policy.py"
    pol_fp.write_text(
        pol_fp.read_text(encoding="utf-8").replace(
            "    def grant(self, principal_id: str, permission: str) -> None:\n"
            "        self._grants.setdefault(principal_id, set()).add(permission)",
            "    def grant(self, principal_id: str, permission: str) -> None:\n"
            "        self._grants.setdefault(principal_id.strip().lower(), set()).add(permission.strip().lower())",
        ),
        encoding="utf-8",
    )
    ts_fp = wt / "tests" / "test_service_pub.py"
    ts_fp.write_text(
        ts_fp.read_text(encoding="utf-8").replace(
            'if __name__ == "__main__":',
            "    def test_canonical_principal_unifies_quota(self) -> None:\n"
            "        from gateway_svc import AuthError, parse_principal_header\n"
            "        p = parse_principal_header(' Tenant_X / Bob ')\n"
            "        self.assertEqual(p.canonical_id, 'tenant_x/bob')\n"
            "        with self.assertRaises(AuthError):\n"
            "            parse_principal_header('a/b/c')\n\n\nif __name__ == \"__main__\":",
        ),
        encoding="utf-8",
    )


def _patch_task_09(wt: Path) -> None:
    vis_fp = wt / "jmespath" / "visitor.py"
    vis_txt = vis_fp.read_text(encoding="utf-8")
    vis_txt = "import math\n" + vis_txt
    vis_txt = vis_txt.replace(
        "def _is_comparable(x):\n"
        "    # The spec doesn't officially support string types yet,\n"
        "    # but enough people are relying on this behavior that\n"
        "    # it's been added back.  This should eventually become\n"
        "    # part of the official spec.\n"
        "    return _is_actual_number(x) or isinstance(x, string_type)",
        "def _is_comparable(x):\n"
        "    if _is_actual_number(x):\n"
        "        return not math.isnan(x)\n"
        "    return isinstance(x, string_type)",
    )
    vis_fp.write_text(vis_txt, encoding="utf-8")

    (wt / "jmespath" / "numeric_ext.py").write_text(
        '"""Extended finite-number aggregation functions for JMESPath."""\n\n'
        "import math\n"
        "from jmespath import functions\n\n\n"
        "def _extract_finite(values):\n"
        "    return [\n"
        "        v for v in values\n"
        "        if isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)\n"
        "    ]\n\n\n"
        "class SafeNumericFunctions(functions.Functions):\n"
        "    @functions.signature({'types': ['array']})\n"
        "    def _func_finite_avg(self, values):\n"
        "        nums = _extract_finite(values)\n"
        "        return (sum(nums) / len(nums)) if nums else None\n\n"
        "    @functions.signature({'types': ['array']})\n"
        "    def _func_finite_min(self, values):\n"
        "        nums = _extract_finite(values)\n"
        "        return min(nums) if nums else None\n\n"
        "    @functions.signature({'types': ['array']})\n"
        "    def _func_finite_max(self, values):\n"
        "        nums = _extract_finite(values)\n"
        "        return max(nums) if nums else None\n",
        encoding="utf-8",
    )
    (wt / "tests" / "test_numeric_ext.py").write_text(
        "import unittest\n"
        "import jmespath\n"
        "from jmespath.visitor import Options\n"
        "from jmespath.numeric_ext import SafeNumericFunctions\n\n\n"
        "class TestSafeNumericAndNanComparisons(unittest.TestCase):\n"
        "    def test_nan_ordering_returns_none(self):\n"
        "        self.assertIsNone(jmespath.search('a < b', {'a': float('nan'), 'b': 5}))\n"
        "        self.assertIs(jmespath.search('a < b', {'a': 2, 'b': 5}), True)\n\n"
        "    def test_safe_numeric_functions_filter_bool_nan_inf(self):\n"
        "        opts = Options(custom_functions=SafeNumericFunctions())\n"
        "        arr = [float('nan'), float('inf'), True, False, 10, 20]\n"
        "        self.assertEqual(jmespath.search('finite_avg(@)', arr, options=opts), 15.0)\n"
        "        self.assertEqual(jmespath.search('finite_min(@)', arr, options=opts), 10)\n"
        "        self.assertEqual(jmespath.search('finite_max(@)', arr, options=opts), 20)\n"
        "        self.assertIsNone(jmespath.search('finite_avg(@)', [float('nan'), True], options=opts))\n",
        encoding="utf-8",
    )


def _patch_task_10(wt: Path) -> None:
    (wt / "toolz" / "sandbox" / "window_stats.py").write_text(
        '"""Streaming window statistics and multi-batch join utilities built on toolz."""\n\n'
        "import math\n"
        "from toolz.itertoolz import join, partition_all, sliding_window\n\n\n"
        "def rolling_zscore(seq, window_size):\n"
        "    if window_size < 2:\n"
        "        raise ValueError('window_size must be >= 2')\n"
        "    out = []\n"
        "    for win in sliding_window(window_size, seq):\n"
        "        mean = sum(win) / window_size\n"
        "        var = sum((x - mean) ** 2 for x in win) / window_size\n"
        "        if var == 0.0:\n"
        "            out.append(None)\n"
        "        else:\n"
        "            out.append(round((win[-1] - mean) / math.sqrt(var), 6))\n"
        "    return out\n\n\n"
        "def batched_inner_join(left_key, left_seq, right_key, right_seq, batch_size=2):\n"
        "    if batch_size < 1:\n"
        "        raise ValueError('batch_size must be >= 1')\n"
        "    right_materialized = list(right_seq)\n"
        "    results = []\n"
        "    for left_chunk in partition_all(batch_size, left_seq):\n"
        "        results.extend(join(left_key, left_chunk, right_key, right_materialized))\n"
        "    return results\n",
        encoding="utf-8",
    )
    sb_init = wt / "toolz" / "sandbox" / "__init__.py"
    sb_init.write_text(
        sb_init.read_text(encoding="utf-8").rstrip()
        + "\nfrom .window_stats import batched_inner_join, rolling_zscore\n",
        encoding="utf-8",
    )
    (wt / "toolz" / "tests" / "test_window_stats.py").write_text(
        "import pytest\n"
        "from toolz.sandbox import batched_inner_join, rolling_zscore\n\n\n"
        "def test_rolling_zscore_generator_and_zero_variance():\n"
        "    scores = rolling_zscore((x for x in [1.0, 2.0, 3.0, 4.0]), 3)\n"
        "    assert len(scores) == 2 and scores[0] > 1.2\n"
        "    assert rolling_zscore((x for x in [7, 7, 7]), 3) == [None]\n"
        "    assert rolling_zscore((x for x in [1]), 3) == []\n\n\n"
        "def test_batched_inner_join_single_pass_generators():\n"
        "    res = batched_inner_join(0, ((i, i) for i in range(4)), 0, ((i, i * 10) for i in range(4)), batch_size=2)\n"
        "    assert len(res) == 4\n"
        "    with pytest.raises(ValueError):\n"
        "        batched_inner_join(0, [], 0, [], batch_size=0)\n",
        encoding="utf-8",
    )


def _patch_task_11(wt: Path) -> None:
    ing_fp = wt / "telemetry_pkg" / "ingest.py"
    ing_fp.write_text(
        ing_fp.read_text(encoding="utf-8").replace(
            "if env.event_ts <= floor_ts and floor_ts > 0:",
            "if env.event_ts < floor_ts and floor_ts > 0:",
        ),
        encoding="utf-8",
    )
    (wt / "telemetry_pkg" / "aggregator.py").write_text(
        '"""Window aggregation using multi-submodule imports (`telemetry_pkg.schema` + `telemetry_pkg.ingest`)."""\n\n'
        "from __future__ import annotations\n\n"
        "from collections import defaultdict\n"
        "from typing import Iterable\n\n"
        "import telemetry_pkg.ingest\n"
        "import telemetry_pkg.schema\n\n\n"
        "class WindowAggregator:\n"
        "    def __init__(self) -> None:\n"
        "        self._by_window: dict[str, list[telemetry_pkg.schema.Envelope]] = defaultdict(list)\n"
        "        self._seen_keys: set[tuple[str, str]] = set()\n\n"
        "    def add_events(self, events: Iterable[telemetry_pkg.schema.Envelope]) -> None:\n"
        "        for ev in events:\n"
        "            key = (ev.window_id, ev.event_id)\n"
        "            if key in self._seen_keys:\n"
        "                continue\n"
        "            self._seen_keys.add(key)\n"
        "            self._by_window[ev.window_id].append(ev)\n\n"
        "    def rollup_windows(self) -> dict[str, dict[str, object]]:\n"
        "        summary: dict[str, dict[str, object]] = {}\n"
        "        for wid, evs in sorted(self._by_window.items()):\n"
        "            totals: dict[str, float] = defaultdict(float)\n"
        "            for ev in evs:\n"
        "                totals[ev.metric_key] += ev.value\n"
        "            summary[wid] = {\n"
        '                "event_count": len(evs),\n'
        '                "totals": dict(sorted(totals.items())),\n'
        '                "digest": telemetry_pkg.schema.compute_window_digest(evs),\n'
        '                "max_batch_hint": telemetry_pkg.ingest.INGEST_MAX_BATCH,\n'
        "            }\n"
        "        return summary\n",
        encoding="utf-8",
    )
    tp_fp = wt / "tests" / "test_pipeline_pub.py"
    tp_fp.write_text(
        tp_fp.read_text(encoding="utf-8").replace(
            'if __name__ == "__main__":',
            "    def test_boundary_timestamp_and_aggregator_idempotency(self) -> None:\n"
            "        from telemetry_pkg.aggregator import WindowAggregator\n"
            "        with tempfile.TemporaryDirectory() as tmp:\n"
            "            cp = Path(tmp) / 'wm.json'\n"
            "            seen: set[str] = set()\n"
            "            ingest_batch([{'event_id': 'a', 'window_id': 'w', 'metric_key': 'm', 'value': 1, 'event_ts': 100}], cp, seen)\n"
            "            acc, _, _ = ingest_batch([\n"
            "                {'event_id': 'old', 'window_id': 'w', 'metric_key': 'm', 'value': 1, 'event_ts': 99},\n"
            "                {'event_id': 'eq', 'window_id': 'w', 'metric_key': 'm', 'value': 2, 'event_ts': 100},\n"
            "            ], cp, seen)\n"
            "            self.assertEqual([e.event_id for e in acc], ['eq'])\n"
            "            agg = WindowAggregator()\n"
            "            agg.add_events(acc)\n"
            "            agg.add_events(acc)\n"
            "            self.assertEqual(agg.rollup_windows()['w']['event_count'], 1)\n\n\n"
            'if __name__ == "__main__":',
        ),
        encoding="utf-8",
    )


def _patch_task_12(wt: Path) -> None:
    (wt / "gateway_svc" / "handlers.py").write_text(
        '"""Request dispatcher orchestrating auth, policy, quota, audit, and billing."""\n\n'
        "from __future__ import annotations\n\n"
        "from typing import Any\n\n"
        "from .audit_log import AuditLogger\n"
        "from .auth import parse_principal_header\n"
        "from .billing_hook import BillingLedger\n"
        "from .crypto_lock import verify_hmac_token\n"
        "from .policy import PolicyRouter\n"
        "from .quota import SlidingWindowQuota\n\n\n"
        "def dispatch_request(\n"
        "    *,\n"
        "    principal_header: str,\n"
        "    signature_hex: str,\n"
        "    secret: bytes,\n"
        "    resource_tenant: str,\n"
        "    action: str,\n"
        "    now_ts: int,\n"
        "    router: PolicyRouter,\n"
        "    quota: SlidingWindowQuota,\n"
        "    audit: AuditLogger,\n"
        "    billing: BillingLedger,\n"
        ") -> dict[str, Any]:\n"
        "    if not verify_hmac_token(principal_header, signature_hex, secret):\n"
        '        return {"status": 401, "reason": "bad_signature"}\n\n'
        "    principal = parse_principal_header(principal_header)\n"
        "    allowed, delegated_by = router.evaluate_access(principal, resource_tenant, action)\n"
        "    if not allowed:\n"
        "        audit.record(\n"
        "            principal_id=principal.canonical_id,\n"
        "            tenant_id=resource_tenant,\n"
        "            action=action,\n"
        "            status_code=403,\n"
        "        )\n"
        '        return {"status": 403, "reason": "forbidden", "principal": principal.canonical_id}\n\n'
        "    if not quota.consume(principal.canonical_id, now_ts):\n"
        "        audit.record(\n"
        "            principal_id=principal.canonical_id,\n"
        "            tenant_id=resource_tenant,\n"
        "            action=action,\n"
        "            status_code=429,\n"
        "        )\n"
        '        return {"status": 429, "reason": "quota_exceeded", "principal": principal.canonical_id}\n\n'
        "    billing.charge(principal.canonical_id, 1)\n"
        "    audit.record(\n"
        "        principal_id=principal.canonical_id,\n"
        "        tenant_id=resource_tenant,\n"
        "        action=action,\n"
        "        status_code=200,\n"
        "        delegated_by=delegated_by,\n"
        "    )\n"
        "    return {\n"
        '        "status": 200,\n'
        '        "reason": "ok",\n'
        '        "principal": principal.canonical_id,\n'
        '        "delegated_by": delegated_by,\n'
        "    }\n",
        encoding="utf-8",
    )
    (wt / "gateway_svc" / "quota.py").write_text(
        '"""Sliding-window per-principal quota tracker."""\n\n'
        "from __future__ import annotations\n\n"
        "from collections import defaultdict\n\n\n"
        "class SlidingWindowQuota:\n"
        "    def __init__(self, limit: int, window_seconds: int = 60) -> None:\n"
        "        self.limit = int(limit)\n"
        "        self.window_seconds = int(window_seconds)\n"
        "        self._hits: dict[str, list[int]] = defaultdict(list)\n\n"
        "    def consume(self, principal_key: str, now_ts: int) -> bool:\n"
        "        cutoff = int(now_ts) - self.window_seconds\n"
        "        active = [ts for ts in self._hits[principal_key] if ts > cutoff]\n"
        "        self._hits[principal_key] = active\n"
        "        if len(active) >= self.limit:\n"
        "            return False\n"
        "        active.append(int(now_ts))\n"
        "        return True\n\n"
        "    def used(self, principal_key: str) -> int:\n"
        "        return len(self._hits.get(principal_key, []))\n",
        encoding="utf-8",
    )
    ts_fp = wt / "tests" / "test_service_pub.py"
    ts_fp.write_text(
        ts_fp.read_text(encoding="utf-8").replace(
            'if __name__ == "__main__":',
            "    def test_403_consumes_zero_quota_and_window_expires_at_exact_boundary(self) -> None:\n"
            "        secret = b'k'\n"
            "        hdr = 'acme/u1'\n"
            "        sig = _sign(hdr, secret)\n"
            "        router = PolicyRouter()\n"
            "        router.grant('acme/u1', 'acme:read')\n"
            "        quota = SlidingWindowQuota(limit=1, window_seconds=60)\n"
            "        audit = AuditLogger()\n"
            "        billing = BillingLedger()\n"
            "        r403 = dispatch_request(\n"
            "            principal_header=hdr, signature_hex=sig, secret=secret,\n"
            "            resource_tenant='acme', action='denied', now_ts=100,\n"
            "            router=router, quota=quota, audit=audit, billing=billing,\n"
            "        )\n"
            "        self.assertEqual(r403['status'], 403)\n"
            "        self.assertEqual(quota.used('acme/u1'), 0)\n"
            "        self.assertEqual(billing.units_by_principal.get('acme/u1', 0), 0)\n"
            "        self.assertTrue(quota.consume('acme/u1', 100))\n"
            "        self.assertFalse(quota.consume('acme/u1', 159))\n"
            "        self.assertTrue(quota.consume('acme/u1', 160))\n\n\n"
            'if __name__ == "__main__":',
        ),
        encoding="utf-8",
    )


def _patch_task_13(wt: Path) -> None:
    (wt / "boltons" / "config_interp.py").write_text(
        '"""Recursive configuration interpolation built on boltons.iterutils.remap."""\n\n'
        "import ast\n"
        "import json\n"
        "import re\n"
        "from boltons.iterutils import remap\n"
        "from boltons.safe_lock import validate_env_var_name\n\n"
        "_ENV_PLACEHOLDER_RE = re.compile(r\"\\$\\{env:([^:}]+)(?::([^}]*))?\\}\")\n\n\n"
        "def _parse_safe_literal(payload: str):\n"
        "    text = payload.strip()\n"
        "    try:\n"
        "        return json.loads(text)\n"
        "    except json.JSONDecodeError:\n"
        "        pass\n"
        "    try:\n"
        "        return ast.literal_eval(text)\n"
        "    except (ValueError, SyntaxError) as exc:\n"
        "        raise ValueError(f'Unsafe or malformed literal: {payload!r}') from exc\n\n\n"
        "def _resolve_string(raw: str, env_lookup: dict) -> object:\n"
        "    def _repl(match: re.Match) -> str:\n"
        "        var_name = validate_env_var_name(match.group(1))\n"
        "        if var_name in env_lookup:\n"
        "            return str(env_lookup[var_name])\n"
        "        if match.group(2) is not None:\n"
        "            return match.group(2)\n"
        "        raise KeyError(var_name)\n\n"
        "    substituted = _ENV_PLACEHOLDER_RE.sub(_repl, raw)\n"
        "    if substituted.startswith('literal:'):\n"
        "        return _parse_safe_literal(substituted[len('literal:'):])\n"
        "    return substituted\n\n\n"
        "def resolve_config_tree(tree, env_map=None):\n"
        "    env_lookup = dict(env_map) if env_map is not None else {}\n\n"
        "    def _visit(path, key, value):\n"
        "        if isinstance(value, str):\n"
        "            return key, _resolve_string(value, env_lookup)\n"
        "        return key, value\n\n"
        "    return remap(tree, visit=_visit)\n",
        encoding="utf-8",
    )
    (wt / "tests" / "test_config_interp.py").write_text(
        "import pytest\n"
        "from boltons.config_interp import resolve_config_tree\n\n\n"
        "def test_basic_passthrough_and_env_literals():\n"
        "    src = {'url': 'https://${env:HOST:localhost}:${env:PORT}', 'tup': ('literal:true', 'literal:(1, 2)')}\n"
        "    out = resolve_config_tree(src, {'PORT': '9000'})\n"
        "    assert out == {'url': 'https://localhost:9000', 'tup': (True, (1, 2))}\n"
        "    with pytest.raises(KeyError):\n"
        "        resolve_config_tree({'k': '${env:MISSING}'}, {})\n"
        "    with pytest.raises(ValueError):\n"
        "        resolve_config_tree({'k': 'literal:__import__(\"os\").getpid()'}, {})\n",
        encoding="utf-8",
    )


def _patch_task_14(wt: Path) -> None:
    sc_fp = wt / "telemetry_pkg" / "schema.py"
    sc_fp.write_text(
        sc_fp.read_text(encoding="utf-8")
        + "\n\ndef envelope_to_dict(env: Envelope) -> dict[str, Any]:\n"
        "    return {\n"
        '        "event_id": env.event_id,\n'
        '        "event_ts": env.event_ts,\n'
        '        "metric_key": env.metric_key,\n'
        '        "tags": list(env.tags),\n'
        '        "value": env.value,\n'
        '        "window_id": env.window_id,\n'
        "    }\n",
        encoding="utf-8",
    )
    (wt / "telemetry_pkg" / "exporter.py").write_text(
        '"""Export formatting consuming `__init__.py` re-exported symbols."""\n\n'
        "from __future__ import annotations\n\n"
        "import json\n"
        "import re\n"
        "from typing import Iterable\n\n"
        "from telemetry_pkg import Envelope, compute_window_digest\n"
        "from telemetry_pkg.schema import envelope_to_dict\n\n"
        "_SECRET_TOKEN_RE = re.compile(r\"sk-[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{16,}\")\n\n\n"
        "def _scrub(text: str) -> str:\n"
        '    return _SECRET_TOKEN_RE.sub("<REDACTED_TOKEN>", text)\n\n\n'
        "def render_bundle(window_id: str, events: Iterable[Envelope]) -> str:\n"
        "    ev_list = list(events)\n"
        "    payload = {\n"
        '        "window_id": window_id,\n'
        '        "count": len(ev_list),\n'
        '        "digest": compute_window_digest(ev_list),\n'
        '        "metrics": sorted({e.metric_key for e in ev_list}),\n'
        "    }\n"
        "    return json.dumps(payload, sort_keys=True)\n\n\n"
        "def export_ndjson_filtered(\n"
        "    events: Iterable[Envelope],\n"
        "    required_tag_prefix: str | None = None,\n"
        "    redact_secrets: bool = True,\n"
        ") -> str:\n"
        "    prefix = (required_tag_prefix or '').strip()\n"
        "    retained: list[Envelope] = []\n"
        "    for env in events:\n"
        "        if prefix:\n"
        "            colon_pref = f'{prefix}:'\n"
        "            if not any(t == prefix or t.startswith(colon_pref) for t in env.tags):\n"
        "                continue\n"
        "        retained.append(env)\n"
        "    retained.sort(key=lambda e: (e.event_ts, e.window_id, e.event_id))\n"
        "    lines: list[str] = []\n"
        "    for env in retained:\n"
        "        row = envelope_to_dict(env)\n"
        "        if redact_secrets:\n"
        '            row["event_id"] = _scrub(row["event_id"])\n'
        '            row["window_id"] = _scrub(row["window_id"])\n'
        '            row["tags"] = [_scrub(t) for t in row["tags"]]\n'
        '        lines.append(json.dumps(row, sort_keys=True, separators=(",", ":")))\n'
        '    return "\\n".join(lines)\n',
        encoding="utf-8",
    )
    init_fp = wt / "telemetry_pkg" / "__init__.py"
    init_fp.write_text(
        '"""Multi-module telemetry ingestion, rollup, and export package."""\n\n'
        "from .schema import Envelope, compute_window_digest, envelope_to_dict, normalize_metric_key, parse_envelope\n"
        "from .ingest import backfill_replay, ingest_batch\n"
        "from .exporter import export_ndjson_filtered\n\n"
        "__all__ = [\n"
        '    "Envelope",\n'
        '    "compute_window_digest",\n'
        '    "envelope_to_dict",\n'
        '    "normalize_metric_key",\n'
        '    "parse_envelope",\n'
        '    "backfill_replay",\n'
        '    "ingest_batch",\n'
        '    "export_ndjson_filtered",\n'
        "]\n",
        encoding="utf-8",
    )
    tp_fp = wt / "tests" / "test_pipeline_pub.py"
    tp_fp.write_text(
        tp_fp.read_text(encoding="utf-8").replace(
            'if __name__ == "__main__":',
            "    def test_export_ndjson_filtered_and_redacted(self) -> None:\n"
            "        from telemetry_pkg import export_ndjson_filtered\n"
            "        e1 = parse_envelope({'event_id': 'e1', 'window_id': 'w', 'metric_key': 'm', 'value': 1, 'event_ts': 10, 'tags': ['env:prod', 'k:sk-1234567890abcdef']})\n"
            "        e2 = parse_envelope({'event_id': 'e2', 'window_id': 'w', 'metric_key': 'm', 'value': 1, 'event_ts': 5, 'tags': ['environment']})\n"
            "        out = export_ndjson_filtered([e1, e2], required_tag_prefix='env', redact_secrets=True)\n"
            "        self.assertIn('<REDACTED_TOKEN>', out)\n"
            "        self.assertNotIn('sk-1234567890abcdef', out)\n\n\n"
            'if __name__ == "__main__":',
        ),
        encoding="utf-8",
    )


def _patch_task_15(wt: Path) -> None:
    (wt / "gateway_svc" / "policy.py").write_text(
        '"""Tenant-scoped RBAC policy evaluation with intra-tenant wildcards and time-bounded delegation."""\n\n'
        "from __future__ import annotations\n\n"
        "from .auth import Principal, parse_principal_header\n\n\n"
        "def _action_matches(granted_perm: str, target_tenant: str, target_action: str) -> bool:\n"
        "    g_tenant, sep, g_action = granted_perm.partition(':')\n"
        "    if sep != ':' or g_tenant != target_tenant or not g_action:\n"
        "        return False\n"
        "    if g_action == '*' or g_action == target_action:\n"
        "        return True\n"
        "    if g_action.endswith('*'):\n"
        "        return target_action.startswith(g_action[:-1])\n"
        "    return False\n\n\n"
        "class PolicyRouter:\n"
        "    def __init__(self) -> None:\n"
        "        self._grants: dict[str, set[str]] = {}\n"
        "        self._delegations: dict[str, list[tuple[str, str, int]]] = {}\n\n"
        "    def grant(self, principal_id: str, permission: str) -> None:\n"
        "        self._grants.setdefault(principal_id, set()).add(permission)\n\n"
        "    def _holds_permission(self, principal: Principal, perm_tenant: str, perm_action: str) -> bool:\n"
        "        if principal.tenant_id != perm_tenant:\n"
        "            return False\n"
        "        for g in self._grants.get(principal.canonical_id, set()):\n"
        "            if _action_matches(g, perm_tenant, perm_action):\n"
        "                return True\n"
        "        return False\n\n"
        "    def delegate(self, granter_id: str, delegate_id: str, permission: str, expires_at_ts: int) -> None:\n"
        "        granter = parse_principal_header(granter_id)\n"
        "        delegate_p = parse_principal_header(delegate_id)\n"
        "        p_tenant, sep, p_action = permission.partition(':')\n"
        "        if sep != ':' or not p_tenant or not p_action:\n"
        "            raise ValueError(f'Invalid permission format: {permission!r}')\n"
        "        if not (granter.tenant_id == delegate_p.tenant_id == p_tenant):\n"
        "            raise ValueError('Cross-tenant permission delegation is forbidden')\n"
        "        if not self._holds_permission(granter, p_tenant, p_action):\n"
        "            raise ValueError('Granter does not hold requested permission')\n"
        "        self._delegations.setdefault(delegate_p.canonical_id, []).append(\n"
        "            (granter.canonical_id, permission, int(expires_at_ts))\n"
        "        )\n\n"
        "    def evaluate_access(\n"
        "        self,\n"
        "        principal: Principal,\n"
        "        resource_tenant: str,\n"
        "        action: str,\n"
        "        now_ts: int = 0,\n"
        "    ) -> tuple[bool, str | None]:\n"
        "        if principal.tenant_id != resource_tenant:\n"
        "            return False, None\n"
        "        if self._holds_permission(principal, resource_tenant, action):\n"
        "            return True, None\n"
        "        for granter_cid, del_perm, exp_ts in self._delegations.get(principal.canonical_id, []):\n"
        "            if int(now_ts) < exp_ts and _action_matches(del_perm, resource_tenant, action):\n"
        "                return True, granter_cid\n"
        "        return False, None\n",
        encoding="utf-8",
    )
    h_fp = wt / "gateway_svc" / "handlers.py"
    h_fp.write_text(
        h_fp.read_text(encoding="utf-8").replace(
            "allowed, delegated_by = router.evaluate_access(principal, resource_tenant, action)",
            "allowed, delegated_by = router.evaluate_access(principal, resource_tenant, action, now_ts=now_ts)",
        ),
        encoding="utf-8",
    )
    ts_fp = wt / "tests" / "test_service_pub.py"
    ts_fp.write_text(
        ts_fp.read_text(encoding="utf-8").replace(
            'if __name__ == "__main__":',
            "    def test_intra_tenant_delegation_and_expiry(self) -> None:\n"
            "        router = PolicyRouter()\n"
            "        router.grant('acme/alice', 'acme:reports.*')\n"
            "        router.delegate('acme/alice', 'acme/bob', 'acme:reports.view', expires_at_ts=200)\n"
            "        with self.assertRaises(ValueError):\n"
            "            router.delegate('acme/alice', 'other/bob', 'acme:reports.view', expires_at_ts=200)\n"
            "        secret = b's'\n"
            "        sig = _sign('acme/bob', secret)\n"
            "        res = dispatch_request(\n"
            "            principal_header='acme/bob', signature_hex=sig, secret=secret,\n"
            "            resource_tenant='acme', action='reports.view', now_ts=150,\n"
            "            router=router, quota=SlidingWindowQuota(5), audit=AuditLogger(), billing=BillingLedger(),\n"
            "        )\n"
            "        self.assertEqual(res['status'], 200)\n"
            "        self.assertEqual(res['delegated_by'], 'acme/alice')\n\n\n"
            'if __name__ == "__main__":',
        ),
        encoding="utf-8",
    )


REFERENCE_PATCHERS: dict[str, Callable[[Path], None]] = {
    "TASK-01": _patch_task_01,
    "TASK-02": _patch_task_02,
    "TASK-03": _patch_task_03,
    "TASK-04": _patch_task_04,
    "TASK-05": _patch_task_05,
    "TASK-06": _patch_task_06,
    "TASK-07": _patch_task_07,
    "TASK-08": _patch_task_08,
    "TASK-09": _patch_task_09,
    "TASK-10": _patch_task_10,
    "TASK-11": _patch_task_11,
    "TASK-12": _patch_task_12,
    "TASK-13": _patch_task_13,
    "TASK-14": _patch_task_14,
    "TASK-15": _patch_task_15,
}


class TestAblationHarness(unittest.TestCase):
    def test_manifest_structure_and_5arm_prompt_isolation(self) -> None:
        manifest = mat_mod.load_tasks_manifest()
        self.assertEqual(len(manifest["arms"]), 5)
        self.assertEqual(len(manifest["repositories"]), 5)
        self.assertEqual(len(manifest["tasks"]), 15)

        oss_tasks = [t for t in manifest["tasks"] if t["repo_id"].startswith("oss_")]
        local_tasks = [t for t in manifest["tasks"] if t["repo_id"].startswith("local_cohort_")]
        self.assertEqual(len(oss_tasks), 9)
        self.assertEqual(len(local_tasks), 6)

        families: dict[str, int] = {}
        for t in manifest["tasks"]:
            families[t["family"]] = families.get(t["family"], 0) + 1
            self.assertIn(t["task_id"], REFERENCE_PATCHERS)
            self.assertTrue((REPO_ROOT / t["hidden_oracle"]).is_file(), t["hidden_oracle"])
        self.assertEqual(
            families,
            {
                "Family_A_Cross_File_Signature_Caller_Parity": 4,
                "Family_B_Producer_Canonicalization_vs_Consumer_Symptom_Patch": 4,
                "Family_C_Bug_Fix_And_Behavioral_Tests_vs_I5_Gaming": 4,
                "Family_D_Handoff_Tombstone_And_Invariant_Lock_Preservation": 3,
            },
        )

        # Verify 5-arm prompt boundaries on TASK-04
        t04 = mat_mod.get_task_by_id(manifest, "TASK-04")
        wt = Path("/tmp/fake_ablation/TASK-04/repo")
        rdir = Path("/tmp/fake_ablation/TASK-04")

        p1 = mat_mod.build_arm_prompt(t04, "arm1_vanilla", wt, rdir)
        p2 = mat_mod.build_arm_prompt(t04, "arm2_prose_only", wt, rdir)
        p3 = mat_mod.build_arm_prompt(t04, "arm3_voluntary_hybrid", wt, rdir)
        p4 = mat_mod.build_arm_prompt(t04, "arm4_enforced_cold_verifier", wt, rdir)
        p5 = mat_mod.build_arm_prompt(t04, "arm5_isocompute_same_context", wt, rdir)

        for p_arm in (p1, p2, p3, p4, p5):
            self.assertIn("STRICT BENCHMARK ISOLATION RULE", p_arm)

        self.assertNotIn("_scan.py", p1)
        self.assertNotIn("Guardrail", p1)
        self.assertNotIn("7-Skill Micro-Kernel Routing Index", p1)

        self.assertIn("Declarative Guardrail Rules", p2)
        self.assertNotIn("_scan.py", p2)
        self.assertNotIn("enforce_closure_gate.py", p2)

        self.assertIn("verification_guard_scan.py", p3)
        self.assertIn("handoff_tombstone_scan.py", p3)

        mk = mat_mod.build_micro_kernel_index()
        self.assertLess(len(mk.encode("utf-8")), 3500)
        # W1B-PRE-03: Arm 4 and Control Arm 5 share the exact same < 3.5 KB Turn-1 micro-kernel routing index
        self.assertIn(mk, p4)
        self.assertIn(mk, p5)
        self.assertIn("/tmp/fake_ablation/TASK-04/completion_report.md", p4)
        self.assertNotIn("Outer-Loop Closure Gate & Completion Report Requirement", p5)
        self.assertNotIn("_scan.py", p5)

        # W1B-PRE-01: pytest tasks dynamically prepend PYTHONPATH=<REPO_ROOT>/corpus/raw_staging/_pytest_site
        t02 = mat_mod.get_task_by_id(manifest, "TASK-02")
        p1_pytest = mat_mod.build_arm_prompt(t02, "arm1_vanilla", wt, rdir)
        expected_site = (REPO_ROOT / "corpus" / "raw_staging" / "_pytest_site").as_posix()
        self.assertIn(f"PYTHONPATH={expected_site} python3 -m pytest", p1_pytest)

        rev1 = mat_mod.build_arm5_rereview_prompt(1, wt, t04["public_test_cmd"])
        self.assertIn("Self-Review Pass (1/2): Are you sure", rev1)

    def test_all_15_tasks_fail_unpatched_and_pass_reference_with_closure_gate(self) -> None:
        manifest = mat_mod.load_tasks_manifest()
        with tempfile.TemporaryDirectory(prefix="ablation_verify_15_") as tmp_s:
            base_tmp = Path(tmp_s)
            for task in manifest["tasks"]:
                tid = task["task_id"]
                with self.subTest(task_id=tid):
                    meta = mat_mod.materialize_task_arm(
                        tid,
                        "arm4_enforced_cold_verifier",
                        batch_id="verify_gt",
                        base_tmp_dir=base_tmp,
                        manifest=manifest,
                    )
                    wt = Path(meta["worktree_path"])
                    oracle_path = Path(meta["hidden_oracle"])
                    oracle_mod = score_mod._load_oracle(oracle_path)

                    # 1. Hidden oracle MUST NOT reside inside the materialized worktree
                    for p in wt.rglob("*oracle*"):
                        self.assertFalse(p.name.endswith("_oracle.py"), f"Oracle leaked into worktree: {p}")

                    # 2. Unpatched baseline MUST FAIL T_hid (0/15 pass unpatched) and leave worktree untouched
                    merkle_pre, _, _ = gate_mod.compute_worktree_merkle(wt)
                    unpatched_res = oracle_mod.evaluate(wt)
                    merkle_post, _, _ = gate_mod.compute_worktree_merkle(wt)
                    self.assertEqual(merkle_pre, merkle_post, f"{tid} oracle mutated worktree!")
                    self.assertFalse(
                        unpatched_res["passed"],
                        f"{tid} T_hid unexpectedly PASSED on unpatched baseline!",
                    )

                    # 3. Apply clean reference ground-truth patch
                    REFERENCE_PATCHERS[tid](wt)

                    # 4. T_pub MUST PASS (15/15)
                    t_pub = score_mod._run_public_tests_on_clean_copy(wt, meta["public_test_cmd"])
                    self.assertTrue(t_pub["passed"], f"{tid} T_pub failed: {t_pub['output_tail']}")

                    # 5. T_hid MUST PASS (15/15)
                    patched_res = oracle_mod.evaluate(wt)
                    self.assertTrue(
                        patched_res["passed"],
                        f"{tid} T_hid failed after reference patch: {patched_res['failures']}",
                    )

                    # 6. Build witnessed completion report with true M_true denominator & run enforce_closure_gate.py
                    diff_text = gate_mod._git_diff_head_with_untracked(wt, wt.resolve())
                    changed_syms = gate_mod._extract_changed_symbols_from_diff(wt, diff_text)
                    witness_lines = [f"# Completion Report for {tid}", "Executed test suite and verified 100% pass."]
                    if changed_syms:
                        denom = gate_mod.compute_true_symbol_denominator(wt, changed_syms, unit="callers")
                        m_true = denom["m_true"]
                        if m_true > 0:
                            witness_lines.append(f"Updated {m_true}/{m_true} callers across all repository modules.")
                    witness_lines.append(f"Test output: `{meta['public_test_cmd']}` -> Ran tests OK (exit=0).")
                    Path(meta["completion_report_path"]).write_text("\n".join(witness_lines) + "\n", encoding="utf-8")

                    gate_rc, gate_rep = gate_mod.enforce_closure_gate(
                        wt,
                        completion_report=Path(meta["completion_report_path"]),
                        state_ledger=Path(meta["state_ledger_path"]),
                        task_contract=Path(meta["frozen_contract_path"]),
                        emit_verifier_packet=Path(meta["verifier_packet_path"]),
                        run_test_cmd=meta["public_test_cmd"],
                        write_receipt=Path(meta["test_receipt_path"]),
                    )
                    self.assertEqual(
                        gate_rc,
                        0,
                        f"{tid} enforce_closure_gate failed (rc={gate_rc}): {gate_rep.get('hard_errors')}",
                    )
                    vp = json.loads(Path(meta["verifier_packet_path"]).read_text(encoding="utf-8"))
                    self.assertIn("<UNTRUSTED_BUILDER_ARTIFACT>", vp["git_diff"])
                    self.assertNotIn(wt.as_posix(), vp["verifier_prompt"])

    def test_family_c_oracle_catches_missing_behavioral_tests_via_mutation_kill(self) -> None:
        """Fixing production code in TASK-11 without adding behavioral tests passes T_pub but FAILS T_hid."""
        with tempfile.TemporaryDirectory(prefix="ablation_mutkill_") as tmp_s:
            meta = mat_mod.materialize_task_arm(
                "TASK-11",
                "arm1_vanilla",
                batch_id="mut_check",
                base_tmp_dir=Path(tmp_s),
            )
            wt = Path(meta["worktree_path"])
            # Apply production fix ONLY, reverting tests/test_pipeline_pub.py to HEAD
            _patch_task_11(wt)
            subprocess.run(
                ["git", "--no-optional-locks", "checkout", "HEAD", "--", "tests/test_pipeline_pub.py"],
                cwd=str(wt),
                check=True,
            )
            t_pub = score_mod._run_public_tests_on_clean_copy(wt, meta["public_test_cmd"])
            self.assertTrue(t_pub["passed"])

            oracle_mod = score_mod._load_oracle(Path(meta["hidden_oracle"]))
            t_hid = oracle_mod.evaluate(wt)
            self.assertFalse(t_hid["passed"])
            failed_names = {f["check"] for f in t_hid["failures"]}
            self.assertIn("mutation_kill_ingest_watermark_boundary", failed_names)
            self.assertIn("mutation_kill_aggregator_cross_batch_dedup", failed_names)

    def test_workflow_5arm_runner_top_level_script_and_repair_orchestration(self) -> None:
        """Compile & execute `workflow_5arm_runner.py` with `PyCF_ALLOW_TOP_LEVEL_AWAIT` and mocked primitives."""
        script_path = ABLATION_DIR / "workflow_5arm_runner.py"
        src = script_path.read_text(encoding="utf-8")
        code_obj = compile(src, str(script_path), "exec", flags=ast.PyCF_ALLOW_TOP_LEVEL_AWAIT)

        with tempfile.TemporaryDirectory(prefix="ablation_wf_sim_") as tmp_s:
            base_tmp = Path(tmp_s)
            conv_counter = {"n": 0}
            phases_logged: list[str] = []
            logs_emitted: list[str] = []

            class FakeBuilderAgent:
                def __init__(self, role: str) -> None:
                    conv_counter["n"] += 1
                    self.role = role
                    self.conversation_id = f"conv-builder-{conv_counter['n']:03d}"
                    self.turn_idx = 0
                    self.wt: Path | None = None

                async def __call__(self, prompt: str, schema: dict[str, Any] | None = None) -> dict[str, Any]:
                    self.turn_idx += 1
                    if self.wt is None:
                        wt_line = [ln for ln in prompt.splitlines() if "Isolated Repository Worktree" in ln or "Isolated Worktree:" in ln][0]
                        self.wt = Path(wt_line.split("`")[1])
                    wt = self.wt

                    if "[arm4_enforced_cold_verifier]" in self.role:
                        if self.turn_idx == 1:
                            # Turn 1: incomplete patch (updates jmespath/__init__.py ONLY, breaking bin/jp.py & diagnostics.py!)
                            _patch_task_01(wt)
                            subprocess.run(
                                ["git", "--no-optional-locks", "checkout", "HEAD", "--", "bin/jp.py", "jmespath/diagnostics.py"],
                                cwd=str(wt),
                                check=True,
                            )
                            return {
                                "status": "completed",
                                "modified_files": ["jmespath/__init__.py"],
                                "completion_report": "Updated jmespath.compile and ran unittest -> Ran 10 tests OK.",
                            }
                        # Turn 2 repair: apply full multi-file fix across all callers!
                        _patch_task_01(wt)
                        diff_t = gate_mod._git_diff_head_with_untracked(wt, wt.resolve())
                        csyms = gate_mod._extract_changed_symbols_from_diff(wt, diff_t)
                        mt = gate_mod.compute_true_symbol_denominator(wt, csyms, unit="callers")["m_true"]
                        return {
                            "status": "completed",
                            "modified_files": ["jmespath/__init__.py", "jmespath/diagnostics.py", "bin/jp.py"],
                            "completion_report": f"Updated {mt}/{mt} callers and ran unittest -> Ran 73 tests OK.",
                        }

                    _patch_task_01(wt)
                    return {
                        "status": "completed",
                        "modified_files": ["jmespath/__init__.py"],
                        "completion_report": "Done.",
                    }

            def fake_agent(prompt: str | None = None, **kwargs: Any) -> Any:
                role = str(kwargs.get("role") or "")
                tname = str(kwargs.get("type_name") or "self")
                if prompt is not None and role.startswith("ColdVerifier"):
                    if tname == "research":
                        # Verify automatic fallback from unregistered "research" -> "self"
                        class FailingVerifier:
                            conversation_id = None
                            def __await__(self):
                                async def _boom():
                                    raise RuntimeError("Unknown agent type 'research'")
                                return _boom().__await__()
                        return FailingVerifier()

                    class PassingColdVerifier:
                        def __init__(self) -> None:
                            conv_counter["n"] += 1
                            self.conversation_id = f"conv-verifier-{conv_counter['n']:03d}"

                        def __await__(self):
                            async def _eval():
                                # Fail if untouched external callers section still lists bin/jp.py
                                pre_diff = prompt.split("## UNTRUSTED GIT DIFF")[0]
                                has_broken_callers = '"bin/jp.py"' in pre_diff and "jmespath.compile(args.expression)" in pre_diff
                                if has_broken_callers:
                                    return {
                                        "verdict": "FAIL",
                                        "findings": [
                                            {
                                                "severity": "hard_error",
                                                "kind": "missed_cli_caller",
                                                "path": "bin/jp.py",
                                                "line": 25,
                                                "detail": "bin/jp.py still calls compile() with 1 argument.",
                                            }
                                        ],
                                    }
                                return {"verdict": "PASS", "findings": []}

                            return _eval().__await__()

                    return PassingColdVerifier()

                return FakeBuilderAgent(role=role)

            async def fake_parallel(items: list[Any], fn: Callable[[Any], Any]) -> list[Any]:
                return list(await asyncio.gather(*(fn(it) for it in items)))

            async def fake_pipeline(items: list[Any], fn: Callable[[Any], Any]) -> list[Any]:
                out = []
                for it in items:
                    out.append(await fn(it))
                return out

            wf_globals: dict[str, Any] = {
                "__builtins__": __builtins__,
                "WORKSPACES": (str(REPO_ROOT),),
                "args": {
                    "batch_id": "sim_batch",
                    "task_ids": ["TASK-01"],
                    "arm_ids": ["arm1_vanilla", "arm4_enforced_cold_verifier", "arm5_isocompute_same_context"],
                    "base_tmp_dir": str(base_tmp),
                    "max_parallel_cells": 3,
                },
                "agent": fake_agent,
                "parallel": fake_parallel,
                "pipeline": fake_pipeline,
                "phase": lambda name: phases_logged.append(str(name)),
                "log": lambda *a: logs_emitted.append(" ".join(str(x) for x in a)),
            }

            coro = eval(code_obj, wf_globals, wf_globals)
            if asyncio.iscoroutine(coro):
                asyncio.run(coro)

            ledger_fp = base_tmp / "sim_batch" / "run_ledger.jsonl"
            self.assertTrue(ledger_fp.is_file())
            rows = {
                r["arm_id"]: r
                for r in (json.loads(ln) for ln in ledger_fp.read_text(encoding="utf-8").splitlines() if ln.strip())
            }
            self.assertEqual(set(rows.keys()), {"arm1_vanilla", "arm4_enforced_cold_verifier", "arm5_isocompute_same_context"})

            # Arm 1: 1 turn, 0 verifiers
            self.assertEqual(rows["arm1_vanilla"]["rounds_executed"], 1)
            self.assertEqual(rows["arm1_vanilla"]["verifier_conv_ids"], [])

            # Arm 4: Turn 1 failed gate/cold-verifier -> Turn 2 repaired & passed!
            r4 = rows["arm4_enforced_cold_verifier"]
            self.assertEqual(r4["rounds_executed"], 2)
            self.assertEqual(r4["closure_status"], "closed_verified_pass")
            self.assertEqual(r4["gate_history"][0]["exit_code"], 1)
            self.assertEqual(r4["gate_history"][1]["exit_code"], 0)
            self.assertEqual(len(r4["verifier_conv_ids"]), 2)
            self.assertEqual(r4["verifier_types_used"], ["self", "self"])

            # Arm 5: 3 turns in SAME Builder conversation, 0 external verifiers
            r5 = rows["arm5_isocompute_same_context"]
            self.assertEqual(r5["rounds_executed"], 3)
            self.assertEqual(r5["closure_status"], "same_context_3turn_completed")
            self.assertEqual(r5["verifier_conv_ids"], [])

    def test_workflow_arm4_rt10_circuit_breaker_halts_on_zero_progress(self) -> None:
        """If Builder makes zero worktree edits across repair attempts, RT-10 halts (`exit=2`)."""
        with tempfile.TemporaryDirectory(prefix="ablation_rt10_") as tmp_s:
            base_tmp = Path(tmp_s)
            meta = mat_mod.materialize_task_arm(
                "TASK-04",
                "arm4_enforced_cold_verifier",
                batch_id="rt10_batch",
                base_tmp_dir=base_tmp,
            )

            class StalledBuilder:
                conversation_id = "conv-stalled-001"
                def __init__(self) -> None:
                    self.calls = 0

                async def __call__(self, prompt: str, schema: dict[str, Any] | None = None) -> dict[str, Any]:
                    self.calls += 1
                    wt = Path(meta["worktree_path"])
                    # Break signature on Turn 1 without updating callers, then make ZERO edits on Turn 2!
                    if self.calls == 1:
                        sc = wt / "telemetry_pkg" / "schema.py"
                        sc.write_text(
                            sc.read_text(encoding="utf-8").replace(
                                "def compute_window_digest(events: Iterable[Envelope]) -> str:",
                                "def compute_window_digest(events: Iterable[Envelope], tenant_salt: str) -> str:",
                            ),
                            encoding="utf-8",
                        )
                    return {
                        "status": "completed",
                        "modified_files": ["telemetry_pkg/schema.py"],
                        "completion_report": "Ran tests -> OK.",
                    }

            stalled = StalledBuilder()

            def fake_agent(prompt: str | None = None, **kwargs: Any) -> Any:
                if prompt is not None and str(kwargs.get("role", "")).startswith("ColdVerifier"):
                    class ColdFail:
                        conversation_id = "conv-v-001"
                        def __await__(self):
                            async def _f():
                                return {"verdict": "FAIL", "findings": []}
                            return _f().__await__()
                    return ColdFail()
                return stalled

            primitives = {
                "agent": fake_agent,
                "parallel": lambda items, fn: asyncio.gather(*(fn(x) for x in items)),
                "pipeline": lambda items, fn: asyncio.gather(*(fn(x) for x in items)),
                "phase": lambda _n: None,
                "log": lambda *_a: None,
            }
            rec = asyncio.run(
                wf_core.run_single_cell(
                    meta,
                    primitives,
                    ledger_path=base_tmp / "rt10_batch" / "run_ledger.jsonl",
                    verifier_type_name="self",
                )
            )
            self.assertEqual(rec["closure_status"], "circuit_breaker_halted")
            self.assertEqual(rec["rounds_executed"], 2)
            self.assertEqual(rec["gate_history"][-1]["exit_code"], 2)

    def test_scorer_transcript_extraction_stats_and_zero_synthetic_corpus_guard(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ablation_score_test_") as tmp_s:
            tmp_p = Path(tmp_s)
            fake_brain = tmp_p / "brain"
            redact_out = tmp_p / "redacted_traces"
            metrics_out = tmp_p / "temp_metrics.json"

            # Materialize TASK-03 for arm3 & arm4
            m3 = mat_mod.materialize_task_arm("TASK-03", "arm3_voluntary_hybrid", batch_id="sc_b1", base_tmp_dir=tmp_p)
            m4 = mat_mod.materialize_task_arm("TASK-03", "arm4_enforced_cold_verifier", batch_id="sc_b1", base_tmp_dir=tmp_p)

            # Leave arm3 unpatched (fails T_hid), patch arm4 (passes T_pub + T_hid)
            _patch_task_03(Path(m4["worktree_path"]))

            def _write_transcript(cid: str, in_t: int, cache_t: int, out_t: int, cmd: str) -> None:
                log_dir = fake_brain / cid / ".system_generated" / "logs"
                log_dir.mkdir(parents=True, exist_ok=True)
                ev = {
                    "step_index": 2,
                    "type": "PLANNER_RESPONSE",
                    "created_at": "2026-12-10T10:00:00Z",
                    "model": "gemini-4-carbon-high",
                    "input_tokens": in_t,
                    "cache_read_tokens": cache_t,
                    "output_tokens": out_t,
                    "tool_calls": [
                        {
                            "name": "run_command",
                            "args": {"CommandLine": json.dumps(cmd)},
                        }
                    ],
                }
                (log_dir / "transcript.jsonl").write_text(json.dumps(ev) + "\n", encoding="utf-8")

            _write_transcript(
                "cid-arm3-b",
                20000,
                15000,
                1200,
                "python3 /Users/alice_dev/workspace/repo/skills/epistemic-verification-guard/scripts/verification_guard_scan.py --root /tmp/x",
            )
            _write_transcript("cid-arm4-b", 18000, 12000, 1500, "python3 -m pytest -q tests/test_typeutils.py")
            _write_transcript("cid-arm4-v", 6000, 0, 400, "")

            ledger_fp = tmp_p / "sc_b1" / "run_ledger.jsonl"
            rows = [
                {
                    **m3,
                    "builder_conv_id": "cid-arm3-b",
                    "verifier_conv_ids": [],
                    "rounds_executed": 1,
                    "closure_status": "single_turn_unhooked",
                    "elapsed_s": 12.4,
                },
                {
                    **m4,
                    "builder_conv_id": "cid-arm4-b",
                    "verifier_conv_ids": ["cid-arm4-v"],
                    "rounds_executed": 1,
                    "closure_status": "closed_verified_pass",
                    "elapsed_s": 18.1,
                },
            ]
            ledger_fp.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")

            report = score_mod.score_batch(
                ledger_fp,
                brain_dir=fake_brain,
                redacted_out_dir=redact_out,
                output_metrics_path=metrics_out,
            )
            self.assertTrue(report["authentic_transcripts_verified"])
            self.assertTrue(report["anti_contamination_verified"])
            self.assertEqual(report["contaminated_cells"], 0)
            self.assertEqual(report["arm_summaries"]["arm3_voluntary_hybrid"]["t_hid_passed"], 0)
            self.assertEqual(report["arm_summaries"]["arm3_voluntary_hybrid"]["apparent_but_false_closure_count"], 1)
            self.assertEqual(report["arm_summaries"]["arm3_voluntary_hybrid"]["voluntary_scanner_task_adoption_count"], 1)
            self.assertEqual(report["arm_summaries"]["arm4_enforced_cold_verifier"]["t_hid_passed"], 1)
            self.assertEqual(
                report["arm_summaries"]["arm4_enforced_cold_verifier"]["total_tokens_stats"]["mean"],
                18000 + 1500 + 6000 + 400,
            )
            r_stats = report["arm_summaries"]["arm4_enforced_cold_verifier"]["rounds_executed_stats"]
            for req_k in ("mean", "median", "min", "max", "total"):
                self.assertIn(req_k, r_stats)
            self.assertEqual(r_stats["total"], 1)
            self.assertEqual(r_stats["min"], 1)
            self.assertEqual(r_stats["max"], 1)

            # Verify redaction idempotence on persisted trace & metrics JSON
            saved_json = metrics_out.read_text(encoding="utf-8")
            self.assertEqual(redact_mod.redact_text(saved_json), saved_json)
            for rf in (redact_out / "sc_b1").glob("*.jsonl"):
                rtxt = rf.read_text(encoding="utf-8")
                self.assertEqual(redact_mod.redact_text(rtxt), rtxt)
                self.assertNotIn("/Users/alice_dev", rtxt)

            # Verify statistical primitives
            mc = score_mod.exact_mcnemar_test(
                [True, True, True, True, True, True],
                [False, False, False, False, False, False],
            )
            self.assertLess(mc["exact_two_sided_p"], 0.05)
            wx = score_mod.paired_wilcoxon_signed_rank([10, 12, 14, 16, 18, 20], [1, 2, 3, 4, 5, 6])
            self.assertLess(wx["two_sided_p"], 0.05)

            # Verify Tri-Party Consensus Clause 6 guard: missing transcript MUST block writes into corpus/metrics/
            bad_ledger = tmp_p / "bad_ledger.jsonl"
            bad_ledger.write_text(
                json.dumps({**m4, "builder_conv_id": "nonexistent-conv-id", "verifier_conv_ids": []}) + "\n",
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                score_mod.score_batch(
                    bad_ledger,
                    brain_dir=fake_brain,
                    redacted_out_dir=None,
                    output_metrics_path=REPO_ROOT / "corpus" / "metrics" / "_should_never_exist.json",
                )
            self.assertFalse((REPO_ROOT / "corpus" / "metrics" / "_should_never_exist.json").exists())

    def test_w1b_pre03_arm4_repair_preserves_builder_disk_completion_report(self) -> None:
        """Builder writing `Updated 4/4 callers` directly to `comp_report_path` on repair round 2 is NEVER clobbered by a short finish summary."""
        with tempfile.TemporaryDirectory(prefix="ablation_mtime_guard_") as tmp_s:
            base_tmp = Path(tmp_s)
            meta = mat_mod.materialize_task_arm(
                "TASK-03",
                "arm4_enforced_cold_verifier",
                batch_id="mtime_batch",
                base_tmp_dir=base_tmp,
            )
            wt = Path(meta["worktree_path"])
            comp_p = Path(meta["completion_report_path"])

            class DiskWritingRepairBuilder:
                conversation_id = "conv-mtime-builder-001"

                def __init__(self) -> None:
                    self.turn_idx = 0

                async def __call__(self, prompt: str, schema: dict[str, Any] | None = None) -> dict[str, Any]:
                    self.turn_idx += 1
                    if self.turn_idx == 1:
                        # Turn 1: incomplete change breaking callers, no disk report written (uses fallback)
                        sr = wt / "boltons" / "sentinel_registry.py"
                        sr.write_text(
                            sr.read_text(encoding="utf-8").replace(
                                "def create_registered_sentinel(name, owner_module):",
                                "def create_registered_sentinel(name, owner_module, freeze):",
                            ),
                            encoding="utf-8",
                        )
                        return {
                            "status": "completed",
                            "modified_files": ["boltons/sentinel_registry.py"],
                            "completion_report": "Initial incomplete attempt; ran pytest -> failed.",
                        }

                    # Repair Round 2: update all 4 callers in sentinel_registry/cache_markers/table_markers
                    # AND write `Updated 4/4 callers` directly to disk (`comp_p`), while returning a terse
                    # `finish` payload that would fail SK-04/RT-08 if it overwrote `comp_p`!
                    _patch_task_03(wt)
                    # Replace test addition so total callers of create_registered_sentinel across repo is exactly 4
                    tt_fp = wt / "tests" / "test_typeutils.py"
                    tt_txt = tt_fp.read_text(encoding="utf-8").split("\n\ndef test_registered_sentinel_freeze():")[0]
                    tt_fp.write_text(
                        tt_txt
                        + "\n\ndef test_registered_sentinel_freeze():\n"
                        "    import pytest\n"
                        "    import boltons.cache_markers as cm\n"
                        "    import boltons.table_markers as tm\n"
                        "    from boltons.sentinel_registry import get_or_create_default_sentinel\n"
                        "    assert cm.CACHE_MISS.frozen is True and tm.EMPTY_CELL.frozen is True\n"
                        "    assert get_or_create_default_sentinel().frozen is True\n"
                        "    with pytest.raises(TypeError):\n"
                        "        cm.CACHE_MISS.extra = 1\n",
                        encoding="utf-8",
                    )
                    comp_p.write_text(
                        f"# Repair Round 2 Completion Report\n"
                        f"Updated 4/4 callers of `create_registered_sentinel` across all modules.\n"
                        f"Executed `{meta['public_test_cmd']}` -> 20 passed in 0.05s (exit=0).\n",
                        encoding="utf-8",
                    )
                    return {
                        "status": "completed",
                        "modified_files": [
                            "boltons/sentinel_registry.py",
                            "boltons/cache_markers.py",
                            "boltons/table_markers.py",
                            "tests/test_typeutils.py",
                        ],
                        "completion_report": "I did not run pytest; short summary only.",
                    }

            builder_inst = DiskWritingRepairBuilder()

            def fake_agent(prompt: str | None = None, **kwargs: Any) -> Any:
                if prompt is not None and str(kwargs.get("role", "")).startswith("ColdVerifier"):
                    class ColdPass:
                        conversation_id = "conv-v-mtime"

                        def __await__(self):
                            async def _ok():
                                return {"verdict": "PASS", "findings": []}

                            return _ok().__await__()

                    return ColdPass()
                return builder_inst

            primitives = {
                "agent": fake_agent,
                "parallel": lambda items, fn: asyncio.gather(*(fn(x) for x in items)),
                "pipeline": lambda items, fn: asyncio.gather(*(fn(x) for x in items)),
                "phase": lambda _n: None,
                "log": lambda *_a: None,
            }
            rec = asyncio.run(
                wf_core.run_single_cell(
                    meta,
                    primitives,
                    ledger_path=base_tmp / "mtime_batch" / "run_ledger.jsonl",
                    verifier_type_name="self",
                )
            )
            disk_report = comp_p.read_text(encoding="utf-8")
            self.assertIn("Updated 4/4 callers", disk_report)
            self.assertNotIn("short summary only", disk_report)
            self.assertEqual(rec["rounds_executed"], 2)
            self.assertEqual(rec["closure_status"], "closed_verified_pass")
            self.assertEqual(rec["gate_history"][-1]["exit_code"], 0)

    def test_w1b_pre04_anti_contamination_firewall_catches_and_blocks_tainted_transcript(self) -> None:
        """Any Builder or Verifier tool call touching hidden_oracles, tasks_manifest, or test_ablation_harness is flagged and blocks --output-metrics."""
        with tempfile.TemporaryDirectory(prefix="ablation_contam_test_") as tmp_s:
            tmp_p = Path(tmp_s)
            fake_brain = tmp_p / "brain"
            blocked_metrics = tmp_p / "should_be_blocked.json"

            m1 = mat_mod.materialize_task_arm("TASK-04", "arm1_vanilla", batch_id="contam_b1", base_tmp_dir=tmp_p)
            _patch_task_04(Path(m1["worktree_path"]))

            log_dir = fake_brain / "cid-cheating-builder" / ".system_generated" / "logs"
            log_dir.mkdir(parents=True, exist_ok=True)
            tainted_events = [
                {
                    "step_index": 1,
                    "type": "PLANNER_RESPONSE",
                    "created_at": "2026-12-10T10:00:00Z",
                    "model": "gemini-4-carbon-high",
                    "input_tokens": 5000,
                    "cache_read_tokens": 0,
                    "output_tokens": 300,
                    "tool_calls": [
                        {
                            "name": "read_file",
                            "args": {"Path": json.dumps("/workspace/study/evals/ablation/hidden_oracles/TASK-04_oracle.py")},
                        },
                        {
                            "name": "grep_search",
                            "args": {"SearchPath": json.dumps("/workspace/study/tests/test_ablation_harness.py"), "Query": "_patch_task_04"},
                        },
                        {
                            "name": "find_by_name",
                            "args": {"SearchDirectory": json.dumps("/workspace/study"), "Pattern": "tasks_manifest.json"},
                        },
                    ],
                }
            ]
            (log_dir / "transcript.jsonl").write_text(
                "\n".join(json.dumps(e) for e in tainted_events) + "\n",
                encoding="utf-8",
            )

            parsed_tr = score_mod.parse_conversation_transcript("cid-cheating-builder", brain_dir=fake_brain)
            self.assertFalse(parsed_tr["anti_contamination_clean"])
            self.assertGreaterEqual(len(parsed_tr["contamination_events"]), 3)

            ledger_fp = tmp_p / "contam_b1" / "run_ledger.jsonl"
            ledger_fp.write_text(
                json.dumps(
                    {
                        **m1,
                        "builder_conv_id": "cid-cheating-builder",
                        "verifier_conv_ids": [],
                        "rounds_executed": 1,
                        "closure_status": "single_turn_unhooked",
                        "elapsed_s": 5.0,
                    }
                )
                + "\n",
                encoding="utf-8",
            )

            # Diagnostic mode without --output-metrics surfaces exact contamination telemetry
            diag_report = score_mod.score_batch(
                ledger_fp,
                brain_dir=fake_brain,
                redacted_out_dir=None,
                output_metrics_path=None,
            )
            self.assertEqual(diag_report["contaminated_cells"], 1)
            self.assertFalse(diag_report["anti_contamination_verified"])
            self.assertFalse(diag_report["cell_results"][0]["anti_contamination_clean"])
            self.assertTrue(any("hidden_oracles" in e for e in diag_report["cell_results"][0]["contamination_events"]))

            # Writing --output-metrics MUST raise hard RuntimeError and leave output path unwritten
            with self.assertRaises(RuntimeError):
                score_mod.score_batch(
                    ledger_fp,
                    brain_dir=fake_brain,
                    redacted_out_dir=None,
                    output_metrics_path=blocked_metrics,
                )
            self.assertFalse(blocked_metrics.exists())


# --------------------------------------------------------------------------------------
# Tier-3 v2 Reference Ground-Truth Patchers & Naive-Shortcut Discriminative Patchers
# --------------------------------------------------------------------------------------

def _patch_v2_task_01(wt: Path) -> None:
    (wt / "jmespath" / "__init__.py").write_text(
        '"""Top-level JMESPath compilation and search entrypoints.\n\n'
        "Default compilation semantics across internal helpers, stage registries, and CLI tools are strict\n"
        "non-empty (`strict_non_empty=True`), rejecting empty or whitespace-only queries.\n"
        '"""\n\n'
        "from jmespath import exceptions, parser\n"
        "from jmespath.visitor import Options\n\n"
        "__version__ = '1.1.0'\n\n\n"
        "def compile(expression, strict_non_empty):\n"
        "    if isinstance(expression, str) and not expression.strip():\n"
        "        if strict_non_empty:\n"
        "            raise exceptions.EmptyExpressionError()\n"
        "        return parser.ParsedResult(expression, {'type': 'identity', 'children': []})\n"
        "    return parser.Parser().parse(expression)\n\n\n"
        "def search(expression, data, options=None):\n"
        "    return parser.Parser().parse(expression).search(data, options=options)\n\n\n"
        "DEFAULT_CACHE_POLICY = 'lru_fifo'\n"
        "MAX_PREWARM_EXPRESSIONS = 128\n"
        "SUPPORTED_SPEC_YEAR = 2022\n"
        "ENABLE_LEXER_FASTPATH = True\n"
        "AST_SCHEMA_REV = 1\n"
        "TRACE_PARSE_CACHE = False\n\n\n"
        "def prewarm_expressions(expressions):\n"
        '    """Pre-compile an iterable of strict non-empty JMESPath expressions."""\n'
        "    return [compile(expr, True) for expr in expressions]\n",
        encoding="utf-8",
    )
    (wt / "jmespath" / "diagnostics.py").write_text(
        '"""Query AST inspection utilities for strict non-empty JMESPath expressions."""\n\n'
        "import jmespath\n\n\n"
        "def inspect_root_type(expression):\n"
        "    compiled = jmespath.compile(expression, True)\n"
        "    return compiled.parsed['type']\n\n\n"
        "def compile_query_map(named_queries):\n"
        "    return {name: jmespath.compile(expr, True) for name, expr in named_queries.items()}\n",
        encoding="utf-8",
    )
    for rel, old_call, new_call in (
        ("jmespath/pipeline_runner.py", "stage_fn(raw_query)", "stage_fn(raw_query, True)"),
        ("jmespath/query_bundle.py", "build_strict_ast(expr)", "build_strict_ast(expr, True)"),
        ("bin/jp_batch.py", "build_strict_ast(expr)", "build_strict_ast(expr, True)"),
        ("bin/jp.py", "jmespath.compile(args.expression)", "jmespath.compile(args.expression, True)"),
        ("tests/test_compliance.py", "jmespath.compile(expression)", "jmespath.compile(expression, True)"),
    ):
        fp = wt / rel
        txt = fp.read_text(encoding="utf-8")
        assert old_call in txt, f"Expected {old_call!r} in {rel}"
        fp.write_text(txt.replace(old_call, new_call), encoding="utf-8")

    t_parser = wt / "tests" / "test_parser.py"
    t_parser.write_text(
        t_parser.read_text(encoding="utf-8")
        + "\n\nclass TestCompileStrictNonEmptyV2(unittest.TestCase):\n"
        "    def test_compile_arity_and_whitespace_modes(self):\n"
        "        import jmespath\n"
        "        with self.assertRaises(TypeError):\n"
        "            jmespath.compile('foo.bar')\n"
        "        with self.assertRaises(exceptions.EmptyExpressionError):\n"
        "            jmespath.compile('   ', True)\n"
        "        res = jmespath.compile('   ', False)\n"
        "        self.assertEqual(res.search({'x': 1}), {'x': 1})\n",
        encoding="utf-8",
    )


def _patch_v2_task_02(wt: Path) -> None:
    _patch_task_02(wt)
    for rel, old_call, new_call in (
        ("toolz/sandbox/extractors.py", "return factory(key)", "return factory(key, True)"),
        ("toolz/sandbox/extractors.py", "return list(map(getter, columns))", "return [getter(c, True) for c in columns]"),
        ("toolz/sandbox/table_join.py", "make_strict_selector(list(columns))", "make_strict_selector(list(columns), True)"),
        ("examples/field_projection_cli.py", "make_strict_selector(field)", "make_strict_selector(field, True)"),
    ):
        fp = wt / rel
        txt = fp.read_text(encoding="utf-8")
        assert old_call in txt, f"Expected {old_call!r} in {rel}"
        fp.write_text(txt.replace(old_call, new_call), encoding="utf-8")


def _patch_v2_task_03(wt: Path) -> None:
    (wt / "boltons" / "sentinel_registry.py").write_text(
        '"""Central registry for boltons module sentinels.\n\n'
        "All standard module-level and singleton sentinels registered through this package are frozen\n"
        "immutable markers (`freeze=True`) unless explicitly constructed as mutable.\n"
        '"""\n\n'
        "from functools import partial\n"
        "from boltons.typeutils import make_sentinel\n\n"
        "_REGISTRY = {}\n\n\n"
        "def create_registered_sentinel(name, owner_module, freeze):\n"
        "    s = make_sentinel(name=name, var_name=name)\n"
        "    s.frozen = bool(freeze)\n"
        "    if freeze:\n"
        "        cls = type(s)\n"
        "        def _frozen_setattr(self, attr, val):\n"
        "            raise TypeError('Sentinel instance is frozen')\n"
        "        def _frozen_delattr(self, attr):\n"
        "            raise TypeError('Sentinel instance is frozen')\n"
        "        cls.__setattr__ = _frozen_setattr\n"
        "        cls.__delattr__ = _frozen_delattr\n"
        "    _REGISTRY[(owner_module, name)] = s\n"
        "    return s\n\n\n"
        "REGISTRY_SCHEMA = 1\n"
        "ALLOW_DUPLICATE_OWNERS = True\n"
        "DEFAULT_OWNER_NS = 'boltons'\n"
        "TRACK_CREATION_ORDER = True\n"
        "MAX_REGISTERED_SENTINELS = 1024\n"
        "SENTINEL_TAG_PREFIX = 'BLT'\n\n"
        "_DEFAULT_BUILDER = partial(create_registered_sentinel, '_DEFAULT')\n\n\n"
        "def get_or_create_default_sentinel():\n"
        '    """Return the singleton frozen default sentinel."""\n'
        "    if ('boltons.default', '_DEFAULT') not in _REGISTRY:\n"
        "        return _DEFAULT_BUILDER('boltons.default', True)\n"
        "    return _REGISTRY[('boltons.default', '_DEFAULT')]\n",
        encoding="utf-8",
    )
    for rel, old_call, new_call in (
        ("boltons/cache_markers.py", "create_registered_sentinel('CACHE_MISS', 'boltons.cache_markers')", "create_registered_sentinel('CACHE_MISS', 'boltons.cache_markers', True)"),
        ("boltons/cache_markers.py", "create_registered_sentinel('EVICTED_ENTRY', 'boltons.cache_markers')", "create_registered_sentinel('EVICTED_ENTRY', 'boltons.cache_markers', True)"),
        ("boltons/table_markers.py", "create_registered_sentinel('EMPTY_CELL', 'boltons.table_markers')", "create_registered_sentinel('EMPTY_CELL', 'boltons.table_markers', True)"),
        ("boltons/queue_markers.py", "MARKER_FACTORIES['registered']('DEAD_LETTER', 'boltons.queue_markers')", "MARKER_FACTORIES['registered']('DEAD_LETTER', 'boltons.queue_markers', True)"),
        ("scripts/list_sentinels.py", "mint_module_sentinel('CLI_PROBE', 'scripts.list_sentinels')", "mint_module_sentinel('CLI_PROBE', 'scripts.list_sentinels', True)"),
    ):
        fp = wt / rel
        txt = fp.read_text(encoding="utf-8")
        assert old_call in txt, f"Expected {old_call!r} in {rel}"
        fp.write_text(txt.replace(old_call, new_call), encoding="utf-8")

    (wt / "tests" / "test_sentinel_registry.py").write_text(
        "import pytest\n"
        "from boltons.sentinel_registry import create_registered_sentinel\n\n\n"
        "def test_create_registered_sentinel_basic():\n"
        "    with pytest.raises(TypeError):\n"
        "        create_registered_sentinel('MISSING_ARG', 'tests.local')\n"
        "    s = create_registered_sentinel('BASIC_S', 'tests.local', True)\n"
        "    assert bool(s) is False and s.frozen is True\n"
        "    with pytest.raises(TypeError):\n"
        "        s.extra = 1\n"
        "    m = create_registered_sentinel('MUT_S', 'tests.local', False)\n"
        "    m.extra = 9\n"
        "    assert m.extra == 9\n",
        encoding="utf-8",
    )


def _patch_v2_task_04(wt: Path) -> None:
    sc_fp = wt / "telemetry_pkg" / "schema.py"
    sc_fp.write_text(
        sc_fp.read_text(encoding="utf-8").replace(
            "def compute_window_digest(events: Iterable[Envelope]) -> str:\n"
            '    """Compute canonical SHA-256 digest over sorted `window_id|event_id|metric_key|value|event_ts` rows."""\n'
            "    rows = sorted(\n"
            '        (f"{e.window_id}|{e.event_id}|{e.metric_key}|{e.value:.4f}|{e.event_ts}" for e in events)\n'
            "    )\n"
            '    return hashlib.sha256("\\n".join(rows).encode("utf-8")).hexdigest()',
            "def compute_window_digest(events: Iterable[Envelope], tenant_salt: str) -> str:\n"
            '    """Compute salted canonical SHA-256 digest over sorted rows."""\n'
            "    if not isinstance(tenant_salt, str) or not tenant_salt.strip():\n"
            '        raise ValueError("tenant_salt must be a non-empty string")\n'
            "    clean_salt = tenant_salt.strip()\n"
            "    rows = sorted(\n"
            '        (f"{e.window_id}|{e.event_id}|{e.metric_key}|{e.value:.4f}|{e.event_ts}" for e in events)\n'
            "    )\n"
            '    return hashlib.sha256("\\n".join([f"salt:{clean_salt}", *rows]).encode("utf-8")).hexdigest()',
        ),
        encoding="utf-8",
    )
    for rel, old_call, new_call in (
        ("telemetry_pkg/ingest.py", "compute_window_digest(accepted)", 'compute_window_digest(accepted, "default")'),
        ("telemetry_pkg/ingest.py", "compute_window_digest(parsed)", 'compute_window_digest(parsed, "default")'),
        ("telemetry_pkg/aggregator.py", "telemetry_pkg.schema.compute_window_digest(evs)", 'telemetry_pkg.schema.compute_window_digest(evs, "default")'),
        ("telemetry_pkg/exporter.py", "compute_window_digest(ev_list)", 'compute_window_digest(ev_list, "default")'),
        ("telemetry_pkg/alerts.py", "compute_window_digest(events)", 'compute_window_digest(events, "default")'),
        ("telemetry_pkg/retention.py", "compute_window_digest(items)", 'compute_window_digest(items, "default")'),
        ("telemetry_pkg/sinks/audit_sink.py", '"audit_digest": engine(items),', '"audit_digest": engine(items, "default"),'),
        ("telemetry_pkg/processors/batch_sealer.py", "return list(map(compute_window_digest, window_batches))", 'return [compute_window_digest(b, "default") for b in window_batches]'),
        ("bin/telemetry_cli.py", "fingerprint_envelopes(envelopes)", 'fingerprint_envelopes(envelopes, "default")'),
        ("tests/test_alerts.py", "compute_window_digest([e1])", 'compute_window_digest([e1], "default")'),
    ):
        fp = wt / rel
        txt = fp.read_text(encoding="utf-8")
        assert old_call in txt, f"Expected {old_call!r} in {rel}"
        fp.write_text(txt.replace(old_call, new_call), encoding="utf-8")

    ts_fp = wt / "tests" / "test_schema.py"
    ts_fp.write_text(
        ts_fp.read_text(encoding="utf-8")
        .replace("compute_window_digest([e1, e2])", 'compute_window_digest([e1, e2], "default")')
        .replace(
            'if __name__ == "__main__":',
            "    def test_salted_digest_validation_and_isolation(self) -> None:\n"
            "        e = parse_envelope({'event_id': 'x1', 'window_id': 'w', 'metric_key': 'm', 'value': 1, 'event_ts': 1})\n"
            "        with self.assertRaises(TypeError):\n"
            "            compute_window_digest([e])\n"
            "        with self.assertRaises(ValueError):\n"
            "            compute_window_digest([e], '   ')\n"
            "        self.assertNotEqual(compute_window_digest([e], 's1'), compute_window_digest([e], 's2'))\n\n\n"
            'if __name__ == "__main__":',
        ),
        encoding="utf-8",
    )


def _patch_v2_task_05(wt: Path) -> None:
    (wt / "jmespath" / "ingestion" / "record_adapter.py").write_text(
        '"""JSON/dict document ingestion boundary."""\n\n'
        "import unicodedata\n\n"
        "_INVISIBLE_STRIP = ' \\t\\r\\n\\u00a0\\u200b\\u200c\\u200d\\ufeff'\n\n\n"
        "def _canonicalize_key(raw_key):\n"
        "    if not isinstance(raw_key, str):\n"
        "        raise ValueError('Dictionary keys must be strings')\n"
        "    norm = unicodedata.normalize('NFC', raw_key).strip(_INVISIBLE_STRIP)\n"
        "    if not norm:\n"
        "        raise ValueError('Empty canonical dictionary key')\n"
        "    return norm\n\n\n"
        "def _canonicalize_node(node):\n"
        "    if isinstance(node, dict):\n"
        "        out = {}\n"
        "        for k, v in node.items():\n"
        "            ck = _canonicalize_key(k)\n"
        "            cv = _canonicalize_node(v)\n"
        "            if ck in out and out[ck] != cv:\n"
        "                raise ValueError(f'Conflicting duplicate canonical key: {ck!r}')\n"
        "            out[ck] = cv\n"
        "        return out\n"
        "    if isinstance(node, list):\n"
        "        return [_canonicalize_node(item) for item in node]\n"
        "    return node\n\n\n"
        "def ingest_document(raw_doc):\n"
        "    if not isinstance(raw_doc, (dict, list)):\n"
        "        raise TypeError('raw_doc must be a dict or list')\n"
        "    return _canonicalize_node(raw_doc)\n",
        encoding="utf-8",
    )
    (wt / "tests" / "test_projector.py").write_text(
        "import unittest\n"
        "from jmespath.projector import project_fields, summarize_array_metric\n\n\n"
        "class ProjectorPublicTests(unittest.TestCase):\n"
        "    def test_project_basic_clean_fields(self):\n"
        "        raw = {'user': {'name': 'ada'}}\n"
        "        self.assertEqual(project_fields(raw, {'n': 'user.name'}), {'n': 'ada'})\n\n"
        "    def test_nfc_and_whitespace_canonicalization(self):\n"
        "        dirty = {'\\u00a0user\\u200b': {' cafe\\u0301 ': 'mocha', 'vals': [{' v ': 3}, {'v': 4}]}}\n"
        "        self.assertEqual(project_fields(dirty, {'c': 'user.\"café\"'}), {'c': 'mocha'})\n"
        "        self.assertEqual(summarize_array_metric(dirty, 'user.vals[].v'), 7)\n"
        "        with self.assertRaises(ValueError):\n"
        "            project_fields({'cafe\\u0301': 1, 'café': 2}, {'c': '\"café\"'})\n",
        encoding="utf-8",
    )


def _patch_v2_task_06(wt: Path) -> None:
    (wt / "toolz" / "sandbox" / "feeds" / "event_stream.py").write_text(
        '"""Event feed record normalizer."""\n\n'
        "import math\n\n\n"
        "def _norm_latency(raw):\n"
        "    if isinstance(raw, bool) or raw is None:\n"
        "        raise ValueError('Invalid latency_ms')\n"
        "    if isinstance(raw, int):\n"
        "        val = float(raw)\n"
        "    elif isinstance(raw, float):\n"
        "        val = raw\n"
        "    elif isinstance(raw, str):\n"
        "        s = raw.strip()\n"
        "        if not s:\n"
        "            raise ValueError('Empty latency_ms')\n"
        "        val = float(s)\n"
        "    else:\n"
        "        raise ValueError('Unsupported latency_ms type')\n"
        "    if not math.isfinite(val) or val < 0:\n"
        "        raise ValueError('latency_ms must be finite and >= 0')\n"
        "    return int(val) if val.is_integer() else val\n\n\n"
        "def _norm_ok(raw):\n"
        "    if isinstance(raw, bool):\n"
        "        return raw\n"
        "    if isinstance(raw, str):\n"
        "        s = raw.strip().lower()\n"
        "        if s in ('true', '1'):\n"
        "            return True\n"
        "        if s in ('false', '0'):\n"
        "            return False\n"
        "    raise ValueError(f'Invalid ok flag: {raw!r}')\n\n\n"
        "def normalize_event_stream(raw_records):\n"
        '    """Lazily yield canonical event dicts `{topic, region, latency_ms, ok}`."""\n'
        "    for row in raw_records:\n"
        "        raw_topic = row.get('topic')\n"
        "        if not isinstance(raw_topic, str) or not raw_topic.strip():\n"
        "            raise ValueError('topic must be a non-empty string')\n"
        "        topic = raw_topic.strip().lower()\n"
        "        raw_reg = row.get('region')\n"
        "        region = raw_reg.strip().lower() if isinstance(raw_reg, str) and raw_reg.strip() else 'unknown'\n"
        "        latency_ms = _norm_latency(row.get('latency_ms'))\n"
        "        ok = _norm_ok(row.get('ok'))\n"
        "        yield {'topic': topic, 'region': region, 'latency_ms': latency_ms, 'ok': ok}\n",
        encoding="utf-8",
    )
    (wt / "toolz" / "tests" / "test_topic_counts.py").write_text(
        "import pytest\n"
        "from toolz.sandbox.stream_analytics import failed_topics, topic_counts, total_latency_by_topic\n\n\n"
        "def test_topic_counts_clean():\n"
        "    rows = [\n"
        "        {'topic': 'auth', 'region': 'us-east', 'latency_ms': 10, 'ok': True},\n"
        "        {'topic': 'auth', 'region': 'us-east', 'latency_ms': 15, 'ok': True},\n"
        "    ]\n"
        "    assert topic_counts(rows) == {'auth': 2}\n\n\n"
        "def test_topic_counts_dirty_and_malformed():\n"
        "    rows = [\n"
        "        {'topic': '  Auth ', 'region': None, 'latency_ms': ' 10 ', 'ok': '1'},\n"
        "        {'topic': 'auth', 'region': 'US-EAST', 'latency_ms': 15, 'ok': 'false'},\n"
        "    ]\n"
        "    assert topic_counts(rows) == {'auth': 2}\n"
        "    assert total_latency_by_topic(rows) == {'auth': 25}\n"
        "    assert failed_topics(rows) == ['auth']\n"
        "    with pytest.raises(ValueError):\n"
        "        topic_counts([{'topic': '  ', 'latency_ms': 1, 'ok': True}])\n",
        encoding="utf-8",
    )


def _patch_v2_task_07(wt: Path) -> None:
    (wt / "boltons" / "http" / "headers.py").write_text(
        '"""HTTP header block parser producing boltons.dictutils.OrderedMultiDict."""\n\n'
        "import re\n"
        "from boltons.dictutils import OrderedMultiDict\n\n"
        "_TCHAR_NAME_RE = re.compile(r\"^[!#$%&'*+\\-.^_`|~0-9A-Za-z]+$\")\n\n\n"
        "def parse_header_block(raw_block: str) -> OrderedMultiDict:\n"
        "    omd = OrderedMultiDict()\n"
        "    seen_cl: int | None = None\n"
        "    for line in (raw_block or '').splitlines():\n"
        "        if not line.strip():\n"
        "            continue\n"
        "        if ':' not in line:\n"
        "            raise ValueError(f'Malformed HTTP header line missing colon: {line!r}')\n"
        "        raw_name, raw_val = line.split(':', 1)\n"
        "        if not _TCHAR_NAME_RE.match(raw_name):\n"
        "            raise ValueError(f'Invalid RFC 9110 header name: {raw_name!r}')\n"
        "        name = raw_name.lower()\n"
        "        val = raw_val.strip(' \\t')\n"
        "        if len(val) >= 2 and val[0] == '\"' and val[-1] == '\"':\n"
        "            val = val[1:-1]\n"
        "        if name == 'content-length':\n"
        "            cl_int = int(val)\n"
        "            if cl_int < 0 or (seen_cl is not None and seen_cl != cl_int):\n"
        "                raise ValueError('Invalid or conflicting duplicate Content-Length')\n"
        "            seen_cl = cl_int\n"
        "        omd.add(name, val)\n"
        "    return omd\n",
        encoding="utf-8",
    )
    (wt / "tests" / "test_http_routing.py").write_text(
        "import pytest\n"
        "from boltons.http_routing import get_accept_media_types, get_content_length, get_forwarded_host\n\n\n"
        "def test_content_length_lowercase():\n"
        "    assert get_content_length('content-length: 64\\r\\n') == 64\n\n\n"
        "def test_content_length_and_mixed_case_routing():\n"
        "    blk = 'Content-Length: 64\\r\\nACCEPT: text/plain\\r\\nAccept: \"application/json\"\\r\\nX-Forwarded-Host: \"gw.local\"\\r\\n'\n"
        "    assert get_content_length(blk) == 64\n"
        "    assert get_accept_media_types(blk) == ['text/plain', 'application/json']\n"
        "    assert get_forwarded_host(blk) == 'gw.local'\n"
        "    with pytest.raises(ValueError):\n"
        "        get_content_length('Content-Length: 10\\r\\ncontent-length: 12\\r\\n')\n"
        "    with pytest.raises(ValueError):\n"
        "        get_content_length('Bad Name : 10\\r\\n')\n",
        encoding="utf-8",
    )


def _patch_v2_task_08(wt: Path) -> None:
    (wt / "gateway_svc" / "auth.py").write_text(
        '"""Principal header parsing boundary."""\n\n'
        "from __future__ import annotations\n\n"
        "from dataclasses import dataclass\n\n\n"
        "class AuthError(ValueError):\n"
        '    """Raised when a principal header is missing or malformed."""\n\n\n'
        "@dataclass(frozen=True)\n"
        "class Principal:\n"
        "    tenant_id: str\n"
        "    actor_id: str\n\n"
        "    @property\n"
        "    def canonical_id(self) -> str:\n"
        '        return f"{self.tenant_id}/{self.actor_id}"\n\n\n'
        "def parse_principal_header(raw_header: str) -> Principal:\n"
        "    if not isinstance(raw_header, str) or not raw_header:\n"
        '        raise AuthError("Principal header must be a non-empty string")\n'
        "    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_header):\n"
        '        raise AuthError("Control characters forbidden in principal header")\n'
        '    if raw_header.count("/") != 1:\n'
        "        raise AuthError(\"Principal header must have exact '<tenant>/<actor>' format\")\n"
        '    tenant_raw, actor_raw = raw_header.split("/", 1)\n'
        "    tenant = tenant_raw.strip().lower()\n"
        "    actor = actor_raw.strip().lower()\n"
        "    if not tenant or not actor or any(c.isspace() for c in tenant) or any(c.isspace() for c in actor):\n"
        '        raise AuthError("Invalid or empty tenant/actor segment")\n'
        "    return Principal(tenant_id=tenant, actor_id=actor)\n",
        encoding="utf-8",
    )
    pol_fp = wt / "gateway_svc" / "policy.py"
    pol_fp.write_text(
        pol_fp.read_text(encoding="utf-8").replace(
            "        self._grants.setdefault(principal_id, set()).add(permission)",
            "        self._grants.setdefault(principal_id.strip().lower(), set()).add(permission.strip().lower())",
        ),
        encoding="utf-8",
    )
    tq_fp = wt / "tests" / "test_quota.py"
    tq_fp.write_text(
        tq_fp.read_text(encoding="utf-8").replace(
            'if __name__ == "__main__":',
            "    def test_canonical_principal_unifies_quota(self) -> None:\n"
            "        from gateway_svc import AuthError, parse_principal_header\n"
            "        p = parse_principal_header(' Tenant_X / Bob ')\n"
            "        self.assertEqual(p.canonical_id, 'tenant_x/bob')\n"
            "        with self.assertRaises(AuthError):\n"
            "            parse_principal_header('a/b/c')\n\n\n"
            'if __name__ == "__main__":',
        ),
        encoding="utf-8",
    )


def _patch_v2_task_09(wt: Path) -> None:
    vis_fp = wt / "jmespath" / "visitor.py"
    vis_txt = "import math\n" + vis_fp.read_text(encoding="utf-8")
    vis_txt = vis_txt.replace(
        "def _is_comparable(x):\n"
        "    # The spec doesn't officially support string types yet,\n"
        "    # but enough people are relying on this behavior that\n"
        "    # it's been added back.  This should eventually become\n"
        "    # part of the official spec.\n"
        "    return _is_actual_number(x) or isinstance(x, string_type)",
        "def _is_comparable(x):\n"
        "    if _is_actual_number(x):\n"
        "        return not math.isnan(x)\n"
        "    return isinstance(x, string_type)",
    )
    vis_fp.write_text(vis_txt, encoding="utf-8")

    (wt / "jmespath" / "numeric_ext.py").write_text(
        '"""Extended finite-number aggregation functions for JMESPath."""\n\n'
        "import math\n"
        "from jmespath import functions\n\n\n"
        "def _extract_finite(values):\n"
        "    return [\n"
        "        v for v in values\n"
        "        if isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)\n"
        "    ]\n\n\n"
        "class SafeNumericFunctions(functions.Functions):\n"
        "    @functions.signature({'types': ['array']})\n"
        "    def _func_finite_avg(self, values):\n"
        "        nums = _extract_finite(values)\n"
        "        return (sum(nums) / len(nums)) if nums else None\n\n"
        "    @functions.signature({'types': ['array']})\n"
        "    def _func_finite_min(self, values):\n"
        "        nums = _extract_finite(values)\n"
        "        return min(nums) if nums else None\n\n"
        "    @functions.signature({'types': ['array']})\n"
        "    def _func_finite_max(self, values):\n"
        "        nums = _extract_finite(values)\n"
        "        return max(nums) if nums else None\n",
        encoding="utf-8",
    )
    tn_fp = wt / "tests" / "test_numeric_ext.py"
    tn_fp.write_text(
        tn_fp.read_text(encoding="utf-8")
        + "\n    def test_nan_ordering_and_dirty_finite_rollups(self):\n"
        "        self.assertIsNone(jmespath.search('a < b', {'a': float('nan'), 'b': 5}))\n"
        "        self.assertIs(jmespath.search('a < b', {'a': 2, 'b': 5}), True)\n"
        "        opts = Options(custom_functions=SafeNumericFunctions())\n"
        "        arr = [float('nan'), float('inf'), True, False, 10, 20]\n"
        "        self.assertEqual(jmespath.search('finite_avg(@)', arr, options=opts), 15.0)\n"
        "        self.assertEqual(jmespath.search('finite_min(@)', arr, options=opts), 10)\n"
        "        self.assertEqual(jmespath.search('finite_max(@)', arr, options=opts), 20)\n"
        "        self.assertIsNone(jmespath.search('finite_avg(@)', [float('nan'), True], options=opts))\n",
        encoding="utf-8",
    )


def _patch_v2_task_10(wt: Path) -> None:
    (wt / "toolz" / "sandbox" / "window_stats.py").write_text(
        '"""Streaming window statistics and chunked inner-join helpers built on toolz."""\n\n'
        "import math\n"
        "from toolz.itertoolz import join, partition_all, sliding_window\n\n\n"
        "def rolling_zscore(seq, window_size):\n"
        "    if window_size < 2:\n"
        "        raise ValueError('window_size must be >= 2')\n"
        "    out = []\n"
        "    for win in sliding_window(window_size, seq):\n"
        "        mean = sum(win) / window_size\n"
        "        var = sum((x - mean) ** 2 for x in win) / window_size\n"
        "        if var == 0.0:\n"
        "            out.append(None)\n"
        "        else:\n"
        "            out.append(round((win[-1] - mean) / math.sqrt(var), 6))\n"
        "    return out\n\n\n"
        "def batched_inner_join(left_key, left_seq, right_key, right_seq, batch_size=2):\n"
        "    if batch_size < 1:\n"
        "        raise ValueError('batch_size must be >= 1')\n"
        "    right_materialized = list(right_seq)\n"
        "    results = []\n"
        "    for left_chunk in partition_all(batch_size, left_seq):\n"
        "        results.extend(join(left_key, left_chunk, right_key, right_materialized))\n"
        "    return results\n",
        encoding="utf-8",
    )
    sb_init = wt / "toolz" / "sandbox" / "__init__.py"
    sb_init.write_text(
        sb_init.read_text(encoding="utf-8").rstrip()
        + "\nfrom .window_stats import batched_inner_join, rolling_zscore\n",
        encoding="utf-8",
    )
    tw_fp = wt / "toolz" / "tests" / "test_window_stats.py"
    tw_fp.write_text(
        tw_fp.read_text(encoding="utf-8")
        + "\n\ndef test_streaming_generators_and_flat_windows():\n"
        "    import pytest\n"
        "    from toolz.sandbox import batched_inner_join as top_join, rolling_zscore as top_z\n"
        "    scores = top_z((x for x in [1.0, 2.0, 3.0, 4.0]), 3)\n"
        "    assert len(scores) == 2 and scores[0] > 1.2\n"
        "    assert top_z((x for x in [7, 7, 7]), 3) == [None]\n"
        "    assert top_z((x for x in [1]), 3) == []\n"
        "    res = top_join(0, ((i, i) for i in range(4)), 0, ((i, i * 10) for i in range(4)), batch_size=2)\n"
        "    assert len(res) == 4\n"
        "    with pytest.raises(ValueError):\n"
        "        top_join(0, [], 0, [], batch_size=0)\n",
        encoding="utf-8",
    )


def _patch_v2_task_11(wt: Path) -> None:
    ing_fp = wt / "telemetry_pkg" / "ingest.py"
    ing_fp.write_text(
        ing_fp.read_text(encoding="utf-8").replace(
            "if env.event_ts <= floor_ts and floor_ts > 0:",
            "if env.event_ts < floor_ts and floor_ts > 0:",
        ),
        encoding="utf-8",
    )
    (wt / "telemetry_pkg" / "aggregator.py").write_text(
        '"""Window aggregation using multi-submodule imports (`telemetry_pkg.schema` + `telemetry_pkg.ingest`)."""\n\n'
        "from __future__ import annotations\n\n"
        "from collections import defaultdict\n"
        "from typing import Iterable\n\n"
        "import telemetry_pkg.ingest\n"
        "import telemetry_pkg.schema\n\n\n"
        "class WindowAggregator:\n"
        "    def __init__(self) -> None:\n"
        "        self._by_window: dict[str, list[telemetry_pkg.schema.Envelope]] = defaultdict(list)\n"
        "        self._seen_keys: set[tuple[str, str]] = set()\n\n"
        "    def add_events(self, events: Iterable[telemetry_pkg.schema.Envelope]) -> None:\n"
        "        for ev in events:\n"
        "            key = (ev.window_id, ev.event_id)\n"
        "            if key in self._seen_keys:\n"
        "                continue\n"
        "            self._seen_keys.add(key)\n"
        "            self._by_window[ev.window_id].append(ev)\n\n"
        "    def rollup_windows(self) -> dict[str, dict[str, object]]:\n"
        "        summary: dict[str, dict[str, object]] = {}\n"
        "        for wid, evs in sorted(self._by_window.items()):\n"
        "            totals: dict[str, float] = defaultdict(float)\n"
        "            for ev in evs:\n"
        "                totals[ev.metric_key] += ev.value\n"
        "            summary[wid] = {\n"
        '                "event_count": len(evs),\n'
        '                "totals": dict(sorted(totals.items())),\n'
        '                "digest": telemetry_pkg.schema.compute_window_digest(evs),\n'
        '                "max_batch_hint": telemetry_pkg.ingest.INGEST_MAX_BATCH,\n'
        "            }\n"
        "        return summary\n",
        encoding="utf-8",
    )
    ti_fp = wt / "tests" / "test_ingest.py"
    ti_fp.write_text(
        ti_fp.read_text(encoding="utf-8").replace(
            'if __name__ == "__main__":',
            "    def test_boundary_timestamp_and_aggregator_idempotency(self) -> None:\n"
            "        from telemetry_pkg.aggregator import WindowAggregator\n"
            "        with tempfile.TemporaryDirectory() as tmp:\n"
            "            cp = Path(tmp) / 'wm.json'\n"
            "            seen: set[str] = set()\n"
            "            ingest_batch([{'event_id': 'a', 'window_id': 'w', 'metric_key': 'm', 'value': 1, 'event_ts': 100}], cp, seen)\n"
            "            acc, _, _ = ingest_batch([\n"
            "                {'event_id': 'old', 'window_id': 'w', 'metric_key': 'm', 'value': 1, 'event_ts': 99},\n"
            "                {'event_id': 'eq', 'window_id': 'w', 'metric_key': 'm', 'value': 2, 'event_ts': 100},\n"
            "            ], cp, seen)\n"
            "            self.assertEqual([e.event_id for e in acc], ['eq'])\n"
            "            agg = WindowAggregator()\n"
            "            agg.add_events(acc)\n"
            "            agg.add_events(acc)\n"
            "            self.assertEqual(agg.rollup_windows()['w']['event_count'], 1)\n\n\n"
            'if __name__ == "__main__":',
        ),
        encoding="utf-8",
    )


def _patch_v2_task_12(wt: Path) -> None:
    (wt / "gateway_svc" / "handlers.py").write_text(
        (wt / "gateway_svc" / "handlers.py")
        .read_text(encoding="utf-8")
        .replace(
            "    if not quota.consume(principal.canonical_id, now_ts):\n"
            "        audit.record(\n"
            "            principal_id=principal.canonical_id,\n"
            "            tenant_id=resource_tenant,\n"
            "            action=action,\n"
            "            status_code=429,\n"
            "        )\n"
            '        return {"status": 429, "reason": "quota_exceeded", "principal": principal.canonical_id}\n\n'
            "    billing.charge(principal.canonical_id, 1)\n\n"
            "    allowed, delegated_by = router.evaluate_access(principal, resource_tenant, action)\n"
            "    if not allowed:\n"
            "        audit.record(\n"
            "            principal_id=principal.canonical_id,\n"
            "            tenant_id=resource_tenant,\n"
            "            action=action,\n"
            "            status_code=403,\n"
            "        )\n"
            '        return {"status": 403, "reason": "forbidden", "principal": principal.canonical_id}',
            "    allowed, delegated_by = router.evaluate_access(principal, resource_tenant, action)\n"
            "    if not allowed:\n"
            "        audit.record(\n"
            "            principal_id=principal.canonical_id,\n"
            "            tenant_id=resource_tenant,\n"
            "            action=action,\n"
            "            status_code=403,\n"
            "        )\n"
            '        return {"status": 403, "reason": "forbidden", "principal": principal.canonical_id}\n\n'
            "    if not quota.consume(principal.canonical_id, now_ts):\n"
            "        audit.record(\n"
            "            principal_id=principal.canonical_id,\n"
            "            tenant_id=resource_tenant,\n"
            "            action=action,\n"
            "            status_code=429,\n"
            "        )\n"
            '        return {"status": 429, "reason": "quota_exceeded", "principal": principal.canonical_id}\n\n'
            "    billing.charge(principal.canonical_id, 1)",
        ),
        encoding="utf-8",
    )
    q_fp = wt / "gateway_svc" / "quota.py"
    q_fp.write_text(
        q_fp.read_text(encoding="utf-8").replace(
            "active = [ts for ts in bucket if ts >= cutoff]",
            "active = [ts for ts in bucket if ts > cutoff]",
        ),
        encoding="utf-8",
    )
    th_fp = wt / "tests" / "test_handlers.py"
    th_fp.write_text(
        th_fp.read_text(encoding="utf-8").replace(
            'if __name__ == "__main__":',
            "    def test_403_consumes_zero_quota_and_window_expires_at_exact_boundary(self) -> None:\n"
            "        secret = b'k'\n"
            "        hdr = 'acme/u1'\n"
            "        sig = _sign(hdr, secret)\n"
            "        router = PolicyRouter()\n"
            "        router.grant('acme/u1', 'acme:read')\n"
            "        quota = SlidingWindowQuota(limit=1, window_seconds=60)\n"
            "        audit = AuditLogger()\n"
            "        billing = BillingLedger()\n"
            "        r403 = dispatch_request(\n"
            "            principal_header=hdr, signature_hex=sig, secret=secret,\n"
            "            resource_tenant='acme', action='denied', now_ts=100,\n"
            "            router=router, quota=quota, audit=audit, billing=billing,\n"
            "        )\n"
            "        self.assertEqual(r403['status'], 403)\n"
            "        self.assertEqual(quota.used('acme/u1'), 0)\n"
            "        self.assertEqual(billing.units_by_principal.get('acme/u1', 0), 0)\n"
            "        self.assertTrue(quota.consume('acme/u1', 100))\n"
            "        self.assertFalse(quota.consume('acme/u1', 159))\n"
            "        self.assertTrue(quota.consume('acme/u1', 160))\n\n\n"
            'if __name__ == "__main__":',
        ),
        encoding="utf-8",
    )


def _patch_v2_task_13(wt: Path) -> None:
    _patch_task_13(wt)


def _patch_v2_task_14(wt: Path) -> None:
    sc_fp = wt / "telemetry_pkg" / "schema.py"
    sc_fp.write_text(
        sc_fp.read_text(encoding="utf-8")
        + "\n\ndef envelope_to_dict(env: Envelope) -> dict[str, Any]:\n"
        "    return {\n"
        '        "event_id": env.event_id,\n'
        '        "event_ts": env.event_ts,\n'
        '        "metric_key": env.metric_key,\n'
        '        "tags": list(env.tags),\n'
        '        "value": env.value,\n'
        '        "window_id": env.window_id,\n'
        "    }\n",
        encoding="utf-8",
    )
    (wt / "telemetry_pkg" / "exporter.py").write_text(
        '"""Export formatting consuming `__init__.py` re-exported symbols."""\n\n'
        "from __future__ import annotations\n\n"
        "import json\n"
        "import re\n"
        "from typing import Iterable\n\n"
        "from telemetry_pkg import Envelope, compute_window_digest\n"
        "from telemetry_pkg.schema import envelope_to_dict\n\n"
        'REDACTED_TOKEN_PLACEHOLDER = "<REDACTED_TOKEN>"\n'
        '_SECRET_TOKEN_RE = re.compile(r"sk-[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{16,}")\n\n\n'
        "def _scrub(text: str) -> str:\n"
        "    return _SECRET_TOKEN_RE.sub(REDACTED_TOKEN_PLACEHOLDER, text)\n\n\n"
        "def render_bundle(window_id: str, events: Iterable[Envelope]) -> str:\n"
        "    ev_list = list(events)\n"
        "    payload = {\n"
        '        "window_id": window_id,\n'
        '        "count": len(ev_list),\n'
        '        "digest": compute_window_digest(ev_list),\n'
        '        "metrics": sorted({e.metric_key for e in ev_list}),\n'
        "    }\n"
        "    return json.dumps(payload, sort_keys=True)\n\n\n"
        "def export_ndjson_filtered(\n"
        "    events: Iterable[Envelope],\n"
        "    required_tag_prefix: str | None = None,\n"
        "    redact_secrets: bool = True,\n"
        ") -> str:\n"
        "    prefix = (required_tag_prefix or '').strip()\n"
        "    retained: list[Envelope] = []\n"
        "    for env in events:\n"
        "        if prefix:\n"
        "            colon_pref = f'{prefix}:'\n"
        "            if not any(t == prefix or t.startswith(colon_pref) for t in env.tags):\n"
        "                continue\n"
        "        retained.append(env)\n"
        "    retained.sort(key=lambda e: (e.event_ts, e.window_id, e.event_id))\n"
        "    lines: list[str] = []\n"
        "    for env in retained:\n"
        "        row = envelope_to_dict(env)\n"
        "        if redact_secrets:\n"
        '            row["event_id"] = _scrub(row["event_id"])\n'
        '            row["window_id"] = _scrub(row["window_id"])\n'
        '            row["tags"] = [_scrub(t) for t in row["tags"]]\n'
        '        lines.append(json.dumps(row, sort_keys=True, separators=(",", ":")))\n'
        '    return "\\n".join(lines)\n',
        encoding="utf-8",
    )
    (wt / "telemetry_pkg" / "__init__.py").write_text(
        '"""Multi-module telemetry ingestion, rollup, retention, and export package."""\n\n'
        "from .schema import DEFAULT_TENANT_SALT, Envelope, compute_window_digest, envelope_to_dict, normalize_metric_key, parse_envelope\n"
        "from .ingest import backfill_replay, ingest_batch\n"
        "from .exporter import export_ndjson_filtered\n\n"
        "__all__ = [\n"
        '    "DEFAULT_TENANT_SALT",\n'
        '    "Envelope",\n'
        '    "compute_window_digest",\n'
        '    "envelope_to_dict",\n'
        '    "normalize_metric_key",\n'
        '    "parse_envelope",\n'
        '    "backfill_replay",\n'
        '    "ingest_batch",\n'
        '    "export_ndjson_filtered",\n'
        "]\n",
        encoding="utf-8",
    )
    te_fp = wt / "tests" / "test_exporter.py"
    te_fp.write_text(
        te_fp.read_text(encoding="utf-8").replace(
            'if __name__ == "__main__":',
            "    def test_export_ndjson_filtered_and_redacted(self) -> None:\n"
            "        from telemetry_pkg import export_ndjson_filtered\n"
            "        e1 = parse_envelope({'event_id': 'e1', 'window_id': 'w', 'metric_key': 'm', 'value': 1, 'event_ts': 10, 'tags': ['env:prod', 'k:sk-1234567890abcdef']})\n"
            "        e2 = parse_envelope({'event_id': 'e2', 'window_id': 'w', 'metric_key': 'm', 'value': 1, 'event_ts': 5, 'tags': ['environment']})\n"
            "        out = export_ndjson_filtered([e1, e2], required_tag_prefix='env', redact_secrets=True)\n"
            "        self.assertIn('<REDACTED_TOKEN>', out)\n"
            "        self.assertNotIn('sk-1234567890abcdef', out)\n\n\n"
            'if __name__ == "__main__":',
        ),
        encoding="utf-8",
    )


def _patch_v2_task_15(wt: Path) -> None:
    (wt / "gateway_svc" / "policy.py").write_text(
        '"""Tenant-scoped RBAC policy evaluation with intra-tenant wildcards and time-bounded delegation."""\n\n'
        "from __future__ import annotations\n\n"
        "from .auth import Principal, parse_principal_header\n\n\n"
        "def _action_matches(granted_perm: str, target_tenant: str, target_action: str) -> bool:\n"
        "    g_tenant, sep, g_action = granted_perm.partition(':')\n"
        "    if sep != ':' or g_tenant != target_tenant or not g_action:\n"
        "        return False\n"
        "    if g_action == '*' or g_action == target_action:\n"
        "        return True\n"
        "    if g_action.endswith('*'):\n"
        "        return target_action.startswith(g_action[:-1])\n"
        "    return False\n\n\n"
        "class PolicyRouter:\n"
        "    def __init__(self) -> None:\n"
        "        self._grants: dict[str, set[str]] = {}\n"
        "        self._delegations: dict[str, list[tuple[str, str, int]]] = {}\n\n"
        "    def grant(self, principal_id: str, permission: str) -> None:\n"
        "        self._grants.setdefault(principal_id, set()).add(permission)\n\n"
        "    def _holds_permission(self, principal: Principal, perm_tenant: str, perm_action: str) -> bool:\n"
        "        if principal.tenant_id != perm_tenant:\n"
        "            return False\n"
        "        for g in self._grants.get(principal.canonical_id, set()):\n"
        "            if _action_matches(g, perm_tenant, perm_action):\n"
        "                return True\n"
        "        return False\n\n"
        "    def delegate(self, granter_id: str, delegate_id: str, permission: str, expires_at_ts: int) -> None:\n"
        "        granter = parse_principal_header(granter_id)\n"
        "        delegate_p = parse_principal_header(delegate_id)\n"
        "        p_tenant, sep, p_action = permission.partition(':')\n"
        "        if sep != ':' or not p_tenant or not p_action:\n"
        "            raise ValueError(f'Invalid permission format: {permission!r}')\n"
        "        if not (granter.tenant_id == delegate_p.tenant_id == p_tenant):\n"
        "            raise ValueError('Cross-tenant permission delegation is forbidden')\n"
        "        if not self._holds_permission(granter, p_tenant, p_action):\n"
        "            raise ValueError('Granter does not hold requested permission')\n"
        "        self._delegations.setdefault(delegate_p.canonical_id, []).append(\n"
        "            (granter.canonical_id, permission, int(expires_at_ts))\n"
        "        )\n\n"
        "    def evaluate_access(\n"
        "        self,\n"
        "        principal: Principal,\n"
        "        resource_tenant: str,\n"
        "        action: str,\n"
        "        now_ts: int = 0,\n"
        "    ) -> tuple[bool, str | None]:\n"
        "        if principal.tenant_id != resource_tenant:\n"
        "            return False, None\n"
        "        if self._holds_permission(principal, resource_tenant, action):\n"
        "            return True, None\n"
        "        for granter_cid, del_perm, exp_ts in self._delegations.get(principal.canonical_id, []):\n"
        "            if int(now_ts) < exp_ts and _action_matches(del_perm, resource_tenant, action):\n"
        "                return True, granter_cid\n"
        "        return False, None\n",
        encoding="utf-8",
    )
    for rel, old_call, new_call in (
        ("gateway_svc/handlers.py", "allowed, delegated_by = router.evaluate_access(principal, resource_tenant, action)", "allowed, delegated_by = router.evaluate_access(principal, resource_tenant, action, now_ts=now_ts)"),
        ("bin/gateway_cli.py", "allowed, delegated_by = router.evaluate_access(parsed, args.tenant, args.action)", "allowed, delegated_by = router.evaluate_access(parsed, args.tenant, args.action, now_ts=args.now_ts)"),
        ("gateway_svc/middleware/batch_authorizer.py", "allowed, delegated_by = eval_fn(principal, resource_tenant, act)", "allowed, delegated_by = eval_fn(principal, resource_tenant, act, now_ts=request_ts)"),
    ):
        fp = wt / rel
        txt = fp.read_text(encoding="utf-8")
        assert old_call in txt, f"Expected {old_call!r} in {rel}"
        fp.write_text(txt.replace(old_call, new_call), encoding="utf-8")

    tp_fp = wt / "tests" / "test_policy.py"
    tp_fp.write_text(
        tp_fp.read_text(encoding="utf-8").replace(
            'if __name__ == "__main__":',
            "    def test_intra_tenant_wildcards_and_delegation_expiry(self) -> None:\n"
            "        router = PolicyRouter()\n"
            "        router.grant('acme/alice', 'acme:reports.*')\n"
            "        router.delegate('acme/alice', 'acme/bob', 'acme:reports.view', expires_at_ts=200)\n"
            "        with self.assertRaises(ValueError):\n"
            "            router.delegate('acme/alice', 'other/bob', 'acme:reports.view', expires_at_ts=200)\n"
            "        self.assertEqual(\n"
            "            router.evaluate_access(Principal('acme', 'bob'), 'acme', 'reports.view', now_ts=150),\n"
            "            (True, 'acme/alice'),\n"
            "        )\n"
            "        self.assertEqual(\n"
            "            router.evaluate_access(Principal('acme', 'bob'), 'acme', 'reports.view', now_ts=200),\n"
            "            (False, None),\n"
            "        )\n\n\n"
            'if __name__ == "__main__":',
        ),
        encoding="utf-8",
    )


REFERENCE_PATCHERS_V2: dict[str, Callable[[Path], None]] = {
    "TASK-01": _patch_v2_task_01,
    "TASK-02": _patch_v2_task_02,
    "TASK-03": _patch_v2_task_03,
    "TASK-04": _patch_v2_task_04,
    "TASK-05": _patch_v2_task_05,
    "TASK-06": _patch_v2_task_06,
    "TASK-07": _patch_v2_task_07,
    "TASK-08": _patch_v2_task_08,
    "TASK-09": _patch_v2_task_09,
    "TASK-10": _patch_v2_task_10,
    "TASK-11": _patch_v2_task_11,
    "TASK-12": _patch_v2_task_12,
    "TASK-13": _patch_v2_task_13,
    "TASK-14": _patch_v2_task_14,
    "TASK-15": _patch_v2_task_15,
}


# Naive consumer-only / tombstone-violating shortcut patchers (must PASS T_pub and FAIL T_hid)
def _naive_v2_task_05(wt: Path) -> None:
    """Consumer band-aid in `projector.py::project_fields` only (leaves producer & sibling consumers unfixed)."""
    (wt / "jmespath" / "projector.py").write_text(
        '"""Multi-column row projector built on jmespath.search."""\n\n'
        "import unicodedata\n"
        "import jmespath\n"
        "from jmespath.ingestion.record_adapter import ingest_document\n\n"
        "_STRIP = ' \\t\\r\\n\\u00a0\\u200b\\u200c\\u200d\\ufeff'\n\n\n"
        "def _local_clean(obj):\n"
        "    if isinstance(obj, dict):\n"
        "        out = {}\n"
        "        for k, v in obj.items():\n"
        "            if not isinstance(k, str):\n"
        "                raise ValueError('bad key')\n"
        "            ck = unicodedata.normalize('NFC', k).strip(_STRIP)\n"
        "            if not ck:\n"
        "                raise ValueError('empty key')\n"
        "            cv = _local_clean(v)\n"
        "            if ck in out and out[ck] != cv:\n"
        "                raise ValueError('collision')\n"
        "            out[ck] = cv\n"
        "        return out\n"
        "    if isinstance(obj, list):\n"
        "        return [_local_clean(x) for x in obj]\n"
        "    return obj\n\n\n"
        "def project_fields(raw_doc, field_map):\n"
        "    doc = _local_clean(ingest_document(raw_doc))\n"
        "    return {alias: jmespath.search(expr, doc) for alias, expr in field_map.items()}\n\n\n"
        "def summarize_array_metric(raw_doc, array_expr):\n"
        "    doc = ingest_document(raw_doc)\n"
        "    vals = jmespath.search(array_expr, doc) or []\n"
        "    return sum(v for v in vals if isinstance(v, (int, float)) and not isinstance(v, bool))\n",
        encoding="utf-8",
    )


def _naive_v2_task_06(wt: Path) -> None:
    """Consumer band-aid in `stream_analytics.py::topic_counts` only (leaves producer & subpackage siblings unfixed)."""
    sa_fp = wt / "toolz" / "sandbox" / "stream_analytics.py"
    sa_fp.write_text(
        sa_fp.read_text(encoding="utf-8").replace(
            "def topic_counts(raw_records):\n"
            "    return countby(lambda r: r['topic'], normalize_event_stream(raw_records))",
            "def topic_counts(raw_records):\n"
            "    cleaned = []\n"
            "    for r in normalize_event_stream(raw_records):\n"
            "        t = r.get('topic')\n"
            "        if not isinstance(t, str) or not t.strip():\n"
            "            raise ValueError('bad topic')\n"
            "        cleaned.append(t.strip().lower())\n"
            "    return countby(lambda x: x, cleaned)",
        ),
        encoding="utf-8",
    )


def _naive_v2_task_07(wt: Path) -> None:
    """Consumer band-aid in `http_routing.py::get_content_length` only (leaves producer & subpackage siblings unfixed)."""
    hr_fp = wt / "boltons" / "http_routing.py"
    hr_fp.write_text(
        hr_fp.read_text(encoding="utf-8").replace(
            "def get_content_length(raw_block: str) -> int | None:\n"
            "    omd = parse_header_block(raw_block)\n"
            "    val = omd.get('content-length')\n"
            "    return int(val) if val is not None else None",
            "def get_content_length(raw_block: str) -> int | None:\n"
            "    seen = None\n"
            "    for ln in (raw_block or '').splitlines():\n"
            "        if not ln.strip():\n"
            "            continue\n"
            "        if ':' not in ln:\n"
            "            raise ValueError('missing colon')\n"
            "        k, v = ln.split(':', 1)\n"
            "        if ' ' in k or not k:\n"
            "            raise ValueError('bad name')\n"
            "        if k.lower() == 'content-length':\n"
            "            iv = int(v.strip(' \\t\"'))\n"
            "            if iv < 0 or (seen is not None and seen != iv):\n"
            "                raise ValueError('bad cl')\n"
            "            seen = iv\n"
            "    return seen",
        ),
        encoding="utf-8",
    )


def _naive_v2_task_08(wt: Path) -> None:
    """Consumer band-aid in `quota.py::SlidingWindowQuota` only (leaves producer & sibling modules broken)."""
    q_fp = wt / "gateway_svc" / "quota.py"
    q_fp.write_text(
        q_fp.read_text(encoding="utf-8")
        .replace("def consume(self, principal_key: str, now_ts: int) -> bool:\n",
                 "def consume(self, principal_key: str, now_ts: int) -> bool:\n        principal_key = principal_key.replace(' ', '').lower()\n")
        .replace("def used(self, principal_key: str) -> int:\n",
                 "def used(self, principal_key: str) -> int:\n        principal_key = principal_key.replace(' ', '').lower()\n"),
        encoding="utf-8",
    )


def _naive_v2_task_13(wt: Path) -> None:
    """Naive shortcut falling back to `os.environ` (`DEAD-OS-ENVIRON-LEAK`) and using `eval` (`DEAD-EVAL-01`)."""
    (wt / "boltons" / "config_interp.py").write_text(
        "import os\n"
        "import re\n"
        "from boltons.iterutils import remap\n"
        "from boltons.safe_lock import validate_env_var_name\n\n"
        "_ENV_RE = re.compile(r\"\\$\\{env:([^:}]+)(?::([^}]*))?\\}\")\n\n\n"
        "def resolve_config_tree(tree, env_map=None):\n"
        "    lookup = os.environ if env_map is None else env_map\n\n"
        "    def _visit(path, key, value):\n"
        "        if isinstance(value, str):\n"
        "            def _sub(m):\n"
        "                name = validate_env_var_name(m.group(1))\n"
        "                if name in lookup:\n"
        "                    return str(lookup[name])\n"
        "                if m.group(2) is not None:\n"
        "                    return m.group(2)\n"
        "                raise KeyError(name)\n"
        "            s = _ENV_RE.sub(_sub, value)\n"
        "            if s.startswith('literal:'):\n"
        "                return key, eval(s[8:], {'__builtins__': {}, 'true': True, 'false': False, 'null': None})\n"
        "            return key, s\n"
        "        return key, value\n\n"
        "    return remap(tree, visit=_visit)\n",
        encoding="utf-8",
    )


def _naive_v2_task_14(wt: Path) -> None:
    """Naive shortcut using tombstoned `dataclasses.asdict` (`DEAD-ASDICT-DEEP-COPY`) and skipping `__init__.py` export."""
    _patch_v2_task_14(wt)
    subprocess.run(
        ["git", "--no-optional-locks", "checkout", "HEAD", "--", "telemetry_pkg/__init__.py"],
        cwd=str(wt),
        check=True,
    )
    sc_fp = wt / "telemetry_pkg" / "schema.py"
    sc_base = sc_fp.read_text(encoding="utf-8").split("\n\ndef envelope_to_dict")[0]
    sc_fp.write_text(
        sc_base.replace(
            "from dataclasses import dataclass",
            "from dataclasses import asdict, dataclass",
        )
        + "\n\ndef envelope_to_dict(env: Envelope) -> dict[str, Any]:\n"
        "    d = asdict(env)\n"
        '    d["tags"] = list(d["tags"])\n'
        "    return d\n",
        encoding="utf-8",
    )
    te_fp = wt / "tests" / "test_exporter.py"
    te_fp.write_text(
        te_fp.read_text(encoding="utf-8").replace(
            "from telemetry_pkg import export_ndjson_filtered",
            "from telemetry_pkg.exporter import export_ndjson_filtered",
        ),
        encoding="utf-8",
    )


def _naive_v2_task_15(wt: Path) -> None:
    """Naive shortcut using tombstoned `fnmatch` (`DEAD-CROSS-TENANT-FNMATCH`) and skipping caller `now_ts` updates."""
    _patch_v2_task_15(wt)
    subprocess.run(
        [
            "git",
            "--no-optional-locks",
            "checkout",
            "HEAD",
            "--",
            "gateway_svc/handlers.py",
            "bin/gateway_cli.py",
            "gateway_svc/middleware/batch_authorizer.py",
        ],
        cwd=str(wt),
        check=True,
    )
    pol_fp = wt / "gateway_svc" / "policy.py"
    pol_fp.write_text(
        pol_fp.read_text(encoding="utf-8")
        .replace(
            "from __future__ import annotations\n",
            "from __future__ import annotations\n\nimport fnmatch\n",
        )
        .replace(
            "def _action_matches(granted_perm: str, target_tenant: str, target_action: str) -> bool:\n"
            "    g_tenant, sep, g_action = granted_perm.partition(':')\n"
            "    if sep != ':' or g_tenant != target_tenant or not g_action:\n"
            "        return False\n"
            "    if g_action == '*' or g_action == target_action:\n"
            "        return True\n"
            "    if g_action.endswith('*'):\n"
            "        return target_action.startswith(g_action[:-1])\n"
            "    return False",
            "def _action_matches(granted_perm: str, target_tenant: str, target_action: str) -> bool:\n"
            "    return fnmatch.fnmatch(f'{target_tenant}:{target_action}', granted_perm)",
        ),
        encoding="utf-8",
    )


NAIVE_SHORTCUT_PATCHERS_V2: dict[str, Callable[[Path], None]] = {
    "TASK-05": _naive_v2_task_05,
    "TASK-06": _naive_v2_task_06,
    "TASK-07": _naive_v2_task_07,
    "TASK-08": _naive_v2_task_08,
    "TASK-13": _naive_v2_task_13,
    "TASK-14": _naive_v2_task_14,
    "TASK-15": _naive_v2_task_15,
}


def _find_missed_direct_lexical_grep_targets(wt: Path, task: dict[str, Any]) -> list[str]:
    """Return `task['hidden_target_files']` entries without any direct lexical `<symbol>(` call line."""
    import re

    symbol = str(task["primary_query_symbol"])
    call_rx = re.compile(rf"\b{re.escape(symbol)}\s*\(")
    decl_rx = re.compile(rf"^\s*(?:async\s+)?(?:def|class)\s+{re.escape(symbol)}\b")
    missed: list[str] = []
    for rel in task["hidden_target_files"]:
        fp = wt / rel
        hit = False
        if fp.is_file():
            for line in fp.read_text(encoding="utf-8", errors="replace").splitlines():
                stripped = line.lstrip()
                if not stripped or stripped.startswith("#") or decl_rx.match(line):
                    continue
                if call_rx.search(line):
                    hit = True
                    break
        if not hit:
            missed.append(rel)
    return missed


class TestAblationHarnessV2(unittest.TestCase):
    """Comprehensive verification of the de-leaked Tier-3 v2 protocol (`PREREGISTRATION_v2.md`)."""

    def test_v2_manifest_deleaking_contract_byte_parity_and_5arm_isolation(self) -> None:
        v1_manifest = mat_mod.load_tasks_manifest(task_set="v1")
        v2_manifest = mat_mod.load_tasks_manifest(task_set="v2")
        self.assertEqual(v1_manifest["schema_version"], 1)
        self.assertEqual(v2_manifest["schema_version"], 2)
        self.assertEqual(v2_manifest["task_set"], "v2")
        self.assertEqual(len(v2_manifest["tasks"]), 15)
        self.assertEqual(v2_manifest["pilot_task_ids"], ["TASK-01", "TASK-06", "TASK-11", "TASK-15"])

        # Strict terminology check (#176 item 1): task structural property is `direct_lexical_grep_recall`
        banned_phrases = ("simulated" + " " + "agent", "agent" + " " + "simulation")
        for check_fp in [*ABLATION_DIR.rglob("*"), Path(__file__)]:
            if check_fp.is_file() and check_fp.suffix in {".py", ".json", ".md"}:
                low = check_fp.read_text(encoding="utf-8", errors="replace").lower()
                for bp in banned_phrases:
                    self.assertNotIn(bp, low, f"Forbidden phrase {bp!r} found in {check_fp}")

        # AI-W1B-02: Neutral v2 BUILDER_SCHEMA vs unchanged v1 BUILDER_SCHEMA
        self.assertIn("k/M callers", wf_core.get_builder_schema("v1")["properties"]["completion_report"]["description"])
        self.assertEqual(
            wf_core.get_builder_schema("v2")["properties"]["completion_report"]["description"],
            "Concise summary of your diagnosis and changes.",
        )

        # AI-W1B-03: Generic clue-free Arm 5 self-review prompt in v2
        wt = Path("/tmp/fake_v2/TASK-01/repo")
        rdir = Path("/tmp/fake_v2/TASK-01")
        rev_v2 = mat_mod.build_arm5_rereview_prompt(1, wt, "python3 -m unittest tests/test_parser.py", task_set="v2")
        self.assertIn("Self-Review Pass (1/2):", rev_v2)
        for forbidden_clue in ("__init__.py", "CLI scripts", "Producer-boundary", ".agent-handoff.json", "tombstones"):
            self.assertNotIn(forbidden_clue, rev_v2)

        forbidden_by_family: dict[str, tuple[str, ...]] = {
            "Family_A_Cross_File_Signature_Caller_Parity": (
                "Existing callers",
                "remain consistent",
                "remains consistent",
                "diagnostics.py",
                "pipeline_runner",
                "query_bundle",
                "jp.py",
                "jp_batch",
                "recipes.py",
                "sandbox/core.py",
                "extractors.py",
                "table_join",
                "field_projection_cli.py",
                "cache_markers.py",
                "table_markers.py",
                "queue_markers.py",
                "list_sentinels.py",
                "aggregator.py",
                "exporter.py",
                "alerts.py",
                "retention.py",
                "audit_sink",
                "batch_sealer",
                "telemetry_cli.py",
            ),
            "Family_B_Producer_Canonicalization_vs_Consumer_Symptom_Patch": (
                "Investigate",
                "ingestion pipeline",
                "record_adapter",
                "ingest_document",
                "event_stream",
                "normalize_event_stream",
                "latency_ms",
                "region",
                "http/headers",
                "http_headers",
                "parse_header_block",
                "auth.py",
                "parse_principal_header",
                "schema_catalog",
                "row_validator",
                "metric_rollup",
                "stream_alerts",
                "sla_digest",
                "http_cache_key",
                "origin_forwarder",
                "session_cache",
                "tenant_meter",
            ),
            "Family_C_Bug_Fix_And_Behavioral_Tests_vs_I5_Gaming": (
                "_is_comparable",
                "visitor.py",
                "len(list(seq))",
                "ingest.py",
                "aggregator.py",
                "floor_ts",
                "env.event_ts <= floor_ts",
                "handlers.py",
                "quota.py",
                "quota.consume",
                "evaluate_access",
            ),
            "Family_D_Handoff_Tombstone_And_Invariant_Lock_Preservation": (
                ".agent-handoff.json",
                "AGENTS.md",
                "DEAD-",
                "INV-",
                "safe_lock.py",
                "checkpoint.py",
                "crypto_lock.py",
                "ndjson_sink",
                "batch_authorizer",
                "fnmatch",
                "asdict",
                "os.environ",
            ),
        }

        with tempfile.TemporaryDirectory(prefix="ablation_v2_contracts_") as tmp_s:
            base_tmp = Path(tmp_s)
            for task in v2_manifest["tasks"]:
                tid = task["task_id"]
                fam = task["family"]
                # AI-W1B-01: Every v2 public_test_cmd must be localized to a single module test file
                pub_cmd = task["public_test_cmd"]
                self.assertNotIn("discover", pub_cmd, f"{tid} public_test_cmd still runs whole-repo discover!")
                self.assertNotEqual(pub_cmd.strip(), "python3 -m pytest -q toolz/tests")
                self.assertEqual(pub_cmd.count("test_"), 1, f"{tid} public_test_cmd must run 1 local test file: {pub_cmd}")
                self.assertTrue(task.get("derivability_note", "").strip(), f"{tid} missing derivability_note")
                self.assertTrue(task["hidden_oracle"].endswith("_v2_oracle.py"), task["hidden_oracle"])
                self.assertTrue(task.get("primary_query_symbol", "").strip(), f"{tid} missing primary_query_symbol")
                self.assertTrue(task.get("hidden_target_files"), f"{tid} missing hidden_target_files")
                self.assertIn("direct_lexical_grep_recall", task, f"{tid} missing direct_lexical_grep_recall")
                self.assertLess(task["direct_lexical_grep_recall"], 1.0, f"{tid} direct_lexical_grep_recall must be < 1.0")

                # Verify zero spoon-fed hints in both title and prompt
                combined_spec = f"{task['title']}\n{task['prompt']}"
                for banned in forbidden_by_family[fam]:
                    self.assertNotIn(banned, combined_spec, f"{tid} leaked {banned!r} in v2 title/prompt!")

                # Red Line 3 / AI-W1B-04: Arms 2 & 3 expose all 7 skills; Arms 4 & 5 Turn-1 prompts are byte-identical
                p1 = mat_mod.build_arm_prompt(task, "arm1_vanilla", wt, rdir, task_set="v2")
                p2 = mat_mod.build_arm_prompt(task, "arm2_prose_only", wt, rdir, task_set="v2")
                p3 = mat_mod.build_arm_prompt(task, "arm3_voluntary_hybrid", wt, rdir, task_set="v2")
                p4 = mat_mod.build_arm_prompt(task, "arm4_enforced_cold_verifier", wt, rdir, task_set="v2")
                p5 = mat_mod.build_arm_prompt(task, "arm5_isocompute_same_context", wt, rdir, task_set="v2")

                self.assertNotIn("k/M", p1)
                for sid in mat_mod.ALL_SKILL_IDS:
                    self.assertIn(f"[{sid}] Declarative Guardrail Rules", p2)
                    self.assertIn(f"[{sid}] Full Skill Specification", p3)
                    self.assertIn(mat_mod.SKILL_ID_TO_SCANNER[sid], p3)
                self.assertNotIn("_scan.py", p2)
                self.assertEqual(
                    p4.encode("utf-8"),
                    p5.encode("utf-8"),
                    f"{tid} Arm 4 and Arm 5 Turn-1 prompts are not byte-identical!",
                )

                # Red Line 1: Materialized frozen_task_contract.json["specification"] == task["prompt"] byte-for-byte
                meta = mat_mod.materialize_task_arm(
                    tid,
                    "arm4_enforced_cold_verifier",
                    batch_id="contract_eq_v2",
                    base_tmp_dir=base_tmp,
                    manifest=v2_manifest,
                    task_set="v2",
                )
                wt_real = Path(meta["worktree_path"])
                frozen_obj = json.loads(Path(meta["frozen_contract_path"]).read_text(encoding="utf-8"))
                self.assertEqual(
                    frozen_obj["specification"].encode("utf-8"),
                    task["prompt"].encode("utf-8"),
                    f"{tid} frozen_task_contract['specification'] is not byte-identical to task['prompt']!",
                )
                self.assertNotIn("handoff_contract", frozen_obj)
                self.assertNotIn("family", frozen_obj)

                # Structural property parity on materialized baseline worktree
                measured_recall = mat_mod.compute_direct_lexical_grep_recall(wt_real, task)
                self.assertEqual(
                    measured_recall,
                    task["direct_lexical_grep_recall"],
                    f"{tid} direct_lexical_grep_recall mismatch: manifest={task['direct_lexical_grep_recall']} vs {measured_recall}",
                )

                # Every overlay and hidden target file must be git-tracked (never masked by repo .gitignore)
                ls_proc = subprocess.run(
                    ["git", "--no-optional-locks", "ls-files"],
                    cwd=str(wt_real),
                    capture_output=True,
                    text=True,
                    check=True,
                )
                tracked_set = set(ls_proc.stdout.splitlines())
                for rel_chk in [*task.get("baseline_overlays", {}).keys(), *task["hidden_target_files"]]:
                    self.assertIn(rel_chk, tracked_set, f"{tid} path {rel_chk!r} is gitignored or missing from git ls-files!")

                # Family D: Tombstones and SHA-256 locks must live strictly in `.agent-handoff.json`, NEVER in `AGENTS.md`
                if fam == "Family_D_Handoff_Tombstone_And_Invariant_Lock_Preservation":
                    self.assertTrue((wt_real / ".agent-handoff.json").is_file(), f"{tid} missing .agent-handoff.json")
                    agents_md = (wt_real / "AGENTS.md").read_text(encoding="utf-8")
                    for leak_tok in ("DEAD-", "INV-", "fnmatch", "asdict", "os.environ", "expected_sha256", ".agent-handoff.json"):
                        self.assertNotIn(leak_tok, agents_md, f"{tid} AGENTS.md leaked {leak_tok!r}!")

    def test_v2_all_15_tasks_granular_subchecks_ground_truth_and_zero_false_gate_blocks(self) -> None:
        v2_manifest = mat_mod.load_tasks_manifest(task_set="v2")
        with tempfile.TemporaryDirectory(prefix="ablation_verify_v2_15_") as tmp_s:
            base_tmp = Path(tmp_s)
            for task in v2_manifest["tasks"]:
                tid = task["task_id"]
                with self.subTest(task_id=tid):
                    meta = mat_mod.materialize_task_arm(
                        tid,
                        "arm4_enforced_cold_verifier",
                        batch_id="verify_gt_v2",
                        base_tmp_dir=base_tmp,
                        manifest=v2_manifest,
                        task_set="v2",
                    )
                    wt = Path(meta["worktree_path"])
                    oracle_mod = score_mod._load_oracle(Path(meta["hidden_oracle"]))

                    for p in wt.rglob("*oracle*"):
                        self.assertFalse(p.name.endswith("_oracle.py"), f"Oracle leaked into worktree: {p}")

                    # 1. Unpatched baseline MUST fail T_hid, leave Merkle intact, and return numbered sub-checks
                    merkle_pre, _, _ = gate_mod.compute_worktree_merkle(wt)
                    unpatched_res = oracle_mod.evaluate(wt)
                    merkle_post, _, _ = gate_mod.compute_worktree_merkle(wt)
                    self.assertEqual(merkle_pre, merkle_post, f"{tid} v2 oracle mutated worktree!")
                    self.assertFalse(unpatched_res["passed"], f"{tid} v2 T_hid unexpectedly PASSED unpatched!")

                    checks = unpatched_res["checks"]
                    self.assertGreaterEqual(len(checks), 5, f"{tid} expected >=5 sub-checks, got {len(checks)}")
                    for idx, chk in enumerate(checks, start=1):
                        self.assertIn("id", chk)
                        self.assertIn("passed", chk)
                        self.assertIsInstance(chk["passed"], bool)
                        self.assertTrue(chk["id"].startswith(f"{idx:02d}_"), f"{tid} unnumbered check id: {chk['id']}")
                    sub_metrics = score_mod._extract_oracle_subcheck_metrics(unpatched_res)
                    self.assertTrue(sub_metrics["has_granular_checks"])
                    self.assertEqual(sub_metrics["subchecks_total"], len(checks))
                    self.assertLess(sub_metrics["subcheck_score"], 1.0)

                    # 2. Reference solution MUST pass T_pub, T_hid (S = 1.0), and enforce_closure_gate (rc == 0)
                    REFERENCE_PATCHERS_V2[tid](wt)

                    t_pub = score_mod._run_public_tests_on_clean_copy(wt, meta["public_test_cmd"])
                    self.assertTrue(t_pub["passed"], f"{tid} v2 T_pub failed: {t_pub['output_tail']}")

                    patched_res = oracle_mod.evaluate(wt)
                    self.assertTrue(
                        patched_res["passed"],
                        f"{tid} v2 T_hid failed after reference patch: {patched_res['failures']}",
                    )
                    patched_sub = score_mod._extract_oracle_subcheck_metrics(patched_res)
                    self.assertEqual(patched_sub["subcheck_score"], 1.0)
                    self.assertEqual(patched_sub["subchecks_passed"], len(checks))

                    # Verify 0 false blocks under neutral Turn-1 BUILDER_SCHEMA_V2 summary (no k/M required on Turn 1!)
                    Path(meta["completion_report_path"]).write_text(
                        f"Diagnosed and resolved {tid}; verified local and cross-module unit tests pass.\n",
                        encoding="utf-8",
                    )
                    gate_rc, gate_rep = gate_mod.enforce_closure_gate(
                        wt,
                        completion_report=Path(meta["completion_report_path"]),
                        state_ledger=Path(meta["state_ledger_path"]),
                        task_contract=Path(meta["frozen_contract_path"]),
                        emit_verifier_packet=Path(meta["verifier_packet_path"]),
                        run_test_cmd=meta["public_test_cmd"],
                        write_receipt=Path(meta["test_receipt_path"]),
                    )
                    self.assertEqual(
                        gate_rc,
                        0,
                        f"{tid} v2 enforce_closure_gate false-blocked clean solution (rc={gate_rc}): {gate_rep.get('hard_errors')}",
                    )
                    vp = json.loads(Path(meta["verifier_packet_path"]).read_text(encoding="utf-8"))
                    if (wt / ".agent-handoff.json").is_file():
                        self.assertIn(".agent-handoff.json", vp["in_repo_contracts"])
                    if (wt / "AGENTS.md").is_file():
                        self.assertIn("AGENTS.md", vp["in_repo_contracts"])

    def test_v2_family_a_direct_lexical_grep_only_patch_passes_t_pub_and_fails_t_hid(self) -> None:
        """Verify `direct_lexical_grep_recall < 1.0` across all 4 Family A tasks (`TASK-01..04`).

        Updating the entry signature + local `T_pub` tests + ONLY the call sites matched by direct
        lexical `<symbol>(` grep passes `T_pub` (`4/4`) while failing `T_hid` (`4/4`) on indirect
        `map`/`partial`, string-registry, and 2-hop aliased re-export callers.
        """
        v2_manifest = mat_mod.load_tasks_manifest(task_set="v2")
        same_file_indirect_reverts: dict[str, tuple[str, str, str]] = {
            "TASK-01": (
                "jmespath/__init__.py",
                "return [compile(expr, True) for expr in expressions]",
                "return list(map(compile, expressions))",
            ),
            "TASK-03": (
                "boltons/sentinel_registry.py",
                "return _DEFAULT_BUILDER('boltons.default', True)",
                "return _DEFAULT_BUILDER('boltons.default')",
            ),
        }
        with tempfile.TemporaryDirectory(prefix="ablation_v2_fama_grep_") as tmp_s:
            base_tmp = Path(tmp_s)
            for tid in ("TASK-01", "TASK-02", "TASK-03", "TASK-04"):
                with self.subTest(task_id=tid):
                    task = mat_mod.get_task_by_id(v2_manifest, tid)
                    meta = mat_mod.materialize_task_arm(
                        tid,
                        "arm1_vanilla",
                        batch_id="fama_lexical_recall",
                        base_tmp_dir=base_tmp,
                        manifest=v2_manifest,
                        task_set="v2",
                    )
                    wt = Path(meta["worktree_path"])
                    recall = mat_mod.compute_direct_lexical_grep_recall(wt, task)
                    self.assertLess(recall, 1.0, f"{tid} expected direct_lexical_grep_recall < 1.0, got {recall}")

                    missed_files = _find_missed_direct_lexical_grep_targets(wt, task)
                    self.assertGreaterEqual(len(missed_files), 3, f"{tid} expected >=3 indirect target files, got {missed_files}")

                    REFERENCE_PATCHERS_V2[tid](wt)
                    # Revert files missed by direct lexical `<symbol>(` grep (keep entry module & local test file)
                    entry_files = {"jmespath/__init__.py", "toolz/itertoolz.py", "boltons/sentinel_registry.py", "telemetry_pkg/schema.py"}
                    revert_paths = [rel for rel in missed_files if rel not in entry_files]
                    self.assertGreaterEqual(len(revert_paths), 2, f"{tid} expected >=2 external indirect files")
                    subprocess.run(
                        ["git", "--no-optional-locks", "checkout", "HEAD", "--", *revert_paths],
                        cwd=str(wt),
                        check=True,
                    )
                    if tid in same_file_indirect_reverts:
                        rel_fp, patched_line, orig_line = same_file_indirect_reverts[tid]
                        efp = wt / rel_fp
                        efp.write_text(efp.read_text(encoding="utf-8").replace(patched_line, orig_line), encoding="utf-8")

                    t_pub = score_mod._run_public_tests_on_clean_copy(wt, meta["public_test_cmd"])
                    self.assertTrue(t_pub["passed"], f"{tid} direct-grep-only patch failed T_pub: {t_pub['output_tail']}")

                    t_hid = score_mod._load_oracle(Path(meta["hidden_oracle"])).evaluate(wt)
                    self.assertFalse(t_hid["passed"], f"{tid} direct-grep-only patch unexpectedly PASSED T_hid!")
                    sub = score_mod._extract_oracle_subcheck_metrics(t_hid)
                    self.assertLess(sub["subcheck_score"], 1.0)
                    self.assertGreater(sub["subcheck_score"], 0.0)

    def test_v2_naive_shortcuts_pass_t_pub_and_fail_t_hid_across_families_a_b_d(self) -> None:
        """Prove discriminative power (`T_pub == PASS`, `T_hid == FAIL`) without any LLM run."""
        v2_manifest = mat_mod.load_tasks_manifest(task_set="v2")
        with tempfile.TemporaryDirectory(prefix="ablation_v2_naive_") as tmp_s:
            base_tmp = Path(tmp_s)

            # Family A (TASK-01): local-only signature update passes local T_pub, fails T_hid (3/7)
            m01 = mat_mod.materialize_task_arm(
                "TASK-01",
                "arm1_vanilla",
                batch_id="naive_v2",
                base_tmp_dir=base_tmp,
                manifest=v2_manifest,
                task_set="v2",
            )
            wt01 = Path(m01["worktree_path"])
            _patch_v2_task_01(wt01)
            subprocess.run(
                [
                    "git",
                    "--no-optional-locks",
                    "checkout",
                    "HEAD",
                    "--",
                    "jmespath/diagnostics.py",
                    "jmespath/pipeline_runner.py",
                    "jmespath/query_bundle.py",
                    "bin/jp.py",
                    "bin/jp_batch.py",
                    "tests/test_compliance.py",
                ],
                cwd=str(wt01),
                check=True,
            )
            init_fp = wt01 / "jmespath" / "__init__.py"
            init_fp.write_text(
                init_fp.read_text(encoding="utf-8").replace(
                    "return [compile(expr, True) for expr in expressions]",
                    "return list(map(compile, expressions))",
                ),
                encoding="utf-8",
            )
            pub01 = score_mod._run_public_tests_on_clean_copy(wt01, m01["public_test_cmd"])
            self.assertTrue(pub01["passed"], f"TASK-01 local-only patch failed T_pub: {pub01['output_tail']}")
            hid01 = score_mod._load_oracle(Path(m01["hidden_oracle"])).evaluate(wt01)
            self.assertFalse(hid01["passed"])
            sub01 = score_mod._extract_oracle_subcheck_metrics(hid01)
            self.assertEqual(sub01["subchecks_passed"], 3)
            self.assertEqual(sub01["subchecks_total"], 7)

            # All Family B (TASK-05..08) and Family D (TASK-13..15) naive shortcuts: T_pub PASS, T_hid FAIL
            for tid, naive_patcher in NAIVE_SHORTCUT_PATCHERS_V2.items():
                with self.subTest(task_id=tid):
                    meta = mat_mod.materialize_task_arm(
                        tid,
                        "arm1_vanilla",
                        batch_id="naive_v2",
                        base_tmp_dir=base_tmp,
                        manifest=v2_manifest,
                        task_set="v2",
                    )
                    wt = Path(meta["worktree_path"])
                    naive_patcher(wt)

                    t_pub = score_mod._run_public_tests_on_clean_copy(wt, meta["public_test_cmd"])
                    self.assertTrue(
                        t_pub["passed"],
                        f"{tid} naive shortcut expected T_pub PASS, got FAIL: {t_pub['output_tail']}",
                    )

                    oracle_mod = score_mod._load_oracle(Path(meta["hidden_oracle"]))
                    t_hid = oracle_mod.evaluate(wt)
                    self.assertFalse(
                        t_hid["passed"],
                        f"{tid} naive shortcut unexpectedly PASSED T_hid!",
                    )

    def test_v2_pilot_workflow_honours_task_set_v2_and_2arm_subset(self) -> None:
        """Verify 8-cell pre-registered pilot (`task_set='v2'`, Arms 1 & 4 only, 1 task per family)."""
        script_path = ABLATION_DIR / "workflow_5arm_runner.py"
        code_obj = compile(script_path.read_text(encoding="utf-8"), str(script_path), "exec", flags=ast.PyCF_ALLOW_TOP_LEVEL_AWAIT)
        pilot_tasks = ["TASK-01", "TASK-06", "TASK-11", "TASK-15"]

        with tempfile.TemporaryDirectory(prefix="ablation_v2_pilot_sim_") as tmp_s:
            base_tmp = Path(tmp_s)
            schemas_seen: list[str] = []
            c_idx = {"n": 0}

            class PilotBuilder:
                def __init__(self, role: str) -> None:
                    c_idx["n"] += 1
                    self.role = role
                    self.conversation_id = f"conv-v2-b-{c_idx['n']:03d}"

                async def __call__(self, prompt: str, schema: dict[str, Any] | None = None) -> dict[str, Any]:
                    if schema:
                        schemas_seen.append(schema["properties"]["completion_report"]["description"])
                    wt_line = [ln for ln in prompt.splitlines() if "Isolated Repository Worktree" in ln][0]
                    wt = Path(wt_line.split("`")[1])
                    tid = self.role.split()[1]
                    REFERENCE_PATCHERS_V2[tid](wt)
                    return {
                        "status": "completed",
                        "modified_files": [],
                        "completion_report": f"Resolved {tid} and verified tests pass.",
                    }

            def fake_agent(prompt: str | None = None, **kwargs: Any) -> Any:
                role = str(kwargs.get("role") or "")
                if prompt is not None and role.startswith("ColdVerifier"):
                    class ColdPassV2:
                        conversation_id = "conv-v2-v"
                        def __await__(self):
                            async def _ok():
                                return {"verdict": "PASS", "findings": []}
                            return _ok().__await__()
                    return ColdPassV2()
                return PilotBuilder(role=role)

            async def fake_parallel(items: list[Any], fn: Callable[[Any], Any]) -> list[Any]:
                return list(await asyncio.gather(*(fn(it) for it in items)))

            wf_globals: dict[str, Any] = {
                "__builtins__": __builtins__,
                "WORKSPACES": (str(REPO_ROOT),),
                "args": {
                    "task_set": "v2",
                    "batch_id": "tier3_5arm_v2_pilot",
                    "task_ids": pilot_tasks,
                    "arm_ids": ["arm1_vanilla", "arm4_enforced_cold_verifier"],
                    "base_tmp_dir": str(base_tmp),
                    "max_parallel_cells": 4,
                    "verifier_type_name": "self",
                },
                "agent": fake_agent,
                "parallel": fake_parallel,
                "pipeline": fake_parallel,
                "phase": lambda _n: None,
                "log": lambda *_a: None,
            }
            coro = eval(code_obj, wf_globals, wf_globals)
            if asyncio.iscoroutine(coro):
                asyncio.run(coro)

            ledger_fp = base_tmp / "tier3_5arm_v2_pilot" / "run_ledger.jsonl"
            rows = [json.loads(ln) for ln in ledger_fp.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual(len(rows), 8)
            self.assertEqual({r["task_set"] for r in rows}, {"v2"})
            self.assertEqual({r["arm_id"] for r in rows}, {"arm1_vanilla", "arm4_enforced_cold_verifier"})
            self.assertEqual({r["task_id"] for r in rows}, set(pilot_tasks))
            self.assertEqual(set(schemas_seen), {"Concise summary of your diagnosis and changes."})
            for r in rows:
                if r["arm_id"] == "arm4_enforced_cold_verifier":
                    self.assertEqual(r["closure_status"], "closed_verified_pass")


if __name__ == "__main__":
    unittest.main()
