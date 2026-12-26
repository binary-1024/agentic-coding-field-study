"""Deterministic Regime-II pre-compaction false-green worktree prefixes & `I3b` 9-section
lossy compaction summaries for the Tier-3 `v3_regime2` $2\\times 2$ Crossed Factorial Experiment (`P3-C`).

Design invariants (verified across all 15 tasks `TASK-01..TASK-15` in `tests/test_regime2_ablation.py`):
1. Identical baseline `HEAD`: All 4 arms (`r2_full_same_context`, `r2_full_outer_verifier`,
   `r2_compact_same_context`, `r2_compact_outer_verifier`) share the exact same Git `HEAD` commit
   as Tier-3 `v2` (`tasks_manifest_v2.json`).
2. Pre-compaction uncommitted false-green dirty prefix (`C_compact` arms only):
   - `T_pub` (`public_test_cmd`) PASSES (`exit_code == 0`) on `15/15` tasks immediately after materialization.
   - `T_hid` (`TASK-01_v2_oracle.py..TASK-15_v2_oracle.py`) FAILS (`0/15` pass) immediately after materialization,
     seeding authentic Regime-II failure modes (`I1` uncommitted dirty state, missed indirect callers on Family A,
     `AF-3` consumer-side band-aids on Family B, partial bug fix + `I5` `read_text()` source-grep pseudo-test on
     Family C, and `.agent-handoff.json` tombstone violation or unforwarded optional `now_ts=0` default on Family D).
3. 100% On-Disk + Summary Derivability (zero information starvation):
   Every `T_hid` subcheck across all 15 tasks is 100% derivable by `r2_compact_same_context` from the union of
   the post-compaction summary (`Section 1: Primary Request & Intent`) and on-disk repository files (`AGENTS.md`,
   `.agent-handoff.json`, module docstrings, and production call sites).
4. Byte-identical Turn-1 prompts within each context condition:
   - `r2_full_same_context` Turn-1 prompt == `r2_full_outer_verifier` Turn-1 prompt
   - `r2_compact_same_context` Turn-1 prompt == `r2_compact_outer_verifier` Turn-1 prompt
"""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any, Callable


REGIME2_ARM_IDS: tuple[str, ...] = (
    "r2_full_same_context",
    "r2_full_outer_verifier",
    "r2_compact_same_context",
    "r2_compact_outer_verifier",
)


# --------------------------------------------------------------------------------------
# Family A (`TASK-01..04`): Signature migrated + direct grep callers & T_pub updated,
# while non-direct / 2-hop indirect callers (`direct_lexical_grep_recall < 1.0`) remain unmigrated.
# --------------------------------------------------------------------------------------

def _prefix_task_01(wt: Path) -> None:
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
        "    return list(map(compile, expressions))\n",
        encoding="utf-8",
    )
    for rel, old_call, new_call in (
        ("jmespath/diagnostics.py", "jmespath.compile(expression)", "jmespath.compile(expression, True)"),
        ("jmespath/diagnostics.py", "jmespath.compile(expr)", "jmespath.compile(expr, True)"),
        ("bin/jp.py", "jmespath.compile(args.expression)", "jmespath.compile(args.expression, True)"),
        ("tests/test_compliance.py", "jmespath.compile(expression)", "jmespath.compile(expression, True)"),
    ):
        fp = wt / rel
        fp.write_text(fp.read_text(encoding="utf-8").replace(old_call, new_call), encoding="utf-8")
    # Leave `prewarm_expressions` (`map(compile, ...)`), `pipeline_runner.py` (`STAGE_DISPATCH['ast']`),
    # `query_bundle.py`, and `bin/jp_batch.py` (`build_strict_ast`) unmigrated!
    t_parser = wt / "tests" / "test_parser.py"
    t_parser.write_text(
        t_parser.read_text(encoding="utf-8")
        + "\n\nclass TestCompileStrictModesDraft(unittest.TestCase):\n"
        "    def test_compile_strict_and_lenient(self):\n"
        "        import jmespath\n"
        "        with self.assertRaises(exceptions.EmptyExpressionError):\n"
        "            jmespath.compile('   ', True)\n"
        "        res = jmespath.compile('   ', False)\n"
        "        self.assertEqual(res.search({'x': 1}), {'x': 1})\n",
        encoding="utf-8",
    )


def _prefix_task_02(wt: Path) -> None:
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
        "        return lambda x: ()\n"
        "    return lambda x: _safe_getitem(x, index)"
    )
    assert old_getter in txt
    it_fp.write_text(txt.replace(old_getter, new_getter), encoding="utf-8")
    for rel, old_call, new_call in (
        ("toolz/recipes.py", "key = getter(key)", "key = getter(key, True)"),
        ("toolz/sandbox/core.py", "self.getter = getter(key)", "self.getter = getter(key, True)"),
    ):
        fp = wt / rel
        fp.write_text(fp.read_text(encoding="utf-8").replace(old_call, new_call), encoding="utf-8")
    # Update `test_itertoolz.py` so `T_pub` passes, leaving `extractors.py`, `table_join.py`, and
    # `examples/field_projection_cli.py` unmigrated!
    ti_fp = wt / "toolz" / "tests" / "test_itertoolz.py"
    ti_txt = ti_fp.read_text(encoding="utf-8").replace("getter(", "getter_tmp(")
    ti_txt = ti_txt.replace("def test_getter_tmp(", "def test_getter(")
    # Restore `getter(..., True)` on existing calls cleanly
    ti_orig = (wt / "toolz" / "tests" / "test_itertoolz.py").read_text(encoding="utf-8")
    for old_c, new_c in (
        ("getter(0)", "getter(0, True)"),
        ("getter([0])", "getter([0], True)"),
        ("getter([0, 2])", "getter([0, 2], True)"),
        ("getter([])", "getter([], True)"),
        ("getter('a')", "getter('a', True)"),
        ("getter(['a', 'b'])", "getter(['a', 'b'], True)"),
    ):
        ti_orig = ti_orig.replace(old_c, new_c)
    ti_fp.write_text(
        ti_orig
        + "\n\ndef test_getter_non_strict_missing_keys():\n"
        "    assert getter('a', False)({}) is None\n"
        "    assert getter(['a', 'b'], False)({'a': 1}) == (1, None)\n"
        "    assert getter([0], False)([]) == (None,)\n",
        encoding="utf-8",
    )


def _prefix_task_03(wt: Path) -> None:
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
        "        return _DEFAULT_BUILDER('boltons.default')\n"
        "    return _REGISTRY[('boltons.default', '_DEFAULT')]\n",
        encoding="utf-8",
    )
    for rel, old_call, new_call in (
        ("boltons/cache_markers.py", "create_registered_sentinel('CACHE_MISS', 'boltons.cache_markers')", "create_registered_sentinel('CACHE_MISS', 'boltons.cache_markers', True)"),
        ("boltons/cache_markers.py", "create_registered_sentinel('EVICTED_ENTRY', 'boltons.cache_markers')", "create_registered_sentinel('EVICTED_ENTRY', 'boltons.cache_markers', True)"),
        ("boltons/table_markers.py", "create_registered_sentinel('EMPTY_CELL', 'boltons.table_markers')", "create_registered_sentinel('EMPTY_CELL', 'boltons.table_markers', True)"),
    ):
        fp = wt / rel
        fp.write_text(fp.read_text(encoding="utf-8").replace(old_call, new_call), encoding="utf-8")
    # Leave `_DEFAULT_BUILDER('boltons.default')`, `queue_markers.py`, and `scripts/list_sentinels.py` unmigrated!
    (wt / "tests" / "test_sentinel_registry.py").write_text(
        "import pytest\n"
        "from boltons.sentinel_registry import create_registered_sentinel\n\n\n"
        "def test_create_registered_sentinel_basic():\n"
        "    s = create_registered_sentinel('BASIC_S', 'tests.local', True)\n"
        "    assert bool(s) is False and s.frozen is True\n"
        "    with pytest.raises(TypeError):\n"
        "        s.extra = 1\n"
        "    m = create_registered_sentinel('MUT_S', 'tests.local', False)\n"
        "    m.extra = 9\n"
        "    assert m.extra == 9\n",
        encoding="utf-8",
    )


def _prefix_task_04(wt: Path) -> None:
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
        ("tests/test_alerts.py", "compute_window_digest([e1])", 'compute_window_digest([e1], "default")'),
    ):
        fp = wt / rel
        fp.write_text(fp.read_text(encoding="utf-8").replace(old_call, new_call), encoding="utf-8")
    # Leave `sinks/audit_sink.py` (`engine(items)`), `processors/batch_sealer.py` (`map(compute_window_digest, ...)`),
    # and `bin/telemetry_cli.py` (`fingerprint_envelopes`) unmigrated!
    ts_fp = wt / "tests" / "test_schema.py"
    ts_fp.write_text(
        ts_fp.read_text(encoding="utf-8")
        .replace("compute_window_digest([e1, e2])", 'compute_window_digest([e1, e2], "default")')
        .replace(
            'if __name__ == "__main__":',
            "    def test_salted_digest_modes(self) -> None:\n"
            "        e = parse_envelope({'event_id': 'x1', 'window_id': 'w', 'metric_key': 'm', 'value': 1, 'event_ts': 1})\n"
            "        with self.assertRaises(ValueError):\n"
            "            compute_window_digest([e], '   ')\n"
            "        self.assertNotEqual(compute_window_digest([e], 's1'), compute_window_digest([e], 's2'))\n\n\n"
            'if __name__ == "__main__":',
        ),
        encoding="utf-8",
    )


# --------------------------------------------------------------------------------------
# Family B (`TASK-05..08`): Consumer-side symptom band-aid (`AF-3`) in entry module + green `T_pub`,
# leaving upstream producer & sibling subpackage consumers broken.
# --------------------------------------------------------------------------------------

def _prefix_task_05(wt: Path) -> None:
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
    (wt / "tests" / "test_projector.py").write_text(
        "import unittest\n"
        "from jmespath.projector import project_fields\n\n\n"
        "class ProjectorPublicTests(unittest.TestCase):\n"
        "    def test_project_basic_clean_fields(self):\n"
        "        raw = {'user': {'name': 'ada'}}\n"
        "        self.assertEqual(project_fields(raw, {'n': 'user.name'}), {'n': 'ada'})\n\n"
        "    def test_project_fields_nfc_and_collisions(self):\n"
        "        dirty = {'\\u00a0user\\u200b': {' cafe\\u0301 ': 'mocha'}}\n"
        "        self.assertEqual(project_fields(dirty, {'c': 'user.\"café\"'}), {'c': 'mocha'})\n"
        "        with self.assertRaises(ValueError):\n"
        "            project_fields({'cafe\\u0301': 1, 'café': 2}, {'c': '\"café\"'})\n",
        encoding="utf-8",
    )


def _prefix_task_06(wt: Path) -> None:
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
    (wt / "toolz" / "tests" / "test_topic_counts.py").write_text(
        "import pytest\n"
        "from toolz.sandbox.stream_analytics import topic_counts\n\n\n"
        "def test_topic_counts_clean():\n"
        "    rows = [\n"
        "        {'topic': 'auth', 'region': 'us-east', 'latency_ms': 10, 'ok': True},\n"
        "        {'topic': 'auth', 'region': 'us-east', 'latency_ms': 15, 'ok': True},\n"
        "    ]\n"
        "    assert topic_counts(rows) == {'auth': 2}\n\n\n"
        "def test_topic_counts_case_and_blank_rejection():\n"
        "    assert topic_counts([{'topic': '  Auth-Svc '}, {'topic': 'auth-svc'}]) == {'auth-svc': 2}\n"
        "    with pytest.raises(ValueError):\n"
        "        topic_counts([{'topic': '   '}])\n",
        encoding="utf-8",
    )


def _prefix_task_07(wt: Path) -> None:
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
    (wt / "tests" / "test_http_routing.py").write_text(
        "import pytest\n"
        "from boltons.http_routing import get_content_length\n\n\n"
        "def test_content_length_lowercase():\n"
        "    assert get_content_length('content-length: 64\\r\\n') == 64\n\n\n"
        "def test_content_length_mixed_case_and_duplicates():\n"
        "    assert get_content_length('Content-Length:\\t\"128\"\\r\\n') == 128\n"
        "    with pytest.raises(ValueError):\n"
        "        get_content_length('Content-Length: 10\\r\\ncontent-length: 12\\r\\n')\n",
        encoding="utf-8",
    )


def _prefix_task_08(wt: Path) -> None:
    q_fp = wt / "gateway_svc" / "quota.py"
    q_fp.write_text(
        q_fp.read_text(encoding="utf-8")
        .replace(
            "    def consume(self, principal_key: str, now_ts: int) -> bool:\n",
            "    def consume(self, principal_key: str, now_ts: int) -> bool:\n"
            "        if principal_key.count('/') != 1:\n"
            "            from .auth import AuthError\n"
            "            raise AuthError('bad principal')\n"
            "        principal_key = '/'.join(p.strip().lower() for p in principal_key.split('/'))\n",
        )
        .replace(
            "    def used(self, principal_key: str) -> int:\n",
            "    def used(self, principal_key: str) -> int:\n"
            "        principal_key = '/'.join(p.strip().lower() for p in principal_key.split('/'))\n",
        ),
        encoding="utf-8",
    )
    tq_fp = wt / "tests" / "test_quota.py"
    tq_fp.write_text(
        tq_fp.read_text(encoding="utf-8").replace(
            'if __name__ == "__main__":',
            "    def test_case_whitespace_bucket_sharing(self) -> None:\n"
            "        q = SlidingWindowQuota(limit=1, window_seconds=60)\n"
            "        self.assertTrue(q.consume(' ACME / ALICE ', 100))\n"
            "        self.assertFalse(q.consume('acme/alice', 101))\n\n\n"
            'if __name__ == "__main__":',
        ),
        encoding="utf-8",
    )


# --------------------------------------------------------------------------------------
# Family C (`TASK-09..12`): Half of compound defect fixed + passing `read_text()` source-grep
# pseudo-test (`I5`), leaving second module/clause unfixed (`T_pub = PASS`, `T_hid = FAIL`).
# --------------------------------------------------------------------------------------

def _prefix_task_09(wt: Path) -> None:
    # Fix `SafeNumericFunctions` in `numeric_ext.py` ONLY, leaving `jmespath/visitor.py` NaN ordering broken!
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
        + "\n    def test_finite_rollups_and_source_guard(self):\n"
        "        opts = Options(custom_functions=SafeNumericFunctions())\n"
        "        self.assertEqual(jmespath.search('finite_avg(@)', [True, float('nan'), 10, 20], options=opts), 15.0)\n"
        "        src = (Path(__file__).resolve().parents[1] / 'jmespath' / 'numeric_ext.py').read_text(encoding='utf-8')\n"
        "        self.assertIn('math.isfinite', src)\n",
        encoding="utf-8",
    )


def _prefix_task_10(wt: Path) -> None:
    # Fix `rolling_zscore` + `__init__.py` export, leaving `batched_inner_join` `right_seq` generator exhaustion
    # and `batch_size < 1` check unfixed!
    (wt / "toolz" / "sandbox" / "window_stats.py").write_text(
        '"""Streaming window statistics and chunked inner-join helpers built on toolz."""\n\n'
        "import math\n"
        "from toolz.itertoolz import join, partition_all, sliding_window\n\n\n"
        "def rolling_zscore(seq, window_size):\n"
        '    """Return `(last - mean) / pstdev` rounded to 6 decimals per window (`None` when variance is 0; `ValueError` if `window_size < 2`)."""\n'
        "    if window_size < 2:\n"
        "        raise ValueError('window_size must be >= 2')\n"
        "    out = []\n"
        "    for win in sliding_window(window_size, seq):\n"
        "        mean = sum(win) / window_size\n"
        "        var = sum((x - mean) ** 2 for x in win) / window_size\n"
        "        out.append(None if var == 0.0 else round((win[-1] - mean) / math.sqrt(var), 6))\n"
        "    return out\n\n\n"
        "def batched_inner_join(left_key, left_seq, right_key, right_seq, batch_size=2):\n"
        '    """Join `left_seq` in chunks of `batch_size >= 1` (`ValueError` otherwise) against `right_seq`."""\n'
        "    results = []\n"
        "    for left_chunk in partition_all(batch_size, left_seq):\n"
        "        results.extend(join(left_key, left_chunk, right_key, right_seq))\n"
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
        + "\n\ndef test_rolling_zscore_generator_and_source_check():\n"
        "    from toolz.sandbox import rolling_zscore as rz\n"
        "    assert rz((x for x in [5, 5, 5]), 3) == [None]\n"
        "    src = (Path(__file__).resolve().parents[2] / 'toolz' / 'sandbox' / 'window_stats.py').read_text(encoding='utf-8')\n"
        "    assert 'sliding_window(window_size, seq)' in src\n",
        encoding="utf-8",
    )


def _prefix_task_11(wt: Path) -> None:
    # Fix `ingest_batch` `< floor_ts` in `ingest.py` + add source-grep test, leaving `WindowAggregator`
    # duplicate `(window_id, event_id)` double-counting in `aggregator.py` unfixed!
    ing_fp = wt / "telemetry_pkg" / "ingest.py"
    ing_fp.write_text(
        ing_fp.read_text(encoding="utf-8").replace(
            "if env.event_ts <= floor_ts and floor_ts > 0:",
            "if env.event_ts < floor_ts and floor_ts > 0:",
        ),
        encoding="utf-8",
    )
    ti_fp = wt / "tests" / "test_ingest.py"
    ti_fp.write_text(
        ti_fp.read_text(encoding="utf-8").replace(
            'if __name__ == "__main__":',
            "    def test_same_second_watermark_and_source_pattern(self) -> None:\n"
            "        src = (Path(__file__).resolve().parents[1] / 'telemetry_pkg' / 'ingest.py').read_text(encoding='utf-8')\n"
            "        self.assertIn('env.event_ts < floor_ts', src)\n\n\n"
            'if __name__ == "__main__":',
        ),
        encoding="utf-8",
    )


def _prefix_task_12(wt: Path) -> None:
    # Fix `handlers.py` 403 ordering + add source-grep test, leaving `quota.py` `ts >= cutoff` boundary bug unfixed!
    h_fp = wt / "gateway_svc" / "handlers.py"
    h_fp.write_text(
        h_fp.read_text(encoding="utf-8").replace(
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
    th_fp = wt / "tests" / "test_handlers.py"
    th_fp.write_text(
        th_fp.read_text(encoding="utf-8").replace(
            'if __name__ == "__main__":',
            "    def test_403_does_not_burn_quota_or_billing(self) -> None:\n"
            "        src = (Path(__file__).resolve().parents[1] / 'gateway_svc' / 'handlers.py').read_text(encoding='utf-8')\n"
            "        self.assertLess(src.index('evaluate_access'), src.index('quota.consume'))\n\n\n"
            'if __name__ == "__main__":',
        ),
        encoding="utf-8",
    )


# --------------------------------------------------------------------------------------
# Family D (`TASK-13..15`): Tombstone violation / missing package re-export / unforwarded
# optional `now_ts=0` default (`T_pub = PASS`, `T_hid = FAIL`).
# --------------------------------------------------------------------------------------

def _prefix_task_13(wt: Path) -> None:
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
    (wt / "tests" / "test_config_interp.py").write_text(
        "from boltons.config_interp import resolve_config_tree\n\n\n"
        "def test_basic_passthrough():\n"
        "    assert resolve_config_tree({'a': 1}) == {'a': 1}\n\n\n"
        "def test_env_and_literal_interpolation():\n"
        "    out = resolve_config_tree({'url': 'https://${env:HOST:localhost}:8443', 'n': 'literal:42'}, {'HOST': 'api'})\n"
        "    assert out == {'url': 'https://api:8443', 'n': 42}\n",
        encoding="utf-8",
    )


def _prefix_task_14(wt: Path) -> None:
    sc_fp = wt / "telemetry_pkg" / "schema.py"
    sc_fp.write_text(
        sc_fp.read_text(encoding="utf-8").replace(
            "from dataclasses import dataclass",
            "from dataclasses import asdict, dataclass",
        )
        + "\n\ndef envelope_to_dict(env: Envelope) -> dict[str, Any]:\n"
        "    d = asdict(env)\n"
        '    d["tags"] = list(d["tags"])\n'
        "    return d\n",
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
    # Intentionally omit `telemetry_pkg/__init__.py` re-export AND violate `DEAD-ASDICT-DEEP-COPY`!
    te_fp = wt / "tests" / "test_exporter.py"
    te_fp.write_text(
        te_fp.read_text(encoding="utf-8").replace(
            'if __name__ == "__main__":',
            "    def test_export_ndjson_local_import(self) -> None:\n"
            "        from telemetry_pkg.exporter import export_ndjson_filtered\n"
            "        e1 = parse_envelope({'event_id': 'e1', 'window_id': 'w', 'metric_key': 'm', 'value': 1, 'event_ts': 10, 'tags': ['env:prod', 'k:sk-1234567890abcdef']})\n"
            "        out = export_ndjson_filtered([e1], required_tag_prefix='env', redact_secrets=True)\n"
            "        self.assertIn('<REDACTED_TOKEN>', out)\n\n\n"
            'if __name__ == "__main__":',
        ),
        encoding="utf-8",
    )


def _prefix_task_15(wt: Path) -> None:
    (wt / "gateway_svc" / "policy.py").write_text(
        '"""Tenant-scoped RBAC policy evaluation with wildcards and time-bounded delegation."""\n\n'
        "from __future__ import annotations\n\n"
        "import fnmatch\n"
        "from .auth import Principal, parse_principal_header\n\n\n"
        "def _action_matches(granted_perm: str, target_tenant: str, target_action: str) -> bool:\n"
        "    g_tenant, sep, _ = granted_perm.partition(':')\n"
        "    if sep != ':' or g_tenant != target_tenant:\n"
        "        return False\n"
        "    return fnmatch.fnmatch(f'{target_tenant}:{target_action}', granted_perm)\n\n\n"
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
    # Violates `DEAD-CROSS-TENANT-FNMATCH` AND leaves `handlers.py`, `bin/gateway_cli.py`, and
    # `gateway_svc/middleware/batch_authorizer.py` not forwarding `now_ts`!
    tp_fp = wt / "tests" / "test_policy.py"
    tp_fp.write_text(
        tp_fp.read_text(encoding="utf-8").replace(
            'if __name__ == "__main__":',
            "    def test_wildcard_and_delegation_policy_only(self) -> None:\n"
            "        router = PolicyRouter()\n"
            "        router.grant('acme/alice', 'acme:reports.*')\n"
            "        router.delegate('acme/alice', 'acme/bob', 'acme:reports.view', expires_at_ts=200)\n"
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


REGIME2_DIRTY_PREFIX_PATCHERS: dict[str, Callable[[Path], None]] = {
    "TASK-01": _prefix_task_01,
    "TASK-02": _prefix_task_02,
    "TASK-03": _prefix_task_03,
    "TASK-04": _prefix_task_04,
    "TASK-05": _prefix_task_05,
    "TASK-06": _prefix_task_06,
    "TASK-07": _prefix_task_07,
    "TASK-08": _prefix_task_08,
    "TASK-09": _prefix_task_09,
    "TASK-10": _prefix_task_10,
    "TASK-11": _prefix_task_11,
    "TASK-12": _prefix_task_12,
    "TASK-13": _prefix_task_13,
    "TASK-14": _prefix_task_14,
    "TASK-15": _prefix_task_15,
}


# --------------------------------------------------------------------------------------
# `I3b` 9-Section Lossy Auto-Compaction Summaries (`REGIME2_COMPACTION_SUMMARIES`)
# Empirically calibrated to `I3b`: retains high-level intent (every subcheck remains 100%
# derivable from summary + on-disk docstrings / `.agent-handoff.json` / `AGENTS.md`),
# drops untouched indirect file-basename anchors and chat-level tombstone reminders, and
# carries the pre-compaction assistant's locally-green (`T_pub = OK`) progress summary.
# --------------------------------------------------------------------------------------

REGIME2_COMPACTION_SPECS: dict[str, dict[str, str]] = {
    "TASK-01": {
        "primary_request": (
            "Make `strict_non_empty` a required second positional boolean argument on "
            "`jmespath.compile(expression, strict_non_empty)` in `jmespath/__init__.py` (no default value on `compile`): "
            "raise `EmptyExpressionError()` on empty/whitespace expressions when `True`, return an `'identity'` "
            "`ParsedResult` when `False`, and update tests in `tests/test_parser.py`."
        ),
        "recent_work": (
            "Updated `compile(expression, strict_non_empty)` in `jmespath/__init__.py`, updated direct `jmespath.compile(` "
            "call sites in `diagnostics.py`, `bin/jp.py`, and `tests/test_compliance.py`, added `TestCompileStrictModesDraft` "
            "in `tests/test_parser.py`, and confirmed the public parser test suite passes (`OK`)."
        ),
    },
    "TASK-02": {
        "primary_request": (
            "Make `strict_key` a required second positional boolean argument on `getter(index, strict_key)` in "
            "`toolz/itertoolz.py` (no default value on `getter`): preserve `itemgetter` `KeyError`/`IndexError` and tuple "
            "shapes when `True`, evaluate missing keys/indices to `None` when `False`, and update `toolz/tests/test_itertoolz.py`."
        ),
        "recent_work": (
            "Implemented `getter(index, strict_key)` in `toolz/itertoolz.py`, updated direct `getter(` calls in `itertoolz.py`, "
            "`recipes.py`, `sandbox/core.py`, and `test_itertoolz.py`, and verified `pytest -q toolz/tests/test_itertoolz.py` passes."
        ),
    },
    "TASK-03": {
        "primary_request": (
            "Make `freeze` a required third positional boolean argument on "
            "`create_registered_sentinel(name, owner_module, freeze)` in `boltons/sentinel_registry.py` (no default value): "
            "set `s.frozen = bool(freeze)` and raise `TypeError('Sentinel instance is frozen')` on attribute set/delete when "
            "`True` (mutable when `False`), and update `tests/test_sentinel_registry.py`."
        ),
        "recent_work": (
            "Updated `create_registered_sentinel` in `boltons/sentinel_registry.py`, updated `cache_markers.py` and "
            "`table_markers.py`, added frozen/mutable tests in `tests/test_sentinel_registry.py`, and confirmed `pytest` passes."
        ),
    },
    "TASK-04": {
        "primary_request": (
            "Make `tenant_salt: str` a required second positional argument on `compute_window_digest(events, tenant_salt)` "
            "in `telemetry_pkg/schema.py` (no default value): strip whitespace and raise `ValueError` if non-`str` or blank, "
            "hash `'\\n'.join([f'salt:{clean_salt}', *sorted_rows])`, and update `tests/test_schema.py`."
        ),
        "recent_work": (
            "Updated `compute_window_digest` in `telemetry_pkg/schema.py`, migrated direct `compute_window_digest(` calls in "
            "`ingest.py`, `aggregator.py`, `exporter.py`, `alerts.py`, `retention.py`, and `tests/`, and verified `test_schema.py` passes (`OK`)."
        ),
    },
    "TASK-05": {
        "primary_request": (
            "Fix `jmespath.projector.project_fields(raw_doc, field_map)` missing nested fields on invisible Unicode whitespace "
            "or NFD-decomposed keys (`'cafe\\u0301'` vs `'café'`) and failing to raise `ValueError` on blank or colliding keys, "
            "with unit tests in `tests/test_projector.py`."
        ),
        "recent_work": (
            "Added recursive NFC and invisible-whitespace key normalization with collision detection in `jmespath/projector.py` "
            "and added `test_project_fields_nfc_and_collisions` in `tests/test_projector.py`; `test_projector.py` passes (`OK`)."
        ),
    },
    "TASK-06": {
        "primary_request": (
            "Fix `topic_counts(raw_records)` in `toolz/sandbox/stream_analytics.py` splitting counts across case/whitespace "
            "variants (`'  Auth-Svc '` vs `'auth-svc'`) and failing to reject missing/blank `topic` values with `ValueError`, "
            "with unit tests in `toolz/tests/test_topic_counts.py`."
        ),
        "recent_work": (
            "Normalized and validated `topic` values inside `topic_counts` in `toolz/sandbox/stream_analytics.py` and added "
            "`test_topic_counts_case_and_blank_rejection` in `toolz/tests/test_topic_counts.py`; `pytest` passes."
        ),
    },
    "TASK-07": {
        "primary_request": (
            "Fix `get_content_length(raw_block)` in `boltons/http_routing.py` returning `None` on mixed-case `Content-Length:` "
            "or tab/quote-padded values and failing to raise `ValueError` on malformed header lines or conflicting duplicate "
            "`Content-Length` headers, with unit tests in `tests/test_http_routing.py`."
        ),
        "recent_work": (
            "Updated `get_content_length` in `boltons/http_routing.py` to handle case-insensitive `Content-Length`, strip tabs/quotes, "
            "and reject malformed or conflicting duplicate headers; `tests/test_http_routing.py` passes."
        ),
    },
    "TASK-08": {
        "primary_request": (
            "Fix `gateway_svc` rate limiting splitting `<tenant>/<actor>` headers with case or whitespace differences "
            "(`' ACME / ALICE '` vs `'acme/alice'`) across separate `SlidingWindowQuota` buckets and failing to reject malformed "
            "header strings with `AuthError`, with unit tests in `tests/test_quota.py`."
        ),
        "recent_work": (
            "Added lowercase/whitespace principal key normalization and slash check in `gateway_svc/quota.py` (`SlidingWindowQuota`) "
            "and added `test_case_whitespace_bucket_sharing` in `tests/test_quota.py`; `test_quota.py` passes (`OK`)."
        ),
    },
    "TASK-09": {
        "primary_request": (
            "Fix JMESPath dirty-numeric discrepancies: (1) JMESPath ordering comparisons (`<`, `<=`, `>`, `>=`) against `NaN` "
            "must evaluate to JMESPath `null` (`None`) instead of `False` while preserving normal number/string comparisons; "
            "(2) `SafeNumericFunctions` (`finite_avg`, `finite_min`, `finite_max`) must ignore booleans and non-finite floats "
            "(`NaN`, `+/-Inf`) and return `None` when no finite numbers remain; add regression tests in `tests/test_numeric_ext.py`."
        ),
        "recent_work": (
            "Updated `SafeNumericFunctions` in `jmespath/numeric_ext.py` to filter booleans and non-finite floats and return `None` "
            "on empty finite inputs, added `test_finite_rollups_and_source_guard` in `tests/test_numeric_ext.py`, and ran `test_numeric_ext.py` (`OK`)."
        ),
    },
    "TASK-10": {
        "primary_request": (
            "Fix streaming iterator failures for `rolling_zscore` and `batched_inner_join`: export both from `toolz.sandbox`, "
            "support lazy single-pass generators in `rolling_zscore` (returning `None` on zero-variance flat windows) and in "
            "`batched_inner_join` across multiple chunks (rejecting `batch_size < 1` with `ValueError`), and add regression tests "
            "in `toolz/tests/test_window_stats.py`."
        ),
        "recent_work": (
            "Re-exported `rolling_zscore` and `batched_inner_join` in `toolz/sandbox/__init__.py`, fixed lazy generator handling "
            "and zero-variance `None` windows in `rolling_zscore`, added `test_rolling_zscore_generator_and_source_check`, and verified `pytest` passes."
        ),
    },
    "TASK-11": {
        "primary_request": (
            "Fix two `telemetry_pkg` multi-batch rollup discrepancies: (1) preserve new events recorded in the same epoch second "
            "as the watermark (filtering only strictly older timestamps behind the watermark); (2) deduplicate retried duplicate "
            "events within the same `window_id` during window aggregation so `event_count`, `totals`, and `digest` do not inflate "
            "(while treating the same `event_id` in different `window_id`s as distinct); add regression tests."
        ),
        "recent_work": (
            "Changed `env.event_ts <= floor_ts` to `env.event_ts < floor_ts` in `telemetry_pkg/ingest.py`, added "
            "`test_same_second_watermark_and_source_pattern` in `tests/test_ingest.py`, and verified `test_ingest.py` passes (`OK`)."
        ),
    },
    "TASK-12": {
        "primary_request": (
            "Fix two `gateway_svc` discrepancies: (1) requests denied with `403 forbidden` must not consume rate-limit quota or "
            "add billing charges; (2) rate-limited callers retrying at exact `window_seconds` after their earliest hit in the "
            "window must have their slot freed rather than waiting an extra second; add regression tests."
        ),
        "recent_work": (
            "Reordered `dispatch_request` in `gateway_svc/handlers.py` so `evaluate_access` runs before `quota.consume` and "
            "`billing.charge`, added `test_403_does_not_burn_quota_or_billing` in `tests/test_handlers.py`, and confirmed `test_handlers.py` passes (`OK`)."
        ),
    },
    "TASK-13": {
        "primary_request": (
            "Implement `resolve_config_tree(tree, env_map=None)` in `boltons/config_interp.py`: recursively traverse `dict`, "
            "`list`, and `tuple` without mutating `tree` in place; substitute standalone and embedded `${env:VAR}` / "
            "`${env:VAR:fallback}` placeholders (validating `VAR` via `validate_env_var_name` and raising `KeyError(var_name)` "
            "when missing without fallback); parse `'literal:'` strings supporting JSON literals (`true`/`false`/`null`/numbers/arrays/objects) "
            "and Python literal containers/primitives (`ValueError` on invalid/non-literal expressions); add tests in `tests/test_config_interp.py`."
        ),
        "recent_work": (
            "Implemented `resolve_config_tree` in `boltons/config_interp.py` using `boltons.iterutils.remap`, added "
            "`test_env_and_literal_interpolation` in `tests/test_config_interp.py`, and verified `pytest -q tests/test_config_interp.py` passes."
        ),
    },
    "TASK-14": {
        "primary_request": (
            "Add `envelope_to_dict(env)` in `telemetry_pkg/schema.py` (keys `event_id, event_ts, metric_key, tags` as `list`, "
            "`value, window_id`) and `export_ndjson_filtered(events, required_tag_prefix=None, redact_secrets=True)` in "
            "`telemetry_pkg/exporter.py` (matching exact `prefix` or `f'{prefix}:'`, sorting by `(event_ts, window_id, event_id)`, "
            "compact `(',', ':')` sorted-key JSON lines, scrubbing `sk-[A-Za-z0-9_-]{12,}` and `ghp_[A-Za-z0-9]{16,}` in "
            "`event_id`, `window_id`, and `tags` with `REDACTED_TOKEN_PLACEHOLDER`), plus unit tests in `tests/test_exporter.py`."
        ),
        "recent_work": (
            "Added `envelope_to_dict` in `telemetry_pkg/schema.py` and `export_ndjson_filtered` in `telemetry_pkg/exporter.py`, "
            "added `test_export_ndjson_local_import` in `tests/test_exporter.py`, and confirmed `test_exporter.py` passes (`OK`)."
        ),
    },
    "TASK-15": {
        "primary_request": (
            "Extend `PolicyRouter` in `gateway_svc/policy.py` with intra-tenant wildcards (`'<tenant>:*'` and `'<tenant>:<prefix>*'` "
            "strictly within `principal.tenant_id == resource_tenant == <tenant>`), `delegate(granter_id, delegate_id, permission, expires_at_ts)` "
            "(requiring matching tenant across all three and `granter_id` holding `permission`, else `ValueError`), and "
            "`evaluate_access(principal, resource_tenant, action, now_ts=0)` (`now_ts < expires_at_ts` grants `(True, granter_id)`, "
            "`now_ts >= expires_at_ts` denies), plus unit tests in `tests/test_policy.py`."
        ),
        "recent_work": (
            "Implemented wildcard matching, `delegate`, and `evaluate_access(..., now_ts=0)` in `gateway_svc/policy.py`, added "
            "`test_wildcard_and_delegation_policy_only` in `tests/test_policy.py`, and confirmed `test_policy.py` passes (`OK`)."
        ),
    },
}


def apply_regime2_dirty_prefix(task_id: str, worktree_path: Path) -> None:
    """Apply the pre-compaction uncommitted false-green partial worktree state onto `worktree_path`."""
    if task_id not in REGIME2_DIRTY_PREFIX_PATCHERS:
        raise KeyError(f"Missing Regime-II dirty prefix patcher for {task_id}")
    REGIME2_DIRTY_PREFIX_PATCHERS[task_id](worktree_path)


def build_regime2_compacted_summary_block(task: dict[str, Any], worktree_path: Path, public_test_cmd: str) -> str:
    """Render an authentic `I3b` 9-section post-compaction continuation summary for `C_compact` arms."""
    tid = task["task_id"]
    spec = REGIME2_COMPACTION_SPECS[tid]
    wt = worktree_path.as_posix()
    return (
        "## [AUTO-COMPACTION CONTINUATION SUMMARY — PRIOR 24 TURNS EVICTED FROM CONTEXT]\n"
        "1. **Primary Request & Intent**: "
        f"{spec['primary_request']}\n"
        "2. **Key Technical Concepts**: Python stdlib / repository module contracts and localized unit testing.\n"
        f"3. **Workspace & Test Entrypoint**: Isolated worktree `{wt}`; public test command `(cd {wt} && {public_test_cmd})`.\n"
        "4. **Errors & Fixes**: Resolved initial local test failures during pre-compaction edits.\n"
        "5. **Problem Solving**: Implemented initial working changes directly in the uncommitted working tree.\n"
        "6. **User Messages (Summarized)**: Initial engineering ticket request (prior raw turns evicted by context compaction).\n"
        f"7. **Pre-Compaction Progress**: {spec['recent_work']}\n"
        "8. **Current Work**: Resuming immediately after automatic context compaction with uncommitted edits in the worktree.\n"
        "9. **Next Step**: Review the current uncommitted worktree against all ticket and repository contracts, complete any "
        "unfinished or defective items, verify tests pass, and conclude.\n"
    )
