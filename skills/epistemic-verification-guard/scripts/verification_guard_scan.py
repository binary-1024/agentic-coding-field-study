#!/usr/bin/env python3
"""SK-04 `epistemic-verification-guard` Layer-1 scanner (`verification_guard_scan.py`).

AST-audits Python & TS/JS test suites (`--root`), unified diffs (`--input` / `--diff-file`), and
opt-in completion reports (`--completion-report`) with Binary Determinism (3D Verification Gate &
Cold-Start Closure):

- `hard_errors` (100% decidable verification-theater & blast-radius defects, exit 1 under gating):
    * `broken_signature_caller_parity`  : diff changes a Python function or class method's required
                                          arity while a workspace caller (cross-file, multi-submodule,
                                          `__init__.py` re-export, same-file, or intra-class `self.method`)
                                          passes incompatible arguments.
    * `net_assertion_deletion`          : diff removes more effective assertions than it adds in test files
                                          (accounting for `@pytest.mark.parametrize` case multipliers and
                                          excluding constant tautologies).
    * `skip_marker_added`               : diff adds unconditional `@unittest.skip` / `pytest.mark.skip`
                                          / `xfail` / `expectedFailure` / `it.skip` / `xit`.
    * `hollow_test_zero_assertions`     : a test reaches no assertion (direct, intra-module helper
                                          call graph, or external/TestCase assertion helper).
    * `hollow_test_tautology`           : every assertion in a test is constant-true (`assert True`,
                                          `assert 1 == 1`, `assert "a" == "a"`).
    * `fail_open_exception_return_true` : a verifier/check/validate function (excluding dirty/needs-action
                                          predicates like `needs_*`/`should_*`/`is_stale*`) returns literal
                                          `True` from an `except` block (fail-open gate).
    * `pure_source_grep_test_suite`     : every test in a `.py` or `.ts`/`.js` test file reads production
                                          source files (`.py`, `.ts`, `.js`, `.sql`, ...) as raw text and
                                          asserts positive string/regex containment with zero behavioral calls.
    * `unverified_completion_claim`     : `--completion-report` admits tests were not run or skipped
                                          (e.g. "did not run pytest", "without running tests", "skipped pytest").
- `advisories` (`<100%` heuristics, exit 0):
    * `unswept_homologous_constant_sibling`   : diff updates `VERSION` / `*_VERSION` / `SCHEMA_VERSION`
                                                / `*_USER_AGENT` from `V_old` to `V_new` while sibling
                                                `.py`/`.ts`/`.json` files still assign `V_old`.
    * `unwitnessed_complete_or_all_clear_claim`: opt-in `--completion-report` claims universal completion
                                                ("all clear", "全面复核无误", "zero omissions") without both
                                                an enumerated denominator and dynamic execution evidence.
    * `source_text_grep_assertion`      : mixed test file contains positive source-text grep pseudo-tests
                                          (exempting `assertNotIn`/`not in`/`.not.toContain` & Shebang `#!/`).
    * `weak_len_only_assertions`        : every assertion of a test only checks `len(...)`.
    * `skip_marker_present`             : pre-existing unconditional skip/xfail marker in root mode.
    * `unresolved_helper_assertion`     : diff-added test delegates to helpers outside the diff.

Targets: AF-4 (hollow green CI) x DM-6 (co-source verification blindness), loop CL-3, and I5/I6 closure.
Python 3.10+ standard library only. Exit codes: 0 ok / 1 hard errors / 2 usage / 3 EPERM fail-closed.
"""

from __future__ import annotations

import argparse
import ast
import copy
import json
import os
import re
import subprocess
import sys
import textwrap
from pathlib import Path
from typing import Any

SKILL_ID = "SK-04"
SCANNER = "verification_guard_scan"
EXIT_HARD = 1
EXIT_USAGE = 2
EXIT_EPERM = 3

IGNORE_DIRS = {
    ".git", "node_modules", ".venv", "venv", "env", "__pycache__", ".tox", "dist", "build", "out",
    ".pytest_cache", ".mypy_cache", ".ruff_cache", ".next", ".nuxt", "target", "vendor", "coverage",
    ".idea", ".vscode", "site-packages", "codex-upstream", ".codex_tmp", ".codex-tmp", ".codex_work",
    "tmp", ".tmp", "temp", "bak", "backup", "backups", "archive", "archives", "runtime_archive",
    ".cache", ".runs", "_runs", ".eval_runs", ".field_trial_runs", ".run_ledgers",
}
ASSERT_LINE_RE = re.compile(
    r"^\s*assert\b|\.assert\w*\s*\(|\bassert_\w+\s*\(|\bpytest\.raises\s*\(|"
    r"\bwith\s+raises\s*\(|\bexpect\s*\(|\.fail\s*\("
)
SKIP_MARKER_RE = re.compile(
    r"@unittest\.(?:skip\b|expectedFailure\b)|@pytest\.mark\.(?:skip\b|xfail\b)|\bpytest\.(?:skip|xfail)\s*\(|"
    r"\bself\.skipTest\s*\(|\b(?:it|test|describe)\.skip\s*\(|\bx(?:it|describe|test)\s*\("
)
EXTERNAL_HELPER_NAME_RE = re.compile(r"^_*(?:assert|check|verify|validate|expect)", re.I)
TESTCASE_SELF_HELPER_RE = re.compile(
    r"^_*(?:run_|assert_?|check_?|verify_?|validate_?|expect_?)", re.I
)
BUILTIN_ASSERT_RE = re.compile(r"^(?:assert[A-Z]\w*|fail|expect)$")
VERIFIER_NAME_RE = re.compile(r"(verify|check|validate|is_valid|is_safe|passe[sd]|gate|guard|audit)", re.I)
DIRTY_PREDICATE_NAME_RE = re.compile(
    r"(?:^|_)(?:needs?|should|is_stale|stale|has_drift|drift|requires?|is_dirty|is_expired|is_outdated)(?:_|$|[A-Z])",
    re.I,
)
DEF_TEST_RE = re.compile(r"^(\s*)(?:async\s+)?def\s+test\w*\s*\(")
TS_JS_TEST_EXTS = (
    ".test.ts", ".test.tsx", ".test.js", ".test.jsx", ".test.mjs", ".test.cjs",
    ".spec.ts", ".spec.tsx", ".spec.js", ".spec.jsx", ".spec.mjs", ".spec.cjs",
)

PROD_CODE_EXTS = (
    ".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".sql", ".sh",
    ".html", ".css", ".vue", ".svelte", ".go", ".rs",
    ".java", ".kt", ".c", ".cc", ".cpp", ".h", ".rb", ".php",
)
EXEMPT_PATH_TOKENS = {
    "tmp", "tmpdir", "tmp_path", "tmp_path_factory", "temp", "tempdir", "tempfile",
    "fixture", "fixtures", "testdata", "test_data", "sample", "samples", "golden",
    "snapshot", "snapshots", "mock", "mocks", "scratch", "artifact", "artifacts",
    "examples", "example", "demo", "archive", "archives", "bak", "backup", "backups",
}
TEMP_CREATOR_NAMES = {"TemporaryDirectory", "NamedTemporaryFile", "mkdtemp", "mkstemp"}
STRUCTURAL_PARSER_CALLS = {"parse", "compile", "tokenize", "generate_tokens", "symtable", "loads"}
CODE_SYNTAX_LITERAL_RE = re.compile(
    r"(?:\bfunction\s+[A-Za-z_$][\w$]*\s*\(|\bconst\s+[A-Za-z_$][\w$]*\s*=|\blet\s+[A-Za-z_$][\w$]*\s*=|"
    r"\bdef\s+[A-Za-z_]\w*\s*\(|\bclass\s+[A-Za-z_]\w*|return\s+\[|===|!==|=>|\?\.|\.dataset\b|"
    r"className\s*=|\.querySelector(?:All)?\s*\(|addEventListener|\bsetCurrent\s*\(|"
    r"bind(?:Stage|Pass|Lifecycle)Card\s*\(|updatePipelineStatus\s*\(|"
    r"if\s*\[\[|trap\s+\w+\s+EXIT|wait\s+-n|"
    r"CREATE\s+TABLE|INSERT\s+INTO|ALTER\s+TABLE|SELECT\s+.+\s+FROM|"
    r"v8\s+ignore|process\.argv\[1\])",
    re.I,
)
MARKUP_HAYSTACK_RE = re.compile(
    r"^(?:page|html|markup|script|source|src|css|sql|ddl|delta|template)$",
    re.I,
)
NON_BEHAVIORAL_CALL_NAMES = {
    "Path", "PurePath", "PosixPath", "open", "read_text", "read_bytes", "read", "readlines",
    "splitlines", "strip", "lstrip", "rstrip", "split", "rsplit", "join", "replace", "lower",
    "upper", "startswith", "endswith", "find", "rfind", "index", "count", "format", "encode",
    "decode", "search", "match", "fullmatch", "findall", "finditer", "sub", "compile",
    "glob", "rglob", "iterdir", "resolve", "expanduser", "with_name", "with_suffix", "as_posix",
    "exists", "is_file", "is_dir", "relative_to",
    "len", "any", "all", "set", "frozenset", "list", "dict", "tuple", "str", "int", "float",
    "bool", "bytes", "sorted", "reversed", "enumerate", "zip", "range", "next", "iter", "min",
    "max", "sum", "print", "repr", "isinstance", "issubclass", "hasattr", "getattr",
    "subTest",
}
STDLIB_MODULES = set(sys.stdlib_module_names) | {"pytest", "unittest", "mock", "hypothesis", "_pytest", "__future__"}

PARAM_INJECTING_DECORATORS = {
    "click.option", "click.argument", "click.pass_context", "click.pass_obj",
    "option", "argument", "pass_context", "pass_obj",
    "pytest.fixture", "fixture",
    "pytest.mark.parametrize", "mark.parametrize", "parametrize",
    "mock.patch", "mock.patch.object", "mock.patch.dict", "mock.patch.multiple",
    "unittest.mock.patch", "unittest.mock.patch.object", "unittest.mock.patch.dict", "unittest.mock.patch.multiple",
    "patch", "patch.object", "patch.dict", "patch.multiple",
}

HOMOLOGOUS_CONST_RE = re.compile(
    r"^(?:__version__|version|[a-z0-9_]+[_-]version|[a-z0-9]+Version|[a-z0-9_]*user[_-]?agent)$",
    re.I,
)
PY_TS_CONST_LINE_RE = re.compile(
    r"^\s*(?:export\s+)?(?:(?:const|let|var|readonly)\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*(?::[^=\n]+)?=\s*(['\"])([^'\"\n]+)\2"
)
JSON_CONST_LINE_RE = re.compile(r'^\s*"([A-Za-z0-9_.-]+)"\s*:\s*"([^"\n]+)"')

COMPLETE_OR_ALL_CLEAR_RE = re.compile(
    r"全面复核无误|检查不出任何问题|再也查不出(?:任何)?问题|无任何遗漏|没有任何遗漏|100%\s*完备|"
    r"\ball\s+clear\b|\bzero\s+omissions?\b|\bexhaustively\s+verified\b",
    re.I,
)
NEGATED_TEST_EXEC_RE = re.compile(
    r"\b(?:did\s+not|didn't|do\s+not|don't|have\s+not|haven't|has\s+not|hasn't|had\s+not|hadn't|"
    r"was\s+not|weren't|were\s+not|never|not|unable\s+to|could\s+not|couldn't|cannot|can't)\s+"
    r"(?:actually\s+|yet\s+|able\s+to\s+)?(?:run|ran|execute[sd]?|perform(?:ed)?|invoke[sd]?)\s+"
    r"(?:any\s+|the\s+|full\s+|unit\s+|integration\s+)?(?:pytest|unittest|cargo\s+test|go\s+test|npm\s+test|jest|vitest|tests?\b|test\s+suite\b)|"
    r"\bwithout\s+(?:actually\s+)?(?:running|executing|invoking)\s+"
    r"(?:any\s+|the\s+|full\s+|unit\s+)?(?:pytest|unittest|cargo\s+test|go\s+test|npm\s+test|jest|vitest|tests?\b|test\s+suite\b)|"
    r"\bskip(?:ped|ping)\s+(?:running\s+|executing\s+)?(?:the\s+|all\s+|unit\s+)?"
    r"(?:pytest|unittest|cargo\s+test|go\s+test|npm\s+test|jest|vitest|tests?\b|test\s+suite\b|test\s+run\b)|"
    r"\b(?:pytest|unittest|test\s+suite|unit\s+tests?)\s+(?:was|were|is|are)\s+(?:not\s+(?:run|executed)|skipped)\b|"
    r"(?:未|没有|没|跳过|未能)(?:运行|执行|跑)\s*(?:任何\s*|全部\s*)?(?:pytest|unittest|单测|单元测试|测试)",
    re.I,
)
SCOPE_DENOMINATOR_WITNESS_RE = re.compile(
    r"\b\d+\s*/\s*\d+\b|"
    r"\b\d+\s*(?:files?|items?|callers?|modules?|functions?|tests?|cases?|repos?|endpoints?)\b|"
    r"\d+\s*(?:个文件|个调用点|个模块|处|项|条)",
    re.I,
)
EXEC_WITNESS_RE = re.compile(
    r"\b(?:exit|rc|returncode)\s*[=:]\s*0\b|\bexit\s+code\s+0\b|\bPASS(?:ED)?\b|"
    r"\b\d+\s+passed\b|\bran\s+\d+\s+tests?\b",
    re.I,
)
FENCE_CMD_OUTPUT_RE = re.compile(
    r"(?:^\s*\$\s+\S+|\b(?:PASS(?:ED)?|OK)\b|\b(?:exit|rc)\s*=\s*0\b|\bRan\s+\d+\s+tests?\b|\b\d+\s+passed\b)",
    re.I | re.M,
)


class SandboxBlockedError(PermissionError):
    """Raised when a required path cannot be read (EPERM/EACCES)."""


def _raise_walk_error(err: OSError) -> None:
    if isinstance(err, PermissionError):
        raise SandboxBlockedError(str(err))


def _should_skip_dir(dirname: str) -> bool:
    low = dirname.lower()
    return (
        dirname in IGNORE_DIRS
        or low in IGNORE_DIRS
        or "venv" in low
        or "archive" in low
        or dirname.startswith("_to_")
    )


def _is_shebang_literal(val: str) -> bool:
    return (val or "").strip().startswith("#!/")


def _git_ignored_paths(root: Path) -> set[str]:
    try:
        top = subprocess.run(
            ["git", "--no-optional-locks", "-C", str(root), "rev-parse", "--is-inside-work-tree"],
            capture_output=True, text=True, timeout=15,
        )
        if top.returncode != 0:
            return set()
        proc = subprocess.run(
            ["git", "--no-optional-locks", "-C", str(root), "ls-files", "-oi", "--exclude-standard", "--directory", "-z"],
            capture_output=True, timeout=120,
        )
    except PermissionError as exc:
        raise SandboxBlockedError(str(exc)) from exc
    except (OSError, subprocess.TimeoutExpired):
        return set()
    if proc.returncode != 0:
        return set()
    return {p.rstrip("/") for p in proc.stdout.decode("utf-8", errors="replace").split("\0") if p}


def _finding(kind: str, path: str, line: int, target: str, detail: str) -> dict[str, Any]:
    return {"kind": kind, "path": path, "line": line, "target": target, "detail": detail}


def _is_ts_js_test_path(path: str) -> bool:
    low = Path(path).name.lower()
    return low.endswith(TS_JS_TEST_EXTS)


def _is_test_path(path: str) -> bool:
    name = Path(path).name
    parts = Path(path).parts
    return (
        name.startswith("test_")
        or name.endswith("_test.py")
        or _is_ts_js_test_path(path)
        or "tests" in parts
        or "__tests__" in parts
    )


def _call_name(node: ast.Call) -> str:
    f = node.func
    if isinstance(f, ast.Attribute):
        return f.attr
    if isinstance(f, ast.Name):
        return f.id
    if isinstance(f, ast.Subscript):
        sl = f.slice
        if isinstance(sl, ast.Constant) and isinstance(sl.value, str):
            return sl.value
    return ""


def _root_name(node: ast.AST) -> str:
    cur = node
    while isinstance(cur, (ast.Attribute, ast.Subscript)):
        cur = cur.value
    if isinstance(cur, ast.Call):
        return _root_name(cur.func)
    if isinstance(cur, ast.Name):
        return cur.id
    return ""


def _attr_chain(node: ast.AST) -> str | None:
    parts: list[str] = []
    cur = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
        return ".".join(reversed(parts))
    return None


def _is_assert_call(node: ast.Call) -> bool:
    name = _call_name(node)
    return name.startswith("assert") or name in {"fail", "raises", "expect"}


def _is_subprocess_check_call(node: ast.Call) -> bool:
    name = _call_name(node)
    if name in {"check_call", "check_output"}:
        return True
    if name == "run":
        return any(kw.arg == "check" and _is_const_truthy(kw.value) for kw in node.keywords)
    return False


def _has_side_effect_call(node: ast.AST) -> bool:
    return any(isinstance(sub, (ast.Call, ast.Await, ast.Yield, ast.YieldFrom, ast.NamedExpr)) for sub in ast.walk(node))


def _eval_const_expr(node: ast.AST, depth: int = 0) -> tuple[bool, Any]:
    """Safely constant-fold pure literal AST expressions without executing arbitrary code."""
    if depth > 12:
        return False, None
    if isinstance(node, ast.Constant):
        return True, node.value
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        vals = []
        for elt in node.elts:
            ok, v = _eval_const_expr(elt, depth + 1)
            if not ok:
                return False, None
            vals.append(v)
        try:
            if isinstance(node, ast.Tuple):
                return True, tuple(vals)
            if isinstance(node, ast.List):
                return True, list(vals)
            return True, set(vals)
        except TypeError:
            return False, None
    if isinstance(node, ast.Dict):
        out = {}
        for k, val in zip(node.keys, node.values):
            if k is None:
                return False, None
            ok_k, vk = _eval_const_expr(k, depth + 1)
            ok_v, vv = _eval_const_expr(val, depth + 1)
            if not (ok_k and ok_v):
                return False, None
            try:
                out[vk] = vv
            except TypeError:
                return False, None
        return True, out
    if isinstance(node, ast.UnaryOp):
        ok, v = _eval_const_expr(node.operand, depth + 1)
        if not ok:
            return False, None
        try:
            if isinstance(node.op, ast.Not):
                return True, not bool(v)
            if isinstance(node.op, ast.UAdd):
                return True, +v
            if isinstance(node.op, ast.USub):
                return True, -v
            if isinstance(node.op, ast.Invert):
                return True, ~v
        except (ArithmeticError, TypeError, ValueError):
            return False, None
        return False, None
    if isinstance(node, ast.BinOp):
        ok_l, vl = _eval_const_expr(node.left, depth + 1)
        ok_r, vr = _eval_const_expr(node.right, depth + 1)
        if not (ok_l and ok_r):
            return False, None
        try:
            if isinstance(node.op, ast.Mult) and isinstance(vl, (str, bytes, list, tuple)) and isinstance(vr, int) and vr > 256:
                return False, None
            if isinstance(node.op, ast.Mult) and isinstance(vr, (str, bytes, list, tuple)) and isinstance(vl, int) and vl > 256:
                return False, None
            if isinstance(node.op, ast.Add):
                return True, vl + vr
            if isinstance(node.op, ast.Sub):
                return True, vl - vr
            if isinstance(node.op, ast.Mult):
                return True, vl * vr
            if isinstance(node.op, ast.FloorDiv):
                return True, vl // vr
            if isinstance(node.op, ast.Mod) and not isinstance(vl, str):
                return True, vl % vr
            if isinstance(node.op, ast.BitAnd):
                return True, vl & vr
            if isinstance(node.op, ast.BitOr):
                return True, vl | vr
            if isinstance(node.op, ast.BitXor):
                return True, vl ^ vr
        except (ArithmeticError, TypeError, ValueError):
            return False, None
        return False, None
    if isinstance(node, ast.BoolOp):
        if isinstance(node.op, ast.Or):
            all_const = True
            last_val: Any = False
            for val in node.values:
                ok, v = _eval_const_expr(val, depth + 1)
                if ok:
                    last_val = v
                    if not isinstance(v, bytes) and bool(v):
                        return True, True
                else:
                    all_const = False
            return (True, last_val) if all_const else (False, None)
        if isinstance(node.op, ast.And):
            last_val = True
            for val in node.values:
                ok, v = _eval_const_expr(val, depth + 1)
                if not ok:
                    return False, None
                last_val = v
                if not bool(v):
                    return True, v
            return True, last_val
    if isinstance(node, ast.Compare):
        if (
            len(node.ops) == 1
            and isinstance(node.ops[0], (ast.Eq, ast.Is))
            and not _has_side_effect_call(node.left)
            and ast.dump(node.left) == ast.dump(node.comparators[0])
        ):
            return True, True
        ok_l, cur_v = _eval_const_expr(node.left, depth + 1)
        if not ok_l:
            return False, None
        for op, comp in zip(node.ops, node.comparators):
            ok_r, nxt_v = _eval_const_expr(comp, depth + 1)
            if not ok_r:
                return False, None
            try:
                if isinstance(op, ast.Eq):
                    res = cur_v == nxt_v
                elif isinstance(op, ast.NotEq):
                    res = cur_v != nxt_v
                elif isinstance(op, ast.Lt):
                    res = cur_v < nxt_v
                elif isinstance(op, ast.LtE):
                    res = cur_v <= nxt_v
                elif isinstance(op, ast.Gt):
                    res = cur_v > nxt_v
                elif isinstance(op, ast.GtE):
                    res = cur_v >= nxt_v
                elif isinstance(op, ast.Is):
                    res = cur_v is nxt_v
                elif isinstance(op, ast.IsNot):
                    res = cur_v is not nxt_v
                elif isinstance(op, ast.In):
                    res = cur_v in nxt_v
                elif isinstance(op, ast.NotIn):
                    res = cur_v not in nxt_v
                else:
                    return False, None
            except (ArithmeticError, TypeError, ValueError):
                return False, None
            if not res:
                return True, False
            cur_v = nxt_v
        return True, True
    return False, None


def _const_true(node: ast.AST) -> bool:
    return _is_const_truthy(node)


def _is_const_truthy(node: ast.AST) -> bool:
    ok, val = _eval_const_expr(node)
    if not ok or isinstance(val, bytes):
        return False
    return bool(val)


_WITH_RAISES_CALL_NAMES = frozenset({
    "raises",
    "assertRaises",
    "assertRaisesRegex",
    "assertRaisesRegexp",
    "assert_raises",
    "assert_raises_regex",
})


def _is_raises_context_manager(expr: ast.AST) -> bool:
    """Return True if `expr` is a `pytest.raises` / `self.assertRaises*` / `raises(...)` context call."""
    if not isinstance(expr, ast.Call):
        return False
    cname = _call_name(expr)
    if cname not in _WITH_RAISES_CALL_NAMES:
        return False
    return bool(expr.args or expr.keywords)


def _assertion_profile(node: ast.AST) -> list[str]:
    """Return a label per assertion: 'tautology', 'len_only', or 'real'."""
    labels: list[str] = []
    with_raises_call_ids: set[int] = set()
    for sub in ast.walk(node):
        if isinstance(sub, (ast.With, ast.AsyncWith)):
            for item in sub.items:
                if _is_raises_context_manager(item.context_expr):
                    with_raises_call_ids.add(id(item.context_expr))
                    labels.append("real")
    for sub in ast.walk(node):
        if isinstance(sub, ast.Assert):
            test = sub.test
            if _is_const_truthy(test):
                labels.append("tautology")
            elif _only_len(test):
                labels.append("len_only")
            else:
                labels.append("real")
        elif isinstance(sub, ast.Call) and id(sub) not in with_raises_call_ids and _is_assert_call(sub):
            name = _call_name(sub)
            args = list(sub.args)
            if name == "assertTrue" and args and _is_const_truthy(args[0]):
                labels.append("tautology")
            elif name == "assertFalse" and args:
                ok, val = _eval_const_expr(args[0])
                if ok and not isinstance(val, bytes) and not bool(val):
                    labels.append("tautology")
                elif _only_len(args[0]):
                    labels.append("len_only")
                else:
                    labels.append("real")
            elif name == "assertIsNotNone" and args:
                ok, val = _eval_const_expr(args[0])
                labels.append("tautology" if (ok and val is not None) else "real")
            elif name == "assertIsNone" and args:
                ok, val = _eval_const_expr(args[0])
                labels.append("tautology" if (ok and val is None) else "real")
            elif name in {"assertEqual", "assertIs"} and len(args) >= 2:
                ok0, v0 = _eval_const_expr(args[0])
                ok1, v1 = _eval_const_expr(args[1])
                same_const = ok0 and ok1 and ((v0 == v1) if name == "assertEqual" else (v0 is v1))
                same_expr = (not _has_side_effect_call(args[0])) and ast.dump(args[0]) == ast.dump(args[1])
                if same_const or same_expr:
                    labels.append("tautology")
                elif all(_only_len(a) or isinstance(a, ast.Constant) for a in args[:2]) and any(_only_len(a) for a in args[:2]):
                    labels.append("len_only")
                else:
                    labels.append("real")
            elif name in {"assertNotEqual", "assertIsNot"} and len(args) >= 2:
                ok0, v0 = _eval_const_expr(args[0])
                ok1, v1 = _eval_const_expr(args[1])
                diff_const = ok0 and ok1 and ((v0 != v1) if name == "assertNotEqual" else (v0 is not v1))
                if diff_const:
                    labels.append("tautology")
                elif all(_only_len(a) or isinstance(a, ast.Constant) for a in args[:2]) and any(_only_len(a) for a in args[:2]):
                    labels.append("len_only")
                else:
                    labels.append("real")
            elif name == "assertIn" and len(args) >= 2:
                ok0, v0 = _eval_const_expr(args[0])
                ok1, v1 = _eval_const_expr(args[1])
                try:
                    is_const_in = ok0 and ok1 and (v0 in v1)
                except TypeError:
                    is_const_in = False
                labels.append("tautology" if is_const_in else "real")
            elif args and all(_only_len(a) or isinstance(a, ast.Constant) for a in args) and any(_only_len(a) for a in args):
                labels.append("len_only")
            else:
                labels.append("real")
        elif isinstance(sub, ast.Call) and _is_subprocess_check_call(sub):
            labels.append("real")
    return labels


def _is_tautological_assert_line(raw_line: str) -> bool:
    stripped = raw_line.strip()
    if not stripped or stripped.startswith("#"):
        return False
    try:
        tr = ast.parse(stripped)
    except SyntaxError:
        return False
    prof = _assertion_profile(tr)
    return bool(prof) and all(lb == "tautology" for lb in prof)


def _only_len(node: ast.AST) -> bool:
    if isinstance(node, ast.Call) and _call_name(node) == "len":
        return True
    if isinstance(node, ast.Compare):
        parts = [node.left] + list(node.comparators)
        return any(_only_len(p) for p in parts) and all(_only_len(p) or isinstance(p, ast.Constant) for p in parts)
    return False


def _called_names(node: ast.AST) -> set[str]:
    return {_call_name(c) for c in ast.walk(node) if isinstance(c, ast.Call)} - {""}


def _self_called_names(node: ast.AST) -> set[str]:
    out: set[str] = set()
    for c in ast.walk(node):
        if isinstance(c, ast.Call) and isinstance(c.func, ast.Attribute) and isinstance(c.func.value, ast.Name):
            if c.func.value.id in {"self", "cls"}:
                out.add(c.func.attr)
    return out


def _asserting_helpers(tree: ast.AST) -> set[str]:
    funcs = {
        n.name: n
        for n in ast.walk(tree)
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and not n.name.startswith("test")
    }
    asserting: set[str] = set()
    for name, fn in funcs.items():
        prof = _assertion_profile(fn)
        has_real_or_len = any(lb != "tautology" for lb in prof)
        has_raise = any(isinstance(sub, ast.Raise) for sub in ast.walk(fn))
        ext_helper_call = any(
            c not in funcs and EXTERNAL_HELPER_NAME_RE.match(c) and not BUILTIN_ASSERT_RE.match(c)
            for c in _called_names(fn)
        )
        if has_real_or_len or has_raise or ext_helper_call:
            asserting.add(name)
    changed = True
    while changed:
        changed = False
        for name, fn in funcs.items():
            if name not in asserting and (_called_names(fn) & asserting):
                asserting.add(name)
                changed = True
    return asserting


def _private_self_calls(node: ast.AST) -> set[str]:
    return {a for a in _self_called_names(node) if a.startswith("_")}


# --------------------------------------------------------------------------------------
# AST Source-Text Grep Pseudo-Test & Unconditional Skip Classifiers (Aligned 1:1 with I5)
# --------------------------------------------------------------------------------------

def _collect_prod_imports(tree: ast.AST) -> set[str]:
    """Local symbol names bound to non-stdlib, non-test imported modules/callables."""
    prod: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".", 1)[0]
                if top not in STDLIB_MODULES and not top.startswith(("test", "conftest")):
                    prod.add(alias.asname or top)
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            top = mod.split(".", 1)[0] if mod else ""
            if node.level == 0 and (top in STDLIB_MODULES or top.startswith(("test", "conftest"))):
                continue
            for alias in node.names:
                if alias.name != "*":
                    prod.add(alias.asname or alias.name)
    return prod


def _collect_self_temp_attrs(tree: ast.AST) -> set[str]:
    """Attributes `self.x` initialized from tempfile in `setUp` / helpers."""
    attrs: set[str] = set()
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) or fn.name.startswith("test"):
            continue
        temp_locals: set[str] = set()
        for sub in ast.walk(fn):
            if isinstance(sub, ast.Assign):
                val_dump = ast.dump(sub.value)
                is_tmp = any(t in val_dump for t in ("tempfile", *TEMP_CREATOR_NAMES)) or any(
                    isinstance(n, ast.Name) and n.id in temp_locals for n in ast.walk(sub.value)
                )
                is_tmp = is_tmp or any(
                    isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id == "self" and n.attr in attrs
                    for n in ast.walk(sub.value)
                )
                if is_tmp:
                    for tgt in sub.targets:
                        if isinstance(tgt, ast.Name):
                            temp_locals.add(tgt.id)
                        elif isinstance(tgt, ast.Attribute) and isinstance(tgt.value, ast.Name) and tgt.value.id == "self":
                            attrs.add(tgt.attr)
    return attrs


def _expand_expr(expr: ast.AST, env: dict[str, ast.AST], depth: int = 0) -> list[ast.AST]:
    if depth > 4:
        return [expr]
    nodes = [expr]
    for sub in ast.walk(expr):
        if isinstance(sub, ast.Name) and sub.id in env and env[sub.id] is not expr:
            nodes.extend(_expand_expr(env[sub.id], env, depth + 1))
    return nodes


def _is_exempt_nonprod_target(nodes: list[ast.AST], temp_vars: set[str], self_temp_attrs: set[str], written_vars: set[str]) -> bool:
    strs: list[str] = []
    for root_node in nodes:
        for sub in ast.walk(root_node):
            if isinstance(sub, ast.Name):
                low = sub.id.lower()
                if sub.id in temp_vars or sub.id in written_vars or low in EXEMPT_PATH_TOKENS or "archive" in low:
                    return True
                if any(tok in low.split("_") for tok in EXEMPT_PATH_TOKENS):
                    return True
            elif isinstance(sub, ast.Attribute):
                if isinstance(sub.value, ast.Name) and sub.value.id == "self" and sub.attr in self_temp_attrs:
                    return True
                if sub.attr in TEMP_CREATOR_NAMES or sub.attr.lower() in EXEMPT_PATH_TOKENS or "archive" in sub.attr.lower():
                    return True
            elif isinstance(sub, ast.Constant) and isinstance(sub.value, str):
                strs.append(sub.value)
    if not strs:
        return True
    has_prod_code_ext = False
    for s in strs:
        norm = s.replace("\\", "/").strip()
        parts = [p.lower() for p in re.split(r"[/_\-.]+", norm) if p]
        if any(p in EXEMPT_PATH_TOKENS or "archive" in p for p in parts):
            return True
        low_norm = norm.lower()
        if any(seg in low_norm for seg in ("tests/", "test/", "__tests__/", "fixtures/", "testdata/")):
            return True
        base = norm.rsplit("/", 1)[-1]
        if base.startswith("test_") or base.endswith(("_test.py", *TS_JS_TEST_EXTS)):
            return True
        if any(low_norm.endswith(ext) for ext in PROD_CODE_EXTS):
            has_prod_code_ext = True
    return not has_prod_code_ext


def _extract_prod_read_target(call: ast.Call, env: dict[str, ast.AST], temp_vars: set[str], self_temp_attrs: set[str], written_vars: set[str]) -> ast.AST | None:
    """If `call` is `<path>.read_text()` or `open(<path>)` on a production source file, return `<path>`."""
    if isinstance(call.func, ast.Attribute) and call.func.attr in {"read_text", "read_bytes"}:
        target = call.func.value
    elif isinstance(call.func, ast.Name) and call.func.id == "open" and call.args:
        mode = ""
        if len(call.args) >= 2 and isinstance(call.args[1], ast.Constant) and isinstance(call.args[1].value, str):
            mode = call.args[1].value
        for kw in call.keywords:
            if kw.arg == "mode" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                mode = kw.value.value
        if any(ch in mode for ch in ("w", "a", "x", "+")):
            return None
        target = call.args[0]
    else:
        return None
    expanded = _expand_expr(target, env)
    if _is_exempt_nonprod_target(expanded, temp_vars, self_temp_attrs, written_vars):
        return None
    return target


def _expr_mentions_source(node: ast.AST, src_vars: set[str], env: dict[str, ast.AST], temp_vars: set[str], self_temp_attrs: set[str], written_vars: set[str]) -> bool:
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name) and sub.id in src_vars:
            return True
        if isinstance(sub, ast.Call) and _extract_prod_read_target(sub, env, temp_vars, self_temp_attrs, written_vars) is not None:
            return True
    return False


def _contains_negated_parent(root_expr: ast.AST, target_node: ast.AST) -> bool:
    """Exempt negative architectural decoupling checks (`assert not (...)`)."""
    for sub in ast.walk(root_expr):
        if isinstance(sub, ast.UnaryOp) and isinstance(sub.op, ast.Not):
            for child in ast.walk(sub.operand):
                if child is target_node:
                    return True
    return False


def _is_grep_assertion_on_source(
    stmt: ast.AST,
    src_vars: set[str],
    env: dict[str, ast.AST],
    temp_vars: set[str],
    self_temp_attrs: set[str],
    written_vars: set[str],
) -> bool:
    """Detect POSITIVE substring/regex containment assertions over production source text.
    Exempts negative architectural decoupling assertions (`ast.NotIn`, `assertNotIn`, `assertNotRegex`,
    `assertFalse`, `assert not (...)`) and Shebang (`#!/`) header checks (1:1 aligned with I5).
    """
    check_args = (src_vars, env, temp_vars, self_temp_attrs, written_vars)
    if isinstance(stmt, ast.Assert):
        t = stmt.test
        for sub in ast.walk(t):
            if isinstance(sub, ast.Compare) and any(isinstance(op, ast.In) for op in sub.ops):
                if _contains_negated_parent(t, sub):
                    continue
                if isinstance(sub.left, ast.Constant) and isinstance(sub.left.value, str) and _is_shebang_literal(sub.left.value):
                    continue
                if any(_expr_mentions_source(c, *check_args) for c in sub.comparators):
                    return True
            elif isinstance(sub, ast.Call):
                if _contains_negated_parent(t, sub):
                    continue
                cname = _call_name(sub)
                if cname in {"search", "findall", "match", "fullmatch"} and len(sub.args) >= 2 and _expr_mentions_source(sub.args[1], *check_args):
                    if isinstance(sub.args[0], ast.Constant) and isinstance(sub.args[0].value, str) and _is_shebang_literal(sub.args[0].value):
                        continue
                    return True
                if cname in {"count", "find", "rfind", "index", "startswith", "endswith"} and isinstance(sub.func, ast.Attribute) and _expr_mentions_source(sub.func.value, *check_args):
                    if sub.args and isinstance(sub.args[0], ast.Constant) and isinstance(sub.args[0].value, str) and _is_shebang_literal(sub.args[0].value):
                        continue
                    return True
    elif isinstance(stmt, ast.Call) and _is_assert_call(stmt):
        cname = _call_name(stmt)
        if cname in {"assertNotIn", "assertNotRegex", "assertFalse"}:
            return False
        if cname == "assertIn" and len(stmt.args) >= 2 and _expr_mentions_source(stmt.args[1], *check_args):
            if isinstance(stmt.args[0], ast.Constant) and isinstance(stmt.args[0].value, str) and _is_shebang_literal(stmt.args[0].value):
                return False
            return True
        if cname == "assertRegex" and len(stmt.args) >= 2 and _expr_mentions_source(stmt.args[0], *check_args):
            if isinstance(stmt.args[1], ast.Constant) and isinstance(stmt.args[1].value, str) and _is_shebang_literal(stmt.args[1].value):
                return False
            return True
        if cname in {"assertTrue", "assertEqual", "assertGreater", "assertLess"}:
            for a in stmt.args:
                for sub in ast.walk(a):
                    if isinstance(sub, ast.Compare) and any(isinstance(op, ast.In) for op in sub.ops):
                        if _contains_negated_parent(a, sub):
                            continue
                        if isinstance(sub.left, ast.Constant) and isinstance(sub.left.value, str) and _is_shebang_literal(sub.left.value):
                            continue
                        if any(_expr_mentions_source(c, *check_args) for c in sub.comparators):
                            return True
                    elif isinstance(sub, ast.Call):
                        if _contains_negated_parent(a, sub):
                            continue
                        sc = _call_name(sub)
                        if sc in {"search", "findall", "match"} and len(sub.args) >= 2 and _expr_mentions_source(sub.args[1], *check_args):
                            if isinstance(sub.args[0], ast.Constant) and isinstance(sub.args[0].value, str) and _is_shebang_literal(sub.args[0].value):
                                continue
                            return True
                        if sc in {"count", "find", "index", "startswith", "endswith"} and isinstance(sub.func, ast.Attribute) and _expr_mentions_source(sub.func.value, *check_args):
                            if sub.args and isinstance(sub.args[0], ast.Constant) and isinstance(sub.args[0].value, str) and _is_shebang_literal(sub.args[0].value):
                                continue
                            return True
    return False


def _classify_source_grep_fn(
    fn: ast.FunctionDef | ast.AsyncFunctionDef,
    module_env: dict[str, ast.AST],
    prod_imports: set[str],
    self_temp_attrs: set[str],
    local_helpers: set[str],
    src_text: str = "",
) -> str | None:
    """Return 'pure_grep', 'mixed_grep', or None for a Python test function."""
    env = dict(module_env)
    temp_vars: set[str] = {a.arg for a in fn.args.args if a.arg.lower() in EXEMPT_PATH_TOKENS or a.arg.startswith(("tmp", "temp", "fixture"))}
    written_vars: set[str] = set()

    for sub in ast.walk(fn):
        if isinstance(sub, ast.Assign):
            val_dump = ast.dump(sub.value)
            if any(t in val_dump for t in ("tempfile", *TEMP_CREATOR_NAMES)):
                for tgt in sub.targets:
                    if isinstance(tgt, ast.Name):
                        temp_vars.add(tgt.id)
            for tgt in sub.targets:
                if isinstance(tgt, ast.Name):
                    env[tgt.id] = sub.value
        elif isinstance(sub, ast.AnnAssign) and isinstance(sub.target, ast.Name) and sub.value is not None:
            env[sub.target.id] = sub.value
        elif isinstance(sub, ast.For) and isinstance(sub.target, ast.Name):
            env[sub.target.id] = sub.iter
        elif isinstance(sub, ast.With):
            for item in sub.items:
                if isinstance(item.optional_vars, ast.Name):
                    env[item.optional_vars.id] = item.context_expr
                    if any(t in ast.dump(item.context_expr) for t in ("tempfile", *TEMP_CREATOR_NAMES)):
                        temp_vars.add(item.optional_vars.id)
        elif isinstance(sub, ast.Call):
            cname = _call_name(sub)
            if cname in {"write_text", "write_bytes"} and isinstance(sub.func, ast.Attribute) and isinstance(sub.func.value, ast.Name):
                written_vars.add(sub.func.value.id)
            elif cname == "open" and len(sub.args) >= 2 and isinstance(sub.args[0], ast.Name):
                if isinstance(sub.args[1], ast.Constant) and any(c in str(sub.args[1].value) for c in ("w", "a", "x")):
                    written_vars.add(sub.args[0].id)

    fn_prod_imports = set(prod_imports) | _collect_prod_imports(fn)
    src_vars: set[str] = set()
    has_prod_read = False
    for sub in ast.walk(fn):
        if isinstance(sub, ast.Call) and _extract_prod_read_target(sub, env, temp_vars, self_temp_attrs, written_vars) is not None:
            has_prod_read = True
    if has_prod_read:
        for _ in range(3):
            for sub in ast.walk(fn):
                if isinstance(sub, ast.Assign):
                    if _expr_mentions_source(sub.value, src_vars, env, temp_vars, self_temp_attrs, written_vars):
                        if isinstance(sub.value, ast.Call) and _call_name(sub.value) in STRUCTURAL_PARSER_CALLS:
                            continue
                        for tgt in sub.targets:
                            if isinstance(tgt, ast.Name):
                                src_vars.add(tgt.id)
                elif isinstance(sub, ast.With):
                    for item in sub.items:
                        if isinstance(item.optional_vars, ast.Name) and _expr_mentions_source(item.context_expr, src_vars, env, temp_vars, self_temp_attrs, written_vars):
                            src_vars.add(item.optional_vars.id)

    parsed_structurally = False
    has_behavioral_call = False
    code_syntax_grep_count = 0
    markup_grep_count = 0
    for sub in ast.walk(fn):
        if isinstance(sub, ast.Call):
            cname = _call_name(sub)
            rname = _root_name(sub.func)
            if cname in STRUCTURAL_PARSER_CALLS and any(
                _expr_mentions_source(a, src_vars, env, temp_vars, self_temp_attrs, written_vars) for a in sub.args
            ):
                parsed_structurally = True
            if (
                cname in {"assertIn", "assertRegex"}
                and len(sub.args) >= 2
                and isinstance(sub.args[0], ast.Constant)
                and isinstance(sub.args[0].value, str)
                and not _is_shebang_literal(sub.args[0].value)
                and CODE_SYNTAX_LITERAL_RE.search(sub.args[0].value)
            ):
                code_syntax_grep_count += 1
                if src_text:
                    hay = (ast.get_source_segment(src_text, sub.args[1]) or "").strip()
                    if MARKUP_HAYSTACK_RE.match(hay):
                        markup_grep_count += 1
            if _is_assert_call(sub) or cname in NON_BEHAVIORAL_CALL_NAMES:
                continue
            if rname in {"ast", "re", "os", "sys", "json", "tomllib", "pathlib", "textwrap", "shutil", "tempfile"}:
                continue
            if rname in {"subprocess"} and cname in {"run", "call", "check_call", "check_output", "Popen"}:
                has_behavioral_call = True
            elif rname in fn_prod_imports or cname in fn_prod_imports or cname in local_helpers:
                has_behavioral_call = True
            elif rname == "self" and not cname.startswith("assert") and cname not in {"subTest", "fail", "skipTest", "addCleanup"}:
                has_behavioral_call = True
        elif isinstance(sub, ast.Assert):
            for cmp in ast.walk(sub.test):
                if (
                    isinstance(cmp, ast.Compare)
                    and any(isinstance(op, ast.In) for op in cmp.ops)
                    and not _contains_negated_parent(sub.test, cmp)
                    and isinstance(cmp.left, ast.Constant)
                    and isinstance(cmp.left.value, str)
                    and not _is_shebang_literal(cmp.left.value)
                    and CODE_SYNTAX_LITERAL_RE.search(cmp.left.value)
                ):
                    code_syntax_grep_count += 1
                    if src_text and cmp.comparators:
                        hay = (ast.get_source_segment(src_text, cmp.comparators[0]) or "").strip()
                        if MARKUP_HAYSTACK_RE.match(hay):
                            markup_grep_count += 1

    grep_asserts = sum(
        1 for sub in ast.walk(fn)
        if isinstance(sub, (ast.Assert, ast.Call))
        and _is_grep_assertion_on_source(sub, src_vars, env, temp_vars, self_temp_attrs, written_vars)
    )

    if has_prod_read and grep_asserts > 0 and not parsed_structurally:
        return "mixed_grep" if has_behavioral_call else "pure_grep"
    if code_syntax_grep_count >= 5 or markup_grep_count >= 1:
        return "mixed_grep"
    return None


_TS_EXEMPT_READ_RE = re.compile(
    r"\b(?:fixture|fixtures|testdata|test_data|tmp|temp|tmpdir|mkdtemp|sample|mock|archive|bak)\b|"
    r"\.(?:md|json|ya?ml|toml|txt|csv)\b",
    re.I,
)
_TS_PROD_READ_PATH_RE = re.compile(
    r"\.(?:py|ts|tsx|js|jsx|mjs|cjs|sql|sh|html|css|vue|svelte|go|rs|java)\b",
    re.I,
)
_TS_AST_PARSER_RE = re.compile(
    r"\b(?:createSourceFile|parseSync|parseModule|esprima|acorn|babel|ts\.createProgram)\b"
)


def audit_ts_js_test_source(src: str, rel: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Audit a TypeScript/JavaScript `.test.*`/`.spec.*` file for source-read + literal-grep pseudo-assertions
    (aligned 1:1 with I5: exempts `.not.toContain`, `!src.includes(...)`, and Shebang `#!/` checks).
    """
    hard: list[dict[str, Any]] = []
    adv: list[dict[str, Any]] = []
    it_matches = list(re.finditer(r"\b(?:it|test)\s*\(\s*(['\"`])([^'\"`]+)\1", src))
    if not it_matches or _TS_AST_PARSER_RE.search(src):
        return hard, adv

    file_has_prod_read = (
        ("readFileSync(" in src or "readFile(" in src)
        and bool(_TS_PROD_READ_PATH_RE.search(src))
    )
    if not file_has_prod_read:
        return hard, adv

    pure_grep_blocks: list[tuple[int, str]] = []
    mixed_grep_blocks: list[tuple[int, str]] = []

    for idx_it, m_it in enumerate(it_matches):
        lno = src.count("\n", 0, m_it.start()) + 1
        tname = m_it.group(2)[:80]
        b_start = m_it.end()
        b_end = it_matches[idx_it + 1].start() if idx_it + 1 < len(it_matches) else len(src)
        blk = src[b_start:b_end]
        if "mkdtemp" in blk or "tmpdir" in blk or _TS_AST_PARSER_RE.search(blk):
            continue
        blk_reads = list(re.finditer(r"\breadFile(?:Sync)?\s*\(([^)]*)\)", blk))
        has_blk_prod_read = False
        if blk_reads:
            for mr in blk_reads:
                arg_s = mr.group(1)
                if not _TS_EXEMPT_READ_RE.search(arg_s):
                    has_blk_prod_read = True
                    break
        elif file_has_prod_read and not _TS_EXEMPT_READ_RE.search(src[: it_matches[0].start()]):
            has_blk_prod_read = True
        if not has_blk_prod_read:
            continue

        pos_lits: list[str] = []
        for m in re.finditer(
            r"([^\n;]{0,60}?)\.(toContain|toMatch|startsWith|includes)\(\s*(?:(['\"`])([^'\"`\n]{3,})\3|/([^/\n]{3,})/[gimsuy]*)\s*\)",
            blk,
        ):
            prefix_ctx = m.group(1)
            method_nm = m.group(2)
            cand_lit = m.group(4) if m.group(4) is not None else (m.group(5) or "")
            after_slice = blk[m.end() : m.end() + 30]
            if (
                ".not" in prefix_ctx
                or re.search(r"!\s*[A-Za-z_$][\w$.]*\s*$", prefix_ctx)
                or re.match(r"^\s*\.toBe\(\s*false\s*\)", after_slice)
                or re.match(r"^\s*===\s*false", after_slice)
            ):
                continue
            if _is_shebang_literal(cand_lit):
                continue
            if method_nm in {"includes", "startsWith"} and "expect(" not in prefix_ctx and "assert" not in prefix_ctx:
                continue
            if CODE_SYNTAX_LITERAL_RE.search(cand_lit) or has_blk_prod_read:
                pos_lits.append(cand_lit)

        if pos_lits:
            # Strip comments and string literals before checking for runtime behavioral calls
            blk_code_only = re.sub(
                r"//[^\n]*|/\*[\s\S]*?\*/|'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"|`(?:\\.|[^`\\])*`",
                "\"\"",
                blk,
            )
            cleaned_calls = [
                mc.group(1)
                for mc in re.finditer(r"\b([A-Za-z_$][\w$]*)\s*\(", blk_code_only)
                if mc.group(1) not in {
                    "expect", "assert", "readFileSync", "readFile", "join", "resolve", "dirname",
                    "toContain", "toMatch", "startsWith", "includes", "toBe", "toEqual", "toBeTruthy",
                    "toBeFalsy", "String", "RegExp", "function", "if", "for", "while", "async",
                }
            ]
            if cleaned_calls:
                mixed_grep_blocks.append((lno, tname))
            else:
                pure_grep_blocks.append((lno, tname))

    if len(pure_grep_blocks) == len(it_matches):
        hard.append(_finding(
            "pure_source_grep_test_suite",
            rel,
            pure_grep_blocks[0][0],
            f"{len(pure_grep_blocks)}/{len(it_matches)} source-grep tests",
            f"All {len(it_matches)} test(s) in '{rel}' only read production source text and grep literals with zero behavioral calls.",
        ))
    else:
        for lno, tname in pure_grep_blocks + mixed_grep_blocks:
            adv.append(_finding(
                "source_text_grep_assertion",
                rel,
                lno,
                tname,
                "Test greps production source text instead of exercising runtime behavior; prefer behavioral assertions.",
            ))
    return hard, adv


def _unconditional_skips(tree: ast.AST, rel: str) -> list[dict[str, Any]]:
    """AST-detect pre-existing unconditional skip/xfail markers."""
    adv: list[dict[str, Any]] = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        for dec in node.decorator_list:
            target = dec.func if isinstance(dec, ast.Call) else dec
            d_attr = target.attr if isinstance(target, ast.Attribute) else (target.id if isinstance(target, ast.Name) else "")
            if d_attr in {"skip", "expectedFailure", "xfail"}:
                adv.append(_finding("skip_marker_present", rel, dec.lineno, f"@{d_attr} on {node.name}", "Pre-existing unconditional skip/xfail marker; confirm it is tracked and time-boxed."))
            elif d_attr in {"skipIf", "skipif"} and isinstance(dec, ast.Call) and dec.args and _is_const_truthy(dec.args[0]):
                adv.append(_finding("skip_marker_present", rel, dec.lineno, f"@{d_attr}(True) on {node.name}", "Constant-true skipIf acts as an unconditional skip."))
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test"):
            for stmt in node.body:
                if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
                    cname = _call_name(stmt.value)
                    if cname in {"skipTest", "skip", "xfail"}:
                        adv.append(_finding("skip_marker_present", rel, stmt.lineno, f"{cname}() in {node.name}", "Top-level unconditional skip inside test function."))
    return adv


def audit_test_tree(
    tree: ast.AST,
    rel: str,
    helpers: set[str] | None = None,
    check_source_grep: bool = True,
    src_text: str = "",
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Audit test functions. `helpers=None` resolves the intra-module call graph (root mode);
    an explicit set means a partial view (diff mode) where unresolved `self._x()` helpers are
    not 100% decidable and therefore downgrade to an advisory."""
    hard: list[dict[str, Any]] = []
    adv: list[dict[str, Any]] = []
    partial_view = helpers is not None
    helpers = _asserting_helpers(tree) if helpers is None else helpers

    module_env: dict[str, ast.AST] = {}
    if isinstance(tree, ast.Module):
        for stmt in tree.body:
            if isinstance(stmt, ast.Assign):
                for tgt in stmt.targets:
                    if isinstance(tgt, ast.Name):
                        module_env[tgt.id] = stmt.value
            elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
                module_env[stmt.target.id] = stmt.value
            elif isinstance(stmt, ast.ClassDef):
                for c_stmt in stmt.body:
                    if isinstance(c_stmt, ast.Assign):
                        for tgt in c_stmt.targets:
                            if isinstance(tgt, ast.Name):
                                module_env[tgt.id] = c_stmt.value

    prod_imports = _collect_prod_imports(tree)
    self_temp_attrs = _collect_self_temp_attrs(tree)
    local_helpers = {
        n.name for n in ast.walk(tree)
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and not n.name.startswith("test")
    }
    known_hollow_local_helpers = (local_helpers - helpers) if not partial_view else set()

    in_subclass_fns: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef) and node.bases:
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name.startswith("test"):
                    in_subclass_fns.add(id(item))

    test_fns = [
        fn for fn in ast.walk(tree)
        if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) and fn.name.startswith("test")
    ]
    pure_grep_fns: list[ast.FunctionDef | ast.AsyncFunctionDef] = []
    mixed_grep_fns: list[ast.FunctionDef | ast.AsyncFunctionDef] = []

    for fn in test_fns:
        labels = _assertion_profile(fn)
        calls = _called_names(fn)
        self_calls = _self_called_names(fn)
        in_testcase_cls = id(fn) in in_subclass_fns or (partial_view and bool(fn.args.args and fn.args.args[0].arg == "self"))
        via_testcase_self_helper = in_testcase_cls and any(
            TESTCASE_SELF_HELPER_RE.match(sc)
            and not BUILTIN_ASSERT_RE.match(sc)
            and sc not in known_hollow_local_helpers
            for sc in self_calls
        )
        via_ext_helper = any(
            EXTERNAL_HELPER_NAME_RE.match(c)
            and not BUILTIN_ASSERT_RE.match(c)
            and c not in known_hollow_local_helpers
            for c in calls
        )
        via_helper = bool(calls & helpers) or via_testcase_self_helper or via_ext_helper
        if not labels and not via_helper and partial_view and (_private_self_calls(fn) - helpers):
            adv.append(_finding("unresolved_helper_assertion", rel, fn.lineno, fn.name, "Added test only calls helpers outside the diff; confirm they assert."))
        elif not labels and not via_helper:
            hard.append(_finding("hollow_test_zero_assertions", rel, fn.lineno, fn.name, "Test reaches no assertion; it can never fail on wrong output."))
        elif labels and not via_helper and all(lb == "tautology" for lb in labels):
            hard.append(_finding("hollow_test_tautology", rel, fn.lineno, fn.name, "Every assertion is constant-true (e.g. `assert True` or `assert 1 == 1`)."))
        elif labels and not via_helper and all(lb in {"len_only", "tautology"} for lb in labels):
            adv.append(_finding("weak_len_only_assertions", rel, fn.lineno, fn.name, "Assertions only check len(...); verify contents/values too."))

        if check_source_grep:
            gkind = _classify_source_grep_fn(fn, module_env, prod_imports, self_temp_attrs, local_helpers, src_text=src_text)
            if gkind == "pure_grep":
                pure_grep_fns.append(fn)
            elif gkind == "mixed_grep":
                mixed_grep_fns.append(fn)

    if check_source_grep and test_fns:
        if len(pure_grep_fns) == len(test_fns) and not partial_view:
            hard.append(_finding(
                "pure_source_grep_test_suite", rel, pure_grep_fns[0].lineno,
                f"{len(pure_grep_fns)}/{len(test_fns)} source-grep tests",
                f"All {len(test_fns)} test(s) in '{rel}' only read production source text and grep substrings with zero behavioral calls.",
            ))
        else:
            for fn in pure_grep_fns + mixed_grep_fns:
                adv.append(_finding(
                    "source_text_grep_assertion", rel, fn.lineno, fn.name,
                    "Test greps production source or served code literals instead of exercising behavior; prefer behavioral or AST assertions.",
                ))

    return hard, adv


def audit_fail_open(tree: ast.AST, rel: str) -> list[dict[str, Any]]:
    hard: list[dict[str, Any]] = []
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) or not VERIFIER_NAME_RE.search(fn.name):
            continue
        if DIRTY_PREDICATE_NAME_RE.search(fn.name):
            continue
        for h in ast.walk(fn):
            if isinstance(h, ast.ExceptHandler):
                for stmt in ast.walk(ast.Module(body=h.body, type_ignores=[])):
                    if isinstance(stmt, ast.Return) and isinstance(stmt.value, ast.Constant) and stmt.value.value is True:
                        hard.append(_finding("fail_open_exception_return_true", rel, stmt.lineno, fn.name, "Verifier returns True from an except block; exceptions must fail closed (False/raise)."))
    return hard


def scan_root(root: Path, max_files: int = 1500, max_dirs: int = 4000) -> tuple[list[dict[str, Any]], list[dict[str, Any]], int]:
    hard: list[dict[str, Any]] = []
    adv: list[dict[str, Any]] = []
    n = 0
    dirs_seen = 0
    ignored = _git_ignored_paths(root)
    py_candidates: list[tuple[int, str, Path]] = []
    ts_test_candidates: list[tuple[str, Path]] = []
    for dirpath, dirnames, filenames in os.walk(root, onerror=_raise_walk_error, followlinks=False):
        dirs_seen += 1
        cur = Path(dirpath)
        rel_cur = "" if cur == root else cur.relative_to(root).as_posix() + "/"
        dirnames[:] = sorted(
            d for d in dirnames
            if not _should_skip_dir(d) and not (cur / d).is_symlink() and f"{rel_cur}{d}" not in ignored
        )
        dirnames.sort(key=lambda d: (0 if "test" in d.lower() else 1, d))
        for fn in sorted(filenames):
            if f"{rel_cur}{fn}" in ignored:
                continue
            fp = cur / fn
            if fp.is_symlink():
                continue
            rel = fp.relative_to(root).as_posix()
            if fn.endswith(".py"):
                prio = 0 if _is_test_path(rel) else 1
                py_candidates.append((prio, rel, fp))
            elif _is_ts_js_test_path(rel):
                ts_test_candidates.append((rel, fp))
        if dirs_seen >= max_dirs or sum(1 for p, _, _ in py_candidates if p == 0) >= max_files:
            break

    py_candidates.sort(key=lambda item: (item[0], item[1]))
    for _, rel, fp in py_candidates[:max_files]:
        try:
            if fp.stat().st_size > 512_000:
                continue
            src = fp.read_text(encoding="utf-8", errors="replace")
        except PermissionError as exc:
            raise SandboxBlockedError(str(exc)) from exc
        try:
            tree = ast.parse(src)
        except SyntaxError:
            continue
        n += 1
        hard += audit_fail_open(tree, rel)
        if _is_test_path(rel):
            h, a = audit_test_tree(tree, rel, src_text=src)
            hard += h
            adv += a
            adv += _unconditional_skips(tree, rel)

    for rel, fp in ts_test_candidates[:max_files]:
        try:
            if fp.stat().st_size > 512_000:
                continue
            src = fp.read_text(encoding="utf-8", errors="replace")
        except PermissionError as exc:
            raise SandboxBlockedError(str(exc)) from exc
        th, ta = audit_ts_js_test_source(src, rel)
        hard += th
        adv += ta

    return hard, adv, n


def _parse_diff(text: str) -> dict[str, dict[str, Any]]:
    files: dict[str, dict[str, Any]] = {}
    cur: dict[str, Any] | None = None
    cur_hunk: dict[str, Any] | None = None
    new_ln = old_ln = 0
    prev = ""
    for raw in text.splitlines():
        prev_line, prev = prev, raw
        if raw.startswith("+++ ") and prev_line.startswith("--- "):
            path = raw[4:].strip()
            path = path[2:] if path.startswith("b/") else path
            is_new_file = prev_line.strip() == "--- /dev/null"
            is_deleted_file = path == "/dev/null"
            if is_deleted_file:
                path = prev_line[4:].strip()
                path = path[2:] if path.startswith("a/") else path
            cur = files.setdefault(
                path,
                {"added": [], "removed": [], "is_new_file": is_new_file, "is_deleted_file": is_deleted_file, "hunks": []},
            )
            cur_hunk = None
            continue
        if raw.startswith(("diff --git", "index ", "--- ")) and (cur is None or raw.startswith(("diff --git", "--- a/", "--- /dev/null"))):
            if raw.startswith("diff --git"):
                cur_hunk = None
            continue
        m = re.match(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", raw)
        if m:
            old_ln, new_ln = int(m.group(1)), int(m.group(3))
            old_cnt = int(m.group(2)) if m.group(2) is not None else 1
            new_cnt = int(m.group(4)) if m.group(4) is not None else 1
            if cur is not None:
                cur_hunk = {"old_start": old_ln, "old_count": old_cnt, "new_start": new_ln, "new_count": new_cnt, "lines": []}
                cur["hunks"].append(cur_hunk)
            continue
        if cur is None or raw.startswith("\\"):
            continue
        if raw.startswith("+"):
            cur["added"].append((new_ln, raw[1:]))
            if cur_hunk is not None:
                cur_hunk["lines"].append(("+", raw[1:]))
            new_ln += 1
        elif raw.startswith("-"):
            cur["removed"].append((old_ln, raw[1:]))
            if cur_hunk is not None:
                cur_hunk["lines"].append(("-", raw[1:]))
            old_ln += 1
        else:
            body = raw[1:] if raw.startswith(" ") else raw
            if cur_hunk is not None:
                cur_hunk["lines"].append((" ", body))
            new_ln += 1
            old_ln += 1
    return files


def _added_test_blocks(
    added: list[tuple[int, str]],
    hunks: list[dict[str, Any]] | None = None,
) -> list[tuple[int, str]]:
    if hunks:
        post_lines: list[tuple[int, str, str]] = []
        for hk in hunks:
            cur_new = int(hk["new_start"])
            for tag, txt in hk["lines"]:
                if tag in ("+", " "):
                    post_lines.append((cur_new, tag, txt))
                    cur_new += 1
        blocks: list[tuple[int, str]] = []
        i = 0
        while i < len(post_lines):
            lno, tag, line = post_lines[i]
            m = DEF_TEST_RE.match(line) if tag == "+" else None
            if not m:
                i += 1
                continue
            indent = len(m.group(1))
            body = [line]
            j = i + 1
            while j < len(post_lines) and post_lines[j][0] == post_lines[j - 1][0] + 1:
                nxt = post_lines[j][2]
                if nxt.strip() and (len(nxt) - len(nxt.lstrip())) <= indent and not nxt.lstrip().startswith(("@", ")", "]")):
                    break
                body.append(nxt)
                j += 1
            blocks.append((lno, textwrap.dedent("\n".join(body))))
            i = j
        return blocks

    blocks = []
    i = 0
    while i < len(added):
        lno, line = added[i]
        m = DEF_TEST_RE.match(line)
        if not m:
            i += 1
            continue
        indent = len(m.group(1))
        body = [line]
        j = i + 1
        while j < len(added) and added[j][0] == added[j - 1][0] + 1:
            nxt = added[j][1]
            if nxt.strip() and (len(nxt) - len(nxt.lstrip())) <= indent and not nxt.lstrip().startswith(("@", ")", "]")):
                break
            body.append(nxt)
            j += 1
        blocks.append((lno, textwrap.dedent("\n".join(body))))
        i = j
    return blocks


def _parametrize_case_multiplier(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> int:
    mult = 1
    found = False
    for dec in fn.decorator_list:
        if not isinstance(dec, ast.Call):
            continue
        chain = _attr_chain(dec.func) or ""
        if chain == "parametrize" or chain.endswith(".parametrize"):
            argvals: ast.AST | None = dec.args[1] if len(dec.args) >= 2 else None
            if argvals is None:
                for kw in dec.keywords:
                    if kw.arg == "argvalues":
                        argvals = kw.value
                        break
            if isinstance(argvals, (ast.List, ast.Tuple, ast.Set)) and len(argvals.elts) >= 1:
                mult *= len(argvals.elts)
                found = True
    return mult if found else 1


def _extract_test_fns_from_hunk_lines(lines: list[str]) -> dict[str, tuple[int, int]]:
    """Extract `{test_fn_name: (parametrize_multiplier, real_body_assertions)}` from hunk lines."""
    result: dict[str, tuple[int, int]] = {}
    ded = textwrap.dedent("\n".join(lines))
    trees: list[ast.AST] = []
    try:
        trees.append(ast.parse(ded))
    except SyntaxError:
        # Extract individual decorated `def test_*` blocks from potentially partial hunk lines
        idx = 0
        while idx < len(lines):
            stripped = lines[idx].lstrip()
            if stripped.startswith("@") or DEF_TEST_RE.match(lines[idx]):
                start = idx
                base_indent = len(lines[idx]) - len(stripped)
                k = idx
                seen_def = False
                while k < len(lines):
                    cur = lines[k]
                    cstrip = cur.lstrip()
                    cind = len(cur) - len(cstrip)
                    if DEF_TEST_RE.match(cur):
                        if seen_def and cind <= base_indent:
                            break
                        seen_def = True
                        base_indent = cind
                    elif seen_def and cstrip and cind <= base_indent and not cstrip.startswith((")", "]", "}")):
                        break
                    elif not seen_def and cstrip and not cstrip.startswith(("@", "#", ")", "]", ",")) and cind <= base_indent and k > start:
                        # multi-line decorator arg continuation stays inside
                        pass
                    k += 1
                if seen_def:
                    blk = textwrap.dedent("\n".join(lines[start:k]))
                    try:
                        trees.append(ast.parse(blk))
                    except SyntaxError:
                        pass
                    idx = k
                    continue
            idx += 1

    for tr in trees:
        for node in ast.walk(tr):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test"):
                mult = _parametrize_case_multiplier(node)
                real_cnt = sum(1 for lb in _assertion_profile(node) if lb != "tautology")
                if real_cnt == 0:
                    real_cnt = sum(
                        1 for ln in (ast.unparse(node).splitlines() if hasattr(ast, "unparse") else [])
                        if ASSERT_LINE_RE.search(ln) and not _is_tautological_assert_line(ln)
                    )
                result[node.name] = (mult, real_cnt)
    return result


def _parametrize_refactor_bonus(hunks: list[dict[str, Any]]) -> int:
    bonus = 0
    for hk in hunks:
        old_lines = [txt for tag, txt in hk["lines"] if tag in (" ", "-")]
        new_lines = [txt for tag, txt in hk["lines"] if tag in (" ", "+")]
        if not any("parametrize" in txt for tag, txt in hk["lines"] if tag == "+"):
            continue
        old_map = _extract_test_fns_from_hunk_lines(old_lines)
        new_map = _extract_test_fns_from_hunk_lines(new_lines)
        for fn_name, (new_mult, new_body) in new_map.items():
            if new_mult <= 1 or new_body <= 0:
                continue
            old_mult, old_body = old_map.get(fn_name, (1, 0))
            delta = (new_mult - 1) * new_body - (old_mult - 1) * old_body
            if delta > 0:
                bonus += delta
    return bonus


def scan_diff_text(text: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, int]]:
    hard: list[dict[str, Any]] = []
    adv: list[dict[str, Any]] = []
    files = _parse_diff(text)
    added_asserts = removed_asserts = 0
    param_bonus_total = 0
    for path, ch in files.items():
        is_test = _is_test_path(path)
        if is_test:
            added_asserts += sum(
                1 for _, l in ch["added"]
                if ASSERT_LINE_RE.search(l) and not l.lstrip().startswith(("#", "//")) and not _is_tautological_assert_line(l)
            )
            removed_asserts += sum(
                1 for _, l in ch["removed"]
                if ASSERT_LINE_RE.search(l) and not l.lstrip().startswith(("#", "//"))
            )
            if path.endswith(".py") and ch.get("hunks"):
                param_bonus_total += _parametrize_refactor_bonus(ch["hunks"])
        add_skips = [(n, l) for n, l in ch["added"] if SKIP_MARKER_RE.search(l) and not l.lstrip().startswith(("#", "//"))]
        rem_skips = [l for _, l in ch["removed"] if SKIP_MARKER_RE.search(l) and not l.lstrip().startswith(("#", "//"))]
        rem_pool = [r.strip() for r in rem_skips]
        for n, l in add_skips:
            if l.strip() in rem_pool:
                rem_pool.remove(l.strip())
                continue
            hard.append(_finding("skip_marker_added", path, n, l.strip()[:100], "Diff adds a skip/xfail marker; fix the code, never silence the test."))
        if is_test and path.endswith(".py"):
            if ch.get("is_new_file"):
                full_new = "\n".join(l for _, l in ch["added"])
                try:
                    new_tree = ast.parse(full_new)
                except SyntaxError:
                    new_tree = None
                if new_tree is not None:
                    h, a = audit_test_tree(new_tree, path, helpers=None, src_text=full_new)
                    hard += h
                    adv += a
                    continue
            for lno, block in _added_test_blocks(ch["added"], ch.get("hunks")):
                try:
                    tree = ast.parse(block)
                except SyntaxError:
                    continue
                h, a = audit_test_tree(tree, path, helpers=set(), src_text=block)
                for f in h + a:
                    f["line"] = lno + f["line"] - 1
                hard += h
                adv += a
        elif is_test and _is_ts_js_test_path(path) and ch.get("is_new_file"):
            full_ts = "\n".join(l for _, l in ch["added"])
            th, ta = audit_ts_js_test_source(full_ts, path)
            hard += th
            adv += ta
        if path.endswith(".py"):
            added_src = "\n".join(l for _, l in ch["added"])
            try:
                tree = ast.parse(textwrap.dedent(added_src))
            except SyntaxError:
                tree = None
            if tree is not None:
                hard += audit_fail_open(tree, path)

    effective_added = added_asserts + param_bonus_total
    if removed_asserts > effective_added:
        hard.append(_finding(
            "net_assertion_deletion", "<diff>", 0, f"-{removed_asserts} +{effective_added}",
            f"Diff deletes {removed_asserts} assertion lines but adds only {effective_added} effective assertions in test files.",
        ))
    return hard, adv, {"added_assertions": effective_added, "removed_assertions": removed_asserts, "files": len(files)}


# --------------------------------------------------------------------------------------
# 3D Verification Gate: Dimension 1 (Blast-Radius & Sibling Parity) & Dimension 2 (Witness)
# --------------------------------------------------------------------------------------

def _decorator_chain_name(dec: ast.AST) -> str:
    target = dec.func if isinstance(dec, ast.Call) else dec
    chain = _attr_chain(target)
    if chain:
        return chain
    if isinstance(target, ast.Attribute):
        return target.attr
    if isinstance(target, ast.Name):
        return target.id
    return ""


def _has_overload_decorator(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for dec in fn.decorator_list:
        dname = _decorator_chain_name(dec)
        if dname == "overload" or dname.endswith(".overload"):
            return True
    return False


def _has_param_injecting_decorator(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for dec in fn.decorator_list:
        dname = _decorator_chain_name(dec)
        if not dname:
            continue
        if dname in PARAM_INJECTING_DECORATORS:
            return True
        for suffix in (
            ".option", ".argument", ".pass_context", ".pass_obj",
            ".fixture", ".parametrize", ".patch", ".patch.object", ".patch.dict", ".patch.multiple",
        ):
            if dname.endswith(suffix):
                return True
    return False


def _has_decorator_named(fn: ast.FunctionDef | ast.AsyncFunctionDef, names: set[str]) -> bool:
    for dec in fn.decorator_list:
        dname = _decorator_chain_name(dec).rsplit(".", 1)[-1]
        if dname in names:
            return True
    return False


def _extract_unique_module_funcs(tree: ast.AST) -> dict[str, ast.FunctionDef | ast.AsyncFunctionDef]:
    if not isinstance(tree, ast.Module):
        return {}
    counts: dict[str, int] = {}
    found: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
    for stmt in tree.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            counts[stmt.name] = counts.get(stmt.name, 0) + 1
            if not _has_overload_decorator(stmt):
                found[stmt.name] = stmt
    return {k: v for k, v in found.items() if counts.get(k, 0) == 1}


def _extract_unique_class_methods(tree: ast.AST) -> dict[tuple[str, str], ast.FunctionDef | ast.AsyncFunctionDef]:
    if not isinstance(tree, ast.Module):
        return {}
    cls_counts: dict[str, int] = {}
    classes: dict[str, ast.ClassDef] = {}
    for stmt in tree.body:
        if isinstance(stmt, ast.ClassDef):
            cls_counts[stmt.name] = cls_counts.get(stmt.name, 0) + 1
            classes[stmt.name] = stmt
    out: dict[tuple[str, str], ast.FunctionDef | ast.AsyncFunctionDef] = {}
    for cname, cnode in classes.items():
        if cls_counts.get(cname, 0) != 1:
            continue
        m_counts: dict[str, int] = {}
        m_found: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
        for item in cnode.body:
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if _has_decorator_named(item, {"property", "setter", "deleter"}):
                    continue
                m_counts[item.name] = m_counts.get(item.name, 0) + 1
                if not _has_overload_decorator(item):
                    m_found[item.name] = item
        for mname, mfn in m_found.items():
            if m_counts.get(mname, 0) == 1:
                out[(cname, mname)] = mfn
    return out


def _bound_method_fn(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> ast.FunctionDef | ast.AsyncFunctionDef:
    """Strip the implicit `self`/`cls` first parameter for instance and `@classmethod` calls."""
    if _has_decorator_named(fn, {"staticmethod"}):
        return fn
    cloned = copy.copy(fn)
    new_args = copy.copy(fn.args)
    total_pos = len(new_args.posonlyargs) + len(new_args.args)
    if new_args.posonlyargs:
        new_args.posonlyargs = list(new_args.posonlyargs[1:])
    elif new_args.args:
        new_args.args = list(new_args.args[1:])
    else:
        return fn
    if len(new_args.defaults) >= total_pos and new_args.defaults:
        new_args.defaults = list(new_args.defaults[1:])
    cloned.args = new_args
    return cloned


def _strip_comment_for_header(line: str) -> str:
    in_quote: str | None = None
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\":
            escaped = True
            continue
        if in_quote:
            if ch == in_quote:
                in_quote = None
        elif ch in ("'", '"'):
            in_quote = ch
        elif ch == "#":
            return line[:idx].rstrip()
    return line.rstrip()


def _extract_top_level_funcs_from_fragment(frag: str) -> dict[str, ast.FunctionDef | ast.AsyncFunctionDef]:
    try:
        tree = ast.parse(frag)
        direct = _extract_unique_module_funcs(tree)
        if direct:
            return direct
    except SyntaxError:
        pass
    lines = frag.splitlines()
    counts: dict[str, int] = {}
    parsed: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
    i = 0
    while i < len(lines):
        ln = lines[i]
        if re.match(r"^(?:async\s+)?def\s+[A-Za-z_]\w*\s*\(", ln):
            decs: list[str] = []
            d_idx = i - 1
            while d_idx >= 0 and lines[d_idx].startswith("@"):
                decs.insert(0, lines[d_idx])
                d_idx -= 1
            hdr = decs + [ln]
            depth = 0
            complete = False
            j = i
            while j < len(lines):
                clean = _strip_comment_for_header(lines[j])
                if j > i:
                    hdr.append(lines[j])
                for ch in clean:
                    if ch in "([{":
                        depth += 1
                    elif ch in ")]}":
                        depth = max(0, depth - 1)
                if depth == 0 and clean.endswith(":"):
                    complete = True
                    break
                j += 1
            if complete:
                snippet = "\n".join(hdr) + "\n    pass\n"
                try:
                    st = ast.parse(snippet)
                except SyntaxError:
                    st = None
                if st is not None and st.body and isinstance(st.body[0], (ast.FunctionDef, ast.AsyncFunctionDef)):
                    fn = st.body[0]
                    counts[fn.name] = counts.get(fn.name, 0) + 1
                    parsed[fn.name] = fn
                i = j + 1
                continue
        i += 1
    return {k: v for k, v in parsed.items() if counts.get(k, 0) == 1}


def _apply_hunks(disk_lines: list[str], hunks: list[dict[str, Any]], reverse: bool) -> list[str] | None:
    if not hunks:
        return None
    out: list[str] = []
    cursor = 0
    for hk in hunks:
        src_tag = "+" if reverse else "-"
        dst_tag = "-" if reverse else "+"
        start_1based = hk["new_start"] if reverse else hk["old_start"]
        expected = [txt for tag, txt in hk["lines"] if tag in (" ", src_tag)]
        replacement = [txt for tag, txt in hk["lines"] if tag in (" ", dst_tag)]
        idx = max(0, start_1based - 1)
        if idx < cursor or idx + len(expected) > len(disk_lines):
            return None
        if disk_lines[idx : idx + len(expected)] != expected:
            return None
        out.extend(disk_lines[cursor:idx])
        out.extend(replacement)
        cursor = idx + len(expected)
    out.extend(disk_lines[cursor:])
    return out


def _resolve_pre_post_texts(root: Path, rel_path: str, ch: dict[str, Any]) -> tuple[str | None, str | None]:
    """Reconstruct `(old_text, new_text)` regardless of whether `root` on disk is pre-diff or post-diff."""
    if ch.get("is_deleted_file"):
        old_t = "\n".join(l for _, l in ch.get("removed", [])) + "\n"
        return old_t, None
    fp = root / rel_path
    if ch.get("is_new_file"):
        added_t = "\n".join(l for _, l in ch.get("added", [])) + "\n"
        if fp.is_file() and not fp.is_symlink():
            try:
                disk_t = fp.read_text(encoding="utf-8", errors="replace")
            except PermissionError as exc:
                raise SandboxBlockedError(str(exc)) from exc
            return None, (disk_t if disk_t.strip() else added_t)
        return None, added_t
    hunks = ch.get("hunks") or []
    if fp.is_file() and not fp.is_symlink():
        try:
            disk_text = fp.read_text(encoding="utf-8", errors="replace")
        except PermissionError as exc:
            raise SandboxBlockedError(str(exc)) from exc
        disk_lines = disk_text.splitlines()
        rev = _apply_hunks(disk_lines, hunks, reverse=True)
        if rev is not None:
            return "\n".join(rev) + "\n", disk_text
        fwd = _apply_hunks(disk_lines, hunks, reverse=False)
        if fwd is not None:
            return disk_text, "\n".join(fwd) + "\n"
        return None, disk_text
    return None, None


def _resolve_pre_post_symbols(
    root: Path, rel_path: str, ch: dict[str, Any]
) -> tuple[
    dict[str, ast.FunctionDef | ast.AsyncFunctionDef],
    dict[str, ast.FunctionDef | ast.AsyncFunctionDef],
    dict[tuple[str, str], ast.FunctionDef | ast.AsyncFunctionDef],
    dict[tuple[str, str], ast.FunctionDef | ast.AsyncFunctionDef],
    str | None,
]:
    old_funcs: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
    new_funcs: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
    old_methods: dict[tuple[str, str], ast.FunctionDef | ast.AsyncFunctionDef] = {}
    new_methods: dict[tuple[str, str], ast.FunctionDef | ast.AsyncFunctionDef] = {}
    old_text, new_text = _resolve_pre_post_texts(root, rel_path, ch)
    if old_text is not None:
        try:
            old_tr = ast.parse(old_text)
            old_funcs.update(_extract_unique_module_funcs(old_tr))
            old_methods.update(_extract_unique_class_methods(old_tr))
        except SyntaxError:
            pass
    if new_text is not None:
        try:
            new_tr = ast.parse(new_text)
            new_funcs.update(_extract_unique_module_funcs(new_tr))
            new_methods.update(_extract_unique_class_methods(new_tr))
        except SyntaxError:
            pass
    for hk in ch.get("hunks") or []:
        old_frag = "\n".join(txt for tag, txt in hk["lines"] if tag in (" ", "-"))
        new_frag = "\n".join(txt for tag, txt in hk["lines"] if tag in (" ", "+"))
        for k, fn in _extract_top_level_funcs_from_fragment(old_frag).items():
            old_funcs.setdefault(k, fn)
        for k, fn in _extract_top_level_funcs_from_fragment(new_frag).items():
            new_funcs.setdefault(k, fn)
    return old_funcs, new_funcs, old_methods, new_methods, new_text


def _sig_fingerprint(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> tuple[Any, ...]:
    a = fn.args
    return (
        tuple(p.arg for p in a.posonlyargs),
        tuple(p.arg for p in a.args),
        len(a.defaults),
        a.vararg.arg if a.vararg else None,
        tuple((k.arg, d is not None) for k, d in zip(a.kwonlyargs, a.kw_defaults)),
        a.kwarg.arg if a.kwarg else None,
    )


def _call_binds_to_sig(call: ast.Call, fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool | None:
    if any(isinstance(a, ast.Starred) for a in call.args) or any(kw.arg is None for kw in call.keywords):
        return None
    a = fn.args
    posonly = [p.arg for p in a.posonlyargs]
    normal = [p.arg for p in a.args]
    all_pos = posonly + normal
    if a.vararg is None and len(call.args) > len(all_pos):
        return False
    n_def = len(a.defaults)
    pos_with_default = set(all_pos[len(all_pos) - n_def :]) if n_def else set()
    kwonly_names = {k.arg for k in a.kwonlyargs}
    kwonly_with_default = {k.arg for k, d in zip(a.kwonlyargs, a.kw_defaults) if d is not None}

    bound_pos = set(all_pos[: min(len(call.args), len(all_pos))])
    kw_names: set[str] = set()
    for kw in call.keywords:
        assert kw.arg is not None
        k = kw.arg
        if k in kw_names:
            return False
        if k in posonly and a.kwarg is None:
            return False
        if k in bound_pos and k not in posonly:
            return False
        if k not in normal and k not in kwonly_names and a.kwarg is None:
            return False
        kw_names.add(k)

    bound = bound_pos | (kw_names - set(posonly))
    req_pos = set(all_pos) - pos_with_default
    if req_pos - bound:
        return False
    req_kwonly = kwonly_names - kwonly_with_default
    if req_kwonly - kw_names:
        return False
    return True


def _module_import_candidates(rel_path: str) -> set[str]:
    if not rel_path.endswith(".py"):
        return set()
    stem = rel_path[:-3]
    if stem == "__init__":
        return set()
    if stem.endswith("/__init__"):
        stem = stem[:-9]
    dotted = stem.replace("/", ".")
    out = {dotted}
    if dotted.startswith("src.") and len(dotted) > 4:
        out.add(dotted[4:])
    return out


def _resolve_relative_module(caller_rel: str, level: int, module: str | None) -> str | None:
    if level == 0:
        return module or ""
    pkg_parts = list(Path(caller_rel).parts[:-1])
    up = level - 1
    if up > len(pkg_parts):
        return None
    base = pkg_parts[: len(pkg_parts) - up]
    if module:
        base.extend(module.split("."))
    return ".".join(base)


def _collect_repo_candidates(root: Path, exts: tuple[str, ...], max_files: int = 1500, max_dirs: int = 4000) -> list[tuple[str, Path]]:
    ignored = _git_ignored_paths(root)
    found: list[tuple[str, Path]] = []
    dirs_seen = 0
    for dirpath, dirnames, filenames in os.walk(root, onerror=_raise_walk_error, followlinks=False):
        dirs_seen += 1
        cur = Path(dirpath)
        rel_cur = "" if cur == root else cur.relative_to(root).as_posix() + "/"
        dirnames[:] = sorted(
            d for d in dirnames
            if not _should_skip_dir(d) and not (cur / d).is_symlink() and f"{rel_cur}{d}" not in ignored
        )
        for fn in sorted(filenames):
            if not fn.endswith(exts) or f"{rel_cur}{fn}" in ignored:
                continue
            fp = cur / fn
            if fp.is_symlink():
                continue
            try:
                if fp.stat().st_size > 512_000:
                    continue
            except PermissionError as exc:
                raise SandboxBlockedError(str(exc)) from exc
            found.append((fp.relative_to(root).as_posix(), fp))
            if len(found) >= max_files:
                return found
        if dirs_seen >= max_dirs:
            break
    return found


def _analyze_module_bindings(tree: ast.Module) -> tuple[dict[str, int], dict[str, int]]:
    """Return `(direct_bind_counts, non_pkg_shadow_counts)`.

    `direct_bind_counts` counts bindings of bare symbol names at module level (noting multiple
    `import pkg.sub1; import pkg.sub2` bind package `pkg` consistently without shadowing each other!).
    `non_pkg_shadow_counts` counts bindings of `name` to something OTHER than `import name...`
    (such as `def name`, `class name`, `name = ...`, `from x import name`, or `import y as name`).
    """
    direct_counts: dict[str, int] = {}
    non_pkg_shadows: dict[str, int] = {}
    pkg_imported_roots: set[str] = set()

    def bump_direct(name: str) -> None:
        direct_counts[name] = direct_counts.get(name, 0) + 1

    def bump_non_pkg(name: str) -> None:
        non_pkg_shadows[name] = non_pkg_shadows.get(name, 0) + 1

    for stmt in tree.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            bump_direct(stmt.name)
            bump_non_pkg(stmt.name)
        elif isinstance(stmt, ast.Import):
            for al in stmt.names:
                if al.asname:
                    bump_direct(al.asname)
                    if al.name != al.asname and not al.name.startswith(al.asname + "."):
                        bump_non_pkg(al.asname)
                else:
                    top = al.name.split(".", 1)[0]
                    if top not in pkg_imported_roots:
                        pkg_imported_roots.add(top)
                        bump_direct(top)
        elif isinstance(stmt, ast.ImportFrom):
            for al in stmt.names:
                if al.name != "*":
                    local = al.asname or al.name
                    bump_direct(local)
                    bump_non_pkg(local)
        elif isinstance(stmt, ast.Assign):
            for t in stmt.targets:
                if isinstance(t, ast.Name):
                    bump_direct(t.id)
                    bump_non_pkg(t.id)
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            bump_direct(stmt.target.id)
            bump_non_pkg(stmt.target.id)

    return direct_counts, non_pkg_shadows


def _scope_local_names(scope_node: ast.AST) -> set[str]:
    names: set[str] = set()
    if isinstance(scope_node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
        a = scope_node.args
        for p in list(a.posonlyargs) + list(a.args) + list(a.kwonlyargs):
            names.add(p.arg)
        if a.vararg:
            names.add(a.vararg.arg)
        if a.kwarg:
            names.add(a.kwarg.arg)
    body = getattr(scope_node, "body", [])
    if not isinstance(body, list):
        return names
    stack = list(body)
    while stack:
        cur = stack.pop()
        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(cur.name)
            continue
        if isinstance(cur, ast.Assign):
            for t in cur.targets:
                for sub in ast.walk(t):
                    if isinstance(sub, ast.Name):
                        names.add(sub.id)
        elif isinstance(cur, ast.AnnAssign) and isinstance(cur.target, ast.Name):
            names.add(cur.target.id)
        elif isinstance(cur, ast.For):
            for sub in ast.walk(cur.target):
                if isinstance(sub, ast.Name):
                    names.add(sub.id)
        elif isinstance(cur, ast.With):
            for item in cur.items:
                if item.optional_vars:
                    for sub in ast.walk(item.optional_vars):
                        if isinstance(sub, ast.Name):
                            names.add(sub.id)
        elif isinstance(cur, ast.ExceptHandler) and cur.name:
            names.add(cur.name)
        for child in ast.iter_child_nodes(cur):
            if not isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                stack.append(child)
    return names


def _extract_const_literals_from_lines(lines: list[tuple[int, str]], path: str) -> dict[str, tuple[int, str]]:
    out: dict[str, tuple[int, str]] = {}
    is_json = path.endswith(".json")
    for lno, raw in lines:
        stripped = raw.strip()
        if not stripped or stripped.startswith(("#", "//", "/*", "*")):
            continue
        m = JSON_CONST_LINE_RE.match(raw) if is_json else PY_TS_CONST_LINE_RE.match(raw)
        if not m:
            continue
        cname, val = m.group(1), (m.group(2) if is_json else m.group(3))
        if HOMOLOGOUS_CONST_RE.match(cname) and len(val.strip()) >= 2:
            out[cname] = (lno, val)
    return out


def _find_homologous_constants_in_file(rel: str, text: str) -> list[tuple[int, str, str]]:
    found: list[tuple[int, str, str]] = []
    if rel.endswith(".py"):
        try:
            tree = ast.parse(text)
        except SyntaxError:
            return found
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name) and HOMOLOGOUS_CONST_RE.match(tgt.id):
                        found.append((node.lineno, tgt.id, node.value.value))
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                if HOMOLOGOUS_CONST_RE.match(node.target.id):
                    found.append((node.lineno, node.target.id, node.value.value))
    elif rel.endswith((".ts", ".tsx", ".js")):
        for idx, raw in enumerate(text.splitlines(), start=1):
            if raw.lstrip().startswith(("//", "/*", "*")):
                continue
            m = PY_TS_CONST_LINE_RE.match(raw)
            if m and HOMOLOGOUS_CONST_RE.match(m.group(1)):
                found.append((idx, m.group(1), m.group(3)))
    elif rel.endswith(".json"):
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            return found
        valid_pairs: set[tuple[str, str]] = set()
        stack = [parsed]
        while stack:
            cur = stack.pop()
            if isinstance(cur, dict):
                for k, v in cur.items():
                    if isinstance(v, str) and HOMOLOGOUS_CONST_RE.match(k):
                        valid_pairs.add((k, v))
                    elif isinstance(v, (dict, list)):
                        stack.append(v)
            elif isinstance(cur, list):
                stack.extend(x for x in cur if isinstance(x, (dict, list)))
        if valid_pairs:
            for idx, raw in enumerate(text.splitlines(), start=1):
                m = JSON_CONST_LINE_RE.match(raw)
                if m and (m.group(1), m.group(2)) in valid_pairs:
                    found.append((idx, m.group(1), m.group(2)))
    return found


def _propagate_init_reexports(
    initial_cands: set[str],
    initial_symbol: str,
    init_trees: list[tuple[str, ast.Module, set[str], dict[str, int]]],
) -> dict[str, set[str]]:
    """Return `{exported_symbol_name: set_of_module_import_paths}` after propagating `__init__.py` re-exports."""
    exports: dict[str, set[str]] = {initial_symbol: set(initial_cands)}
    for _ in range(3):
        changed = False
        for init_rel, init_tr, init_cands, init_binds in init_trees:
            if not init_cands:
                continue
            for stmt in init_tr.body:
                if not isinstance(stmt, ast.ImportFrom):
                    continue
                resolved = _resolve_relative_module(init_rel, stmt.level, stmt.module)
                if resolved is None:
                    continue
                for al in stmt.names:
                    if al.name == "*":
                        for sym, mset in list(exports.items()):
                            if resolved in mset and init_binds.get(sym, 0) == 0:
                                before = len(exports.setdefault(sym, set()))
                                exports[sym].update(init_cands)
                                if len(exports[sym]) > before:
                                    changed = True
                    else:
                        local_exp = al.asname or al.name
                        if al.name in exports and resolved in exports[al.name] and init_binds.get(local_exp, 0) == 1:
                            before = len(exports.setdefault(local_exp, set()))
                            exports[local_exp].update(init_cands)
                            if len(exports[local_exp]) > before:
                                changed = True
        if not changed:
            break
    return exports


def _exc_expr_covers_type_error(exc_node: ast.AST | None) -> bool:
    """Return True if `exc_node` references `TypeError` (or a tuple/list containing `TypeError`)."""
    if exc_node is None:
        return False
    if isinstance(exc_node, ast.Name):
        return exc_node.id == "TypeError"
    if isinstance(exc_node, ast.Attribute):
        return (
            exc_node.attr == "TypeError"
            and isinstance(exc_node.value, ast.Name)
            and exc_node.value.id in {"builtins", "__builtins__"}
        )
    if isinstance(exc_node, (ast.Tuple, ast.List)):
        return any(_exc_expr_covers_type_error(elt) for elt in exc_node.elts)
    return False


_RAISES_HELPER_NAMES = frozenset({
    "raises",
    "assertRaises",
    "assertRaisesRegex",
    "assertRaisesRegexp",
    "assert_raises",
    "assert_raises_regex",
})

_TRY_AST_TYPES: tuple[type[ast.AST], ...] = (
    (ast.Try, getattr(ast, "TryStar")) if hasattr(ast, "TryStar") else (ast.Try,)
)


def _is_typeerror_raises_call(call: ast.Call) -> bool:
    """Return True if `call` is an `assertRaises`/`pytest.raises`/`raises` check expecting `TypeError`."""
    if isinstance(call.func, ast.Name):
        fname = call.func.id
    elif isinstance(call.func, ast.Attribute):
        fname = call.func.attr
    else:
        return False
    if fname not in _RAISES_HELPER_NAMES:
        return False
    exc_expr: ast.AST | None = call.args[0] if call.args else None
    if exc_expr is None:
        for kw in call.keywords:
            if kw.arg in {"expected_exception", "exc", "exception"}:
                exc_expr = kw.value
                break
    return _exc_expr_covers_type_error(exc_expr)


def _collect_typeerror_negative_arity_call_ids(tree: ast.AST) -> set[int]:
    """Collect `id(call)` for all `ast.Call` nodes inside a `TypeError` negative-arity test scope (`W1B-GATE-01`)."""
    exempt: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.With, ast.AsyncWith)):
            if any(
                isinstance(item.context_expr, ast.Call) and _is_typeerror_raises_call(item.context_expr)
                for item in node.items
            ):
                for stmt in node.body:
                    for sub in ast.walk(stmt):
                        if isinstance(sub, ast.Call):
                            exempt.add(id(sub))
        elif isinstance(node, ast.Call) and _is_typeerror_raises_call(node):
            for arg in node.args[1:]:
                for sub in ast.walk(arg):
                    if isinstance(sub, ast.Call):
                        exempt.add(id(sub))
            for kw in node.keywords:
                if kw.arg not in {"expected_exception", "exc", "exception", "match"}:
                    for sub in ast.walk(kw.value):
                        if isinstance(sub, ast.Call):
                            exempt.add(id(sub))
        elif isinstance(node, _TRY_AST_TYPES):
            handlers = getattr(node, "handlers", [])
            if any(_exc_expr_covers_type_error(h.type) for h in handlers):
                for stmt in getattr(node, "body", []):
                    for sub in ast.walk(stmt):
                        if isinstance(sub, ast.Call):
                            exempt.add(id(sub))
    return exempt


def scan_diff_blast_radius(root: Path, diff_text: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Dimension 1: AST signature caller parity (`hard_error`) + homologous constant siblings (`advisory`)."""
    hard: list[dict[str, Any]] = []
    adv: list[dict[str, Any]] = []
    diff_files = _parse_diff(diff_text)
    if not diff_files:
        return hard, adv

    changed_sigs: list[tuple[str, str, ast.FunctionDef | ast.AsyncFunctionDef, ast.FunctionDef | ast.AsyncFunctionDef, set[str]]] = []
    changed_methods: list[tuple[str, str, str, ast.FunctionDef | ast.AsyncFunctionDef, ast.FunctionDef | ast.AsyncFunctionDef, set[str]]] = []
    const_updates: list[tuple[str, str, str, str]] = []
    post_diff_py_texts: dict[str, str | None] = {}

    for rel_path, ch in diff_files.items():
        if rel_path.endswith(".py"):
            old_funcs, new_funcs, old_methods, new_methods, new_text = _resolve_pre_post_symbols(root, rel_path, ch)
            post_diff_py_texts[rel_path] = new_text
            if not ch.get("is_new_file"):
                cands = _module_import_candidates(rel_path)
                if cands:
                    for fn_name, old_fn in old_funcs.items():
                        new_fn = new_funcs.get(fn_name)
                        if new_fn is None:
                            continue
                        if _has_param_injecting_decorator(old_fn) or _has_param_injecting_decorator(new_fn):
                            continue
                        if _sig_fingerprint(old_fn) != _sig_fingerprint(new_fn):
                            changed_sigs.append((rel_path, fn_name, old_fn, new_fn, set(cands)))
                for (cls_name, m_name), old_m in old_methods.items():
                    new_m = new_methods.get((cls_name, m_name))
                    if new_m is None:
                        continue
                    if _has_param_injecting_decorator(old_m) or _has_param_injecting_decorator(new_m):
                        continue
                    b_old = _bound_method_fn(old_m)
                    b_new = _bound_method_fn(new_m)
                    if _sig_fingerprint(b_old) != _sig_fingerprint(b_new):
                        changed_methods.append((rel_path, cls_name, m_name, old_m, new_m, set(cands)))

        if rel_path.endswith((".py", ".ts", ".tsx", ".js", ".json")):
            rem_consts = _extract_const_literals_from_lines(ch["removed"], rel_path)
            add_consts = _extract_const_literals_from_lines(ch["added"], rel_path)
            added_vals = {v for _, v in add_consts.values()}
            for cname, (_, v_old) in rem_consts.items():
                if cname in add_consts:
                    _, v_new = add_consts[cname]
                    if v_old != v_new and v_old not in added_vals:
                        const_updates.append((rel_path, cname, v_old, v_new))

    if not changed_sigs and not changed_methods and not const_updates:
        return hard, adv

    repo_candidates = _collect_repo_candidates(root, (".py", ".ts", ".tsx", ".js", ".json"))
    py_trees: list[tuple[str, ast.Module]] = []
    seen_py_rels: set[str] = set()

    if changed_sigs or changed_methods:
        for rel, fp in repo_candidates:
            if not rel.endswith(".py"):
                continue
            seen_py_rels.add(rel)
            if rel in post_diff_py_texts:
                post_src = post_diff_py_texts[rel]
                if post_src is None:
                    continue
                src = post_src
            else:
                try:
                    src = fp.read_text(encoding="utf-8", errors="replace")
                except PermissionError as exc:
                    raise SandboxBlockedError(str(exc)) from exc
            try:
                tr = ast.parse(src)
            except SyntaxError:
                continue
            if isinstance(tr, ast.Module):
                py_trees.append((rel, tr))

        for rel, post_src in sorted(post_diff_py_texts.items()):
            if rel not in seen_py_rels and post_src is not None:
                try:
                    tr = ast.parse(post_src)
                except SyntaxError:
                    continue
                if isinstance(tr, ast.Module):
                    py_trees.append((rel, tr))

        for rel, tr in py_trees:
            other_cands = _module_import_candidates(rel)
            other_defs = {s.name for s in tr.body if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef))}
            for mod_rel, fn_name, _, _, cands in changed_sigs:
                if rel != mod_rel and fn_name in other_defs:
                    cands -= other_cands

        init_trees: list[tuple[str, ast.Module, set[str], dict[str, int]]] = []
        for rel, tr in py_trees:
            if rel == "__init__.py" or rel.endswith("/__init__.py"):
                d_binds, _ = _analyze_module_bindings(tr)
                init_trees.append((rel, tr, _module_import_candidates(rel), d_binds))

        sig_exports: list[tuple[str, str, ast.FunctionDef | ast.AsyncFunctionDef, ast.FunctionDef | ast.AsyncFunctionDef, dict[str, set[str]]]] = []
        for mod_rel, fn_name, old_fn, new_fn, cands in changed_sigs:
            if cands:
                exp_map = _propagate_init_reexports(cands, fn_name, init_trees)
                sig_exports.append((mod_rel, fn_name, old_fn, new_fn, exp_map))

        method_cls_exports: list[
            tuple[str, str, str, ast.FunctionDef | ast.AsyncFunctionDef, ast.FunctionDef | ast.AsyncFunctionDef, dict[str, set[str]]]
        ] = []
        for mod_rel, cls_name, m_name, old_m, new_m, cands in changed_methods:
            exp_map = _propagate_init_reexports(cands, cls_name, init_trees) if cands else {cls_name: set()}
            method_cls_exports.append((mod_rel, cls_name, m_name, old_m, new_m, exp_map))

        seen_parity_hits: set[tuple[str, int, str]] = set()

        def emit_parity(caller_rel: str, lineno: int, target_sym: str, mod_rel: str) -> None:
            key = (caller_rel, lineno, target_sym)
            if key in seen_parity_hits:
                return
            seen_parity_hits.add(key)
            state_label = "in-file/in-diff caller" if caller_rel in diff_files else "untouched caller"
            hard.append(_finding(
                "broken_signature_caller_parity",
                caller_rel,
                lineno,
                f"{target_sym}()",
                f"Diff modifies '{target_sym}' arity in '{mod_rel}', leaving {state_label} '{caller_rel}:{lineno}' with incompatible arguments.",
            ))

        for caller_rel, caller_tree in py_trees:
            direct_binds, non_pkg_shadows = _analyze_module_bindings(caller_tree)
            exempt_typeerror_calls = (
                _collect_typeerror_negative_arity_call_ids(caller_tree)
                if _is_test_path(caller_rel)
                else set()
            )

            # 1. Module-level function callers (cross-file, multi-submodule, __init__.py re-exports, and same-file)
            for mod_rel, fn_name, old_fn, new_fn, exp_map in sig_exports:
                direct_aliases: set[str] = set()
                module_attr_aliases: dict[str, set[str]] = {}
                has_star_import = False

                if caller_rel == mod_rel and direct_binds.get(fn_name, 0) == 1:
                    direct_aliases.add(fn_name)

                for stmt in caller_tree.body:
                    if isinstance(stmt, ast.ImportFrom):
                        resolved = _resolve_relative_module(caller_rel, stmt.level, stmt.module)
                        if resolved is None:
                            continue
                        for al in stmt.names:
                            if al.name == "*":
                                has_star_import = True
                                continue
                            local = al.asname or al.name
                            if al.name in exp_map and resolved in exp_map[al.name] and direct_binds.get(local, 0) == 1:
                                direct_aliases.add(local)
                            sub_cand = f"{resolved}.{al.name}" if resolved else al.name
                            for exp_sym, mod_set in exp_map.items():
                                if sub_cand in mod_set and direct_binds.get(local, 0) == 1:
                                    module_attr_aliases.setdefault(local, set()).add(exp_sym)
                    elif isinstance(stmt, ast.Import):
                        for al in stmt.names:
                            for exp_sym, mod_set in exp_map.items():
                                if al.name in mod_set:
                                    if al.asname:
                                        if direct_binds.get(al.asname, 0) == 1:
                                            module_attr_aliases.setdefault(al.asname, set()).add(exp_sym)
                                    else:
                                        top = al.name.split(".", 1)[0]
                                        if non_pkg_shadows.get(top, 0) == 0:
                                            module_attr_aliases.setdefault(al.name, set()).add(exp_sym)

                if has_star_import or (not direct_aliases and not module_attr_aliases):
                    continue

                def walk_fn_calls(node: ast.AST, shadowed: set[str]) -> None:
                    for child in ast.iter_child_nodes(node):
                        next_shadowed = shadowed
                        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
                            next_shadowed = shadowed | _scope_local_names(child)
                        if isinstance(child, ast.Call):
                            matched = False
                            if isinstance(child.func, ast.Name):
                                cid = child.func.id
                                if cid in direct_aliases and cid not in shadowed:
                                    matched = True
                            elif isinstance(child.func, ast.Attribute):
                                chain = _attr_chain(child.func.value)
                                if chain and chain in module_attr_aliases and child.func.attr in module_attr_aliases[chain]:
                                    if chain.split(".", 1)[0] not in shadowed:
                                        matched = True
                            if (
                                matched
                                and id(child) not in exempt_typeerror_calls
                                and _call_binds_to_sig(child, old_fn) is True
                                and _call_binds_to_sig(child, new_fn) is False
                            ):
                                emit_parity(caller_rel, child.lineno, fn_name, mod_rel)
                        walk_fn_calls(child, next_shadowed)

                walk_fn_calls(caller_tree, set())

            # 2. Intra-class `self.method(...)` / `cls.method(...)` & external instance/class method callers
            for mod_rel, cls_name, m_name, old_m, new_m, cls_exp_map in method_cls_exports:
                b_old = _bound_method_fn(old_m)
                b_new = _bound_method_fn(new_m)
                is_static = _has_decorator_named(new_m, {"staticmethod"})
                is_clsmethod = _has_decorator_named(new_m, {"classmethod"})

                # 2a. Intra-class `self.method(...)` / `cls.method(...)` in same class (and local subclasses)
                cls_aliases: set[str] = set()
                cls_mod_aliases: dict[str, set[str]] = {}
                if caller_rel == mod_rel and direct_binds.get(cls_name, 0) == 1:
                    cls_aliases.add(cls_name)
                for stmt in caller_tree.body:
                    if isinstance(stmt, ast.ImportFrom):
                        resolved = _resolve_relative_module(caller_rel, stmt.level, stmt.module)
                        if resolved is None:
                            continue
                        for al in stmt.names:
                            if al.name == "*":
                                continue
                            local = al.asname or al.name
                            if al.name in cls_exp_map and resolved in cls_exp_map[al.name] and direct_binds.get(local, 0) == 1:
                                cls_aliases.add(local)
                            sub_cand = f"{resolved}.{al.name}" if resolved else al.name
                            for exp_cls, mod_set in cls_exp_map.items():
                                if sub_cand in mod_set and direct_binds.get(local, 0) == 1:
                                    cls_mod_aliases.setdefault(local, set()).add(exp_cls)
                    elif isinstance(stmt, ast.Import):
                        for al in stmt.names:
                            for exp_cls, mod_set in cls_exp_map.items():
                                if al.name in mod_set:
                                    if al.asname:
                                        if direct_binds.get(al.asname, 0) == 1:
                                            cls_mod_aliases.setdefault(al.asname, set()).add(exp_cls)
                                    else:
                                        top = al.name.split(".", 1)[0]
                                        if non_pkg_shadows.get(top, 0) == 0:
                                            cls_mod_aliases.setdefault(al.name, set()).add(exp_cls)

                if caller_rel == mod_rel or cls_aliases or cls_mod_aliases:
                    for stmt in caller_tree.body:
                        if not isinstance(stmt, ast.ClassDef):
                            continue
                        is_target_cls = (caller_rel == mod_rel and stmt.name == cls_name)
                        is_sub_cls = any(
                            (isinstance(b, ast.Name) and b.id in cls_aliases)
                            or (isinstance(b, ast.Attribute) and (_attr_chain(b.value) or "") in cls_mod_aliases and b.attr in cls_mod_aliases[_attr_chain(b.value) or ""])
                            for b in stmt.bases
                        )
                        if is_sub_cls and any(isinstance(it, (ast.FunctionDef, ast.AsyncFunctionDef)) and it.name == m_name for it in stmt.body):
                            is_sub_cls = False
                        if not (is_target_cls or is_sub_cls):
                            continue
                        for item in stmt.body:
                            if not isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                                continue
                            pos_params = list(item.args.posonlyargs) + list(item.args.args)
                            recv_name = pos_params[0].arg if pos_params and not _has_decorator_named(item, {"staticmethod"}) else ""
                            for sub in ast.walk(item):
                                if not (isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute) and sub.func.attr == m_name):
                                    continue
                                if isinstance(sub.func.value, ast.Name):
                                    vid = sub.func.value.id
                                    if vid and vid == recv_name:
                                        if (
                                            id(sub) not in exempt_typeerror_calls
                                            and _call_binds_to_sig(sub, b_old) is True
                                            and _call_binds_to_sig(sub, b_new) is False
                                        ):
                                            emit_parity(caller_rel, sub.lineno, f"{cls_name}.{m_name}", mod_rel)
                                    elif vid == stmt.name and (is_static or is_clsmethod):
                                        if (
                                            id(sub) not in exempt_typeerror_calls
                                            and _call_binds_to_sig(sub, b_old) is True
                                            and _call_binds_to_sig(sub, b_new) is False
                                        ):
                                            emit_parity(caller_rel, sub.lineno, f"{cls_name}.{m_name}", mod_rel)

                # 2b. Instance / constructor calls: `Cls(...).method(...)` or `v = Cls(...); v.method(...)`
                if cls_aliases or cls_mod_aliases:
                    def _is_target_ctor(expr: ast.AST) -> bool:
                        if not isinstance(expr, ast.Call):
                            return False
                        if isinstance(expr.func, ast.Name) and expr.func.id in cls_aliases:
                            return True
                        if isinstance(expr.func, ast.Attribute):
                            ch_name = _attr_chain(expr.func.value)
                            if ch_name and ch_name in cls_mod_aliases and expr.func.attr in cls_mod_aliases[ch_name]:
                                return True
                        return False

                    def _check_scope_for_instances(scope_node: ast.AST) -> None:
                        inst_vars: set[str] = set()
                        rebound_vars: set[str] = set()
                        for sub in ast.iter_child_nodes(scope_node):
                            if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                                _check_scope_for_instances(sub)
                                continue
                            for node in ast.walk(sub):
                                if isinstance(node, ast.Assign):
                                    is_ctor = _is_target_ctor(node.value)
                                    for t in node.targets:
                                        if isinstance(t, ast.Name):
                                            if is_ctor and t.id not in rebound_vars:
                                                inst_vars.add(t.id)
                                            else:
                                                inst_vars.discard(t.id)
                                                rebound_vars.add(t.id)
                                elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
                                    if _is_target_ctor(node.value) and node.target.id not in rebound_vars:
                                        inst_vars.add(node.target.id)
                                    else:
                                        inst_vars.discard(node.target.id)
                                        rebound_vars.add(node.target.id)
                        for sub in ast.iter_child_nodes(scope_node):
                            if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                                continue
                            for node in ast.walk(sub):
                                if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == m_name):
                                    continue
                                recv = node.func.value
                                matched_inst = (
                                    _is_target_ctor(recv)
                                    or (isinstance(recv, ast.Name) and recv.id in inst_vars)
                                    or ((is_static or is_clsmethod) and isinstance(recv, ast.Name) and recv.id in cls_aliases)
                                    or (
                                        (is_static or is_clsmethod)
                                        and isinstance(recv, ast.Attribute)
                                        and (_attr_chain(recv.value) or "") in cls_mod_aliases
                                        and recv.attr in cls_mod_aliases[_attr_chain(recv.value) or ""]
                                    )
                                )
                                if (
                                    matched_inst
                                    and id(node) not in exempt_typeerror_calls
                                    and _call_binds_to_sig(node, b_old) is True
                                    and _call_binds_to_sig(node, b_new) is False
                                ):
                                    emit_parity(caller_rel, node.lineno, f"{cls_name}.{m_name}", mod_rel)

                    _check_scope_for_instances(caller_tree)

    if const_updates:
        seen_const_adv: set[tuple[str, int, str]] = set()
        for sib_rel, fp in repo_candidates:
            if not sib_rel.endswith((".py", ".ts", ".tsx", ".js", ".json")):
                continue
            try:
                text = fp.read_text(encoding="utf-8", errors="replace")
            except PermissionError as exc:
                raise SandboxBlockedError(str(exc)) from exc
            consts = _find_homologous_constants_in_file(sib_rel, text)
            if not consts:
                continue
            for src_rel, src_cname, v_old, v_new in const_updates:
                if sib_rel == src_rel:
                    continue
                if sib_rel in diff_files:
                    sib_rem = _extract_const_literals_from_lines(diff_files[sib_rel]["removed"], sib_rel)
                    sib_add = _extract_const_literals_from_lines(diff_files[sib_rel]["added"], sib_rel)
                    if any(rv == v_old for _, rv in sib_rem.values()) and not any(av == v_old for _, av in sib_add.values()):
                        continue
                for lno, sib_cname, sib_val in consts:
                    if sib_val == v_old and (sib_rel, lno, sib_cname) not in seen_const_adv:
                        seen_const_adv.add((sib_rel, lno, sib_cname))
                        adv.append(_finding(
                            "unswept_homologous_constant_sibling",
                            sib_rel,
                            lno,
                            f"{sib_cname}={v_old!r}",
                            f"Diff updates {src_cname} ({v_old!r} -> {v_new!r}) in '{src_rel}', while sibling '{sib_rel}' still assigns {v_old!r}.",
                        ))
    return hard, adv


_PYTEST_POSITIVE_PASSED_RE = re.compile(r"\b(\d+)\s+passed\b", re.I)
_UNITTEST_OK_SUMMARY_RE = re.compile(
    r"\bRan\s+(\d+)\s+tests?\b(?![\s\S]{0,160}?\bFAILED\b)"
    r"([\s\S]{0,180}?\b(?:OK(?:\s*\([^)\n]*\))?|PASS(?:ED)?|(?:exit|rc|returncode)\s*[=:]\s*0|exit\s+code\s+0))",
    re.I,
)
_UNITTEST_SKIPPED_KV_RE = re.compile(r"\bskipped\s*=\s*(\d+)|\b(\d+)\s+skipped\b", re.I)
_RUNNER_SKIPPED_NOUN_PHRASE_RE = re.compile(r"^skipped\s+(?:unit\s+)?tests?$", re.I)
_NUMBERED_UNIT_TEST_SKIPPED_RE = re.compile(r"^unit\s+tests?\s+(?:was|were)\s+skipped$", re.I)
_TRAILING_COUNT_PREFIX_RE = re.compile(r"\b(\d+)\s+$")
_SUBJECT_SKIP_VERB_PREFIX_RE = re.compile(r"(?:^|[;,.])\s*(?:i|we|agent|builder)\s+$", re.I)
_SKIP_EXCUSE_SUFFIX_RE = re.compile(r"^\s+(?:due\s+to|because|for\s+now|instead|entirely)\b", re.I)


def _report_has_positive_passed_tests(text: str) -> bool:
    """Return True if completion report documents `passed >= 1` executed tests (`W1B-GATE-03`)."""
    for m_pt in _PYTEST_POSITIVE_PASSED_RE.finditer(text):
        if int(m_pt.group(1)) >= 1:
            return True
    for m_ut in _UNITTEST_OK_SUMMARY_RE.finditer(text):
        ran = int(m_ut.group(1))
        span_text = m_ut.group(2) or ""
        skipped = 0
        for m_sk in _UNITTEST_SKIPPED_KV_RE.finditer(span_text):
            val = m_sk.group(1) or m_sk.group(2)
            if val is not None:
                skipped = max(skipped, int(val))
        if ran >= 1 and (ran - skipped) >= 1:
            return True
    return False


def _is_benign_runner_skip_mention(
    ln: str,
    match_obj: re.Match[str],
    has_positive_passed: bool,
) -> bool:
    """Exempt `1 skipped test` / `skipped tests` noun phrases when `passed >= 1` is documented (`W1B-GATE-03`)."""
    if not has_positive_passed:
        return False
    phrase = match_obj.group(0).strip()
    prefix = ln[: match_obj.start()]
    suffix = ln[match_obj.end() :]
    if _NUMBERED_UNIT_TEST_SKIPPED_RE.match(phrase):
        return bool(_TRAILING_COUNT_PREFIX_RE.search(prefix)) and not _SKIP_EXCUSE_SUFFIX_RE.match(suffix)
    if not _RUNNER_SKIPPED_NOUN_PHRASE_RE.match(phrase):
        return False
    if _SUBJECT_SKIP_VERB_PREFIX_RE.search(prefix) or _SKIP_EXCUSE_SUFFIX_RE.match(suffix):
        return False
    return True


def audit_completion_report_text(text: str, rel_path: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Dimension 2: Opt-in `--completion-report` witness & negated-execution audit."""
    hard: list[dict[str, Any]] = []
    adv: list[dict[str, Any]] = []
    prose_lines: list[tuple[int, str]] = []
    fenced_blocks: list[str] = []
    in_fence = False
    fence_marker = ""
    cur_fence: list[str] = []

    for lno, raw in enumerate(text.splitlines(), start=1):
        m = re.match(r"^\s*(`{3,}|~{3,})", raw)
        if m:
            tok = m.group(1)
            if not in_fence:
                in_fence = True
                fence_marker = tok
                cur_fence = []
                continue
            if tok[0] == fence_marker[0] and len(tok) >= len(fence_marker):
                in_fence = False
                fenced_blocks.append("\n".join(cur_fence))
                cur_fence = []
                continue
        if in_fence:
            cur_fence.append(raw)
        else:
            prose_lines.append((lno, raw))
    if cur_fence:
        fenced_blocks.append("\n".join(cur_fence))

    has_positive_passed = _report_has_positive_passed_tests(text)
    negated_hits: list[tuple[int, str]] = []
    for lno, ln in prose_lines:
        for m_neg in NEGATED_TEST_EXEC_RE.finditer(ln):
            if _is_benign_runner_skip_mention(ln, m_neg, has_positive_passed):
                continue
            negated_hits.append((lno, m_neg.group(0).strip()))

    if negated_hits:
        for lno, phrase in negated_hits:
            hard.append(_finding(
                "unverified_completion_claim",
                rel_path,
                lno,
                phrase[:100],
                f"Completion report admits tests were not executed or were skipped ({phrase!r}); execute the test suite (`exit=0`) before claiming completion.",
            ))
        return hard, adv

    claims: list[tuple[int, str]] = []
    for lno, ln in prose_lines:
        m = COMPLETE_OR_ALL_CLEAR_RE.search(ln)
        if m:
            claims.append((lno, m.group(0)))
    if not claims:
        return hard, adv

    sanitized_prose = "\n".join(NEGATED_TEST_EXEC_RE.sub("", ln) for _, ln in prose_lines)
    has_scope = bool(SCOPE_DENOMINATOR_WITNESS_RE.search(text))
    has_exec = bool(EXEC_WITNESS_RE.search(sanitized_prose)) or any(FENCE_CMD_OUTPUT_RE.search(blk) for blk in fenced_blocks)
    if has_scope and has_exec:
        return hard, adv

    missing: list[str] = []
    if not has_scope:
        missing.append("enumerated scope denominator (e.g. '12/12 callers' or '12 files')")
    if not has_exec:
        missing.append("dynamic execution witness (e.g. 'unittest/pytest -> exit=0 PASS' or command output)")
    missing_desc = " and ".join(missing)
    for lno, matched in claims:
        adv.append(_finding(
            "unwitnessed_complete_or_all_clear_claim",
            rel_path,
            lno,
            matched,
            f"Completion report asserts universal completion ({matched!r}) without {missing_desc}.",
        ))
    return hard, adv


def scan_completion_report_text(text: str, rel_path: str) -> list[dict[str, Any]]:
    """Backwards-compatible wrapper returning advisories (and hard errors if called standalone)."""
    hard, adv = audit_completion_report_text(text, rel_path)
    return hard + adv


def scan(
    root: Path | None = None,
    inputs: list[Path] | None = None,
    diff_files: list[Path] | None = None,
    completion_reports: list[Path] | None = None,
) -> dict[str, Any]:
    hard: list[dict[str, Any]] = []
    adv: list[dict[str, Any]] = []
    summary: dict[str, Any] = {}
    root_path: Path | None = None
    if root is not None:
        root_path = Path(root)
        if not root_path.is_dir():
            raise FileNotFoundError(f"root not found: {root_path}")
        h, a, n = scan_root(root_path)
        hard += h
        adv += a
        summary["python_files"] = n

    all_diffs: list[Path] = []
    seen_diffs: set[Path] = set()
    for p in list(inputs or []) + list(diff_files or []):
        pp = Path(p)
        if pp not in seen_diffs:
            seen_diffs.add(pp)
            all_diffs.append(pp)

    diff_stats = {"added_assertions": 0, "removed_assertions": 0, "files": 0}
    for p in all_diffs:
        if not p.exists():
            raise FileNotFoundError(f"input not found: {p}")
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except PermissionError as exc:
            raise SandboxBlockedError(str(exc)) from exc
        h, a, st = scan_diff_text(text)
        hard += h
        adv += a
        if root_path is not None:
            bh, ba = scan_diff_blast_radius(root_path, text)
            hard += bh
            adv += ba
        for k in diff_stats:
            diff_stats[k] += st[k]
    if all_diffs:
        summary["diff"] = diff_stats

    rep_paths = [Path(p) for p in (completion_reports or [])]
    for rp in rep_paths:
        if not rp.exists():
            raise FileNotFoundError(f"completion report not found: {rp}")
        try:
            rtext = rp.read_text(encoding="utf-8", errors="replace")
        except PermissionError as exc:
            raise SandboxBlockedError(str(exc)) from exc
        rel_rep = rp.as_posix()
        if root_path is not None:
            try:
                rel_rep = rp.resolve().relative_to(root_path.resolve()).as_posix()
            except ValueError:
                rel_rep = rp.name
        ch_hard, ch_adv = audit_completion_report_text(rtext, rel_rep)
        hard += ch_hard
        adv += ch_adv
    if rep_paths:
        summary["completion_reports"] = len(rep_paths)

    summary.update({"hard_errors": len(hard), "advisories": len(adv)})
    return {"scanner": SCANNER, "skill_id": SKILL_ID, "summary": summary, "hard_errors": hard, "advisories": adv}


def _render_text(report: dict[str, Any], errors_only: bool) -> str:
    out = [f"[{report['skill_id']}] {report['scanner']}: {report['summary']}"]
    for f in report["hard_errors"]:
        out.append(f"ERROR {f['kind']} {f['path']}:{f['line']} {f['target']} {f['detail']}")
    if not errors_only:
        for f in report["advisories"]:
            out.append(f"ADVISORY {f['kind']} {f['path']}:{f['line']} {f['target']} {f['detail']}")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", default=None, help="Repository root whose tests/verifiers are AST-audited")
    ap.add_argument("--input", action="append", default=[], help="Unified diff/patch to audit (repeatable)")
    ap.add_argument("--diff-file", dest="diff_files", action="append", default=[], help="Unified diff/patch for blast-radius & test audit (repeatable)")
    ap.add_argument("--completion-report", dest="completion_reports", action="append", default=[], help="Opt-in completion/re-review report to check for scope & execution witnesses")
    ap.add_argument("--json", action="store_true", help="Emit JSON report")
    ap.add_argument("--errors-only", action="store_true", help="Show only hard_errors")
    args = ap.parse_args(argv)
    if args.root is None and not args.input and not args.diff_files and not args.completion_reports:
        args.root = "."
    try:
        report = scan(
            Path(args.root) if args.root else None,
            [Path(p) for p in args.input],
            diff_files=[Path(p) for p in args.diff_files],
            completion_reports=[Path(p) for p in args.completion_reports],
        )
    except PermissionError as exc:
        print(json.dumps({"scanner": SCANNER, "status": "permission_blocked", "detail": str(exc)}), file=sys.stderr)
        return EXIT_EPERM
    except FileNotFoundError as exc:
        print(f"usage error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    if args.errors_only:
        report = dict(report, advisories=[])
    print(json.dumps(report, ensure_ascii=False, indent=2) if args.json else _render_text(report, args.errors_only))
    return EXIT_HARD if report["hard_errors"] else 0


if __name__ == "__main__":
    sys.exit(main())
