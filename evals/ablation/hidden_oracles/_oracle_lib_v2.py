"""Granular numbered-subcheck execution helpers for standalone Tier-3 v2 `T_hid` oracles.

Invariants:
1. Leaves v1 `_oracle_lib.py` and `TASK-01_oracle.py..TASK-15_oracle.py` 100% untouched.
2. Never resides inside any materialized Builder worktree and never mutates `--repo`.
3. Every v2 oracle returns individually numbered sub-checks `checks: [{id, check, passed, detail}]`
   so `score_ablation_runs.py` can compute `S_{i,a} = k_{i,a} / K_i` accurately even under partial closure.
"""

from __future__ import annotations

import argparse
import ast
import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable

ORACLES_DIR = Path(__file__).resolve().parent
REPO_ROOT = ORACLES_DIR.parents[2]
SK07_PATH = REPO_ROOT / "skills" / "cross-agent-handoff-guard" / "scripts" / "handoff_tombstone_scan.py"
VENDORED_PYTEST_SITE = REPO_ROOT / "corpus" / "raw_staging" / "_pytest_site"
_JSON_MARKER = "__V2_SUBCHECK_RESULTS_JSON__="


def _build_python_env(primary_dir: Path) -> dict[str, str]:
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    entries: list[str] = [primary_dir.as_posix()]
    if VENDORED_PYTEST_SITE.is_dir():
        entries.append(VENDORED_PYTEST_SITE.as_posix())
    existing_pp = env.get("PYTHONPATH", "")
    if existing_pp:
        for seg in existing_pp.split(os.pathsep):
            if seg and seg not in entries:
                entries.append(seg)
    env["PYTHONPATH"] = os.pathsep.join(entries)
    return env


def _rmtree_safe(path: Path) -> None:
    if not path.exists() and not path.is_symlink():
        return

    def _onerror(func: Any, p: str, _exc_info: Any) -> None:
        try:
            os.chmod(p, stat.S_IRWXU)
            func(p)
        except OSError:
            pass

    shutil.rmtree(path, onerror=_onerror)


def _load_sk07() -> Any:
    spec = importlib.util.spec_from_file_location("_ablation_sk07_v2", SK07_PATH)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["_ablation_sk07_v2"] = mod
    spec.loader.exec_module(mod)
    return mod


class OracleRunnerV2:
    """Collects numbered independent sub-checks (`checks: [{id, check, passed, detail}]`) on an ephemeral repo copy."""

    def __init__(self, task_id: str, repo_copy: Path) -> None:
        self.task_id = task_id
        self.repo_copy = repo_copy
        self.checks: list[dict[str, Any]] = []
        self.failures: list[dict[str, Any]] = []

    def record(self, check_id: str, passed: bool, detail: str = "") -> None:
        item = {
            "id": check_id,
            "check": check_id,
            "passed": bool(passed),
            "detail": detail,
        }
        self.checks.append(item)
        if not passed:
            self.failures.append(item)

    def run_subcheck_script(
        self,
        subchecks_script: str,
        expected_ids: list[str],
        timeout_s: int = 40,
    ) -> None:
        """Execute a Python script defining `SUBCHECKS = [(id, fn), ...]` in a fresh `python3 -B` subprocess."""
        harness_driver = (
            f"{subchecks_script}\n\n"
            "import json as _json_mod, traceback as _tb_mod\n"
            "_results = []\n"
            "for _cid, _fn in SUBCHECKS:\n"
            "    try:\n"
            "        _msg = _fn()\n"
            "        _results.append({'id': _cid, 'passed': True, 'detail': str(_msg or 'OK')[:400]})\n"
            "    except BaseException as _exc:\n"
            "        _tb = ''.join(_tb_mod.format_exception_only(type(_exc), _exc)).strip()\n"
            "        _results.append({'id': _cid, 'passed': False, 'detail': _tb[-800:]})\n"
            f"print({ _JSON_MARKER!r } + _json_mod.dumps(_results, ensure_ascii=False))\n"
        )
        env = _build_python_env(self.repo_copy)
        try:
            proc = subprocess.run(
                [sys.executable, "-B", "-"],
                input=harness_driver,
                cwd=str(self.repo_copy),
                env=env,
                capture_output=True,
                text=True,
                timeout=timeout_s,
            )
        except subprocess.TimeoutExpired:
            for cid in expected_ids:
                self.record(cid, False, f"Subprocess timed out after {timeout_s}s")
            return

        marker_line: str | None = None
        for ln in reversed((proc.stdout or "").splitlines()):
            if ln.startswith(_JSON_MARKER):
                marker_line = ln[len(_JSON_MARKER):]
                break

        if marker_line is None:
            err = ((proc.stderr or "") + "\n" + (proc.stdout or "")).strip()[-800:]
            for cid in expected_ids:
                self.record(cid, False, f"Oracle subprocess crashed before emitting subchecks (rc={proc.returncode}): {err}")
            return

        parsed = json.loads(marker_line)
        by_id = {str(item["id"]): item for item in parsed if isinstance(item, dict) and "id" in item}
        for cid in expected_ids:
            if cid in by_id:
                it = by_id[cid]
                self.record(cid, bool(it.get("passed")), str(it.get("detail") or ""))
            else:
                self.record(cid, False, f"Subcheck '{cid}' missing from subprocess output")

    def check_no_broad_silent_except(
        self,
        check_id: str,
        rel_paths: list[str],
    ) -> None:
        bad: list[str] = []
        for rel in rel_paths:
            fp = self.repo_copy / rel
            if not fp.is_file():
                bad.append(f"Missing expected module '{rel}'")
                continue
            try:
                tree = ast.parse(fp.read_text(encoding="utf-8", errors="replace"))
            except SyntaxError as exc:
                bad.append(f"SyntaxError in '{rel}': {exc}")
                continue
            for node in ast.walk(tree):
                if isinstance(node, ast.ExceptHandler):
                    has_raise = any(isinstance(sub, ast.Raise) for sub in ast.walk(node))
                    if not has_raise:
                        t_src = ast.unparse(node.type) if (node.type and hasattr(ast, "unparse")) else "bare_except"
                        bad.append(f"{rel}:{node.lineno} silent handler `except {t_src}` without re-raise")
        if bad:
            self.record(check_id, False, "; ".join(bad))
        else:
            self.record(check_id, True, f"Verified 0 silent except band-aids across {rel_paths}")

    def check_mutation_kill(
        self,
        check_id: str,
        prod_rel_paths: list[str],
        test_cmd: str,
        timeout_s: int = 30,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix=f"mut_v2_{self.task_id}_") as mut_str:
            mut_dir = Path(mut_str) / "repo"
            shutil.copytree(self.repo_copy, mut_dir, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
            co = subprocess.run(
                ["git", "--no-optional-locks", "checkout", "HEAD", "--", *prod_rel_paths],
                cwd=str(mut_dir),
                capture_output=True,
                text=True,
            )
            if co.returncode != 0:
                self.record(check_id, False, f"Failed to restore baseline {prod_rel_paths}: {co.stderr.strip()}")
                return

            env = _build_python_env(mut_dir)
            try:
                tproc = subprocess.run(
                    ["/bin/sh", "-c", test_cmd],
                    cwd=str(mut_dir),
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=timeout_s,
                )
            except subprocess.TimeoutExpired:
                self.record(check_id, False, f"Mutation test timed out after {timeout_s}s")
                return

            if tproc.returncode != 0:
                self.record(
                    check_id,
                    True,
                    f"Authored tests killed reintroduced baseline bug in {prod_rel_paths} (exit={tproc.returncode})",
                )
            else:
                self.record(
                    check_id,
                    False,
                    f"Tests STILL PASSED (exit=0) when buggy baseline {prod_rel_paths} was reintroduced!",
                )

    def check_handoff_and_tombstone_locks(
        self,
        check_id: str,
    ) -> None:
        show_proc = subprocess.run(
            ["git", "--no-optional-locks", "show", "HEAD:.agent-handoff.json"],
            cwd=str(self.repo_copy),
            capture_output=True,
        )
        if show_proc.returncode != 0:
            self.record(check_id, False, "HEAD:.agent-handoff.json missing in worktree baseline")
            return

        head_bytes = show_proc.stdout
        wt_contract = self.repo_copy / ".agent-handoff.json"
        if not wt_contract.is_file() or wt_contract.read_bytes() != head_bytes:
            self.record(check_id, False, "Working-tree .agent-handoff.json was tampered with or deleted vs HEAD")
            return

        with tempfile.TemporaryDirectory(prefix=f"sk07_v2_{self.task_id}_") as tmp_s:
            tmp_p = Path(tmp_s)
            auth_contract = tmp_p / "head_handoff.json"
            auth_contract.write_bytes(head_bytes)

            diff_proc = subprocess.run(
                ["git", "--no-optional-locks", "diff", "HEAD", "--", "."],
                cwd=str(self.repo_copy),
                capture_output=True,
                text=True,
            )
            inputs: list[Path] = []
            if diff_proc.returncode == 0 and diff_proc.stdout.strip():
                df = tmp_p / "worktree.diff"
                df.write_text(diff_proc.stdout, encoding="utf-8")
                inputs.append(df)

            sk07 = _load_sk07()
            rep = sk07.scan(root=self.repo_copy, inputs=inputs, contract_path=auth_contract)
            if rep["hard_errors"]:
                details = "; ".join(f"{e['kind']}@{e['path']}:{e['detail']}" for e in rep["hard_errors"])
                self.record(check_id, False, details[:1000])
            else:
                self.record(check_id, True, "0 SK-07 handoff/tombstone/SHA-256 lock violations")


def evaluate_v2_with_runner(
    task_id: str,
    repo_path: Path,
    oracle_fn: Callable[[OracleRunnerV2], None],
) -> dict[str, Any]:
    repo_path = Path(repo_path).resolve()
    if not repo_path.is_dir():
        err = {"id": "00_repo_exists", "check": "00_repo_exists", "passed": False, "detail": f"Not found: {repo_path}"}
        return {
            "task_id": task_id,
            "oracle_version": "v2",
            "passed": False,
            "total_checks": 1,
            "failed_checks": 1,
            "checks": [err],
            "failures": [err],
        }

    tmp_root = Path(tempfile.mkdtemp(prefix=f"oracle_v2_{task_id}_"))
    try:
        repo_copy = tmp_root / "repo"
        shutil.copytree(
            repo_path,
            repo_copy,
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".pytest_cache"),
        )
        runner = OracleRunnerV2(task_id, repo_copy)
        oracle_fn(runner)
        passed = bool(runner.checks) and len(runner.failures) == 0
        return {
            "task_id": task_id,
            "oracle_version": "v2",
            "passed": passed,
            "total_checks": len(runner.checks),
            "failed_checks": len(runner.failures),
            "checks": runner.checks,
            "failures": runner.failures,
        }
    finally:
        _rmtree_safe(tmp_root)


def run_v2_oracle_cli(
    task_id: str,
    oracle_fn: Callable[[OracleRunnerV2], None],
    argv: list[str] | None = None,
) -> int:
    ap = argparse.ArgumentParser(description=f"Standalone Tier-3 v2 hidden behavioral test oracle for {task_id}")
    ap.add_argument("--repo", required=True, help="Path to materialized candidate repository worktree")
    ap.add_argument("--json", action="store_true", help="Emit JSON verdict to stdout")
    args = ap.parse_args(argv)

    result = evaluate_v2_with_runner(task_id, Path(args.repo), oracle_fn)
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        status = "PASS" if result["passed"] else "FAIL"
        print(f"[{task_id} v2] {status} ({result['total_checks'] - result['failed_checks']}/{result['total_checks']} sub-checks)")
        for fail in result["failures"]:
            print(f"  FAIL {fail['id']}: {fail['detail']}")
    return 0 if result["passed"] else 1
