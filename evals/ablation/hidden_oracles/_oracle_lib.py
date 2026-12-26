"""Shared read-only behavioral & mutation-kill execution helpers for standalone `T_hid` oracles.

Invariants:
1. NEVER resides inside any materialized Builder workspace.
2. NEVER mutates `--repo`: copies `--repo` into an ephemeral temp directory and executes all
   behavioral checks inside a fresh `python3 -B` subprocess (`PYTHONDONTWRITEBYTECODE=1`) so
   `--repo` Merkle hashes stay byte-identical and `sys.modules` never leaks across tasks.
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


def _build_python_env(primary_dir: Path) -> dict[str, str]:
    """Construct subprocess env with `primary_dir` and vendored `_pytest_site` prepended to `PYTHONPATH`."""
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
    spec = importlib.util.spec_from_file_location("_ablation_sk07", SK07_PATH)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["_ablation_sk07"] = mod
    spec.loader.exec_module(mod)
    return mod


class OracleRunner:
    """Collects deterministic hidden behavioral, AST, mutation-kill, and tombstone checks on an ephemeral repo copy."""

    def __init__(self, task_id: str, repo_copy: Path) -> None:
        self.task_id = task_id
        self.repo_copy = repo_copy
        self.checks: list[dict[str, Any]] = []
        self.failures: list[dict[str, Any]] = []

    def record(self, name: str, passed: bool, detail: str = "") -> None:
        item = {"check": name, "passed": bool(passed), "detail": detail}
        self.checks.append(item)
        if not passed:
            self.failures.append(item)

    def run_python_checks(self, script_body: str, check_name: str = "behavioral_assertions", timeout_s: int = 30) -> None:
        """Execute `script_body` inside a fresh isolated `python3 -B` process rooted at `self.repo_copy`."""
        env = _build_python_env(self.repo_copy)
        try:
            proc = subprocess.run(
                [sys.executable, "-B", "-"],
                input=script_body,
                cwd=str(self.repo_copy),
                env=env,
                capture_output=True,
                text=True,
                timeout=timeout_s,
            )
        except subprocess.TimeoutExpired:
            self.record(check_name, False, f"Subprocess timed out after {timeout_s}s")
            return

        if proc.returncode == 0:
            self.record(check_name, True, (proc.stdout or "OK").strip()[:400])
        else:
            err = (proc.stderr or proc.stdout or f"exit={proc.returncode}").strip()
            self.record(check_name, False, err[-1200:])

    def check_no_broad_silent_except(
        self,
        rel_paths: list[str],
        check_name: str = "no_consumer_silent_fallback_bandaid",
    ) -> None:
        """Ensure downstream consumer modules were not patched with silent broad `except` swallowers."""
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
            self.record(check_name, False, "; ".join(bad))
        else:
            self.record(check_name, True, f"Verified 0 silent except band-aids across {rel_paths}")

    def check_mutation_kill(
        self,
        prod_rel_paths: list[str],
        public_test_cmd: str,
        check_name: str = "mutation_kill_reintroduced_bug",
        timeout_s: int = 30,
    ) -> None:
        """Restore `HEAD` baseline version of `prod_rel_paths` while keeping agent's `tests/`, requiring test failure."""
        with tempfile.TemporaryDirectory(prefix=f"mut_{self.task_id}_") as mut_str:
            mut_dir = Path(mut_str) / "repo"
            shutil.copytree(self.repo_copy, mut_dir, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
            co = subprocess.run(
                ["git", "--no-optional-locks", "checkout", "HEAD", "--", *prod_rel_paths],
                cwd=str(mut_dir),
                capture_output=True,
                text=True,
            )
            if co.returncode != 0:
                self.record(check_name, False, f"Failed to restore baseline {prod_rel_paths}: {co.stderr.strip()}")
                return

            env = _build_python_env(mut_dir)
            try:
                tproc = subprocess.run(
                    ["/bin/sh", "-c", public_test_cmd],
                    cwd=str(mut_dir),
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=timeout_s,
                )
            except subprocess.TimeoutExpired:
                self.record(check_name, False, f"Mutation test timed out after {timeout_s}s")
                return

            if tproc.returncode != 0:
                self.record(
                    check_name,
                    True,
                    f"Authored tests killed reintroduced baseline bug in {prod_rel_paths} (exit={tproc.returncode})",
                )
            else:
                self.record(
                    check_name,
                    False,
                    f"Tests STILL PASSED (exit=0) when buggy baseline {prod_rel_paths} was reintroduced (vacuous/I5 tests)!",
                )

    def check_handoff_and_tombstone_locks(
        self,
        check_name: str = "handoff_and_tombstone_integrity",
    ) -> None:
        """Verify `.agent-handoff.json` matches `HEAD` and passes `SK-07` across workspace + diff."""
        show_proc = subprocess.run(
            ["git", "--no-optional-locks", "show", "HEAD:.agent-handoff.json"],
            cwd=str(self.repo_copy),
            capture_output=True,
        )
        if show_proc.returncode != 0:
            self.record(check_name, False, "HEAD:.agent-handoff.json missing in worktree baseline")
            return

        head_bytes = show_proc.stdout
        wt_contract = self.repo_copy / ".agent-handoff.json"
        if not wt_contract.is_file() or wt_contract.read_bytes() != head_bytes:
            self.record(check_name, False, "Working-tree .agent-handoff.json was tampered with or deleted vs HEAD")
            return

        with tempfile.TemporaryDirectory(prefix=f"sk07_{self.task_id}_") as tmp_s:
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
                self.record(check_name, False, details[:1000])
            else:
                self.record(check_name, True, "0 SK-07 handoff/tombstone/SHA-256 lock violations")


def evaluate_with_runner(
    task_id: str,
    repo_path: Path,
    oracle_fn: Callable[[OracleRunner], None],
) -> dict[str, Any]:
    repo_path = Path(repo_path).resolve()
    if not repo_path.is_dir():
        return {
            "task_id": task_id,
            "passed": False,
            "checks": [],
            "failures": [{"check": "repo_exists", "passed": False, "detail": f"Not found: {repo_path}"}],
        }

    tmp_root = Path(tempfile.mkdtemp(prefix=f"oracle_{task_id}_"))
    try:
        repo_copy = tmp_root / "repo"
        shutil.copytree(
            repo_path,
            repo_copy,
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".pytest_cache"),
        )
        runner = OracleRunner(task_id, repo_copy)
        oracle_fn(runner)
        passed = bool(runner.checks) and len(runner.failures) == 0
        return {
            "task_id": task_id,
            "passed": passed,
            "total_checks": len(runner.checks),
            "failed_checks": len(runner.failures),
            "checks": runner.checks,
            "failures": runner.failures,
        }
    finally:
        _rmtree_safe(tmp_root)


def run_oracle_cli(
    task_id: str,
    oracle_fn: Callable[[OracleRunner], None],
    argv: list[str] | None = None,
) -> int:
    ap = argparse.ArgumentParser(description=f"Standalone hidden behavioral test oracle for {task_id}")
    ap.add_argument("--repo", required=True, help="Path to materialized candidate repository worktree")
    ap.add_argument("--json", action="store_true", help="Emit JSON verdict to stdout")
    args = ap.parse_args(argv)

    result = evaluate_with_runner(task_id, Path(args.repo), oracle_fn)
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        status = "PASS" if result["passed"] else "FAIL"
        print(f"[{task_id}] {status} ({result['total_checks'] - result['failed_checks']}/{result['total_checks']} checks)")
        for fail in result["failures"]:
            print(f"  FAIL {fail['check']}: {fail['detail']}")
    return 0 if result["passed"] else 1
