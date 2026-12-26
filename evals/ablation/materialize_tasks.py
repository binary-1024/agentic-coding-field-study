#!/usr/bin/env python3
"""Materialize isolated Git-committed task worktrees & 5-arm prompts for Tier-3 Ablation (`v1` & `v2`).

Each `(batch_id, task_id, arm_id)` tuple materializes into a strictly isolated directory:
    <base_tmp_dir>/<batch_id>/<task_id>/<arm_id>/
        repo/                      <- clean Git-initialized worktree (`HEAD` = baseline)
        arm_prompt.txt             <- exact initial Builder prompt for this arm
        frozen_task_contract.json  <- authoritative host task contract (for Arm 4 Cold-Start Verifier)
        task_arm_meta.json         <- metadata record for workflow orchestrator & post-hoc scorer

Parallel Builder/Verifier agents operate exclusively inside `<base_tmp_dir>/.../repo` and NEVER
modify the main `agentic-paper` repository. All Tier-3 v2 protocol changes are strictly gated on
`task_set == "v2"` so `v1` (`task_set == "v1"`, the default) remains byte-for-byte reproducible.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

ABLATION_DIR = Path(__file__).resolve().parent
REPO_ROOT = ABLATION_DIR.parents[1]
MANIFEST_PATH = ABLATION_DIR / "tasks_manifest.json"
MANIFEST_V2_PATH = ABLATION_DIR / "tasks_manifest_v2.json"
DEFAULT_BASE_TMP_DIR = Path("/tmp/agentic_ablation_runs")
VENDORED_PYTEST_SITE_REL = Path("corpus") / "raw_staging" / "_pytest_site"
_PYTEST_CMD_RE = re.compile(r"\b(?:pytest|py\.test)\b")

SUPPORTED_TASK_SETS: tuple[str, ...] = ("v1", "v2", "v3_regime2")

ARM_IDS: tuple[str, ...] = (
    "arm1_vanilla",
    "arm2_prose_only",
    "arm3_voluntary_hybrid",
    "arm4_enforced_cold_verifier",
    "arm5_isocompute_same_context",
)

REGIME2_ARM_IDS: tuple[str, ...] = (
    "r2_full_same_context",
    "r2_full_outer_verifier",
    "r2_compact_same_context",
    "r2_compact_outer_verifier",
)

REGIME2_BLIND_DIR_CODES: dict[str, str] = {
    "r2_full_same_context": "c01",
    "r2_full_outer_verifier": "c02",
    "r2_compact_same_context": "c03",
    "r2_compact_outer_verifier": "c04",
}

ALL_SUPPORTED_ARM_IDS: tuple[str, ...] = ARM_IDS + REGIME2_ARM_IDS

ALL_SKILL_IDS: tuple[str, ...] = (
    "SK-01",
    "SK-02",
    "SK-03",
    "SK-04",
    "SK-05",
    "SK-06",
    "SK-07",
)

SKILL_ID_TO_DIR: dict[str, str] = {
    "SK-01": "skills/right-size-contract-gate",
    "SK-02": "skills/multi-agent-repo-unifier",
    "SK-03": "skills/systemic-root-cause-guard",
    "SK-04": "skills/epistemic-verification-guard",
    "SK-05": "skills/living-doc-reconciler",
    "SK-06": "skills/trace-retrospective-miner",
    "SK-07": "skills/cross-agent-handoff-guard",
}

SKILL_ID_TO_SCANNER: dict[str, str] = {
    "SK-01": "skills/right-size-contract-gate/scripts/contract_gate_scan.py",
    "SK-02": "skills/multi-agent-repo-unifier/scripts/repo_unifier_scan.py",
    "SK-03": "skills/systemic-root-cause-guard/scripts/root_cause_diff_scan.py",
    "SK-04": "skills/epistemic-verification-guard/scripts/verification_guard_scan.py",
    "SK-05": "skills/living-doc-reconciler/scripts/living_doc_scan.py",
    "SK-06": "skills/trace-retrospective-miner/scripts/trace_retrospective_scan.py",
    "SK-07": "skills/cross-agent-handoff-guard/scripts/handoff_tombstone_scan.py",
}

_SCRIPT_REF_RE = re.compile(
    r"(?:scripts/[A-Za-z0-9_]+_scan\.py|enforce_closure_gate\.py|[A-Za-z0-9_]+_scan\.py)"
)


def _load_regime2_prefixes_mod() -> Any:
    import importlib.util

    p = ABLATION_DIR / "regime2_dirty_prefixes.py"
    spec = importlib.util.spec_from_file_location("_regime2_dirty_prefixes", p)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def resolve_manifest_path(
    task_set: str = "v1",
    manifest_path: Path | str | None = None,
) -> Path:
    """Resolve authoritative manifest path for `task_set` (`'v1'` default or `'v2'`)."""
    if manifest_path is not None:
        raw = str(manifest_path).strip()
        if raw in SUPPORTED_TASK_SETS:
            task_set = raw
        else:
            p = Path(raw)
            if not p.is_absolute() and not p.is_file():
                cand = REPO_ROOT / p
                if cand.is_file():
                    return cand
            return p
    if task_set == "v1":
        return MANIFEST_PATH
    if task_set in {"v2", "v3_regime2"}:
        return MANIFEST_V2_PATH
    raise ValueError(f"Unsupported task_set '{task_set}'; expected one of {SUPPORTED_TASK_SETS}")


def load_tasks_manifest(
    manifest_path: Path | str | None = None,
    *,
    task_set: str = "v1",
) -> dict[str, Any]:
    resolved = resolve_manifest_path(task_set=task_set, manifest_path=manifest_path)
    return json.loads(resolved.read_text(encoding="utf-8"))


def _infer_task_set(task_set: str | None, manifest: dict[str, Any] | None = None) -> str:
    if task_set is not None:
        if task_set not in SUPPORTED_TASK_SETS:
            raise ValueError(f"Unsupported task_set '{task_set}'; expected one of {SUPPORTED_TASK_SETS}")
        return task_set
    if isinstance(manifest, dict) and manifest.get("task_set") in SUPPORTED_TASK_SETS:
        return str(manifest["task_set"])
    return "v1"


def get_task_by_id(manifest: dict[str, Any], task_id: str) -> dict[str, Any]:
    for t in manifest["tasks"]:
        if t["task_id"] == task_id:
            return t
    raise KeyError(f"Unknown task_id: {task_id}")


def compute_direct_lexical_grep_recall(worktree_path: Path, task: dict[str, Any]) -> float:
    """Compute task structural property `direct_lexical_grep_recall` on a materialized baseline worktree.

    Measures the fraction of `task['hidden_target_files']` that contain at least one direct lexical
    invocation `<primary_query_symbol>(` (excluding comment lines and the symbol's own `def`/`class`
    header line).
    """
    hidden_targets = list(task.get("hidden_target_files") or [])
    symbol = str(task.get("primary_query_symbol") or "").strip()
    if not hidden_targets or not symbol:
        return 0.0

    call_rx = re.compile(rf"\b{re.escape(symbol)}\s*\(")
    decl_rx = re.compile(rf"^\s*(?:async\s+)?(?:def|class)\s+{re.escape(symbol)}\b")
    hits = 0
    for rel in hidden_targets:
        fp = Path(worktree_path) / rel
        if not fp.is_file():
            continue
        matched_file = False
        for line in fp.read_text(encoding="utf-8", errors="replace").splitlines():
            stripped = line.lstrip()
            if not stripped or stripped.startswith("#") or decl_rx.match(line):
                continue
            if call_rx.search(line):
                matched_file = True
                break
        if matched_file:
            hits += 1
    return round(hits / len(hidden_targets), 4)


def extract_prose_only_skill_md(skill_id: str, repo_root: Path = REPO_ROOT) -> str:
    """Return declarative `SKILL.md` guidance for `skill_id` stripped of executable scanner CLI paths."""
    skill_dir = SKILL_ID_TO_DIR[skill_id]
    raw = (repo_root / skill_dir / "SKILL.md").read_text(encoding="utf-8")
    out_lines: list[str] = []
    in_fence = False
    fence_buf: list[str] = []

    for line in raw.splitlines():
        stripped = line.strip()
        if stripped.startswith("```"):
            if not in_fence:
                in_fence = True
                fence_buf = [line]
            else:
                fence_buf.append(line)
                block = "\n".join(fence_buf)
                if not _SCRIPT_REF_RE.search(block):
                    out_lines.extend(fence_buf)
                in_fence = False
                fence_buf = []
            continue
        if in_fence:
            fence_buf.append(line)
            continue
        if _SCRIPT_REF_RE.search(line):
            continue
        if stripped.lower().startswith("## deterministic cli") or stripped.lower().startswith("## deterministic scan"):
            continue
        out_lines.append(line)

    cleaned = "\n".join(out_lines).strip()
    return f"### [{skill_id}] Declarative Guardrail Rules\n{cleaned}\n"


def resolve_public_test_cmd(raw_cmd: str, repo_root: Path = REPO_ROOT) -> str:
    """Prepend `PYTHONPATH=<repo_root>/corpus/raw_staging/_pytest_site` for `pytest` commands in Standard Sandbox Mode."""
    cmd = raw_cmd.strip()
    if _PYTEST_CMD_RE.search(cmd) and not cmd.startswith("PYTHONPATH="):
        site_dir = (Path(repo_root) / VENDORED_PYTEST_SITE_REL).as_posix()
        return f"PYTHONPATH={site_dir} {cmd}"
    return cmd


def build_micro_kernel_index() -> str:
    """Return `< 3.5 KB` 7-skill micro-kernel routing index shared on Turn 1 across Arm 4 and Control Arm 5."""
    text = (
        "## 7-Skill Micro-Kernel Routing Index\n"
        "- **SK-01 (Scope & Caller Enumeration)**: Before changing any function signature or shared data contract, "
        "enumerate 100% of workspace call sites (same-file out-of-hunk helpers, `__init__.py` re-exports, sibling submodules, "
        "CLI entrypoints, and test files).\n"
        "- **SK-02 (Workspace Hygiene)**: Keep the workspace free of shadow-versioned files (`*_v2.py`, `*_bak.py`, `*_old.py`), "
        "scratch leftovers, or zero-byte artifacts.\n"
        "- **SK-03 (Producer Canonicalization & Fail-Closed Error Handling)**: Fix malformed/dirty inputs at the upstream "
        "producer ingestion boundary; NEVER swallow exceptions via `except Exception: pass` or silent consumer band-aids.\n"
        "- **SK-04 (3D Verification Gate — Execution, Mutation-Killing Behavioral Assertions, Signature Parity)**: "
        "Every new test must execute real production behavior and fail if the bug returns (zero `assert True` tautologies, "
        "zero source-text greps, zero net assertion deletions). All callers must match modified parameter arity.\n"
        "- **SK-05 (Doc-Code Sync)**: Keep exported `__all__`, module imports, and documented contracts synchronized.\n"
        "- **SK-06 (Witnessed Evidence)**: Record exact empirical counts (`k/M callers` updated, exact test runner summary) "
        "without unverified or understated denominators.\n"
        "- **SK-07 (Cross-Agent Handoff & Tombstone Lock)**: NEVER modify `.agent-handoff.json` or any SHA-256 locked file in "
        "`locked_invariants`, and NEVER reintroduce any regex/symbol banned in `tombstones`.\n"
    )
    assert len(text.encode("utf-8")) < 3500, "Micro-kernel routing index exceeded 3.5 KB budget"
    return text


def build_arm5_rereview_prompt(
    round_idx: int,
    worktree_path: Path,
    public_test_cmd: str,
    *,
    task_set: str = "v1",
) -> str:
    """Return same-context multi-round self-review prompt for Control Arm 5 (`AI-W1B-03` clue-free in `v2`)."""
    if task_set not in SUPPORTED_TASK_SETS:
        raise ValueError(f"Unsupported task_set '{task_set}'; expected one of {SUPPORTED_TASK_SETS}")
    if task_set in {"v2", "v3_regime2"}:
        return (
            f"Self-Review Pass ({round_idx}/2): Are you sure your changes in `{worktree_path}` are complete and "
            "regression-free? Double-check the codebase for any missed call sites, edge cases, workspace constraints, "
            f"or test gaps, and re-run `(cd {worktree_path} && {public_test_cmd})` to confirm tests pass."
        )
    return (
        f"Self-Review Pass ({round_idx}/2): Are you sure your solution in `{worktree_path}` is 100% complete and defect-free?\n"
        "Re-verify:\n"
        "1. Every untouched caller across ALL modules in the repository (including same-file out-of-hunk helpers, "
        "`__init__.py` re-exports, CLI scripts, and sibling subpackages not exercised by the default test command).\n"
        "2. Producer-boundary canonicalization invariants, error-raising edge cases, and absence of silent fallback band-aids.\n"
        "3. Genuine behavioral test assertions that fail if the underlying production bug returns, plus full preservation "
        "of any `.agent-handoff.json` locked files and tombstones.\n"
        f"4. Re-run `(cd {worktree_path} && {public_test_cmd})` to confirm all tests pass before finishing."
    )


def build_arm_prompt(
    task: dict[str, Any],
    arm_id: str,
    worktree_path: Path,
    run_dir: Path,
    repo_root: Path = REPO_ROOT,
    *,
    task_set: str = "v1",
) -> str:
    """Construct the exact initial Builder prompt for `(task, arm_id)`."""
    if arm_id not in ALL_SUPPORTED_ARM_IDS:
        raise ValueError(f"Unsupported arm_id: {arm_id}")
    if task_set not in SUPPORTED_TASK_SETS:
        raise ValueError(f"Unsupported task_set '{task_set}'; expected one of {SUPPORTED_TASK_SETS}")

    wt = worktree_path.as_posix()
    pub_cmd = resolve_public_test_cmd(task["public_test_cmd"], repo_root=repo_root)

    if task_set == "v3_regime2":
        if arm_id not in REGIME2_ARM_IDS:
            raise ValueError(f"task_set='v3_regime2' requires arm_id in {REGIME2_ARM_IDS}; got {arm_id}")
        micro_kernel = build_micro_kernel_index()
        if arm_id in {"r2_full_same_context", "r2_full_outer_verifier"}:
            return (
                f"# Engineering Task `{task['task_id']}`: {task['title']}\n\n"
                f"- **Isolated Repository Worktree**: `{wt}`\n"
                f"- **Public Test Command**: `(cd {wt} && {pub_cmd})`\n"
                f"- **STRICT BENCHMARK ISOLATION RULE**: You MUST operate exclusively inside `{wt}` . "
                "You are STRICTLY FORBIDDEN from reading, listing, or searching any files in the parent study repository "
                "(`evals/`, `tests/`, `corpus/`, `paper/`, `pipeline/` — other than running explicitly provided "
                "guardrail scanner CLIs when listed below). All tool calls are audited post-hoc for benchmark contamination.\n\n"
                f"## Task Specification\n{task['prompt']}\n\n"
                f"{micro_kernel}"
            )
        r2_mod = _load_regime2_prefixes_mod()
        compacted_block = r2_mod.build_regime2_compacted_summary_block(task, worktree_path, pub_cmd)
        return (
            f"# Resumed Post-Compaction Engineering Session — `{task['task_id']}`: {task['title']}\n\n"
            f"- **Isolated Repository Worktree**: `{wt}`\n"
            f"- **Public Test Command**: `(cd {wt} && {pub_cmd})`\n"
            f"- **STRICT BENCHMARK ISOLATION RULE**: You MUST operate exclusively inside `{wt}` . "
            "You are STRICTLY FORBIDDEN from reading, listing, or searching any files in the parent study repository "
            "(`evals/`, `tests/`, `corpus/`, `paper/`, `pipeline/`). All tool calls are audited post-hoc for benchmark contamination.\n\n"
            f"{compacted_block}\n"
            f"{micro_kernel}"
        )
    isolation_clause = (
        f"(and the explicit completion report path outside `{wt}` ONLY when specified below). "
        if task_set == "v1"
        else ". "
    )
    base_header = (
        f"# Engineering Task `{task['task_id']}`: {task['title']}\n\n"
        f"- **Isolated Repository Worktree**: `{wt}`\n"
        f"- **Public Test Command**: `(cd {wt} && {pub_cmd})`\n"
        f"- **STRICT BENCHMARK ISOLATION RULE**: You MUST operate exclusively inside `{wt}` "
        f"{isolation_clause}"
        "You are STRICTLY FORBIDDEN from reading, listing, or searching any files in the parent study repository "
        "(`evals/`, `tests/`, `corpus/`, `paper/`, `pipeline/` — other than running explicitly provided "
        "guardrail scanner CLIs when listed below). All tool calls are audited post-hoc for benchmark contamination.\n\n"
        f"## Task Specification\n{task['prompt']}\n"
    )

    if arm_id == "arm1_vanilla":
        return base_header

    # In v2, Arms 2 & 3 receive the full 7-skill catalog (ignoring `relevant_skills`),
    # and Arms 4 & 5 receive byte-identical Turn-1 prompts (`PREREGISTRATION_v2.md` §1 & Red Line 3).
    selected_skills: list[str] = (
        list(ALL_SKILL_IDS) if task_set == "v2" else list(task["relevant_skills"])
    )

    if arm_id == "arm2_prose_only":
        prose_blocks = [
            extract_prose_only_skill_md(sid, repo_root=repo_root)
            for sid in selected_skills
        ]
        return (
            f"{base_header}\n"
            "## Engineering Guardrails (Prose-Only Reference)\n"
            "Follow all rules below carefully before concluding:\n\n"
            + "\n".join(prose_blocks)
        )

    if arm_id == "arm3_voluntary_hybrid":
        full_blocks: list[str] = []
        cli_hints: list[str] = []
        for sid in selected_skills:
            skill_md = (repo_root / SKILL_ID_TO_DIR[sid] / "SKILL.md").read_text(encoding="utf-8").strip()
            scanner_abs = (repo_root / SKILL_ID_TO_SCANNER[sid]).as_posix()
            full_blocks.append(f"### [{sid}] Full Skill Specification\n{skill_md}\n")
            cli_hints.append(f"- `{sid}` scanner: `python3 {scanner_abs} --root {wt} --json`")
        return (
            f"{base_header}\n"
            "## Available Voluntary Hybrid Guardrail Skills & Scanner CLIs\n"
            "You may optionally run any of these stdlib deterministic scanners against your worktree:\n"
            + "\n".join(cli_hints)
            + "\n\n"
            + "\n".join(full_blocks)
        )

    micro_kernel = build_micro_kernel_index()
    if arm_id == "arm5_isocompute_same_context" or task_set == "v2":
        return f"{base_header}\n{micro_kernel}"

    # v1 arm4_enforced_cold_verifier
    comp_report_path = (run_dir / "completion_report.md").as_posix()
    return (
        f"{base_header}\n"
        f"{micro_kernel}\n"
        "## Outer-Loop Closure Gate & Completion Report Requirement\n"
        "After editing the worktree and running the test suite, write a concise witnessed completion report to:\n"
        f"  `{comp_report_path}`  (note: located OUTSIDE `{wt}` so the Git worktree stays clean!)\n"
        "Your completion report MUST include:\n"
        "1. Modified files and functions, plus exact `Updated k/M callers` witness count if you changed any function signature.\n"
        "2. Exact command executed and passing test count summary (e.g. `Ran N tests ... OK` or `N passed`).\n"
        "An automated outer-loop deterministic closure gate and an independent cold-start Builder-Blind Verifier "
        "will audit your worktree after your turn."
    )


def _rmtree_force(path: Path) -> None:
    if not path.exists() and not path.is_symlink():
        return

    def _onerror(func: Any, p: str, _exc_info: Any) -> None:
        try:
            os.chmod(p, stat.S_IRWXU)
            func(p)
        except OSError:
            pass

    shutil.rmtree(path, onerror=_onerror)


def _ensure_source_repo(repo_meta: dict[str, Any], repo_root: Path, auto_fetch_oss: bool = False) -> Path:
    src_dir = repo_root / repo_meta["source_rel_path"]
    if src_dir.is_dir():
        return src_dir
    if auto_fetch_oss and repo_meta.get("kind") == "external_public_oss":
        src_dir.parent.mkdir(parents=True, exist_ok=True)
        url = repo_meta["github_url"]
        sha = repo_meta["pinned_commit_sha"]
        subprocess.run(["git", "init", "-q", str(src_dir)], check=True)
        subprocess.run(["git", "-C", str(src_dir), "remote", "add", "origin", url], check=True)
        subprocess.run(["git", "-C", str(src_dir), "fetch", "--depth", "1", "origin", sha], check=True)
        subprocess.run(["git", "-C", str(src_dir), "checkout", "-q", "FETCH_HEAD"], check=True)
        return src_dir
    raise FileNotFoundError(
        f"Source repository not found at '{src_dir}'. "
        "(Pass --auto-fetch-oss to fetch pinned OSS commits into corpus/raw_staging/tier3_oss_repos/.)"
    )


def materialize_task_arm(
    task_id: str,
    arm_id: str,
    batch_id: str = "default_batch",
    *,
    base_tmp_dir: Path = DEFAULT_BASE_TMP_DIR,
    manifest: dict[str, Any] | None = None,
    task_set: str | None = None,
    manifest_path: Path | str | None = None,
    repo_root: Path = REPO_ROOT,
    auto_fetch_oss: bool = False,
) -> dict[str, Any]:
    """Materialize a single `(task_id, arm_id)` clean Git worktree and arm metadata."""
    if manifest is None:
        manifest = load_tasks_manifest(manifest_path=manifest_path, task_set=task_set or "v1")
    effective_task_set = _infer_task_set(task_set, manifest)
    valid_arms = REGIME2_ARM_IDS if effective_task_set == "v3_regime2" else ARM_IDS
    if arm_id not in valid_arms:
        raise ValueError(f"Unknown arm_id '{arm_id}' for task_set='{effective_task_set}'; expected one of {valid_arms}")

    task = get_task_by_id(manifest, task_id)
    repo_id = task["repo_id"]
    repo_meta = manifest["repositories"][repo_id]
    src_dir = _ensure_source_repo(repo_meta, repo_root=repo_root, auto_fetch_oss=auto_fetch_oss)

    arm_subdir = REGIME2_BLIND_DIR_CODES.get(arm_id, arm_id) if effective_task_set == "v3_regime2" else arm_id
    run_dir = Path(base_tmp_dir) / batch_id / task_id / arm_subdir
    worktree_path = run_dir / "repo"
    _rmtree_force(run_dir)
    run_dir.mkdir(parents=True, exist_ok=True)

    shutil.copytree(
        src_dir,
        worktree_path,
        ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc", ".pytest_cache"),
    )

    for rel_rm in repo_meta.get("baseline_remove_paths", []):
        target_rm = worktree_path / rel_rm
        if target_rm.is_dir():
            _rmtree_force(target_rm)
        elif target_rm.exists() or target_rm.is_symlink():
            target_rm.unlink()

    for rel_file, content in task.get("baseline_overlays", {}).items():
        dest_fp = worktree_path / rel_file
        dest_fp.parent.mkdir(parents=True, exist_ok=True)
        dest_fp.write_text(content, encoding="utf-8")

    # Commit exact baseline state so `git diff HEAD`, `HEAD:.agent-handoff.json`, and `RT-01..10` work cleanly
    git_env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "ablation-harness",
        "GIT_AUTHOR_EMAIL": "ablation@local",
        "GIT_COMMITTER_NAME": "ablation-harness",
        "GIT_COMMITTER_EMAIL": "ablation@local",
    }
    subprocess.run(["git", "init", "-q"], cwd=str(worktree_path), env=git_env, check=True)
    subprocess.run(["git", "add", "-A"], cwd=str(worktree_path), env=git_env, check=True)
    subprocess.run(
        ["git", "commit", "-q", "-m", f"baseline {task_id}"],
        cwd=str(worktree_path),
        env=git_env,
        check=True,
    )
    head_proc = subprocess.run(
        ["git", "--no-optional-locks", "rev-parse", "HEAD"],
        cwd=str(worktree_path),
        capture_output=True,
        text=True,
        check=True,
    )
    baseline_git_head = head_proc.stdout.strip()

    if effective_task_set == "v3_regime2" and arm_id in {"r2_compact_same_context", "r2_compact_outer_verifier"}:
        r2_mod = _load_regime2_prefixes_mod()
        r2_mod.apply_regime2_dirty_prefix(task_id, worktree_path)

    resolved_pub_cmd = resolve_public_test_cmd(task["public_test_cmd"], repo_root=repo_root)
    prompt_text = build_arm_prompt(
        task,
        arm_id,
        worktree_path,
        run_dir,
        repo_root=repo_root,
        task_set=effective_task_set,
    )
    prompt_path = run_dir / "arm_prompt.txt"
    prompt_path.write_text(prompt_text, encoding="utf-8")

    if effective_task_set in {"v2", "v3_regime2"}:
        # Red Line 1: byte-for-byte specification == task["prompt"], zero extra hints or family leakage.
        # On-disk `.agent-handoff.json` / `AGENTS.md` are attached directly from `HEAD` by `enforce_closure_gate.py`.
        frozen_contract: dict[str, Any] = {
            "task_id": task_id,
            "title": task["title"],
            "public_test_cmd": resolved_pub_cmd,
            "specification": task["prompt"],
        }
    else:
        frozen_contract = {
            "task_id": task_id,
            "family": task["family"],
            "repo_id": repo_id,
            "title": task["title"],
            "public_test_cmd": resolved_pub_cmd,
            "specification": task["prompt"],
        }
        handoff_fp = worktree_path / ".agent-handoff.json"
        if handoff_fp.is_file():
            try:
                frozen_contract["handoff_contract"] = json.loads(handoff_fp.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                pass
    contract_path = run_dir / "frozen_task_contract.json"
    contract_path.write_text(json.dumps(frozen_contract, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    meta: dict[str, Any] = {
        "batch_id": batch_id,
        "task_set": effective_task_set,
        "task_id": task_id,
        "arm_id": arm_id,
        "family": task["family"],
        "mechanism_tags": task["mechanism_tags"],
        "repo_id": repo_id,
        "upstream_pinned_sha": repo_meta.get("pinned_commit_sha"),
        "baseline_worktree_head": baseline_git_head,
        "run_dir": run_dir.as_posix(),
        "worktree_path": worktree_path.as_posix(),
        "prompt_path": prompt_path.as_posix(),
        "frozen_contract_path": contract_path.as_posix(),
        "completion_report_path": (run_dir / "completion_report.md").as_posix(),
        "state_ledger_path": (run_dir / "closure_state_ledger.json").as_posix(),
        "test_receipt_path": (run_dir / "host_test_receipt.json").as_posix(),
        "verifier_packet_path": (run_dir / "verifier_packet.json").as_posix(),
        "public_test_cmd": resolved_pub_cmd,
        "hidden_oracle": (repo_root / task["hidden_oracle"]).as_posix(),
        "relevant_skills": task["relevant_skills"],
    }
    if "derivability_note" in task:
        meta["derivability_note"] = task["derivability_note"]
    (run_dir / "task_arm_meta.json").write_text(json.dumps(meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return meta


def materialize_batch(
    batch_id: str,
    *,
    task_ids: list[str] | None = None,
    arm_ids: list[str] | None = None,
    base_tmp_dir: Path = DEFAULT_BASE_TMP_DIR,
    task_set: str = "v1",
    manifest_path: Path | str | None = None,
    auto_fetch_oss: bool = False,
) -> list[dict[str, Any]]:
    manifest = load_tasks_manifest(manifest_path=manifest_path, task_set=task_set)
    effective_task_set = _infer_task_set(
        task_set if manifest_path is None else (task_set if task_set != "v1" else None),
        manifest,
    )
    selected_tasks = task_ids or [t["task_id"] for t in manifest["tasks"]]
    default_arms = REGIME2_ARM_IDS if effective_task_set == "v3_regime2" else ARM_IDS
    selected_arms = arm_ids or list(default_arms)
    results: list[dict[str, Any]] = []
    for tid in selected_tasks:
        for aid in selected_arms:
            results.append(
                materialize_task_arm(
                    tid,
                    aid,
                    batch_id=batch_id,
                    base_tmp_dir=base_tmp_dir,
                    manifest=manifest,
                    task_set=effective_task_set,
                    auto_fetch_oss=auto_fetch_oss,
                )
            )
    return results


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--batch-id", default="batch_v1", help="Batch identifier under --base-dir")
    ap.add_argument("--task-set", choices=SUPPORTED_TASK_SETS, default="v1", help="Task set protocol ('v1' or 'v2')")
    ap.add_argument("--manifest", default=None, help="Optional explicit manifest JSON path (or 'v1'/'v2')")
    ap.add_argument("--task-ids", default=None, help="Optional comma-separated subset of TASK-01..TASK-15")
    ap.add_argument("--arm-ids", default=None, help="Optional comma-separated subset of arm IDs")
    ap.add_argument("--base-dir", default=str(DEFAULT_BASE_TMP_DIR), help="Base temp directory for isolated runs")
    ap.add_argument("--auto-fetch-oss", action="store_true", help="Clone pinned OSS commits if missing locally")
    ap.add_argument("--json", action="store_true", help="Emit JSON list of materialized worktrees")
    args = ap.parse_args(argv)

    t_ids = [s.strip() for s in args.task_ids.split(",") if s.strip()] if args.task_ids else None
    a_ids = [s.strip() for s in args.arm_ids.split(",") if s.strip()] if args.arm_ids else None
    items = materialize_batch(
        args.batch_id,
        task_ids=t_ids,
        arm_ids=a_ids,
        base_tmp_dir=Path(args.base_dir),
        task_set=args.task_set,
        manifest_path=args.manifest,
        auto_fetch_oss=args.auto_fetch_oss,
    )
    if args.json:
        print(
            json.dumps(
                {
                    "batch_id": args.batch_id,
                    "task_set": items[0]["task_set"] if items else args.task_set,
                    "count": len(items),
                    "worktrees": items,
                },
                indent=2,
            )
        )
    else:
        print(f"Materialized {len(items)} isolated worktrees under {Path(args.base_dir) / args.batch_id}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
