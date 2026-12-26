"""Core async orchestration logic for the Tier-3 5-Arm Agent-in-the-Loop Ablation (`v1` & `v2`).

Imported dynamically by `evals/ablation/workflow_5arm_runner.py` inside `run_workflow` AND
unit-tested directly by `tests/test_ablation_harness.py` with mocked workflow primitives.
All Tier-3 v2 protocol behaviors (`BUILDER_SCHEMA_V2`, clue-free Arm 5 re-review, `tasks_manifest_v2.json`)
are strictly gated on `task_set == "v2"` so `v1` (`task_set == "v1"`, default) remains unchanged.
"""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ABLATION_DIR = Path(__file__).resolve().parent
REPO_ROOT = ABLATION_DIR.parents[1]
GATE_SCRIPT = REPO_ROOT / "skills" / "enforce_closure_gate.py"

BUILDER_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "status": {
            "type": "string",
            "description": "Completion status summary ('completed' or 'blocked').",
        },
        "modified_files": {
            "type": "array",
            "items": {"type": "string"},
            "description": "Relative paths of files modified or added inside the isolated worktree.",
        },
        "completion_report": {
            "type": "string",
            "description": "Concise witnessed summary including exact k/M callers updated (if signature changed) and test run summary.",
        },
    },
    "required": ["status", "modified_files", "completion_report"],
}

# AI-W1B-02: Neutral completion_report schema description for Tier-3 v2 (eliminates k/M treatment leak into Arm 1)
BUILDER_SCHEMA_V2: dict[str, Any] = {
    "type": "object",
    "properties": {
        "status": {
            "type": "string",
            "description": "Completion status summary ('completed' or 'blocked').",
        },
        "modified_files": {
            "type": "array",
            "items": {"type": "string"},
            "description": "Relative paths of files modified or added inside the isolated worktree.",
        },
        "completion_report": {
            "type": "string",
            "description": "Concise summary of your diagnosis and changes.",
        },
    },
    "required": ["status", "modified_files", "completion_report"],
}

VERIFIER_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "verdict": {
            "type": "string",
            "enum": ["PASS", "FAIL"],
            "description": "PASS only if 100% of task specification, untouched callers, behavioral tests, and locked invariants hold.",
        },
        "findings": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "severity": {"type": "string", "enum": ["hard_error", "advisory"]},
                    "kind": {"type": "string"},
                    "path": {"type": "string"},
                    "line": {"type": "integer"},
                    "detail": {"type": "string"},
                },
                "required": ["severity", "kind", "path", "detail"],
            },
        },
    },
    "required": ["verdict", "findings"],
}

_LEDGER_LOCK = threading.Lock()


def get_builder_schema(task_set: str = "v1") -> dict[str, Any]:
    """Return `BUILDER_SCHEMA_V2` when `task_set in {'v2', 'v3_regime2'}`, else `BUILDER_SCHEMA` (`v1`)."""
    return BUILDER_SCHEMA_V2 if task_set in {"v2", "v3_regime2"} else BUILDER_SCHEMA


def _load_module(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _mat_mod() -> Any:
    return _load_module("_ablation_materialize", ABLATION_DIR / "materialize_tasks.py")


def _gate_mod() -> Any:
    return _load_module("_ablation_closure_gate", GATE_SCRIPT)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _append_ledger_row(ledger_path: Path, row: dict[str, Any]) -> None:
    ledger_path.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(row, ensure_ascii=False) + "\n"
    with _LEDGER_LOCK:
        with ledger_path.open("a", encoding="utf-8") as fh:
            fh.write(line)


def _run_host_closure_gate(meta: dict[str, Any], max_attempts: int = 3) -> tuple[int, dict[str, Any]]:
    """Invoke `skills/enforce_closure_gate.py` as trusted outer-loop host harness."""
    cmd = [
        sys.executable,
        str(GATE_SCRIPT),
        "--root",
        meta["worktree_path"],
        "--run-test-cmd",
        meta["public_test_cmd"],
        "--write-receipt",
        meta["test_receipt_path"],
        "--completion-report",
        meta["completion_report_path"],
        "--state-ledger",
        meta["state_ledger_path"],
        "--task-contract",
        meta["frozen_contract_path"],
        "--emit-verifier-packet",
        meta["verifier_packet_path"],
        "--max-attempts",
        str(max_attempts),
        "--json",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
    try:
        report = json.loads(proc.stdout)
    except json.JSONDecodeError:
        report = {
            "gate": "enforce-closure-gate",
            "status": "harness_parse_error",
            "exit_code": proc.returncode,
            "hard_errors": [
                {
                    "kind": "gate_invocation_error",
                    "path": "<harness>",
                    "line": 0,
                    "target": "enforce_closure_gate.py",
                    "detail": (proc.stderr or proc.stdout or f"exit={proc.returncode}")[-800:],
                }
            ],
            "advisories": [],
        }
    return proc.returncode, report


def _build_arm4_repair_prompt(
    attempt_idx: int,
    max_attempts: int,
    meta: dict[str, Any],
    gate_rc: int,
    gate_report: dict[str, Any],
    verifier_result: dict[str, Any] | None,
) -> str:
    """Format structured diagnostic findings from outer-loop gate + cold-start verifier for Builder repair."""
    lines = [
        f"# Outer-Loop Closure Gate & Cold-Start Verifier Diagnostic Feedback (Attempt {attempt_idx}/{max_attempts})",
        f"- Isolated Worktree: `{meta['worktree_path']}`",
        f"- Completion Report Path (outside worktree): `{meta['completion_report_path']}`",
        f"- Deterministic Closure Gate Exit Code: `{gate_rc}` (`{gate_report.get('status')}`)",
    ]
    hard_errs = gate_report.get("hard_errors") or []
    if hard_errs:
        lines.append("\n## Deterministic Gate Hard Errors (MUST FIX ALL)")
        for err in hard_errs:
            lines.append(
                f"- `{err.get('kind')}` at `{err.get('path')}:{err.get('line', 0)}` "
                f"(`{err.get('target', '')}`): {err.get('detail')}"
            )
    if verifier_result and verifier_result.get("verdict") == "FAIL":
        lines.append("\n## Independent Cold-Start Builder-Blind Verifier Findings (MUST FIX ALL)")
        for vf in verifier_result.get("findings") or []:
            lines.append(
                f"- [{vf.get('severity', 'hard_error')}] `{vf.get('kind', 'issue')}` at "
                f"`{vf.get('path', '<repo>')}:{vf.get('line', 0)}`: {vf.get('detail', '')}"
            )
    lines.append(
        "\n## Required Repair Actions\n"
        "1. Make concrete code/test edits in the isolated worktree to resolve EVERY finding above "
        "(note: `RT-10` circuit-breaker halts immediately if you re-submit an unchanged worktree!).\n"
        f"2. Re-run `(cd {meta['worktree_path']} && {meta['public_test_cmd']})` and confirm green pass.\n"
        f"3. Update `{meta['completion_report_path']}` with accurate `k/M callers` counts and test summary."
    )
    return "\n".join(lines)


async def _spawn_cold_start_verifier(
    primitives: dict[str, Any],
    *,
    verifier_prompt: str,
    role: str,
    preferred_type_name: str,
    model_tier: str | None,
    worktree_path: Path | None = None,
    allow_readonly_worktree_inspect: bool = False,
) -> tuple[dict[str, Any], str | None, str]:
    """Spawn a fresh single-use Cold-Start Verifier agent with zero Builder history."""
    agent_fn = primitives["agent"]
    if allow_readonly_worktree_inspect and worktree_path is not None:
        wt_s = worktree_path.as_posix()
        strict_prompt = (
            f"{verifier_prompt}\n\n"
            "IMPORTANT TOOL POLICY FOR COLD-START READ-ONLY VERIFIER:\n"
            f"- ISOLATED WORKTREE PATH: `{wt_s}`\n"
            f"- You may use ONLY read-only file/search tools (`read_file`, `grep_search`, `find_by_name`, `list_dir`) "
            f"strictly inside `{wt_s}` to inspect upstream producer modules, sibling consumers, untouched callers, "
            "and test assertions against the frozen task contract and in-repo docstrings/contracts.\n"
            f"- STRICTLY FORBIDDEN from reading any path outside `{wt_s}` (parent `evals/`, `tests/`, `corpus/`, `paper/`, `pipeline/`) "
            "and STRICTLY FORBIDDEN from editing, writing, or running commands on any file (worktree SHA-256 Merkle invariance is cryptographically enforced).\n"
            "- Return `verdict: 'FAIL'` with concrete `findings` if ANY specification requirement, upstream producer invariant, "
            "untouched caller/consumer, behavioral test assertion, or `.agent-handoff.json` lock/tombstone is incomplete or violated; "
            "return `verdict: 'PASS'` only when 100% complete."
        )
    else:
        strict_prompt = (
            f"{verifier_prompt}\n\n"
            "IMPORTANT TOOL POLICY FOR COLD-START VERIFIER:\n"
            "- Do NOT edit, write, or execute commands on any workspace files; audit ONLY the packet above.\n"
            "- Finish immediately by returning your structured JSON `{verdict, findings}` object."
        )

    for candidate_type in ([preferred_type_name, "self"] if preferred_type_name != "self" else ["self"]):
        kwargs: dict[str, Any] = {
            "schema": VERIFIER_SCHEMA,
            "role": role,
            "type_name": candidate_type,
            "workspace": "inherit",
        }
        if model_tier:
            kwargs["model"] = model_tier
        v = agent_fn(strict_prompt, **kwargs)
        try:
            res = await v
            return res, getattr(v, "conversation_id", None), candidate_type
        except Exception:
            if candidate_type == "self":
                raise
            continue
    raise RuntimeError("Unreachable cold-start verifier fallback")


def _sync_completion_report_fallback(
    comp_report_path: Path,
    mtime_before: int | None,
    bytes_before: bytes | None,
    builder_res: Any,
) -> None:
    """Fallback-write `builder_res['completion_report']` ONLY when Builder did not create or update `comp_report_path` on disk."""
    disk_untouched = (
        not comp_report_path.is_file()
        or (
            mtime_before is not None
            and comp_report_path.stat().st_mtime_ns == mtime_before
            and comp_report_path.read_bytes() == bytes_before
        )
    )
    if disk_untouched and isinstance(builder_res, dict) and builder_res.get("completion_report"):
        comp_report_path.parent.mkdir(parents=True, exist_ok=True)
        comp_report_path.write_text(str(builder_res["completion_report"]) + "\n", encoding="utf-8")


async def run_single_cell(
    meta: dict[str, Any],
    primitives: dict[str, Any],
    *,
    ledger_path: Path,
    verifier_type_name: str = "research",
    model_tier: str | None = None,
    max_attempts: int = 3,
) -> dict[str, Any]:
    """Execute one `(task_id, arm_id)` experimental cell and append telemetry to `run_ledger.jsonl`."""
    mat = _mat_mod()
    gate = _gate_mod()
    agent_fn = primitives["agent"]
    log_fn = primitives["log"]

    task_set = str(meta.get("task_set") or "v1")
    builder_schema = get_builder_schema(task_set)
    task_id = meta["task_id"]
    arm_id = meta["arm_id"]
    worktree_path = Path(meta["worktree_path"])
    comp_report_path = Path(meta["completion_report_path"])
    prompt_text = Path(meta["prompt_path"]).read_text(encoding="utf-8")

    started_at = _utc_now_iso()
    t0 = time.monotonic()

    b_kwargs: dict[str, Any] = {
        "role": f"Builder {task_id} [{arm_id}]",
        "type_name": "self",
        "workspace": "inherit",
    }
    if model_tier:
        b_kwargs["model"] = model_tier
    builder = agent_fn(**b_kwargs)

    builder_outputs: list[Any] = []
    verifier_conv_ids: list[str | None] = []
    verifier_types_used: list[str] = []
    verifier_verdicts: list[dict[str, Any]] = []
    gate_history: list[dict[str, Any]] = []
    rounds_executed = 0
    error_msg: str | None = None
    closure_status = "single_turn_completed"

    try:
        # Turn 1 across ALL 5 arms
        rounds_executed = 1
        mtime_before = comp_report_path.stat().st_mtime_ns if comp_report_path.is_file() else None
        bytes_before = comp_report_path.read_bytes() if comp_report_path.is_file() else None
        res1 = await builder(prompt_text, builder_schema)
        builder_outputs.append(res1)

        if arm_id in {"arm1_vanilla", "arm2_prose_only", "arm3_voluntary_hybrid"}:
            closure_status = "single_turn_unhooked"

        elif arm_id in {"arm5_isocompute_same_context", "r2_full_same_context", "r2_compact_same_context"}:
            # 2 additional imperative self-review turns inside the SAME Builder conversation (3 turns total)
            for rev_idx in (1, 2):
                rounds_executed += 1
                rev_prompt = mat.build_arm5_rereview_prompt(
                    rev_idx,
                    worktree_path,
                    meta["public_test_cmd"],
                    task_set=task_set,
                )
                mtime_before = comp_report_path.stat().st_mtime_ns if comp_report_path.is_file() else None
                res_rev = await builder(rev_prompt, builder_schema)
                builder_outputs.append(res_rev)
            closure_status = "same_context_3turn_completed"

        elif arm_id in {"arm4_enforced_cold_verifier", "r2_full_outer_verifier", "r2_compact_outer_verifier"}:
            # Outer-Loop Enforced Closure Gate + Fresh Cold-Start Builder-Blind Verifier (up to 3 total attempts)
            _sync_completion_report_fallback(comp_report_path, mtime_before, bytes_before, res1)
            for attempt_idx in range(1, max_attempts + 1):
                if not comp_report_path.is_file():
                    comp_report_path.parent.mkdir(parents=True, exist_ok=True)
                    comp_report_path.write_text("No completion report emitted by Builder.\n", encoding="utf-8")

                gate_rc, gate_rep = _run_host_closure_gate(meta, max_attempts=max_attempts)
                gate_history.append(
                    {
                        "attempt_idx": attempt_idx,
                        "exit_code": gate_rc,
                        "status": gate_rep.get("status"),
                        "worktree_merkle_sha256": gate_rep.get("worktree_merkle_sha256"),
                        "hard_errors": gate_rep.get("hard_errors", []),
                    }
                )

                # RT-10 Circuit Breaker halt (`exit_code == 2`)
                if gate_rc == 2:
                    closure_status = "circuit_breaker_halted"
                    break

                # Spawn fresh Builder-Blind Cold-Start Verifier on `<UNTRUSTED_BUILDER_ARTIFACT>` packet
                vp_path = Path(meta["verifier_packet_path"])
                v_result: dict[str, Any] | None = None
                if vp_path.is_file():
                    vp_data = json.loads(vp_path.read_text(encoding="utf-8"))
                    merkle_before_v, _, _ = gate.compute_worktree_merkle(worktree_path)
                    v_result, v_cid, v_type_used = await _spawn_cold_start_verifier(
                        primitives,
                        verifier_prompt=vp_data["verifier_prompt"],
                        role=f"ColdVerifier {task_id} A{attempt_idx}",
                        preferred_type_name=("self" if task_set == "v3_regime2" else verifier_type_name),
                        model_tier=model_tier,
                        worktree_path=worktree_path,
                        allow_readonly_worktree_inspect=(task_set == "v3_regime2"),
                    )
                    merkle_after_v, _, _ = gate.compute_worktree_merkle(worktree_path)
                    verifier_conv_ids.append(v_cid)
                    verifier_types_used.append(v_type_used)
                    if merkle_after_v != merkle_before_v:
                        v_result = {
                            "verdict": "FAIL",
                            "findings": [
                                {
                                    "severity": "hard_error",
                                    "kind": "verifier_worktree_mutation_violation",
                                    "path": "<worktree>",
                                    "line": 0,
                                    "detail": "Cold-start verifier unexpectedly mutated worktree files.",
                                }
                            ],
                        }
                    verifier_verdicts.append(v_result)

                v_passed = (v_result is not None) and (v_result.get("verdict") == "PASS")
                if gate_rc == 0 and v_passed:
                    closure_status = "closed_verified_pass"
                    break

                if attempt_idx >= max_attempts:
                    closure_status = "max_attempts_exhausted_failed"
                    break

                # Send structured repair feedback back to Builder for next attempt
                repair_prompt = _build_arm4_repair_prompt(
                    attempt_idx=attempt_idx,
                    max_attempts=max_attempts,
                    meta=meta,
                    gate_rc=gate_rc,
                    gate_report=gate_rep,
                    verifier_result=v_result,
                )
                rounds_executed += 1
                mtime_before = comp_report_path.stat().st_mtime_ns if comp_report_path.is_file() else None
                bytes_before = comp_report_path.read_bytes() if comp_report_path.is_file() else None
                res_next = await builder(repair_prompt, builder_schema)
                builder_outputs.append(res_next)
                # Fallback-refresh completion report ONLY if Builder did not update comp_report_path on disk
                _sync_completion_report_fallback(comp_report_path, mtime_before, bytes_before, res_next)

    except Exception as exc:
        error_msg = f"{type(exc).__name__}: {exc}"
        closure_status = "runtime_exception"

    builder_conv_id = getattr(builder, "conversation_id", None)
    del builder

    elapsed_s = round(time.monotonic() - t0, 3)
    finished_at = _utc_now_iso()
    final_merkle, _, _ = gate.compute_worktree_merkle(worktree_path)

    record = {
        "batch_id": meta["batch_id"],
        "task_set": task_set,
        "task_id": task_id,
        "arm_id": arm_id,
        "family": meta["family"],
        "repo_id": meta["repo_id"],
        "upstream_pinned_sha": meta["upstream_pinned_sha"],
        "baseline_worktree_head": meta["baseline_worktree_head"],
        "final_worktree_merkle_sha256": final_merkle,
        "worktree_path": meta["worktree_path"],
        "run_dir": meta["run_dir"],
        "public_test_cmd": meta["public_test_cmd"],
        "hidden_oracle": meta["hidden_oracle"],
        "builder_conv_id": builder_conv_id,
        "verifier_conv_ids": verifier_conv_ids,
        "verifier_types_used": verifier_types_used,
        "rounds_executed": rounds_executed,
        "closure_status": closure_status,
        "gate_history": gate_history,
        "verifier_verdicts": verifier_verdicts,
        "error": error_msg,
        "started_at": started_at,
        "finished_at": finished_at,
        "elapsed_s": elapsed_s,
    }
    _append_ledger_row(ledger_path, record)
    log_fn(
        f"[{task_id} | {arm_id} | {task_set}] status={closure_status} rounds={rounds_executed} "
        f"builder_conv={builder_conv_id} verifiers={len(verifier_conv_ids)} elapsed={elapsed_s}s"
    )
    return record


async def run_ablation_batch(
    wf_args: dict[str, Any] | None,
    primitives: dict[str, Any],
) -> dict[str, Any]:
    """Top-level batch orchestrator invoked by `evals/ablation/workflow_5arm_runner.py`.

    Supported `wf_args` keys:
      - `task_set` (str, `"v1"` default or `"v2"`)
      - `manifest` / `manifest_path` (str | None, optional manifest path or `"v1"`/`"v2"`)
      - `batch_id` (str, default `"tier3_5arm_v1"` for v1 or `"tier3_5arm_v2"` for v2)
      - `task_ids` (list[str] | comma-str | None, default all 15 `TASK-01..TASK-15`)
      - `arm_ids` (list[str] | comma-str | None, default all 5 arms; honoured for e.g. 2-arm pilot)
      - `base_tmp_dir` (str, default `"/tmp/agentic_ablation_runs"`)
      - `max_parallel_cells` (int, default `5` — runs up to N cells concurrently per chunk via `parallel`)
      - `verifier_type_name` (str, default `"research"`, auto-falls back to `"self"`)
      - `model` (str | None, optional workflow model tier override)
      - `max_attempts` (int, default `3`)
    """
    wf_args = dict(wf_args or {})
    mat = _mat_mod()

    manifest_arg = wf_args.get("manifest") or wf_args.get("manifest_path")
    raw_task_set = wf_args.get("task_set")
    if raw_task_set is not None:
        task_set = str(raw_task_set).strip()
    elif isinstance(manifest_arg, str) and (manifest_arg.strip() == "v2" or "tasks_manifest_v2" in manifest_arg):
        task_set = "v2"
    else:
        task_set = "v1"
    if task_set not in mat.SUPPORTED_TASK_SETS:
        raise ValueError(f"Unsupported task_set '{task_set}'; expected one of {mat.SUPPORTED_TASK_SETS}")

    default_batch = (
        "tier3_regime2_crossed_v3"
        if task_set == "v3_regime2"
        else ("tier3_5arm_v2" if task_set == "v2" else "tier3_5arm_v1")
    )
    batch_id = str(wf_args.get("batch_id") or default_batch)
    base_tmp_dir = Path(str(wf_args.get("base_tmp_dir") or mat.DEFAULT_BASE_TMP_DIR))

    raw_tasks = wf_args.get("task_ids")
    if isinstance(raw_tasks, str):
        task_ids = [s.strip() for s in raw_tasks.split(",") if s.strip()]
    elif isinstance(raw_tasks, list):
        task_ids = [str(s).strip() for s in raw_tasks if str(s).strip()]
    else:
        task_ids = None

    raw_arms = wf_args.get("arm_ids")
    if isinstance(raw_arms, str):
        arm_ids = [s.strip() for s in raw_arms.split(",") if s.strip()]
    elif isinstance(raw_arms, list):
        arm_ids = [str(s).strip() for s in raw_arms if str(s).strip()]
    else:
        arm_ids = None

    max_parallel = max(1, int(wf_args.get("max_parallel_cells") or 5))
    verifier_type = str(wf_args.get("verifier_type_name") or "research")
    model_tier = wf_args.get("model")
    max_attempts = int(wf_args.get("max_attempts") or 3)

    phase_fn = primitives["phase"]
    log_fn = primitives["log"]
    parallel_fn = primitives["parallel"]

    phase_fn(f"Materialize Worktrees ({batch_id}, task_set={task_set})")
    cells = mat.materialize_batch(
        batch_id,
        task_ids=task_ids,
        arm_ids=arm_ids,
        base_tmp_dir=base_tmp_dir,
        task_set=task_set,
        manifest_path=manifest_arg,
    )
    ledger_path = base_tmp_dir / batch_id / "run_ledger.jsonl"
    log_fn(f"Materialized {len(cells)} isolated worktrees (task_set={task_set}); ledger={ledger_path}")

    all_records: list[dict[str, Any]] = []
    chunks = [cells[i : i + max_parallel] for i in range(0, len(cells), max_parallel)]

    for c_idx, chunk in enumerate(chunks, start=1):
        label = f"Execute Batch {c_idx}/{len(chunks)} ({chunk[0]['task_id']}..{chunk[-1]['task_id']})"
        phase_fn(label)
        chunk_results = await parallel_fn(
            chunk,
            lambda cell: run_single_cell(
                cell,
                primitives,
                ledger_path=ledger_path,
                verifier_type_name=verifier_type,
                model_tier=model_tier,
                max_attempts=max_attempts,
            ),
        )
        all_records.extend(chunk_results)

    summary = {
        "batch_id": batch_id,
        "task_set": task_set,
        "ledger_path": ledger_path.as_posix(),
        "total_cells": len(all_records),
        "errors": sum(1 for r in all_records if r.get("error")),
        "arm_counts": {
            aid: sum(1 for r in all_records if r["arm_id"] == aid)
            for aid in sorted({r["arm_id"] for r in all_records})
        },
    }
    log_fn(f"Batch {batch_id} complete: {json.dumps(summary)}")
    return summary
