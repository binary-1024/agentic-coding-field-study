# Dynamic `run_workflow` script for Tier-3 Controlled 5-Arm Multi-Repository Ablation.
#
# Launch from coordinator via `run_workflow`:
#   run_workflow(
#       ScriptPath="<REPO_ROOT>/evals/ablation/workflow_5arm_runner.py",
#       Description="Tier-3 5-Arm Multi-Repository Agent-in-the-Loop Ablation",
#       Args={"batch_id": "tier3_5arm_v1", "task_ids": ["TASK-01", "TASK-02", "TASK-03"], "max_parallel_cells": 5},
#   )

import importlib.util
from pathlib import Path

_ws_roots = globals().get("WORKSPACES") or ()
_repo_root = Path(_ws_roots[0]).resolve() if _ws_roots else Path.cwd().resolve()
_core_path = _repo_root / "evals" / "ablation" / "_workflow_core.py"

_spec = importlib.util.spec_from_file_location("_ablation_workflow_core", _core_path)
assert _spec is not None and _spec.loader is not None, f"Cannot load {_core_path}"
_core = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_core)

_wf_primitives = {
    "agent": agent,
    "parallel": parallel,
    "pipeline": pipeline,
    "phase": phase,
    "log": log,
}

_wf_args = args if "args" in globals() and isinstance(args, dict) else {}
_batch_summary = await _core.run_ablation_batch(_wf_args, _wf_primitives)
print(_batch_summary)
