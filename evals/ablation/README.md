# Tier-3 Multi-Repository Controlled Evaluation Suite (210 Cells: `v1`, `v2`, and `v3_regime2`)

This directory contains the task manifests, pre-specified protocols, worktree materializers, dirty-prefix generators, and scoring scripts for the 210 controlled runs on `gemini-4-hydrogen-tiered-high`: the 150-cell five-arm Regime-I ablation (`evals/ablation/PREREGISTRATION_v2.md`) and the 60-cell $2\times 2$ Regime-II compaction $\times$ verification-topology experiment (`evals/ablation/PREREGISTRATION_regime2.md`).

## Experimental Batches

- **`v1` (`tasks_manifest.json` — Omniscient-Prompt Control, 75 cells)**: Task prompts explicitly list downstream caller files, producer modules, target lines, and `.agent-handoff.json` lock IDs.
- **`v2` (`tasks_manifest_v2.json` — Frozen Under-Specified Five-Arm Ablation, 75 cells)**:
  - `frozen_task_contract.json["specification"]` matches `task["prompt"]` byte-for-byte with zero extra file hints.
  - Each `public_test_cmd` runs only the local test module where the reported entry function or symptom lives; cross-module callers, sibling consumers, mutation checks, and `.agent-handoff.json` locks are scored exclusively by withheld `T_hid` acceptance scripts (`TASK-01_v2_oracle.py`..`TASK-15_v2_oracle.py`, $S_{i,a} = k_{i,a} / K_i$).
  - Arms 2–5 expose the full seven-skill catalog (`SK-01..SK-07`) without per-task pre-filtering; Turn-1 prompts for Arm 4 and Arm 5 are byte-identical, paired with neutral output schemas and clue-free Arm 5 self-review prompts.
  - Direct lexical grep recall stays below 1.0 on every `v2` task (0.40–0.67 on Family A via `map`/`functools.partial`, string-keyed dispatch tables, and two-hop aliased re-exports; subpackage sibling consumers on Family B; legacy source-grep assertions mixed with behavioral tests on Family C; tombstones and SHA-256 slice locks inside `.agent-handoff.json` on Family D).
- **`v3_regime2` (`regime2_dirty_prefixes.py` and `PREREGISTRATION_regime2.md` — Pre-Specified $2\times 2$ Crossed Regime-II Experiment, 60 cells)**:
  - Crosses **Context State** (`C_full`: clean Git `HEAD` + verbatim Turn-1 ticket vs. `C_compact`: uncommitted false-green partial worktree passing 15/15 `T_pub` and failing 15/15 `T_hid`, paired with a 9-section lossy compaction summary calibrated to `I3b`) with **Verification Topology** (`R_same`: three mandatory rounds of clue-free self-review in the same context vs. `R_outer`: `enforce_closure_gate.py` + the cold-start verifier) under blinded cell directory codes (`c01..c04`).

## Subject Repositories (3 Pinned External OSS + 2 Anonymized Multi-Module Services)

1. `oss_jmespath`: [jmespath/jmespath.py](https://github.com/jmespath/jmespath.py) @ `2812594e69d43098ef60f81f4efc404c071b0418` (`TASK-01`, `TASK-05`, `TASK-09`)
2. `oss_toolz`: [pytoolz/toolz](https://github.com/pytoolz/toolz) @ `451af60dec590a6010e2babdbf391ea8f815122f` (`TASK-02`, `TASK-06`, `TASK-10`)
3. `oss_boltons`: [mahmoud/boltons](https://github.com/mahmoud/boltons) @ `d31d821d56c8f7756af9c30a864077f2e5855321` (`TASK-03`, `TASK-07`, `TASK-13`)
4. `local_cohort_pipeline` (`Single-S04` telemetry pipeline; `local_cohort_pipeline_v2` adds CLI, retention, catalog, and health modules with per-module test suites: `TASK-04`, `TASK-11`, `TASK-14`)
5. `local_cohort_service` (`Mix-M03` multi-tenant service gateway; `local_cohort_service_v2` adds CLI, session, rate-header, and health modules with per-module test suites: `TASK-08`, `TASK-12`, `TASK-15`)

## Clean-Clone Setup and Verification

On a fresh clone, fetch the three pinned open-source repositories (`jmespath`, `toolz`, `boltons`), materialize the two anonymized multi-module service baselines, and set up the local `pytest` environment:

```bash
python3 evals/ablation/bootstrap_clean_clone.py
```

A template for local host path mappings is provided in [corpus/local_env_map.example.json](../../corpus/local_env_map.example.json). Across preserved worktrees, `compute_worktree_merkle` in [skills/enforce_closure_gate.py](../../skills/enforce_closure_gate.py) matches recorded `run_ledger.jsonl` SHA-256 digests on 60/60 (100%) `v3_regime2` cells, 75/75 (100%) `v2` cells, and 74/75 `v1` cells directly (75/75 when excluding transient post-run `.pyc` cache files via `ignore_transient_bytecode=True`).

## Reproducing Harness Checks and Post-Hoc Scoring

```bash
# 1. Verify worktree materialization, dirty-prefix baselines, and all v1 / v2 / v3_regime2 hidden oracles
python3 -m unittest tests.test_ablation_harness tests.test_regime2_ablation

# 2. Materialize isolated per-cell worktrees and frozen task contracts for inspection
python3 evals/ablation/materialize_tasks.py --task-set v2 --batch-id preview_v2

# 3. Re-score an executed batch ledger against withheld T_hid oracles and write redacted trace summaries
python3 evals/ablation/score_ablation_runs.py \
  --run-ledger /tmp/agentic_ablation_runs/tier3_regime2_crossed_v3/run_ledger.jsonl \
  --output-metrics corpus/metrics/ablation_regime2_crossed_metrics.json \
  --redacted-transcripts-dir evals/ablation/redacted_transcripts/tier3_regime2_crossed_v3
```

Live agent-in-the-loop batch orchestration used to collect the frozen 210-cell transcripts is implemented in [evals/ablation/_workflow_core.py](./_workflow_core.py) (with host entry wrapper [evals/ablation/workflow_5arm_runner.py](./workflow_5arm_runner.py)), and all redacted per-cell execution summaries are archived under `evals/ablation/redacted_transcripts/` and `corpus/metrics/ablation_*.json`.
