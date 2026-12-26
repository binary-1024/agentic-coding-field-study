# Tier-3 v2 Internally Pre-Specified Protocol (task set SHA-256-frozen after pilot r2; no external registry)

- **Protocol provenance & disclosure**: Internally pre-specified protocol authored in-repo (no external OSF/AsPredicted registry or external timestamp; this document was committed to Git after the runs, whereas the 15-task manifest, harness, gate, and concatenated v2 oracles were SHA-256-frozen in §5 after pilot round 2 and before the 75-cell `tier3_5arm_v2` batch). Pre-submission methodology checks cited during protocol drafting relied on LLM-assisted internal review checklists rather than independent external human peer reviewers.
- **Drafted at**: 2026-12-10, prior to the v2 pilot and prior to the v2 full-batch run.

## 1. Conditions

| Batch | Prompt condition | Model | Cells |
|---|---|---|---|
| `tier3_5arm_v1` (archived control) | Omniscient prompts that enumerate callers and root-cause lines | `gemini-4-hydrogen-tiered-high` (invoked via host `flash` slot) | 75 (15 tasks x 5 arms) |
| `tier3_5arm_v2` | Under-specified prompts (contract or symptom only), local-only `T_pub` | `gemini-4-hydrogen-tiered-high` (invoked via host `flash` slot; same as v1) | 75 (15 tasks x 5 arms) |

Arms: 1 Vanilla (host global-rule baseline), 2 Prose-only (all 7 `SKILL.md`), 3 Voluntary hybrid (all 7 skills + scanner CLIs), 4 Enforced outer-loop gate + cold-start Builder-blind Verifier, 5 Turn-matched same-context self-review (2 generic, clue-free re-review turns). Arm 4 and Arm 5 Turn-1 prompts are byte-identical.

**Honest limitation, declared in advance**: v1 → v2 changes several protocol factors at once (prompt specificity, `T_pub` scope, neutral Builder schema, clue-free Arm 5 re-review, full-catalog skill exposure, gate bug fixes `W1B-GATE-01..04`). The v1 vs v2 contrast is therefore a **protocol-revision comparison**, not a single-factor manipulation of prompt specificity. Only within-v2 arm contrasts are interpreted causally.

**Host confound, declared in advance**: all Builders run as `agent(type_name="self")` inside the author's Antigravity installation and therefore inherit the host's global user rules (including generic instructions such as "fix producer/contract invariants, sweep homologous siblings, never weaken test assertions"). Arm 1 is therefore a **global-rule baseline**, not a bare model. The study compares task-scoped prose, voluntary scanners, and outer-loop enforcement *on top of* that global baseline; this biases the experiment against finding treatment effects and is reported as a threat to validity.

## 2. Pilot gate (no p-hacking)

- Pilot: one task per family (A, B, C, D), **Arms 1 and 4 only (8 cells)**, batch `tier3_5arm_v2_pilot`. Arm 5 is not run in the pilot, so the core Arm 4 vs Arm 5 contrast stays fully blind until all tasks are frozen.
- Proceed to the full batch only if **Arm 1 `T_hid` <= 60 %** on the pilot **and** the Arm 4 gate has **0 false blocks** of solutions that pass `T_hid`.
- If the pilot fails the gate, tasks may be revised for difficulty **only**; the revision rationale is logged in this file before re-piloting.
- After the pilot passes, **all 15 v2 tasks are frozen** and run once. No task is added, removed, or re-selected based on Arm 4 vs Arm 5 outcomes. Pilot cells are not pooled into the full-batch analysis.
- Sensitivity analysis: results are reported on all 15 tasks and on the 11 tasks not used in the pilot.
- **Oracle derivability audit before the pilot**: every assertion in each v2 hidden oracle must follow uniquely from the v2 prompt plus on-disk code, docstrings, and in-repo `.agent-handoff.json` / `AGENTS.md`. Example of a defect this audit must remove: `TASK-01_oracle.py` asserting new keyword parameters on downstream helpers (`prewarm_expressions(..., strict_non_empty=False)`) that only the v1 prompt requested.

## 3. Primary outcome and tests

- Primary outcome: hidden behavioral oracle pass (`T_hid`, binary) per cell.
- **Primary family (m = 2, Holm)**: Arm 4 vs Arm 1; Arm 4 vs Arm 5 (paired by task, exact two-sided McNemar).
- **Key secondary outcome (separate m = 2 Holm family, same two contrasts)**: per-task hidden sub-check score `S_{i,a} = k_{i,a} / K_i` in [0, 1], using the K_i independently numbered checks inside each v2 oracle; tested with an exact paired sign-flip permutation test with the task (n = 15) as the unit, so sub-checks are never treated as independent replicates.
- **Exploratory (no confirmatory claim)**: Arm 5 vs Arm 1; Arm 3 vs Arm 2.
- Rationale recorded before any v2 run: with n = 15 an exact McNemar needs a 6:0 discordant split to reach p = 0.031; adding exploratory contrasts to the same correction family would make even that non-significant.
- Secondary outcomes: apparent-but-false closure (`T_pub` pass and `T_hid` fail), tokens, wall time, rounds, gate false-block count, `test_distortion_detected`.
- With n = 15 paired tasks the study is powered only for large effects; non-significant results are reported as such, with Wilson 95 % CIs.

## 4. Pre-registered interpretations

1. **Arm 4 > Arm 5 > Arms 1–3**: both mechanisms (deterministic outer-loop gate and cold-start context isolation) are supported.
2. **Arm 4 > Arms 1–3 but Arm 4 ≈ Arm 5** (or Arm 4 > Arm 5 only on structural/tombstone Families A/D): forcing extra verification rounds is the main driver; the deterministic gate adds value specifically on cross-file structure and historical negative knowledge.
3. **All arms ≈ (null again)**: report v1 and v2 side by side; state that on small single-session codebases current models already close tasks well; frame the gate's measured value as process auditability at roughly 1.7x compute; locate the field failures of RQ1–RQ2 in long compacted sessions (`I3b`) and test-oracle-free settings.

Any deviation from this plan will be recorded below with a timestamp and reason.

## 5. Deviation log

- **2026-12-10 22:58 (+08:00) — Pilot round 1 failed the difficulty gate.** Batch `tier3_5arm_v2_pilot` (TASK-01, 06, 11, 15 × Arms 1, 4, `flash`). Valid cells: Arm 1 passed `T_hid` on TASK-01, 06, 11 (3/3). TASK-15 Arm 1, TASK-11 Arm 4 and TASK-15 Arm 4 ended in `runtime_exception` (workflow lost the agent trajectory during a server restart; worktrees contain edits, but the Arm 4 gate/verifier phase never ran), so they are invalid. Whatever TASK-15 Arm 1 would have scored, Arm 1 is at least 3/4 = 75 % > 60 %, so the gate fails. Arm 4: 2 valid cells, 0 false blocks. The errored cells are not re-run because the task set is being revised.
- **Revision rule fixed now, before any revision:** at most **one** difficulty-only revision, followed by pilot round 2 on the same four task slots with Arms 1 and 4. If pilot round 2 still has Arm 1 `T_hid` > 60 %, no further tuning: the revised 15 tasks are frozen and the full 75-cell batch is run once and reported under interpretation 3 (null), together with v1. Difficulty may be raised only through things discoverable on disk (deeper or indirect call paths, more sibling consumers, longer repos), never through requirements that cannot be derived from the prompt and repository.
- **2026-12-10 23:41 (+08:00) — Pilot round 2 (after the single revision).** Batch `tier3_5arm_v2_pilot_r2`, 8/8 valid cells, 0 errors. Arm 1 `T_hid` = 3/4 (75 %; the one failure is TASK-15, Family D: `T_pub` passed, `T_hid` failed, the first apparent-but-false closure observed in v2). Arm 4 `T_hid` = 4/4, 0 gate false blocks. The difficulty gate (Arm 1 <= 60 %) is **not** met. Per the rule above, no further tuning: the task set is **frozen now** and the full 75-cell batch is run once. Interpretation 3 is the pre-registered default framing, but all pre-registered tests are still computed and reported as specified in §3.
- **Frozen artifacts (SHA-256):** `tasks_manifest_v2.json` `805fe931619164e071e8ecab1485f0d6c0358e9e98d25fa09086af7d107fe664`; `materialize_tasks.py` `cba4751223886198e759b8d1520d9b5a51b806577c9d795e2d157b03852b0600`; `_workflow_core.py` `d8634b71fd1147a15c26ff8eb835d2b7072997750091fd23f5dcb3378cc7ef59`; `skills/enforce_closure_gate.py` `cb97c615de158aea24445e573df3ea96cc6630cbbef267ab31693333e0823c5e`; concatenated v2 oracles `6721f80643544fdd87939740c396ad62f31ba83a7d156a8b6693ffcd5f3a5f56`.
- **Infrastructure-failure rule (fixed before the full run):** a cell that ends in `runtime_exception` caused by the host losing the agent trajectory or a server restart (not by the agent's own behaviour) is re-run exactly once, with identical settings, in a separate batch `tier3_5arm_v2_rerun`; all such re-runs are listed here. Cells that fail for any agent-caused reason are never re-run.
- **Pilot vs full batch:** pilot cells are not pooled. The 11-task sensitivity analysis excludes TASK-01, 06, 11, 15.
- **2026-12-11 00:24 (+08:00) — Full frozen batch completed.** `tier3_5arm_v2`, 75/75 valid cells, 0 runtime errors, 0 re-runs needed, 0 contaminated cells. Results are in `corpus/metrics/ablation_5arm_metrics.json`. Outcome: **interpretation 3 (null)**. Arm 4 vs Arm 1: 1 discordant task, exact McNemar p = 1.0; Arm 4 vs Arm 5: 0 discordant tasks, p = 1.0 (Holm-adjusted p = 1.0 for both). Sub-check score contrasts also p = 1.0. The only hidden-oracle failures were TASK-15 (Family D; sub-checks 04–05: optional `now_ts=0` not forwarded downstream, while tombstone/lock checks passed 75/75) in Arms 1 and 3. Arm 4 cost more tokens than Arm 1 (median 120.5K vs 75.2K, Wilcoxon p = 6.1e-5). No deviations from the frozen protocol.
- **Post-freeze tool maintenance (v1.1), recorded 2026-12-11:** after the full batch, `verification_guard_scan.py` was patched to count `with pytest.raises(...)` / `assertRaises` blocks as assertions, removing the TASK-03 `hollow_test_zero_assertions` false flag. This patch is **not** applied retroactively: the frozen v2 results (including `gate_false_block = 2` for TASK-03 Arms 1 and 5) are reported as recorded, as evidence of a residual soundy-check false positive.
- **Post-freeze tool maintenance (v1.2), recorded 2026-12-13:** `skills/enforce_closure_gate.py` (`parse_test_runner_output` and `_validate_runner_argv`) was extended to parse stdout/stderr summaries from all allowlisted non-Python test runners (`vitest`, `jest`, `cargo test`, `go test`, `ctest`, and `node --test`) so non-Python projects do not falsely trigger `RT-02` (`ran_tests == 0`), and `evals/ablation/score_ablation_runs.py` was patched to fix `cache_hit_ratio` and `non_cached_tokens` accounting (since Antigravity `input_tokens` already reports uncached incremental input tokens) while adding `gross_context_tokens_incl_cache_stats`. Neither maintenance patch alters any frozen v2 task outcome or the §5 frozen artifact SHA-256 digests above.
