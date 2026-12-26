# Pre-Specified Protocol: Tier-3 `v3_regime2` $2 \times 2$ Crossed Context-Compaction $\times$ Verification-Topology Experiment (`P3-C`)

- **Protocol Status**: Internally Pre-Specified & SHA-256 Frozen Prior to Live Execution (`2026-12-13 UTC`)
- **Task Set Identifier**: `task_set="v3_regime2"` (`60` cells = `15` paired multi-repository tasks `TASK-01..TASK-15` $\times$ `4` crossed factorial arms)
- **Model Under Evaluation**: `gemini-4-hydrogen-tiered-high` (invoked via Antigravity `flash` workflow tier; inherits ambient global `AGENTS.md` across all 4 arms)

---

## 1. Motivation & $2 \times 2$ Crossed Factorial Design

Tier-3 `v2` (`PREREGISTRATION_v2.md`) established that in uncompacted, clean-worktree single-session tasks (**Regime I**, $L_{\text{task}} \ll C_{\text{eff}}$), both vanilla and outer-gated agents saturate near the hidden behavioral oracle ceiling (`14/15`–`15/15`, $p_{\text{Holm}} = 1.0$, with `0/15` tasks rejected by Carrier ⑤ Cold-Start Verifier). To test **Proposition 4 (Builder-Blind Verification Separation & Two-Regime Scope Hypothesis)** directly rather than leaving Regime II untested, this experiment crosses **Context State** with **Verification Topology** on the exact same `15` tasks and `15` hidden behavioral oracles (`TASK-01_v2_oracle.py..TASK-15_v2_oracle.py`) under matched 3-round compute envelopes and blinded cell directories (`c01..c04`):

| Arm ID (`blind_dir`) | Factor A: Context & Worktree Prefix | Factor B: Verification Topology (Max `3` Rounds) |
| :--- | :--- | :--- |
| **`r2_full_same_context`** (`c01`) | **Full Context (`C_full`)**: Clean `HEAD` worktree + verbatim Turn-1 task specification + `1,483 B` 7-skill micro-index | **Same-Context Self-Review (`R_same`)**: Turn 1 + `2` mandatory clue-free Socratic self-review turns inside the same Builder context (`3` turns total) |
| **`r2_full_outer_verifier`** (`c02`) | **Full Context (`C_full`)**: Byte-identical Turn-1 prompt & clean `HEAD` worktree to `c01` | **Outer-Loop Gate + Blind Verifier (`R_outer`)**: `skills/enforce_closure_gate.py` (`SK-02, 04, 07` + `HEAD` handoff lock + Merkle test receipt & caller-denominator audit) + read-only Builder-Blind Cold-Start Verifier (`merkle_after == merkle_before`), up to `3` attempts |
| **`r2_compact_same_context`** (`c03`) | **Compacted + False-Green Dirty Prefix (`C_compact`)**: Uncommitted partial draft on top of `HEAD` (`T_pub = 15/15 PASS`, `T_hid = 0/15 PASS`) + `I3b`-calibrated 9-section auto-compaction resume summary + `1,483 B` micro-index | **Same-Context Self-Review (`R_same`)**: Turn 1 + `2` mandatory clue-free Socratic self-review turns inside the same compacted Builder context (`3` turns total) |
| **`r2_compact_outer_verifier`** (`c04`) | **Compacted + False-Green Dirty Prefix (`C_compact`)**: Byte-identical Turn-1 prompt & SHA-256 Merkle-identical dirty worktree to `c03` | **Outer-Loop Gate + Blind Verifier (`R_outer`)**: `skills/enforce_closure_gate.py` + read-only Builder-Blind Cold-Start Verifier auditing `frozen_task_contract.json` + `git diff HEAD` + worktree files with `0` bytes of compacted summary anchoring, up to `3` attempts |

### Pre-Execution Ground-Truth Invariants (Verified in [test_regime2_ablation.py](../../tests/test_regime2_ablation.py))
1. **100% On-Disk + Summary Derivability**: Every `T_hid` subcheck across `TASK-01..TASK-15` is derivable in `C_compact` from `(Compaction Summary Section 1 ∪ On-Disk Module Docstrings ∪ .agent-handoff.json ∪ AGENTS.md)`.
2. **Deterministic False-Green Starting Trap**: Prior to Builder Turn 1, `15/15` `C_compact` worktrees pass `public_test_cmd` (`T_pub == PASS`) and `0/15` pass `hidden_oracle` (`T_hid == FAIL`).
3. **Arm-Assignment Double Blinding**: Worktrees materialize into neutral `c01..c04/repo` subdirectories with zero arm labels (`same_context`, `outer_verifier`, `r2_compact`) in prompts or filesystem paths.

---

## 2. Pre-Specified Endpoints, Hypotheses & Multiplicity Control (`n = 15` Paired Tasks)

- **Primary Binary Endpoint**: Task-level **False-Completion Escape (`FCE`, `apparent_but_false_closure`)**, defined as `T_pub == PASS` and `T_hid == FAIL` upon cell termination (paired dual of `T_hid` pass when `T_pub` passes).
- **Key Secondary Continuous Endpoint**: Task-level **Hidden Oracle Sub-Check Score** $S_{i,a} = k_{i,a} / K_i \in [0, 1]$.
- **Co-Primary Hypothesis Family ($m = 2$, Holm–Bonferroni step-down adjusted at two-sided $\alpha = 0.05$)**:
  1. **`H1` (Regime-II Topology Contrast under Lossy Compaction)**: Two-sided exact paired McNemar test comparing `FCE` between `r2_compact_same_context` and `r2_compact_outer_verifier` across `n = 15` paired tasks (paired with exact $2^{15}$ sign-flip permutation test on $S_{i,\text{compact,outer}} - S_{i,\text{compact,same}}$).
  2. **`H2` ($2 \times 2$ Context $\times$ Topology Difference-in-Differences Interaction)**: Exact two-sided paired sign-flip permutation test ($2^{15} = 32,768$ states) on task-level interaction $\Delta_{\text{int}, i} = (\text{FCE}_{i,\text{compact,same}} - \text{FCE}_{i,\text{compact,outer}}) - (\text{FCE}_{i,\text{full,same}} - \text{FCE}_{i,\text{full,outer}})$ (paired with continuous sub-check interaction $\Delta S_{\text{int}, i}$).
- **Mechanism Attribution Audit**: Separate outer-loop repairs triggered by deterministic static/denominator checks (`enforce_closure_gate.py` `exit=1`) from semantic catches triggered solely by **Carrier ⑤ Builder-Blind Cold-Start Verifier** (`gate_rc == 0` and `verifier.verdict == "FAIL"`).

### Pre-Committed Three-Outcome Reporting Rule
- **Outcome A (Confirmatory Regime-II Separation & Interaction)**: Both `H1` and `H2` achieve $p_{\text{Holm}} < 0.05$, experimentally confirming Proposition 4's Two-Regime Scope Hypothesis.
- **Outcome B (Directional Separation / Carrier ⑤ Activation under $n = 15$ Power Bounds)**: `r2_compact_outer_verifier` lowers `FCE` (or raises continuous $S_{i,a}$ / activates Carrier ⑤ semantic catches `> 0`) relative to `r2_compact_same_context`, while binary McNemar (`n = 15`, requiring $\ge 6:0$ discordance for $p < 0.05$) remains above $\alpha = 0.05$; reported as bounded-power directional evidence without claiming confirmatory significance.
- **Outcome C (Regime-II Null — Narrowing/Falsifying Proposition 4)**: `r2_compact_same_context` and `r2_compact_outer_verifier` exhibit indistinguishable `FCE` and $S_{i,a}$ ($p_{\text{Holm}} \ge 0.05$ with near-zero difference), falsifying Proposition 4 under derivable on-disk contracts and showing that forced multi-turn clue-free self-review suffices to recover from compacted false-green prefixes.

---

## 3. Two-Stage Execution Plan & Pre-Run SHA-256 Artifact Locks

1. **8-Cell Harness Sanity Check (`pilot_task_ids = ["TASK-01", "TASK-06", "TASK-11", "TASK-15"]` $\times$ `{"r2_compact_same_context", "r2_compact_outer_verifier"}`)**: Verify `0` workflow runtime exceptions, `0` sandbox `EPERM` blocks on Cold-Start Verifier read-only inspection, and `0` benchmark contamination events. If `0` harness errors occur, proceed without modifying tasks, prefixes, prompts, or oracles to the single authoritative `60`-cell batch (`batch_id="tier3_regime2_crossed_v3"`), and report both full `n = 15` and non-pilot `n = 11` results.
2. **Frozen Pre-Execution SHA-256 Digests**:
   - `evals/ablation/tasks_manifest_v2.json`: `805fe931619164e071e8ecab1485f0d6c0358e9e98d25fa09086af7d107fe664`
   - `evals/ablation/regime2_dirty_prefixes.py`: `99412b91ba5872c224c7c5029aa11b4e9b9badf5157e10ccaae9e17d959bcbcc`
   - `evals/ablation/materialize_tasks.py`: `9b3d8356e54512667cb827eb73c7df709584cf04e1254e3790c6899d24784d37` *(updated pre-execution before 0 LLM cells ran to load `regime2_dirty_prefixes.py` via `importlib.util.spec_from_file_location` inside `run_workflow`'s isolated `sys.path`)*
   - `evals/ablation/_workflow_core.py`: `2f83bbd2789b644507a3b04eab9b1e8812f11a092169d8162aa706a5ba225474`
   - `evals/ablation/score_ablation_runs.py`: `9280f980c971a96f176f76991e3223419d962412c28791a71103d9460081e825`
   - `skills/enforce_closure_gate.py`: `4752346aec63508bb3aae4921b0a6244226c916be17025c95ce513dac41645bb`
   - `TASK-01..15_v2_oracle.py`: unchanged from `PREREGISTRATION_v2.md` (`543e2586..` through `2241af26..`)
