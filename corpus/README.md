# Public Dataset & Replication Schema Guide (`corpus/` & `evals/`)

This directory contains the anonymized empirical dataset, adjudicated coding ledgers, case dossiers, and experimental microdata accompanying **"The Verification–Stopping Asymmetry in Long-Horizon Coding Agents: A Longitudinal Single-Practitioner Multi-Agent Field Study and Controlled Multi-Repository Agent Ablation."**

All public files are licensed under **CC-BY-4.0** (data and documentation) and **MIT** (executable verification and export scripts; see [LICENSE](../LICENSE)) and pass deterministic privacy redaction checks ([pipeline/redact.py](../pipeline/redact.py)).

---

## 1. One-Command Statistical Verification & Flat-Table Export

External researchers do **not** need to parse nested JSON files manually or access raw workstation logs to verify the paper's statistical claims or load row-level tables into R, Pandas, Stata, or DuckDB:

```bash
# 1. Independently recompute Cohen's kappa, Wilson 95% CIs, Cliff's delta, CMH tests,
#    exact Fisher/McNemar p-values, BH-FDR q-values (m = 21), and Tier 1-3 tables from row/cell data:
python3 evals/verify_public_dataset.py

# 2. Emit machine-readable JSON verification report:
python3 evals/verify_public_dataset.py --json

# 3. Export 8 flat TSV analytical tables for Pandas / R / DuckDB:
python3 evals/verify_public_dataset.py --export-tsv-dir /tmp/agentic_se_tables
```

Exported flat `.tsv` tables include:
1. `n28_canonical_projects.tsv` (`28` canonical primary engineering projects; reproduces **Table A1** $2 \times 2$ cohort sensitivity across `V1..V4`).
2. `fix_commit_ledger_n37.tsv` (`37` dual-coded bug-fix commits; reproduces `RQ1` / `I5` fix-anatomy shares and Cohen's $\kappa$).
3. `compaction_retention_ledger_n374.tsv` (`374` pre-compaction constraint anchors: `295` Claude Code + `79` Codex across `19` and `110` compacted sessions; reproduces **Insight I3b** retention CIs, session-cluster permutation $p$-values, polarity inversion rate `0/374`, and Cohen's $\kappa$).
4. `i6_interrogation_ledger_n120.tsv` (`120` stratified developer verification challenges with Horvitz-Thompson sampling weights; reproduces **Insight I6** unweighted and population-weighted `Q1..Q4` breakdown, Wilson 95% CIs, and Cohen's $\kappa$).
5. `i4_mechanized_rules_n14.tsv` (`14` mechanized governance rules: `7` stateless artifact/diff rules vs. `7` trace-erased provenance rules; reproduces **Insight I4** exact permutation $p = 0.001748$, $q_{\text{BH}} = 0.0122$, Cliff's $\delta = +0.9184$, and DiD interaction $p = 0.9575$).
6. `i4_sequential_blocks_n15.tsv` (`15` non-overlapping 50-event incident-ledger blocks; reproduces **Insight I4** block-level pure-draft recurrence hazard and Spearman rank trend).
7. `tier2_field_adjudication_n168.tsv` (`168` adjudicated static-scanner alerts across `N = 28` repositories; reproduces **Tier-2** sampled overall `69.05%` [`116/168`], hard-error `79.22%` [`61/77`], and advisory `60.44%` [`55/91`] precision, per-skill precision, and `85.34%` [`99/116`] non-overlapping baseline true-positive share).
8. `tier3_ablation_cells_n210.tsv` (`210` authentic experimental cells across `v1` [`75`], `v2` [`75`], and `v3_regime2` [`60`]; reproduces **Tables 5–7** hidden-oracle pass rates, exact McNemar contrasts, net/gross token medians and IQRs, and links 1:1 to step-by-step transcripts under [evals/ablation/redacted_transcripts/](../evals/ablation/redacted_transcripts/)).

---

## 2. Directory Layout & Primary-Key Relationships

### A. Row-Level JSONL Indices & Coding Ledgers (`corpus/index/`)

| File | Rows | Primary Key | Join Keys | Description |
| :--- | ---: | :--- | :--- | :--- |
| [trace_sources.jsonl](index/trace_sources.jsonl) | `11` | `source_id` | `agent_family` | Host telemetry roots (`18.44 GiB`, `39,586` raw artifact files across Claude Code, Codex CLI, Cursor, Antigravity, and governance meta-repos). |
| [repo_cohorts.jsonl](index/repo_cohorts.jsonl) | `45` | `repo_id` | `repo_name` | Physical workspace directories mapped into `N = 28` canonical primary engineering projects (`Mix-M01..M04`, `Single-S01..S23`, `Clone-C00`), `Meta-G01..G04`, and `Proto-P01..P05`. |
| [cases.jsonl](index/cases.jsonl) | `32` | `case_id` | `target_skill_id`, `canonical_phenomenon_id` | Unified case index (`27` empirical failure dossiers, `2` methodology calibrations, `2` governance notes, `1` null falsification), paired 1:1 with `corpus/cases/CASE-*.md` (`cases_seed.jsonl`, `cases_claude_cursor.jsonl`, `cases_codex_agy.jsonl`, `cases_git_cohorts.jsonl`, `cases_unique_insights.jsonl` hold per-miner slices). |
| [fix_commit_coding_ledger.jsonl](index/fix_commit_coding_ledger.jsonl) | `37` | `commit_code` | `canonical_project_id` | Bug-fix commits (`Mix-M03` [`27`] and `Single-S04` [`10`]) with `files_touched`, `added_lines`, `deleted_lines`, `rule_view_diff`, `rule_view_rationale`, `llm_drafted_adjudication`, `consensus`, and `redacted_rationale`. |
| [compaction_retention_ledger.jsonl](index/compaction_retention_ledger.jsonl) | `374` | `row_id` | `host`, `session_code`, `boundary_index` | Incremental context-compaction constraint anchors (`negative_prohibition`, `file_basename_entity`, `numeric_bound`) with `rule_view_structural`, `rule_view_lexical`, `llm_drafted_adjudication`, `any_concept_mentioned`, `polarity_inverted`, and `redacted_rationale`. |
| [i6_interrogation_coding_ledger.jsonl](index/i6_interrogation_coding_ledger.jsonl) | `120` | `row_id` | `turn_uid`, `host`, `canonical_project_id` | Stratified sample of developer verification challenges (`stratum_population_n`, `sampling_weight`, `round_index`, `turn_index`, `total_tool_calls`, `inspected_files_count`, `workspace_edit_files_count`, `rule_view_structural`, `rule_view_lexical`, `llm_drafted_adjudication` in `Q1..Q4`). |
| [field_adjudication_ledger.jsonl](index/field_adjudication_ledger.jsonl) | `168` | `finding_id` | `skill_id`, `canonical_project_id` | Stratified Tier-2 scanner findings across `N = 28` projects (`severity` in `{hard_error, advisory}`, `finding_kind`, `caught_by_industry_baseline`, `llm_drafted_verdict` in `{true_positive, false_positive}`, `redacted_rationale`). |

> **Coding Protocol Note**: Across all four `*_ledger.jsonl` tables (`699` adjudicated rows total), labels follow the `llm_drafted_two_author_spot_checked` protocol disclosed in Paper Section 3.4. For zero-leakage blind dual-human inter-rater replication (`n = 180`), use [evals/human_irr/blind_sample_manifest.jsonl](../evals/human_irr/blind_sample_manifest.jsonl) and [evals/human_irr/compute_human_irr.py](../evals/human_irr/compute_human_irr.py).

### B. Dual-Layer Case Dossiers (`corpus/cases/`)
- `32` Markdown dossiers (`CASE-0001.md` through `CASE-0407.md`), each `<= 36 KiB` with zero-wrap YAML frontmatter matching [cases.jsonl](index/cases.jsonl) 1:1.

### C. Empirical & Experimental Metric Files (`corpus/metrics/`)
- [unified_empirical_summary.json](metrics/unified_empirical_summary.json): Reconciled single source of truth built deterministically by [pipeline/build_unified_summary.py](../pipeline/build_unified_summary.py) and verified against manuscripts, figures, and LaTeX tables by [tests/test_cross_layer_parity.py](../tests/test_cross_layer_parity.py) and [tests/test_release_gate.py](../tests/test_release_gate.py).
- [claude_cursor_metrics.json](metrics/claude_cursor_metrics.json) & [codex_agy_metrics.json](metrics/codex_agy_metrics.json): Four-host telemetry aggregates, temporal active-dialogue spans (`2025-09-13..2026-12-09`, `15` months), deduplicated token economics, subshell failure taxonomies, and redacted command exemplars.
- [git_cohorts_metrics.json](metrics/git_cohorts_metrics.json): Contains `repos` (`45` directory records), `canonical_projects` (`37` deduplicated project records, including all `N = 28` `is_primary_engineering_project == true` records), `sensitivity_2x2_n28` (**Table A1**), and `deep_dives` (`180` anonymized bug-fix commit rows across `8` repositories).
- [unique_insights_metrics.json](metrics/unique_insights_metrics.json): Full empirical structures for Insights `I1..I6` and `hypothesis_family_bh_fdr` (`m = 21` tests in **Table A2**), including `per_mechanized_rule` (`14` rules), `non_overlapping_sequential_blocks.blocks` (`15` blocks), `equal_event_quartiles` (`4` quartiles), `handoff_exemplars` (`7` relays), `per_round_curves` (`16` rounds), and `prompt_phrasing_sensitivity` ($3 \times 2 \times 2$ host-stratified contingency tables).
- [skill_eval_metrics.json](metrics/skill_eval_metrics.json): Tier-1 (`36` synthetic positive/negative/valid-edge scenarios) and Tier-2 (`N = 28` field replay + supplementary census of `30/30` gated hard findings) results.
- [ablation_5arm_v1_omniscient_control.json](metrics/ablation_5arm_v1_omniscient_control.json) (`75` cells), [ablation_5arm_metrics.json](metrics/ablation_5arm_metrics.json) (`75` frozen preregistered `v2` cells), and [ablation_regime2_crossed_metrics.json](metrics/ablation_regime2_crossed_metrics.json) (`60` crossed $2 \times 2$ `v3_regime2` cells): Each embeds `cell_results` with per-cell hidden-oracle outcomes, failed subcheck IDs, uncached net tokens, gross context tokens (including cache reads), planner turns, wall-clock seconds, and transcript digests.

---

## 3. Privacy De-Identification & Recomputability Boundary

### De-Identification Guarantees
1. **Zero Real Project, Directory, Volume, or Handle Names**: All `45` physical folders, internal package slugs, remote SSH directories, and GitHub CLI owner handles are mapped at the producer level to coded identifiers (`Mix-M01..M04`, `Single-S01..S23`, `Clone-C00..C11`, `Meta-G01..G04`, `Proto-P01..P05`, `$WS_ROOT`, `$EXT_VOL`, `$HOME`, `<gh-owner>`, `<skills-audit-repo>`). See [local_env_map.example.json](local_env_map.example.json) for the mapping template schema.
2. **Zero Credentials, Personal Emails, IPs, or Raw Private Git SHAs**: API tokens, personal emails, workstation usernames, IP addresses, and private 7–40-hex Git commit hashes are scrubbed deterministically (preserving only the three public third-party OSS upstream commit SHAs pinned in `evals/ablation/tasks_manifest*.json`: `jmespath.py`, `toolz`, and `boltons`).
3. **Idempotent Release Gate**: Every `.md`, `.tex`, `.json`, `.jsonl`, `.svg`, `.bib`, and decompressed `.pdf` stream satisfies `redact_text(t) == t` under `python3 -m unittest discover -s tests`.

### What Can Be Recomputed Directly vs. What Requires Private Raw Host Logs

| Paper Empirical Component | Shipped Granularity in Public Package | Independently Recomputable Without Raw `18.44 GiB` Logs? |
| :--- | :--- | :--- |
| **Table A1** ($2 \times 2$ Cohort Sensitivity, $N = 28$) | All `28` project-level records (`canonical_projects`) | **Yes (100%)** — Mann-Whitney / Cliff's $\delta$ across `V1..V4`. |
| **RQ1 / I5** Fix-Commit Anatomy & $\kappa$ ($n = 37$, plus $180$ deep-dive commits) | Row-level `fix_commit_coding_ledger.jsonl` + `deep_dives` | **Yes (100%)** — shares and Cohen's $\kappa$. |
| **Insight I3b** Compaction Selective Attrition ($n = 374$ anchors) | Row-level `compaction_retention_ledger.jsonl` | **Yes (100%)** — retention rates, Clopper-Pearson CIs, session-cluster permutation $p$-values, polarity inversion (`0/374`), and $\kappa$. |
| **Insight I4** Mechanization Chasm ($n = 14$ rules) & Sequential Blocks ($15$ blocks) | Rule-level `per_mechanized_rule` + block-level `blocks` | **Yes (100%)** — exact $\binom{14}{7}$ permutation $p = 0.001748$, $q_{\text{BH}} = 0.0122$, Cliff's $\delta$, DiD $p = 0.9575$, and block trend. |
| **Insight I6** 4-Quadrant Ledger ($n = 120$) & CMH Phrasing Tests ($3 \times 2 \times 2$) | Row-level `i6_interrogation_coding_ledger.jsonl` + per-host `2x2` strata | **Yes (100%)** — unweighted & Horvitz-Thompson weighted `Q1..Q4` shares, Wilson CIs, $\kappa$, and CMH $\chi^2 / p / \text{OR}_{\text{MH}}$. |
| **Insight I2** Outgoing Handoff Binary Precursor Test | Exact `2x2` counts (`7/7` vs. `64/69`) + `7` `handoff_exemplars` | **Yes (100%)** — two-sided Fisher's exact $p = 1.0$. |
| **Table A2** Benjamini-Hochberg Step-Up FDR ($m = 21$) | All `21` primary raw $p$-values (`hypothesis_family_bh_fdr.tests`) | **Yes (100%)** — step-up $q_{\text{BH}}$ vector and `3/21` discoveries at $q_{\text{BH}} < 0.05$. |
| **Tier-1** Synthetic Conformance (`36` scenarios) | `36` runnable workspace fixtures under `evals/fixtures/` | **Yes (100% live execution)** via `python3 evals/run_skill_evals.py`. |
| **Tier-2** Field Replay Precision & Baseline Overlap ($n = 168$) | Row-level `field_adjudication_ledger.jsonl` | **Yes (100%)** — overall/hard/advisory/per-skill precision, Wilson CIs, and baseline non-overlap (`85.34%`, `99/116`). |
| **Tier-3** Controlled Ablations (`v1` `75` + `v2` `75` + `v3` `60` = `210` cells) | Cell-level `cell_results` + `226` `.jsonl` step-by-step transcripts | **Yes (100%)** — $T_{\text{hid}}$ rates, Wilson CIs, exact McNemar $p$-values, token medians/IQRs, and clean-clone re-execution via `evals/ablation/`. |
| **Raw-Turn / Live-Worktree Tests** (`I1` 28-worktree scan, `I2` continuous session friction, `I3a` raw prompt-length trajectories, `I4` full 749-row diary, `I6` unsampled 658-turn bootstrap) | Frozen cutoff (`2026-12-09`) summary & bootstrap statistics (`unique_insights_metrics.json`) | **Pre-cutoff summary only** — raw `18.44 GiB` private dialogue prompts and proprietary source trees are withheld to protect proprietary code and developer privacy; mining logic is open-sourced in `pipeline/mine_*.py`. |
