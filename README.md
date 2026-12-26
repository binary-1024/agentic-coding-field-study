# The Verification–Stopping Asymmetry in Long-Horizon Coding Agents (Replication Package)

**English** | [简体中文](./README_zh.md)

This repository contains the de-identified empirical dataset, telemetry de-inflation parsers, four LLM-drafted coding ledgers, a stratified $n = 180$ blind two-author IRR calibration kit, seven zero-dependency Python standard-library hybrid skills (`SK-01`..`SK-07`), an outer-loop Merkle-bound closure orchestrator ([skills/enforce_closure_gate.py](./skills/enforce_closure_gate.py)), and a 210-cell multi-repository controlled evaluation suite accompanying the paper:

> **The Verification–Stopping Asymmetry in Long-Horizon Coding Agents: A Longitudinal Single-Practitioner Multi-Agent Field Study and Controlled Multi-Repository Agent Ablation**  
> Wenhui Jin (ORCID: `0000-0002-4647-6261`) and Wutong Sun — *Sectrend Information Technology Co., Ltd., Shanghai, China*  
> arXiv preprint: [arXiv:2612.31933](https://arxiv.org/abs/2612.31933)

All headline statistics across the English and Chinese manuscripts trace directly to a single machine-verified source of truth: [corpus/metrics/unified_empirical_summary.json](./corpus/metrics/unified_empirical_summary.json) (`unified_empirical_summary/v4`).

---

## 1. Study Scope and Artifact Overview

Agentic coding loops receive deterministic feedback whenever a compiler or shell command exits non-zero, yet halt immediately once the model emits a zero-tool completion claim (**verification–stopping asymmetry**). This package pairs two complementary empirical layers:

1. **Longitudinal Single-Practitioner Multi-Agent Field Corpus ($N = 28$ Canonical Primary Projects, 15 Active Dialogue Months)**:
   - De-inflated telemetry summaries mined from 18,883.34 MB (18.44 GiB; 26,159 files; 687,640 deduplicated tool calls; 5,588 deduplicated automatic context compactions) across four coding-agent paradigms (`Cursor`, `Claude Code`, `Codex`, and `Antigravity`), deduplicating 45 physical directories into $N = 28$ primary engineering projects (plus 3 meta-governance testbeds, 5 auxiliary configuration workspaces, and 1 excluded self-study repository `Meta-G04`).
   - **32 anonymized case dossiers** (`corpus/cases/CASE-0001.md`..`CASE-0407.md`: 27 empirical failure dossiers + 5 calibration, governance, or null-control dossiers) and **four immutable JSONL coding ledgers** (`corpus/index/*_ledger.jsonl`, 699 rows total, drafted by an LLM against dual deterministic heuristics and jointly spot-checked by the two authors on ~10–30 rows), paired with a label-stripped $n = 180$ blind two-author IRR kit (`evals/human_irr/`, `seed=20261213`).
   - **Cluster-robust non-parametric inference** across a post-hoc assembled family of $m = 21$ primary field hypothesis tests under Benjamini–Hochberg FDR control (3/21 surviving $q_{\text{BH}} < 0.05$).
2. **Constructive Guardrails and Three-Tier Evaluation (`SK-01`..`SK-07`, `enforce_closure_gate.py`, and 210 Controlled Multi-Repository Cells)**:
   - **Portable Hybrid Skills (`SK-01`..`SK-07`)**: Seven compact routing micro-kernels (`SKILL.md`, 20,391 B / ~5,104 est. tokens total, each $\le 3,200\text{ B}$) paired with zero-dependency Python 3.10+ stdlib scanners (6,124 non-blank LOC) enforcing a tri-state exit contract (`exit=0` clean/advisory, `exit=1` deterministic hard block, `exit=3` fail-closed `PermissionError`).
   - **Outer-Loop Closure Gate ([skills/enforce_closure_gate.py](./skills/enforce_closure_gate.py))**: Zero-resident-token stop-hook orchestrator running `SK-02, 04, 07` (30/30 verified gated hard alerts in Tier-2 replay: 24 sampled + 6 exact-threshold; 79.22% sampled blocking precision overall and 65.21% 4-skill volume-weighted across 2,119 workspace hard alerts; 85.34% non-overlapping TPs unmatched by `Ruff 0.17.6`), verifying `.agent-handoff.json` against `git show HEAD`, binding out-of-workspace execution logs to SHA-256 worktree Merkle digests across polyglot test runners, and invoking a Builder-blind cold-start verifier.
   - **210 Controlled Multi-Repository Runs (`gemini-4-hydrogen-tiered-high`)**: 150 five-arm Regime-I ablation cells ([evals/ablation/PREREGISTRATION_v2.md](./evals/ablation/PREREGISTRATION_v2.md): 75 `v1` omniscient-prompt control cells exposing 4/4 Arm-4 gate-evading AST indirection under an unscoped hard check + 75 frozen `v2` under-specified cells hitting a 93.3%–100% single-session ceiling, $p_{\text{Holm}} = 1.0$) and 60 pre-specified $2\times 2$ Regime-II compaction $\times$ verification-topology cells ([evals/ablation/PREREGISTRATION_regime2.md](./evals/ablation/PREREGISTRATION_regime2.md): 15/15 vs. 14/15 recovery whenever constraints remain derivable from on-disk contracts or summaries, $p_{\text{Holm}} = 1.0$; $+16\%$–$17\%$ net uncached alongside $-8.6\%$ to $-15.1\%$ gross KV-inclusive median tokens vs. 3-turn self-review).

---

## 2. Quick-Start Verification (Python 3.10+ Standard Library Only)

All parsers, scanners, figure generators, and unit tests use the Python 3.10+ standard library. Only the Tier-3 external OSS benchmark fixtures require a one-time clean-clone bootstrap (`git` + local `pytest`).

```bash
export PATH="/Library/TeX/texbin:/opt/homebrew/bin:$HOME/.local/bin:$PATH"

# 1. Bootstrap pinned external OSS benchmark repos (jmespath, toolz, boltons) and pytest for clean clones
python3 evals/ablation/bootstrap_clean_clone.py

# 2. Run the full 245-test verification suite (cross-layer parity, skills, closure gate, redaction, release gates)
python3 -m unittest discover -s tests

# 3. Independently recompute statistical tests from row/cell-level public data and export 8 flat TSV tables
python3 evals/verify_public_dataset.py
python3 evals/verify_public_dataset.py --export-tsv-dir /tmp/agentic_se_tables

# 4. Run the 36-scenario Tier-1 skill conformance suite and SK-05 living-documentation scan
python3 evals/run_skill_evals.py --json
python3 skills/living-doc-reconciler/scripts/living_doc_scan.py --root . --json

# 5. Dry-run the unified empirical summary builder and regenerate all 7 embedded-font vector figures
python3 pipeline/build_unified_summary.py --dry-run
python3 pipeline/generate_paper_figures.py
```

---

## 3. Repository Map

- [LICENSE](./LICENSE) & [CITATION.cff](./CITATION.cff): Dual license (`MIT` for software/skills + `CC-BY-4.0` for empirical data/docs) and machine-readable citation metadata.
- [AGENTS.md](./AGENTS.md) & [STATUS.md](./STATUS.md): Resident micro-kernel workspace rules ($\le 2,500\text{ B}$) and `unified_empirical_summary/v4` milestone ledger.
- `corpus/` ([corpus/README.md](./corpus/README.md) — Data Dictionary, primary-key join map, and recomputability matrix):
  - `corpus/metrics/`: [unified_empirical_summary.json](./corpus/metrics/unified_empirical_summary.json) (`v4`) plus domain metric JSONs (`claude_cursor_metrics.json`, `codex_agy_metrics.json`, `git_cohorts_metrics.json`, `unique_insights_metrics.json`, `skill_eval_metrics.json`, `ablation_5arm_v1_omniscient_control.json`, `ablation_5arm_metrics.json`, `ablation_regime2_crossed_metrics.json`).
  - `corpus/index/`: Cohort/source manifests ([trace_sources.jsonl](./corpus/index/trace_sources.jsonl), [repo_cohorts.jsonl](./corpus/index/repo_cohorts.jsonl), [cases.jsonl](./corpus/index/cases.jsonl)) and the four LLM-drafted coding ledgers ([fix_commit_coding_ledger.jsonl](./corpus/index/fix_commit_coding_ledger.jsonl), [compaction_retention_ledger.jsonl](./corpus/index/compaction_retention_ledger.jsonl), [i6_interrogation_coding_ledger.jsonl](./corpus/index/i6_interrogation_coding_ledger.jsonl), [field_adjudication_ledger.jsonl](./corpus/index/field_adjudication_ledger.jsonl)).
  - `corpus/cases/`: 32 redacted case dossiers (`CASE-0001.md`..`CASE-0407.md`).
- `skills/`: Seven portable hybrid skills (`SK-01`..`SK-07`, [skills/README.md](./skills/README.md)) and the outer-loop closure orchestrator ([skills/enforce_closure_gate.py](./skills/enforce_closure_gate.py)).
- `evals/`:
  - [evals/verify_public_dataset.py](./evals/verify_public_dataset.py): Standalone statistical recomputation verifier and 8-table flat `.tsv` exporter for Pandas, R, or DuckDB.
  - [evals/run_skill_evals.py](./evals/run_skill_evals.py) & `evals/fixtures/`: Tier-1 36-scenario conformance suite and Tier-2 replay harness.
  - `evals/ablation/`: Tier-3 210-cell multi-repository evaluation suite ([evals/ablation/README.md](./evals/ablation/README.md), [PREREGISTRATION_v2.md](./evals/ablation/PREREGISTRATION_v2.md), [PREREGISTRATION_regime2.md](./evals/ablation/PREREGISTRATION_regime2.md), withheld `hidden_oracles/`, anonymized `local_cohorts/`, and all 210 `redacted_transcripts/`).
  - `evals/human_irr/`: Stratified $n = 180$ blind two-author IRR calibration kit ([CODEBOOK_zh.md](./evals/human_irr/CODEBOOK_zh.md), [blind_sample_manifest.jsonl](./evals/human_irr/blind_sample_manifest.jsonl), blank rater sheets, and [compute_human_irr.py](./evals/human_irr/compute_human_irr.py)).
- `pipeline/`: Zero-dependency inventory, de-inflation miners, idempotent redaction ([pipeline/redact.py](./pipeline/redact.py)), summary builder ([pipeline/build_unified_summary.py](./pipeline/build_unified_summary.py)), deterministic vector PDF/SVG figure renderer ([pipeline/generate_paper_figures.py](./pipeline/generate_paper_figures.py)), and public replication packager ([pipeline/build_replication_bundle.py](./pipeline/build_replication_bundle.py)).
- `paper/` & `docs/`: English and Chinese manuscripts ([paper/manuscript-en.md](./paper/manuscript-en.md), [paper/manuscript-zh.md](./paper/manuscript-zh.md)), compiled PDFs ([paper/latex/main_en.pdf](./paper/latex/main_en.pdf), [paper/latex/main_zh.pdf](./paper/latex/main_zh.pdf)), LaTeX/arXiv package ([paper/latex/README.md](./paper/latex/README.md)), practitioner adoption playbook ([paper/practitioner-playbook.md](./paper/practitioner-playbook.md)), Chinese technical blog post ([paper/tech-blog-zh.md](./paper/tech-blog-zh.md)), glossary ([paper/glossary-and-concepts-guide.md](./paper/glossary-and-concepts-guide.md)), and blueprint reports ([docs/01-corpus-and-landscape.md](./docs/01-corpus-and-landscape.md), [docs/02-research-blueprint-and-taxonomy.md](./docs/02-research-blueprint-and-taxonomy.md)).
- `tests/`: 14-module, 245-test standard-library `unittest` suite (including [tests/test_cross_layer_parity.py](./tests/test_cross_layer_parity.py) and [tests/test_release_gate.py](./tests/test_release_gate.py)).

---

## 4. Privacy, Redaction, and Licensing

- **Verifiable De-Identification**: Raw local transcripts and private repositories are never distributed (`corpus/raw_staging/` is gitignored). Every published `.md`, `.tex`, `.json`, `.jsonl`, `.svg`, and `.bib` file—as well as decompressed text streams across all PDFs—is verified by `tests/test_release_gate.py` to satisfy idempotence under `pipeline.redact.redact_text` with zero personal paths, proprietary project names, secrets, or raw 7–8-character private Git SHAs.
- **License**: Dual-licensed under **MIT** (software, parsers, skills, and evaluation harnesses) and **CC-BY-4.0** (anonymized datasets, coding ledgers, case dossiers, figures, and documentation); see [LICENSE](./LICENSE).

---

## 5. Citation

If you use this study, empirical dataset, portable skill suite, or evaluation harness, please cite:

```bibtex
@misc{jin2026verification,
  title         = {The Verification--Stopping Asymmetry in Long-Horizon Coding Agents: A Longitudinal Single-Practitioner Multi-Agent Field Study and Controlled Multi-Repository Agent Ablation},
  author        = {Jin, Wenhui and Sun, Wutong},
  year          = {2026},
  eprint        = {2612.31933},
  archivePrefix = {arXiv},
  primaryClass  = {cs.SE},
  url           = {https://arxiv.org/abs/2612.31933}
}
```
