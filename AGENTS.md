# Project Agent Rules (`agentic-paper`)

## 1. Repository Map
- `STATUS.md`: Milestone tracker, locked `unified_empirical_summary/v4` metrics (`N = 28`, `15` months), and Wave 3 checklist.
- `pipeline/`: Stdlib inventory, mining, redaction (`pipeline/redact.py`), summary (`pipeline/build_unified_summary.py`), and figures (`pipeline/generate_paper_figures.py`).
- `corpus/`: Dual-layer dataset (`corpus/index/*.jsonl` incl. `4` LLM-drafted, two-author spot-checked ledgers + `32` dossiers `corpus/cases/*.md`) and `corpus/metrics/unified_empirical_summary.json`. `corpus/raw_staging/` is gitignored.
- `docs/`: Landscape (`docs/01-corpus-and-landscape.md`) and RQ/taxonomy/propositions (`docs/02-research-blueprint-and-taxonomy.md`).
- `paper/`: Manuscripts (`paper/manuscript-en.md`, `paper/manuscript-zh.md`), `7` figures (`paper/figures/`), and LaTeX/arXiv suite (`paper/latex/references.bib` [`72` refs], `paper/latex/main_en.pdf`, `paper/latex/main_zh.pdf`, `paper/latex/arxiv_submission_en.tar.gz`).
- `skills/` & `evals/`: Hybrid `SKILL.md` (`20,391 B`) + scanners (`SK-01..SK-07`, `6,124` LOC), gate (`skills/enforce_closure_gate.py`), Tier-1/2 eval (`evals/run_skill_evals.py`), `n = 180` blind IRR kit (`evals/human_irr/`), and `210`-cell Tier-3 suite (`evals/ablation/`).
- `tests/`: `245`-test `unittest` suite (`tests/test_release_gate.py`, `tests/test_cross_layer_parity.py`, etc.).

## 2. Environment & Verification Commands
- **Subshell PATH**: `export PATH="/Library/TeX/texbin:/opt/homebrew/bin:$HOME/.local/bin:$PATH"`
- **Full test suite**: `python3 -m unittest discover -s tests`
- **Figures & arXiv bundle**: `python3 pipeline/generate_paper_figures.py && python3 paper/latex/build_arxiv_bundle.py`
- **Skill eval & doc scan**: `python3 evals/run_skill_evals.py --json && python3 skills/living-doc-reconciler/scripts/living_doc_scan.py --root . --json`
- **Inventory dry-run**: `python3 pipeline/collect_inventory.py --dry-run`

## 3. Project-Specific Boundaries
- **Privacy & Redaction**: Never copy raw secrets, real project names, raw 7–8-hex SHAs, or personal paths into tracked files; all tracked text must satisfy `redact_text(t) == t` (`pipeline/redact.py`).
- **No Inline `python3 -c` or External Symlinks**: Never run inline `python3 -c` or create external symlinks inside `corpus/`.
- **Fail-Closed (`exit=3`)**: On `PermissionError` (`EPERM`/`EACCES`), scripts must exit `3` without advancing watermarks or emitting false-zero rows.
