# LaTeX Manuscripts and arXiv Submission Package (`paper/latex/`)

This directory contains the LaTeX sources and build tooling for the English single-column journal manuscript (`paper/manuscript-en.md`) and the Chinese edition (`paper/manuscript-zh.md`), synchronized with `corpus/metrics/unified_empirical_summary.json` (`unified_empirical_summary/v4`).

## Contents

- `main_en.tex` and `sections_en/sec01_intro.tex`..`sec11_appendix.tex`: English manuscript formatted with ACM `acmsmall` (`\documentclass[acmsmall,screen,nonacm]{acmart}`, 49 pages in `main_en.pdf`). Compiles under TeX Live `pdflatex` (arXiv standard) as well as `tectonic` / `xelatex`. Defaults to named author attribution (`\anonymousfalse`: Wenhui Jin [ORCID `0000-0002-4647-6261`] and Wutong Sun, Sectrend Information Technology Co., Ltd.) and supports double-blind review via `\anonymoustrue`.
- `main_zh.tex` and `sections_zh/sec01_intro.tex`..`sec11_appendix.tex`: Chinese manuscript (`xeCJK` with macOS system CJK fonts and Linux TeX Live `FandolSong` / Noto CJK fallbacks, 44 pages in `main_zh.pdf`), mirroring `sections_en/` section-for-section with shared BibTeX keys and vector figures.
- `references.bib`: Shared 72-entry BibTeX database used by both `main_en.tex` and `main_zh.tex`.
- `Makefile`: Build targets for local compilation and archive verification (`make all`, `make en`, `make zh`, `make arxiv`, `make verify-arxiv`, `make clean`).
- `build_arxiv_bundle.py`: Standard-library packager that produces the 22-file self-contained arXiv source archive `arxiv_submission_en.tar.gz` (pass `--anonymous` for a double-blind peer-review archive). It emits `00README.json` (`main_en.tex` top-level `pdflatex`), resolves `\ifanonymous` conditionals, strips source comments, rewrites figure paths to archive-local `figures/fig1_*.pdf`..`fig7_*.pdf`, and bundles pre-compiled `main_en.bbl` alongside `references.bib`.

## Building from Source

```bash
export PATH="/Library/TeX/texbin:/opt/homebrew/bin:$HOME/.local/bin:$PATH"
cd paper/latex

# 1. Compile the English PDF (main_en.pdf, 49 pp) and Chinese PDF (main_zh.pdf, 44 pp)
make en zh

# 2. Build arxiv_submission_en.tar.gz and test standalone compilation in an isolated temp directory
make verify-arxiv

# 3. Remove transient TeX auxiliary files while keeping PDFs, .bbl files, and the arXiv archive
make clean
```
