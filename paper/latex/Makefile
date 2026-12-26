# ACM TOSEM / arXiv & Bilingual Journal LaTeX Build System
export PATH := /Library/TeX/texbin:/opt/homebrew/bin:$(HOME)/.local/bin:$(PATH)

TECTONIC := $(shell command -v tectonic 2>/dev/null)
PDFLATEX := $(shell command -v pdflatex 2>/dev/null)
XELATEX  := $(shell command -v xelatex 2>/dev/null)
BIBTEX   := $(shell command -v bibtex 2>/dev/null)
PYTHON   := python3

AUX_EXTS := main_*.aux main_*.log main_*.out main_*.toc main_*.blg main_*.fls main_*.fdb_latexmk main_*.synctex.gz main_*.nav main_*.snm main_*.vrb main_*.bcf main_*.run.xml

.PHONY: all en zh arxiv verify-arxiv clean clean-all

all: en zh arxiv

en: main_en.pdf

zh: main_zh.pdf

main_en.pdf: main_en.tex references.bib $(wildcard sections_en/*.tex) $(wildcard ../figures/*.pdf)
ifneq ($(PDFLATEX),)
	$(PDFLATEX) -interaction=nonstopmode -halt-on-error main_en.tex
	$(BIBTEX) main_en
	$(PDFLATEX) -interaction=nonstopmode -halt-on-error main_en.tex
	$(PDFLATEX) -interaction=nonstopmode -halt-on-error main_en.tex
else ifneq ($(TECTONIC),)
	$(TECTONIC) -X compile --keep-intermediates --keep-logs main_en.tex
else
	@echo "Error: Neither pdflatex nor tectonic found on PATH." >&2 && exit 1
endif

main_zh.pdf: main_zh.tex references.bib $(wildcard sections_zh/*.tex) $(wildcard ../figures/*.pdf)
ifneq ($(XELATEX),)
	$(XELATEX) -interaction=nonstopmode -halt-on-error main_zh.tex
	$(BIBTEX) main_zh
	$(XELATEX) -interaction=nonstopmode -halt-on-error main_zh.tex
	$(XELATEX) -interaction=nonstopmode -halt-on-error main_zh.tex
else ifneq ($(TECTONIC),)
	$(TECTONIC) -X compile --keep-intermediates --keep-logs main_zh.tex
else
	@echo "Error: Neither xelatex nor tectonic found on PATH." >&2 && exit 1
endif

arxiv: main_en.pdf build_arxiv_bundle.py $(wildcard ../figures/*.pdf)
	$(PYTHON) build_arxiv_bundle.py --output arxiv_submission_en.tar.gz

verify-arxiv: arxiv
	$(PYTHON) build_arxiv_bundle.py --output arxiv_submission_en.tar.gz --verify-dir /tmp/arxiv_test_build

clean:
	rm -f $(AUX_EXTS)

clean-all: clean
	rm -f main_en.pdf main_zh.pdf main_en.bbl main_zh.bbl arxiv_submission_en.tar.gz
