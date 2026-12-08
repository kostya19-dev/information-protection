PYTHON ?= python3
LATEXMK ?= latexmk
.PHONY: all
all:
	$(PYTHON) generate_results.py
	$(LATEXMK) -xelatex -interaction=nonstopmode -halt-on-error -file-line-error report.tex
