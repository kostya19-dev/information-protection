LATEXMK ?= latexmk

.PHONY: all

all:
	python3 generate_results.py
	$(LATEXMK) -xelatex -interaction=nonstopmode -halt-on-error -file-line-error report.tex
