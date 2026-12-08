PYTHON ?= python3

.PHONY: build test demo measure

build:
	$(PYTHON) -m py_compile hybrid.py aes128.py

test:
	$(PYTHON) -m unittest discover -s tests -v

demo:
	$(PYTHON) tests/demo.py

measure:
	$(PYTHON) tests/measure.py
