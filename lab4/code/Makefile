PYTHON ?= python3

.PHONY: build test demo measure

build:
	$(PYTHON) -m py_compile arithmetic.py keys.py storage.py formats.py rsa.py

test:
	$(PYTHON) -m unittest discover -s tests -v

demo:
	$(PYTHON) tests/demo.py

measure:
	$(PYTHON) tests/measure.py