PYTHON ?= python3
.PHONY: test demo report
test:
	$(PYTHON) -m unittest discover -s code/tests -v
demo:
	$(PYTHON) code/experiment.py
report:
	$(MAKE) -C report
