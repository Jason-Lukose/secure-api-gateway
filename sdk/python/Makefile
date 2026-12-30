PYTHON ?= python3
MYPY = uvx mypy@2.5.0
RUFF = uvx ruff@0.17.8

.PHONY: check test

check: test
	$(MYPY)
	$(RUFF) check .
	$(RUFF) format --check .

test:
	$(PYTHON) -m unittest discover -s tests
