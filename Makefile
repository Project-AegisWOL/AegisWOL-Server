PYTHON := $(if $(wildcard .venv/bin/python),.venv/bin/python,python3)

.PHONY: dev version version-check

dev:
	sh scripts/dev.sh

# Usage: make version V=1.1.0
version:
	@sh scripts/bump-version.sh $(V)

version-check:
	@$(PYTHON) scripts/check-version.py
