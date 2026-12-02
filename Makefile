.PHONY: test lint

test:
	pytest

lint:
	ruff check .
	ruff format --check .
