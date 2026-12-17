.PHONY: install lint test cov up down seed bench backup

install:
	python -m pip install -e ".[dev]"

lint:
	ruff check src tests && ruff format --check src tests && mypy

test:
	pytest

cov:
	pytest --cov --cov-report=term --cov-report=html

up:
	docker compose up -d --build

down:
	docker compose down

seed:
	loganalyzer db upgrade && loganalyzer seed

bench:
	python scripts/bench_memory.py && python scripts/bench_parser.py && python scripts/explain_indexes.py

backup:
	./scripts/backup.sh
