# ADAE developer tasks. `make help` lists them.
.DEFAULT_GOAL := help
SHELL := /bin/sh

COMPOSE        ?= docker compose
PYTHON         ?= python3
ADAE_PG_PORT   ?= 55432
TEST_DB_URL    ?= postgresql://postgres:postgres@127.0.0.1:$(ADAE_PG_PORT)/adae_test

.PHONY: help quickstart up migrate demo psql down clean install lint test test-pg schema-check

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-12s %s\n", $$1, $$2}'

quickstart: up demo ## One command: PostgreSQL 17 + schema + demo on http://127.0.0.1:8765

up: ## Start PostgreSQL 17 (pgcrypto in `extensions`) and apply baseline + migrations
	$(COMPOSE) up -d --wait db
	$(COMPOSE) run --rm migrate

migrate: ## Re-run pending migrations (idempotent)
	$(COMPOSE) run --rm migrate

demo: ## Run the in-memory enterprise demo (foreground; Ctrl-C to stop)
	$(COMPOSE) up --build demo

psql: ## Open psql on the quickstart database
	$(COMPOSE) exec db psql -U postgres -d adae

down: ## Stop containers (keeps the database volume)
	$(COMPOSE) down

clean: ## Stop containers and delete the database volume
	$(COMPOSE) down -v

install: ## Install the package with test tools into the current Python environment
	$(PYTHON) -m pip install -e ".[test,spire,host]" "ruff==0.17.6" "jsonschema==4.26.0"

lint: ## Ruff + compile check
	ruff check src tests conformance scripts tools
	$(PYTHON) -m compileall -q src tests conformance scripts tools

schema-check: ## Check schemas/delegation-envelope-v1.schema.json against the reference code
	$(PYTHON) tools/check_delegation_schema.py

test: ## Unit tests (PostgreSQL tests skip without a database)
	$(PYTHON) -m pytest -q -rs

test-pg: ## Run pytest against an empty disposable PostgreSQL database (set TEST_DB_URL)
	ADA_TEST_DATABASE_URL="$(TEST_DB_URL)" $(PYTHON) -m pytest -q -rs

.PHONY: proof-pack
proof-pack:
	@bash proof/run.sh

.PHONY: delegation-walkthrough
delegation-walkthrough: ## Run local SPIRE, PostgreSQL, revocation and offline evidence walkthrough
	@bash examples/delegation_walkthrough/run.sh

.PHONY: edge-proof
edge-proof: ## Measure delegation depth and exercise clock/partition and portable state traces
	@set -eu; : "$${ADA_TEST_BASE_DATABASE_URL:?set to a disposable PostgreSQL admin URL}"; \
	mkdir -p build/edge-proof; \
	(cd interop/go && go build -o ../../build/edge-proof/adae-verify ./cmd/adae-verify); \
	PYTHONPATH=tests:src ADAE_GO_VERIFY="$(CURDIR)/build/edge-proof/adae-verify" \
		$(PYTHON) proof/edge/measure.py
