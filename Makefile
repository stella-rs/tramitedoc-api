# tramitedoc-api: development targets (the CI builds and publishes the image).

VERSION := $(shell cargo metadata --no-deps --format-version 1 2>/dev/null | sed -n 's/.*"name":"tramitedoc-api","version":"\([^"]*\)".*/\1/p')
IMAGE   ?= tramitedoc-api

.PHONY: help version check fmt lint test test-db run db db-down build docker agent-rev clean

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-12s\033[0m %s\n", $$1, $$2}'

version: ## Print the version
	@echo $(VERSION)

check: fmt lint test ## Format check, clippy and tests, like the CI

fmt: ## cargo fmt --check
	cargo fmt --all --check

lint: ## clippy without warnings
	cargo clippy --workspace --all-targets --locked -- -D warnings

test: ## Unit, REST contract and gRPC end-to-end tests
	cargo test --workspace --locked

test-db: ## PostgreSQL tests (the TD_TEST_DATABASE_URL database is WIPED)
	@test -n "$(TD_TEST_DATABASE_URL)" || (echo "Set TD_TEST_DATABASE_URL (throwaway database)"; exit 1)
	cargo test -p api-postgres --locked

run: db ## Server on :8000 (reads .env and config/)
	cargo run -p tramitedoc-api -- serve

db: ## Start the development PostgreSQL (Docker)
	docker compose up -d tramitedoc-db

db-down: ## Stop the development PostgreSQL
	docker compose down

build: ## Release binary in target/release
	cargo build --release --locked -p tramitedoc-api

docker: ## Docker image (needs GITHUB_TOKEN or gh auth to read tramitedoc-agent)
	GITHUB_TOKEN=$${GITHUB_TOKEN:-$$(gh auth token)} docker build --secret id=github_token,env=GITHUB_TOKEN -f docker/Dockerfile -t $(IMAGE):$(VERSION) .

agent-rev: ## Pin the tramitedoc-agent engine to another revision: make agent-rev REV=<sha>
	@test -n "$(REV)" || (echo "Usage: make agent-rev REV=<sha>"; exit 1)
	sed -i.bak -E 's|(tramitedoc-agent", rev = ")[0-9a-f]+|\1$(REV)|' Cargo.toml && rm -f Cargo.toml.bak
	cargo update -p td-domain
	@grep -c '$(REV)' Cargo.toml | xargs -I{} echo "{} dependencies pinned to $(REV)"

clean: ## Remove build output
	cargo clean
