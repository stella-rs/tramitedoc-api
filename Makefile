# tramitedoc-api (Rust): development targets; CI builds and publishes the image.

# Workspace version, image name and phony targets
VERSION := $(shell cargo metadata --no-deps --format-version 1 2>/dev/null | sed -n 's/.*"name":"tramitedoc-api","version":"\([^"]*\)".*/\1/p')
IMAGE ?= tramitedoc-api
.PHONY: help version setup dev build docker check fmt lint test test-db test-redis db/up db/down agent-rev clean

# Info
help:
	@awk '/^# /{h=substr($$0,3);next} /^[a-zA-Z_\/-]+:/{if(h!=""){printf "%s%s\n",(n++?"\n":""),h;h=""} sub(/:.*/,"");print "  "$$0}' $(MAKEFILE_LIST)

version:
	@echo $(VERSION)

# Local setup and development server (:8000)
setup: db/up
	@test -f .env || (cp .env.example .env && echo "Creado .env desde .env.example")
	cargo run -p tramitedoc-api --locked -- migrate

dev: db/up
	cargo run -p tramitedoc-api --locked -- serve

# Build and image
build:
	cargo build --release --locked -p tramitedoc-api

docker:
	GITHUB_TOKEN=$${GITHUB_TOKEN:-$$(gh auth token)} docker build --secret id=github_token,env=GITHUB_TOKEN -f docker/Dockerfile -t $(IMAGE):$(VERSION) .

# Quality (same as CI)
check: fmt lint test

fmt:
	cargo fmt --all --check

lint:
	cargo clippy --workspace --all-targets --locked -- -D warnings

test:
	cargo test --workspace --locked

test-db:
	@test -n "$(TD_TEST_DATABASE_URL)" || (echo "Falta TD_TEST_DATABASE_URL (base desechable)"; exit 1)
	cargo test -p api-postgres --locked

test-redis:
	@test -n "$(TD_TEST_REDIS_URL)" || (echo "Falta TD_TEST_REDIS_URL (p. ej. redis://localhost:6380/15)"; exit 1)
	cargo test -p api-redis --locked

# Development PostgreSQL and Redis (Docker)
db/up:
	docker compose up -d --wait tramitedoc-db tramitedoc-redis

db/down:
	docker compose down

# Signing engine
agent/rev:
	@test -n "$(REV)" || (echo "Uso: make agent/rev REV=<sha>"; exit 1)
	sed -i.bak -E 's|(tramitedoc-agent", rev = ")[0-9a-f]+|\1$(REV)|' Cargo.toml && rm -f Cargo.toml.bak
	cargo update -p td-domain
	@grep -c '$(REV)' Cargo.toml | xargs -I{} echo "{} dependencias fijadas en $(REV)"

# Cleanup
clean:
	cargo clean
