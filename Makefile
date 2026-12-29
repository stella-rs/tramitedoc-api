# tramitedoc-api (Rust): development targets; CI builds and publishes the image.

# Workspace version, image name and phony targets
VERSION := $(shell cargo metadata --no-deps --format-version 1 2>/dev/null | sed -n 's/.*"name":"tramitedoc-api","version":"\([^"]*\)".*/\1/p')
IMAGE ?= tramitedoc-api
.PHONY: help version setup dev build docker check fmt lint test test-db test-db/docker test-redis test-converter db/up db/down agent/rev clean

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
	docker build -t $(IMAGE):$(VERSION) .

# Quality (same as CI)
check: fmt lint test

fmt:
	cargo fmt --all --check

lint:
	cargo clippy --workspace --all-targets --locked -- -D warnings

# Tests (material in test/): all, one crate with PKG=api-http, filter by name with T=tenant
test:
	cargo test --locked $(if $(PKG),-p $(PKG),--workspace) $(if $(T),-- $(T))

# Real PostgreSQL: TD_TEST_DATABASE_URL (it is wiped) or test-db/docker (throwaway container, as the CI)
test-db:
	@test -n "$(TD_TEST_DATABASE_URL)" || (echo "Falta TD_TEST_DATABASE_URL (base desechable)"; exit 1)
	cargo test -p api-postgres --locked

test-db/docker:
	docker run -d --rm --name tramitedoc-test-db -e POSTGRES_PASSWORD=td -p 55432:5432 postgres:16-alpine >/dev/null
	@until docker exec tramitedoc-test-db pg_isready -U postgres >/dev/null 2>&1; do sleep 1; done
	TD_TEST_DATABASE_URL=postgres://postgres:td@127.0.0.1:55432/postgres cargo test -p api-postgres --locked; \
		status=$$?; docker rm -f tramitedoc-test-db >/dev/null; exit $$status

test-redis:
	@test -n "$(TD_TEST_REDIS_URL)" || (echo "Falta TD_TEST_REDIS_URL (p. ej. redis://localhost:6380/15)"; exit 1)
	cargo test -p api-redis --locked

test-converter:
	@test -n "$(TD_TEST_CONVERTER_URL)" || (echo "Falta TD_TEST_CONVERTER_URL (p. ej. http://localhost:3010)"; exit 1)
	cargo test -p api-gotenberg --locked

# Development PostgreSQL, Redis and DOCX → PDF converter (Docker)
db/up:
	docker compose up -d --wait tramitedoc-db tramitedoc-redis tramitedoc-converter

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
