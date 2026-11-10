# tramitedoc-api (Rust): development targets; CI builds and publishes the image.

# Workspace version, image name and phony targets
VERSION := $(shell cargo metadata --no-deps --format-version 1 2>/dev/null | sed -n 's/.*"name":"tramitedoc-api","version":"\([^"]*\)".*/\1/p')
IMAGE ?= tramitedoc-api
.PHONY: help version run build docker check fmt lint test test-db db/up db/down agent-rev clean

# Info
help: ## Mostrar ayuda
	@echo "tramitedoc-api v$(VERSION)"
	@grep -E '^[a-zA-Z_/-]+:.*## ' $(MAKEFILE_LIST) | sed 's/:.*## /\t/' | expand -t 22

version: ## Mostrar la versión del workspace
	@echo $(VERSION)

# Run and build
run: db/up ## Servidor en :8000 (lee .env y config/)
	cargo run -p tramitedoc-api -- serve

build: ## Binario release en target/release
	cargo build --release --locked -p tramitedoc-api

docker: ## Imagen Docker (lee tramitedoc-agent con GITHUB_TOKEN o gh auth)
	GITHUB_TOKEN=$${GITHUB_TOKEN:-$$(gh auth token)} docker build --secret id=github_token,env=GITHUB_TOKEN -f docker/Dockerfile -t $(IMAGE):$(VERSION) .

# Quality (same as CI)
check: fmt lint test ## Formato, clippy y pruebas (lo mismo que la CI)

fmt: ## Verificar formato
	cargo fmt --all --check

lint: ## Clippy sin advertencias
	cargo clippy --workspace --all-targets --locked -- -D warnings

test: ## Pruebas unitarias, contrato REST y gRPC de punta a punta
	cargo test --workspace --locked

test-db: ## Pruebas de PostgreSQL (la base TD_TEST_DATABASE_URL se BORRA)
	@test -n "$(TD_TEST_DATABASE_URL)" || (echo "Falta TD_TEST_DATABASE_URL (base desechable)"; exit 1)
	cargo test -p api-postgres --locked

# Development database
db/up: ## Levantar el PostgreSQL de desarrollo (Docker)
	docker compose up -d tramitedoc-db

db/down: ## Detener el PostgreSQL de desarrollo
	docker compose down

# Signing engine
agent-rev: ## Fijar el motor de tramitedoc-agent en otra revisión: make agent-rev REV=<sha>
	@test -n "$(REV)" || (echo "Uso: make agent-rev REV=<sha>"; exit 1)
	sed -i.bak -E 's|(tramitedoc-agent", rev = ")[0-9a-f]+|\1$(REV)|' Cargo.toml && rm -f Cargo.toml.bak
	cargo update -p td-domain
	@grep -c '$(REV)' Cargo.toml | xargs -I{} echo "{} dependencias fijadas en $(REV)"

# Cleanup
clean: ## Borrar compilados
	cargo clean
