# syntax=docker/dockerfile:1
# REST + gRPC on :8000. Build: docker build --secret id=github_token,env=GITHUB_TOKEN -t tramitedoc-api .

FROM rust:1-slim-bookworm AS build
RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
# GitHub token (read access to stella-rs/tramitedoc-agent) as a BuildKit secret named github_token (or GITHUB_TOKEN).
# It only lives in this command's environment (GIT_CONFIG_*), never in a file or layer; missing or rejected = clear error.
RUN --mount=type=secret,id=github_token \
    --mount=type=secret,id=GITHUB_TOKEN \
    --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/src/target \
    TOKEN="$(cat /run/secrets/github_token 2>/dev/null || cat /run/secrets/GITHUB_TOKEN 2>/dev/null || true)"; \
    TOKEN="$(printf '%s' "$TOKEN" | tr -d '[:space:]')"; \
    if [ -z "$TOKEN" ]; then \
        echo "ERROR: falta el secreto de build github_token (token de GitHub con lectura de stella-rs/tramitedoc-agent)" >&2; exit 1; \
    fi; \
    export GIT_CONFIG_COUNT=1 \
        GIT_CONFIG_KEY_0="url.https://x-access-token:${TOKEN}@github.com/.insteadOf" \
        GIT_CONFIG_VALUE_0="https://github.com/"; \
    git ls-remote https://github.com/stella-rs/tramitedoc-agent HEAD >/dev/null 2>&1 \
        || { echo "ERROR: GitHub rechazó el token de github_token: revisa que no haya expirado y que tenga Contents: Read en stella-rs/tramitedoc-agent (si es fine-grained, Resource owner = stella-rs y aprobado por la organización)" >&2; exit 1; }; \
    cargo build --release --locked -p tramitedoc-api \
    && cp target/release/tramitedoc-api /usr/local/bin/tramitedoc-api

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -m -u 1001 tramitedoc
COPY --from=build /usr/local/bin/tramitedoc-api /usr/local/bin/tramitedoc-api
COPY --chown=tramitedoc:tramitedoc config/ /etc/tramitedoc/
# Default stamp logos (same location as in the 1.x image).
COPY --chown=tramitedoc:tramitedoc assets/ /home/tramitedoc/.config/tramitedoc/assets/
USER tramitedoc
ENV APP_CONFIG_DIR=/etc/tramitedoc
EXPOSE 8000
ENTRYPOINT ["tramitedoc-api"]
CMD ["serve"]
