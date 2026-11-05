# syntax=docker/dockerfile:1
# Signing server image (REST + gRPC on :8000). Build with a token that can read stella-rs/tramitedoc-agent:
#   docker build --secret id=github_token,env=GITHUB_TOKEN -f docker/Dockerfile -t tramitedoc-api .

FROM rust:1-slim-bookworm AS build
RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
# The token only lives in this command's environment (GIT_CONFIG_*), never in a file or layer.
RUN --mount=type=secret,id=github_token \
    --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/src/target \
    GIT_CONFIG_COUNT=1 \
    GIT_CONFIG_KEY_0="url.https://x-access-token:$(cat /run/secrets/github_token 2>/dev/null)@github.com/.insteadOf" \
    GIT_CONFIG_VALUE_0="https://github.com/" \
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
ENV TRAMITEDOC_CONFIG_DIR=/etc/tramitedoc
EXPOSE 8000
ENTRYPOINT ["tramitedoc-api"]
CMD ["serve"]
