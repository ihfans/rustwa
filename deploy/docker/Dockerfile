# syntax=docker/dockerfile:1.7
#
# RUSTWA - multi-stage, multi-arch production image (linux/amd64, linux/arm64).
# Static musl binary on a distroless/static base, running as a fixed non-root
# UID, with no shell or package manager to minimise the attack surface.
#
# Build (from the repo root):
#   docker buildx build -f deploy/docker/Dockerfile \
#     --platform linux/amd64,linux/arm64 -t rustwa:dev .
#
# Stage:
#   1. web     - build the React dashboard (pnpm) -> web/dist
#   2. builder - cross-compile rustwa-server to musl via cargo-zigbuild
#                (runs on $BUILDPLATFORM, no QEMU emulation)
#   3. runtime - distroless/static, only the binary + data directory
#
# Base images are pinned by digest directly on the FROM line so Dependabot can
# update them (Dependabot does not read images from ARGs).

# ---------------------------------------------------------------------------
# Stage 1: web dashboard
# ---------------------------------------------------------------------------
FROM --platform=$BUILDPLATFORM node:26-trixie-slim@sha256:a74d637856659a6f5bb7e8e815a0c9c0be1901711ae0d0279c1e8a53e8d0c27e AS web
ARG PNPM_VERSION=12.25.1
ENV PNPM_HOME=/pnpm \
    PATH=/pnpm:$PATH \
    CI=true
RUN npm install --global --ignore-scripts "pnpm@${PNPM_VERSION}"
WORKDIR /src/web
# Copy the lockfile first so the dependency layer is cached.
# (.npmrc / pnpm-workspace.yaml are optional; the wildcard does not fail if absent)
COPY web/package.json web/pnpm-lock.yaml web/.npmrc* web/pnpm-workspace.yaml* ./
# Dependency lifecycle scripts are disabled to limit supply-chain risk.
RUN --mount=type=cache,id=pnpm-store,target=/pnpm/store,sharing=locked \
    pnpm config set store-dir /pnpm/store && \
    pnpm install --frozen-lockfile --ignore-scripts
COPY web/ ./
RUN pnpm run build && test -f dist/index.html

# ---------------------------------------------------------------------------
# Stage 2: static musl Rust binary
# ---------------------------------------------------------------------------
FROM --platform=$BUILDPLATFORM rust:1.98-trixie@sha256:a8a5f0a1e5fe7dfe1d352591e4a1c7dd2c08fd70475cae872cf3458ba0df0546 AS builder
ARG TARGETARCH
ARG CARGO_ZIGBUILD_VERSION=0.25.1
ARG ZIG_VERSION=0.15.2
# Build info for GET /v1/version (set by CI: --build-arg RUSTWA_GIT_SHA=$(git rev-parse --short HEAD))
ARG RUSTWA_GIT_SHA=""
ARG RUSTWA_BUILD_DATE=""
ENV CARGO_TERM_COLOR=never \
    CARGO_NET_RETRY=5

RUN apt-get update && \
    apt-get install -y --no-install-recommends python3-pip && \
    rm -rf /var/lib/apt/lists/* && \
    pip3 install --no-cache-dir --break-system-packages "ziglang==${ZIG_VERSION}" && \
    cargo install --locked "cargo-zigbuild@${CARGO_ZIGBUILD_VERSION}"

WORKDIR /src
# rust-toolchain.toml pins the toolchain version (installed automatically by rustup).
COPY rust-toolchain.toml ./
RUN case "${TARGETARCH}" in \
      amd64) echo x86_64-unknown-linux-musl  > /rust-target ;; \
      arm64) echo aarch64-unknown-linux-musl > /rust-target ;; \
      *) echo "unsupported architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac && \
    rustup toolchain install && \
    rustup target add "$(cat /rust-target)"

COPY Cargo.toml Cargo.lock ./
COPY crates/ crates/
COPY apps/ apps/
COPY migrations/ migrations/
# The dashboard must exist before cargo build so it gets embedded (rust-embed web/dist).
COPY --from=web /src/web/dist web/dist

# Cache mounts for registry & target; the binary is copied out in the same RUN.
RUN --mount=type=cache,id=cargo-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=cargo-git,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=rustwa-target-${TARGETARCH},target=/src/target \
    TARGET="$(cat /rust-target)" && \
    RUSTWA_GIT_SHA="${RUSTWA_GIT_SHA}" RUSTWA_BUILD_DATE="${RUSTWA_BUILD_DATE}" \
    cargo zigbuild --release --locked --target "${TARGET}" -p rustwa-server && \
    install -D -m 0755 "target/${TARGET}/release/rustwa-server" /out/rustwa-server

# Data directory owned by the non-root UID (runtime rootfs is read-only; data lives on a volume).
RUN install -d -m 0750 -o 10001 -g 10001 /out/var/lib/rustwa

# ---------------------------------------------------------------------------
# Stage 3: runtime
# ---------------------------------------------------------------------------
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5 AS runtime

LABEL org.opencontainers.image.title="rustwa" \
      org.opencontainers.image.description="RUSTWA - WhatsApp gateway multi-tenant (by sumberdev)" \
      org.opencontainers.image.source="https://github.com/ihfans/rustwa" \
      org.opencontainers.image.vendor="sumberdev"

COPY --from=builder /out/rustwa-server /usr/local/bin/rustwa-server
COPY --from=builder --chown=10001:10001 /out/var/lib/rustwa /var/lib/rustwa

# The binary binds to 127.0.0.1 by default so a fresh install is not exposed;
# inside a container the listener must be 0.0.0.0 to be reachable - the
# published host port is still restricted to 127.0.0.1
# (see deploy/compose/docker-compose.yml).
ENV RUSTWA_ENV=production \
    RUSTWA_HOST=0.0.0.0 \
    RUSTWA_PORT=8080 \
    RUSTWA_MODE=all \
    RUSTWA_DATA_DIR=/var/lib/rustwa \
    RUSTWA_MASTER_KEY_FILE=/run/secrets/master_key

USER 10001:10001
WORKDIR /var/lib/rustwa
EXPOSE 8080
VOLUME ["/var/lib/rustwa"]

# No shell: the healthcheck uses a binary subcommand (local GET /v1/health).
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD ["/usr/local/bin/rustwa-server", "healthcheck"]

ENTRYPOINT ["/usr/local/bin/rustwa-server"]
CMD ["serve", "--mode", "all"]
