# syntax=docker/dockerfile:1
# =============================================================================
# Beszel Agent Docker Image - Rust build, Debian runtime
# =============================================================================

# -----------------------------------------------------------------------------
# Stage 1: Rust builder
# -----------------------------------------------------------------------------
FROM rust:1-bookworm AS builder

WORKDIR /src

# Cache dependencies first with a dummy crate. The dummy sources MUST be
# removed before the real build: COPY preserves the checkout mtimes of
# the real sources, which are older than the dummy build artifacts, so
# Cargo otherwise considers the dummy `fn main() {}` binary fresh and
# ships it (container exits 0 immediately, no logs).
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src && echo 'fn main() {}' > src/main.rs && echo '' > src/lib.rs \
    && cargo build --release --locked 2>/dev/null || true \
    && rm -rf src target/release/beszel-agent \
       target/release/deps/libbeszel_agent* \
       target/release/deps/beszel_agent-* \
       target/release/deps/beszel-agent-* \
       target/release/.fingerprint/beszel_agent-* \
       target/release/.fingerprint/beszel-agent-*

COPY . .
# Touch the crate roots so Cargo cannot reuse any stale fingerprint, then
# smoke-check the binary so a dummy/empty build fails the image build
# instead of shipping.
RUN touch src/main.rs src/lib.rs \
    && cargo build --release --locked \
    && cp target/release/beszel-agent /beszel-agent \
    && /beszel-agent --version | grep -q '^beszel-agent '

# -----------------------------------------------------------------------------
# Stage 2: Final image
# -----------------------------------------------------------------------------
FROM debian:bookworm-slim

# smartmontools + ZFS utilities for SMART/ZFS monitoring (without them
# those sections silently collect nothing), libdrm-common for the
# amdgpu.ids GPU name table. zfsutils-linux is in contrib.
RUN sed -i 's/Components: main/Components: main contrib/' /etc/apt/sources.list.d/debian.sources \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
       ca-certificates smartmontools zfsutils-linux libdrm-common \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /beszel-agent /usr/local/bin/beszel-agent
RUN chmod +x /usr/local/bin/beszel-agent

ENV DATA_DIR=/var/lib/beszel-agent \
    LISTEN=:45876

RUN mkdir -p /var/lib/beszel-agent
VOLUME ["/var/lib/beszel-agent"]

EXPOSE 45876

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD ["beszel-agent", "health"]

# Runs as root so it can reach /var/run/docker.sock and host filesystems;
# pass --user if you mount everything with matching permissions.
ENTRYPOINT ["/usr/local/bin/beszel-agent"]
