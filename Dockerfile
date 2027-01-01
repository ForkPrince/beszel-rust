# syntax=docker/dockerfile:1
# Beszel agent image. The binary is the static musl build from the CI
# build job, downloaded into dist/ by the docker job; for a local build
# put the release binaries there first (beszel-agent-linux-<arch>).

# Pick the release binary for this platform (arm/v7 -> arm, arm/v5 -> arm5).
FROM --platform=$BUILDPLATFORM alpine:3.22 AS picker
ARG TARGETARCH
ARG TARGETVARIANT
COPY dist/ /dist/
RUN case "${TARGETARCH}/${TARGETVARIANT}" in \
      arm/v7) suffix=arm ;; \
      arm/v5) suffix=arm5 ;; \
      *) suffix="${TARGETARCH}" ;; \
    esac \
    && install -m 0755 "/dist/beszel-agent-linux-${suffix}" /beszel-agent

# trixie (not bookworm) for the riscv64 and arm/v5 images.
FROM debian:trixie-slim

# smartmontools + ZFS utilities for SMART/ZFS monitoring (without them
# those sections silently collect nothing), libdrm-common for the
# amdgpu.ids GPU name table. zfsutils-linux is in contrib.
RUN sed -i 's/Components: main/Components: main contrib/' /etc/apt/sources.list.d/debian.sources \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
       ca-certificates smartmontools zfsutils-linux libdrm-common \
    && rm -rf /var/lib/apt/lists/*

COPY --from=picker /beszel-agent /usr/local/bin/beszel-agent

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
