# docker buildx build --platform linux/amd64,linux/arm64,linux/arm/v7 .
ARG GO_IMAGE=mirror.gcr.io/library/golang@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a
ARG RUST_IMAGE=mirror.gcr.io/library/rust:1-slim-trixie@sha256:80ef3a39857119e38e07dec5b547e64e0834a0454a94786fd3b4addf82d18f97
ARG ALPINE_IMAGE=mirror.gcr.io/library/alpine@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e

FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS go
WORKDIR /src/bridge
COPY bridge/go.mod bridge/go.sum bridge/*.go ./
COPY docker/rust-build.sh /src/docker/
ARG REFRESH_GO_DEPS=false
ARG MIHOMO_REF
RUN --mount=type=cache,target=/root/go/pkg/mod \
    if [ "$REFRESH_GO_DEPS" = true ]; then \
      GOMODCACHE=/root/go/pkg/mod bash /src/docker/rust-build.sh refresh; \
    fi

FROM --platform=$BUILDPLATFORM ${RUST_IMAGE} AS builder
ENV PATH=/usr/local/go/bin:$PATH
COPY --from=go /usr/local/go /usr/local/go
WORKDIR /src
ARG TARGETPLATFORM
COPY docker/rust-build.sh docker/
RUN bash docker/rust-build.sh install

COPY Cargo.toml Cargo.lock ./
COPY crates/ crates/
COPY --from=go /src/bridge/ bridge/
COPY scripts/build-rust-linux.sh scripts/generate_*.go scripts/
COPY scripts/ci/copy-elf-runtime-deps.sh scripts/ci/
COPY resources/ resources/
COPY base/base/shadowsocks_base.json base/base/
ARG THREADS=4
ARG SHA=""
ARG VERSION=dev
ARG BUILD_DATE=""
# Keep Cargo's workspace artifacts private to each build and target platform.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/root/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    --mount=type=tmpfs,target=/src/target \
    bash docker/rust-build.sh build

# Keep the two original command paths for existing container overrides.
# Only the image may contain symlinks. v1 portable installers reject them.
RUN mkdir -p /aliases/usr/bin /aliases/usr/local/bin && \
    ln -s sce /aliases/usr/bin/subconverter && \
    ln -s start-sce /aliases/usr/local/bin/start-subconverter

FROM scratch AS ci-export
COPY --from=builder /out/sce /out/sce-update /out/sce-launch /src/
COPY --from=builder /out/bridge/ /src/bridge/
COPY --from=builder /runtime/ /runtime-root/

# All target files are prepared on the build host. No target emulation is needed.
FROM ${ALPINE_IMAGE}
ARG VERSION=dev
ARG SHA=""
ARG BUILD_DATE=""
ARG DEPENDENCY_SNAPSHOT_SHA=""
LABEL \
  org.opencontainers.image.title="SubConverter-Extended" \
  org.opencontainers.image.description="A Modern Evolution of subconverter; an enhanced implementation aligned with Mihomo configuration" \
  org.opencontainers.image.url="https://github.com/Aethersailor/SubConverter-Extended" \
  org.opencontainers.image.source="https://github.com/Aethersailor/SubConverter-Extended" \
  org.opencontainers.image.licenses="GPL-3.0" \
  org.opencontainers.image.version="${VERSION}" \
  org.opencontainers.image.revision="${SHA}" \
  org.opencontainers.image.created="${BUILD_DATE}" \
  com.aethersailor.dependency-snapshot.sha256="${DEPENDENCY_SNAPSHOT_SHA}" \
  maintainer="Aethersailor"

ENV TZ=Asia/Shanghai
COPY --from=builder /runtime/ /
COPY --from=builder /aliases/ /
COPY --from=builder /out/sce /usr/bin/sce
COPY base/ /base/
COPY resources/package-defaults/generate.ini resources/package-defaults/gistconf.ini /base/
COPY --chmod=0755 docker/rust-start.sh /usr/local/bin/start-sce
WORKDIR /base
CMD ["/usr/local/bin/start-sce"]
EXPOSE 25500/tcp
