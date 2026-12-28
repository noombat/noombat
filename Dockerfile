# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

# Base images are pinned by digest as well as by tag.
# The digest makes the input immutable and is a prerequisite for the
# reproducibility gate in CI. Dependabot proposes digest bumps for review.
#
# Refresh a digest with:
#   docker buildx imagetools inspect <image>:<tag>

# ..... FRONTEND BUILD .....
FROM node:26-trixie-slim@sha256:0266f6c9d930c7e62881a56f737231ea23fc02b0e96703da0784a09032f71389 AS frontend
# Every stage that runs commands runs them under bash with pipefail, so a
# pipe fails when any of its commands does, not only the last.
SHELL ["/bin/bash", "-o", "pipefail", "-c"]

WORKDIR /build

# Copy the source trees that the Vite/Tailwind build needs:
# - frontend/ (Vite config, package.json, CSS entry point)
# - crates/noombat-api/templates/ and crates/noombat-api/src/, both named by
#   Tailwind's @source in frontend/src/main.css. A class written only in
#   a handler that builds HTML in Rust gets no rule unless its file is
#   here, and the image then serves a different stylesheet from a host build.
COPY frontend/ frontend/
COPY crates/noombat-api/templates/ crates/noombat-api/templates/
COPY crates/noombat-api/src/ crates/noombat-api/src/
COPY scripts/asset-manifest.sh scripts/asset-manifest.sh
COPY scripts/install-pnpm.sh scripts/install-pnpm.sh

WORKDIR /build/frontend
# `--frozen-lockfile` makes a package.json/pnpm-lock.yaml mismatch
# fail the build rather than being resolved silently into a
# dependency set that no lockfile records.
RUN sh /build/scripts/install-pnpm.sh package.json && pnpm install --frozen-lockfile && pnpm build

# Label the asset manifest with the release it was built from. The
# repository history is excluded by .dockerignore, so these cannot be
# derived here and are supplied by the caller: release.yml and
# verify.yml pass them through scripts/build-image.sh.
#
# Declared here, after the build, and not earlier: a changed ARG value
# invalidates the cache for every following instruction, and the
# commit SHA changes on every commit.
#
# The "unknown" defaults exist so that a bare `docker build .` still
# works for local development. An image built that way serves a
# manifest no monitor can match against a signed release; see
# docs/verifying-builds.md.
ARG NOOMBAT_VERSION=unknown
ARG NOOMBAT_COMMIT=unknown

# Emit the manifest alongside the assets it describes, so the running
# instance can serve it from /.well-known/noombat/assets.json for
# third-party monitors to diff against the signed release artefact.
RUN NOOMBAT_VERSION="$NOOMBAT_VERSION" NOOMBAT_COMMIT="$NOOMBAT_COMMIT" \
    sh /build/scripts/asset-manifest.sh dist/assets > dist/assets-manifest.json

# ..... RUST BUILD .....
# The workspace MSRV (rust-version in Cargo.toml) is verified separately
# by the CI `msrv` job.
FROM rust:1-trixie@sha256:d8efef4176c256ac3b3a94cb964ce570e37906df5a818b4e8a0993a886b5932f AS builder
SHELL ["/bin/bash", "-o", "pipefail", "-c"]

WORKDIR /build
COPY rust-toolchain.toml ./
# rust-toolchain.toml names the release, and rustup installs whatever of
# it the base image lacks on first use. Stop unless rustc reports exactly it.
RUN want="$(sed -n 's/^channel *= *"\([0-9.]*\)".*/\1/p' rust-toolchain.toml)" && \
    : "${want:?rust-toolchain.toml names no release}" && \
    got="$(rustc -vV | sed -n 's/^release: //p')" && \
    if [ "$got" = "$want" ]; then echo "rustc $got"; \
    else echo "rustc is ${got:-missing}; rust-toolchain.toml names $want" >&2; exit 1; fi
COPY Cargo.toml Cargo.lock ./
COPY crates/ crates/
COPY migrations/ migrations/
COPY frontend/ frontend/
COPY templates/ templates/

# Copy the compiled frontend assets from the previous stage.
COPY --from=frontend /build/frontend/dist frontend/dist

# Release mode, with exactly the dependency versions Cargo.lock records:
# a lockfile out of step with Cargo.toml fails the build rather than
# being resolved again here.
RUN cargo build --release --locked --bin noombat

# ..... TYPST BINARY .....
# Copy the pre-built Typst CLI from the official container image.
# Pinned to the release series used by the project; bump when upgrading.
FROM ghcr.io/typst/typst:0.15.1@sha256:032e292249bcd378480cc7c142cfa324b63ef8aadeb88d7e7230320c4c9c422f AS typst

# ..... RUNTIME .....
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
SHELL ["/bin/bash", "-o", "pipefail", "-c"]

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        ca-certificates && \
    rm -rf /var/lib/apt/lists/* && \
    groupadd --system --gid 10001 noombat && \
    useradd --system --uid 10001 --gid noombat --no-create-home noombat

COPY --from=typst /bin/typst /usr/local/bin/typst
COPY --from=builder /build/target/release/noombat /usr/local/bin/noombat
COPY --from=builder /build/migrations /opt/noombat/migrations
COPY --from=builder /build/templates /opt/noombat/templates
COPY --from=frontend /build/frontend/dist /opt/noombat/frontend/dist

WORKDIR /opt/noombat

# The default `media_root`. Without it the server aborts at boot:
# `/var/lib` is not writable by the user this image switches to.
RUN mkdir -p /var/lib/noombat/media && chown -R noombat:noombat /var/lib/noombat

# By number: Kubernetes' runAsNonRoot can verify only a numeric user,
# since it does not read the image's /etc/passwd.
USER 10001:10001
EXPOSE 8443

# Declared last, for the same reason as in the frontend stage: a
# changed ARG value invalidates every following instruction, and the
# commit SHA changes on every commit. ARG scope is per-stage, so these
# must be re-declared here even though the frontend stage has them.
#
# Recording them as standard OCI labels means `docker inspect` reports
# the same version and commit the served asset manifest claims, so a
# disagreement between the two is visible without unpacking the image.
ARG NOOMBAT_VERSION=unknown
ARG NOOMBAT_COMMIT=unknown
LABEL org.opencontainers.image.version="$NOOMBAT_VERSION"
LABEL org.opencontainers.image.revision="$NOOMBAT_COMMIT"
LABEL org.opencontainers.image.source="https://github.com/noombat/noombat"

ENTRYPOINT ["noombat"]
