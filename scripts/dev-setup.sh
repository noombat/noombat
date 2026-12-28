#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes
# Initialise the noombat development environment.
#
# Prerequisites:
#   - Rust at or above the rust-version Cargo.toml declares
#   - Node.js at the release .nvmrc names, and pnpm at the release
#     frontend/package.json pins (scripts/install-pnpm.sh installs it)
#   - Podman with `podman-compose` or Docker with Docker Compose
#   - sqlx-cli at the sqlx version Cargo.lock locks (installed here if missing)
#
# Usage:
#   chmod +x scripts/dev-setup.sh
#   ./scripts/dev-setup.sh
#
# The chat needs the Chatmail relay, which this setup does not start:
# tests/chat-interop runs the server and the relay together.

set -euo pipefail

GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[0;33m'
NC='\033[0m'

info() { echo -e "${GREEN}[+]${NC} $1"; }
warn() { echo -e "${YELLOW}[~]${NC} $1"; }
fail() { echo -e "${RED}[!]${NC} $1"; exit 1; }

if [ "$#" -gt 0 ]; then
    echo "usage: $0" >&2
    exit 2
fi

# ..... CHECK PREREQUISITES .....

command -v cargo >/dev/null 2>&1 || fail "cargo not found; install Rust via https://rustup.rs/"
command -v node >/dev/null 2>&1 || fail "node not found; install the Node.js release .nvmrc names"
command -v pnpm >/dev/null 2>&1 ||
    fail "pnpm not found; install the pinned release with scripts/install-pnpm.sh"

# Detect container-compose command. compose.dev.yml publishes the services'
# ports on localhost, where .env's addresses point.
if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
    COMPOSE="docker compose -f compose.yml -f compose.dev.yml"
elif command -v podman-compose >/dev/null 2>&1; then
    COMPOSE="podman-compose -f compose.yml -f compose.dev.yml"
else
    fail "neither 'docker compose' nor 'podman-compose' found"
fi
info "Using compose command: $COMPOSE"

# Detect container CLI (for exec).
if command -v docker >/dev/null 2>&1; then
    CONTAINER_CLI="docker"
elif command -v podman >/dev/null 2>&1; then
    CONTAINER_CLI="podman"
else
    fail "neither 'docker' nor 'podman' found"
fi

# The release Cargo.lock locks, installed with its own lockfile, as CI does.
SQLX_VERSION=$(awk '/^name = "sqlx"$/ { getline; gsub(/"/, "", $3); print $3 }' Cargo.lock)
[ -n "$SQLX_VERSION" ] || fail "Cargo.lock names no sqlx version"
sqlx --version 2>/dev/null | grep -qwF -- "$SQLX_VERSION" || {
    info "Installing sqlx-cli $SQLX_VERSION, the release Cargo.lock locks..."
    cargo install "sqlx-cli@$SQLX_VERSION" --locked --force \
        --no-default-features --features postgres,rustls
}

# ..... ENVIRONMENT FILE .....

if [ ! -f .env ]; then
    info "Creating .env from .env.example..."
    cp .env.example .env
fi

# Uploaded media stay in this clone, beside its own database. The server's
# default, /var/lib/noombat/media, is not writable for a normal user.
if ! grep -q '^NOOMBAT_MEDIA_ROOT=' .env; then
    info "Keeping uploaded media in .dev/media (NOOMBAT_MEDIA_ROOT in .env)..."
    printf '\n%s\n' 'NOOMBAT_MEDIA_ROOT=.dev/media' >> .env
fi

# Sessions are signed with this secret, at least 32 bytes; without it the
# server starts, but nobody can sign in.
if ! grep -q '^NOOMBAT_JWT_SECRET=' .env; then
    info "Writing a session secret (NOOMBAT_JWT_SECRET in .env)..."
    printf '\n%s\n' "NOOMBAT_JWT_SECRET=$(head -c 48 /dev/urandom | base64 | tr -d '\n')" >> .env
fi

# Source the .env for this script.
set -a; source .env; set +a

# ..... START INFRASTRUCTURE .....

info "Starting PostgreSQL, Redis and Meilisearch..."
# shellcheck disable=SC2086 # the compose command splits into words on purpose
$COMPOSE up -d db redis meilisearch

info "Waiting for PostgreSQL to accept connections..."
# Determine the container name (Docker Compose v2 uses hyphens,
# podman-compose uses underscores). Finding none is not an error: the
# fallback below handles it.
DB_CONTAINER=$($CONTAINER_CLI ps --format '{{.Names}}' |
    grep -E '(noombat[-_]db[-_]|^db$)' | head -1 || true)
if [ -z "$DB_CONTAINER" ]; then
    # Fallback: wait a fixed period.
    info "Could not identify db container by name; waiting 5 s..."
    sleep 5
else
    until $CONTAINER_CLI exec "$DB_CONTAINER" pg_isready -U noombat >/dev/null 2>&1; do
        sleep 1
    done
fi

# ..... DATABASE SETUP .....

info "Creating database (if it does not already exist)..."
sqlx database create \
    --database-url "${NOOMBAT_DATABASE_URL}" 2>/dev/null || true

info "Running migrations..."
sqlx migrate run \
    --source migrations/ \
    --database-url "${NOOMBAT_DATABASE_URL}"

# ..... FRONTEND BUILD .....

info "Installing frontend dependencies..."
# --frozen-lockfile installs exactly what pnpm-lock.yaml records, as CI
# does, and fails instead of rewriting it when package.json disagrees.
(cd frontend && pnpm install --frozen-lockfile)

info "Building frontend assets..."
(cd frontend && pnpm build)

# The server serves this manifest; without it the asset-provenance test
# skips instead of failing.
info "Writing the asset manifest..."
scripts/asset-manifest.sh > frontend/dist/assets-manifest.json

# ..... BUILD .....

info "Building the workspace (debug mode)..."
cargo build --workspace --locked

# ..... RUN TESTS .....

info "Running tests..."
cargo test --workspace --locked

# ..... DONE .....

info "Setup complete. Start the server with:  cargo run --bin noombat"
