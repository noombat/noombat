#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes
#
# Run the checks CI runs that can run here: formatting, lints, unit
# tests, the repository's own gates, the frontend's type-checking,
# linting, formatting and unit tests, and the end-to-end project's
# type-checking and linting. Gates that need docker, a built image, the
# cargo-deny release CI pins, shellcheck, a signed-in gh or reuse run
# only when those are present, and say so when skipped. Does not require
# a prior build or clean. CI also runs the browser and interop suites,
# the image builds, the Typst CV tests that need its binary, the
# safe-Rust check, the MSRV and reproducible builds, CodeQL and the
# database-backed tests, which this does not.
#
# Usage:
#   ./scripts/test.sh          # all checks
#   ./scripts/test.sh --quick  # skip the frontend, the end-to-end
#                              # project and the slow docker checks

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"

QUICK=false
FAIL=0

for arg in "$@"; do
    case "$arg" in
        --quick) QUICK=true ;;
        *) echo "Unknown argument: $arg"; exit 1 ;;
    esac
done

step() { echo ""; echo "==> $1"; }

# Records a failure and returns 0 regardless.
#
# Returning non-zero would end the run: `set -e` exits on a bare call
# whose status it can see, so the first failing gate would take the
# summary, the exit code built from FAIL, and every later gate with it.
# One failure at a time is the slowest way to learn what is broken.
run() {
    if ! "$@"; then
        FAIL=$((FAIL + 1))
    fi
}

# ..... Rust .....

step "Checking formatting (cargo fmt)"
run cargo fmt --all -- --check

step "Running clippy (cargo clippy)"
# `--all-targets`, as CI has it, so code under `#[cfg(test)]` is linted.
run cargo clippy --workspace --all-targets -- -D warnings

step "Running tests (cargo test)"
# Database-backed tests are #[ignore]d so this stays runnable without a
# PostgreSQL instance. To run them too, start a database and Meilisearch
# (the search test in crates/noombat-api/tests/suspended_sessions.rs fails
# without it), point DATABASE_URL, MEILI_URL and MEILI_KEY at them, apply
# migrations, put typst and pdftotext on PATH (the CV tests typeset and read
# PDFs; the known-defect one fails without them), then:
#     cargo test --workspace -- --include-ignored
run cargo test --workspace --no-fail-fast

# ..... Manifests .....

# cargo-deny releases change what deny.toml may contain, so only the
# version CI pins (CARGO_DENY_VERSION in ci.yml) can stand in for CI's job.
deny_version=$(sed -n 's/^ *CARGO_DENY_VERSION: *"\([0-9][0-9.]*\)".*/\1/p' \
    .github/workflows/ci.yml)
if [ -n "$deny_version" ] &&
    [ "$(cargo deny --version 2>/dev/null)" = "cargo-deny $deny_version" ]; then
    step "Checking advisories, licences, bans and sources (cargo deny)"
    run cargo deny check -D unmatched-skip -D unnecessary-skip -D advisory-withdrawn
else
    step "Skipping cargo deny: cargo-deny ${deny_version:-?}, the version CI pins, is not installed"
fi

step "Checking that every credential field on Config is a Secret"
run python3 ./scripts/check-config-secrets.py

# Neither Cargo nor npm warns when a declaration outlives the code that
# needed it, so nothing else here would notice.
step "Checking for unused dependency declarations"
if [ "$QUICK" = true ]; then
    run ./scripts/check-unused-deps.sh --rust-only
else
    run ./scripts/check-unused-deps.sh
fi

# No Dependabot ecosystem reads a workflow `services:` or `container:`
# image, so nothing else would notice one drifting from compose.
step "Checking container image pins"
run ./scripts/check-image-pins.sh

if command -v docker > /dev/null 2>&1; then
    step "Checking every compose combination loads"
    run ./scripts/check-compose-config.sh
else
    step "Skipping the compose check: docker is not available"
fi

# Three files name the DKIM selector and for months they named three
# different ones, which produces signatures no receiver can verify.
step "Checking the DKIM selector agrees everywhere"
run ./scripts/check-dkim-selector.sh

# ..... Templates .....

# An inline <script> or style attribute is blocked by the served policy,
# so the page renders without whatever it was doing.
step "Checking templates against the CSP"
run ./scripts/check-inline-scripts.sh

# Askama validates only its own syntax, so an unterminated `<!--`
# compiles clean and swallows the rest of the rendered page.
step "Checking template comment balance"
run ./scripts/check-template-comments.sh

# Both spellings compile and render, so nothing else distinguishes a page
# that will follow the reading direction from one that will not.
step "Checking direction is expressed logically"
run ./scripts/check-logical-properties.sh

# ..... Design system .....

# Colours that resolve are not the same as colours that can be read, and
# the high-contrast mode is a WCAG claim rather than a preference.
step "Checking colour contrast"
run python3 ./scripts/check-contrast.py

# The palette-auditing half takes an input this repository does not carry,
# so fixtures stand in for it.
step "Checking the design-system mode against its fixtures"
run python3 ./scripts/check-contrast.py --self-test

# ..... Database .....

# A duplicate version or a missing down-migration is invisible until a
# deployment tries to roll back.
step "Checking migration shape"
run ./scripts/check-migrations.sh

# ..... Shell scripts .....

if command -v shellcheck > /dev/null 2>&1; then
    step "Linting shell scripts (shellcheck, warnings and errors)"
    run shellcheck -S warning scripts/*.sh tests/*/*.sh chatmail-config/*.sh frontend/*.sh
else
    step "Skipping shellcheck: it is not installed"
fi

# ..... Workflows .....

# A `uses:` outside the repository's Actions policy makes the whole
# workflow startup_failure, which creates no check runs and so leaves the
# commit reading green while nothing ran.
step "Checking the GitHub Actions allowlist"
run ./scripts/check-action-allowlist.sh

if command -v gh > /dev/null 2>&1 && gh auth status > /dev/null 2>&1; then
    step "Checking every pinned action is the release its comment names"
    run ./scripts/check-action-tags.sh
else
    step "Skipping the action release check: gh is not signed in"
fi

# A `paths-ignore` pattern that empties a language fails the CodeQL job,
# and one that quietly reaches further shrinks what is scanned with
# nothing to show for it. Neither is visible until a push.
step "Checking what CodeQL is configured to analyse"
run python3 ./scripts/check-codeql-config.py

# The symptom of the same fault, and only answerable for a commit the
# remote has. Announced when skipped rather than passed over, because a
# check that quietly did not run is the thing this suite exists to catch.
if git rev-parse --verify --quiet '@{u}' > /dev/null 2>&1 &&
    git merge-base --is-ancestor HEAD '@{u}' > /dev/null 2>&1; then
    step "Checking for workflows rejected at startup"
    run ./scripts/check-workflow-startup.sh
else
    step "Skipping the startup check: HEAD is not on the remote yet"
fi

# ..... Frontend .....

if [ "$QUICK" = false ]; then
    step "Installing frontend dependencies"
    cd frontend
    # Frozen, as CI installs: a fallback to a plain install would rewrite
    # pnpm-lock.yaml and hide the mismatch CI then fails on.
    run pnpm install --frozen-lockfile
    cd "$REPO_ROOT"

    step "Checking TypeScript (pnpm typecheck: the sources and the config files)"
    cd frontend
    run pnpm typecheck
    cd "$REPO_ROOT"

    step "Linting frontend (eslint)"
    cd frontend
    run pnpm lint
    cd "$REPO_ROOT"

    step "Checking formatting (prettier, frontend and tests/e2e)"
    cd frontend
    run pnpm format:check
    cd "$REPO_ROOT"

    step "Running frontend unit tests (vitest)"
    cd frontend
    run pnpm test
    cd "$REPO_ROOT"

    step "Installing end-to-end dependencies"
    cd tests/e2e
    # --ignore-scripts, as CI installs, so no browser is downloaded.
    run pnpm install --frozen-lockfile --ignore-scripts
    cd "$REPO_ROOT"

    step "Checking end-to-end TypeScript and lint"
    cd tests/e2e
    run pnpm typecheck
    run pnpm lint
    cd "$REPO_ROOT"
fi

# ..... CV rendering .....

# Compiles hostile markup with the pinned typst image, so it needs
# docker and is the slowest check here. Its own CI job runs it either
# way; the skip is announced so a local pass is not read as covering it.
if [ "$QUICK" = false ]; then
    if command -v docker > /dev/null 2>&1; then
        step "Checking Typst injection"
        run ./scripts/check-typst-injection.sh
    else
        step "Skipping the Typst check: docker is not available"
    fi
fi

# ..... Chatmail certificate path .....

# Acquisition, import and reload against a local ACME server. Needs
# docker and builds the Chatmail image, so it is out of QUICK. The skip
# is announced: renewal without a reload is the failure this covers, and
# it is invisible everywhere else.
if [ "$QUICK" = false ]; then
    if command -v docker > /dev/null 2>&1; then
        step "Checking the Chatmail certificate path"
        run ./scripts/check-chatmail-cert.sh
    else
        step "Skipping the certificate path: docker is not available"
    fi
fi

# ..... Chatmail relay invariants .....

# Real mail through the relay: plaintext refused before the queue, and
# the accepted message's signature verified against the generated key.
# Needs an image and does not build one, so it skips rather than fails
# when the tag is absent.
if [ "$QUICK" = false ]; then
    RELAY_IMAGE="${IMAGE:-noombat-chatmail:verify}"
    if ! command -v docker > /dev/null 2>&1; then
        step "Skipping the relay invariants: docker is not available"
    elif ! docker image inspect "$RELAY_IMAGE" > /dev/null 2>&1; then
        step "Skipping the relay invariants: $RELAY_IMAGE is not built"
    else
        step "Checking the Chatmail relay invariants"
        run ./scripts/check-relay-invariants.sh
    fi
fi

# ..... REUSE .....

if command -v reuse >/dev/null 2>&1; then
    step "Checking REUSE compliance"
    run reuse lint
else
    echo ""
    echo "(Skipping REUSE check: reuse not installed)"
fi

# ..... Summary .....

echo ""
echo "=============================="
if [ "$FAIL" -eq 0 ]; then
    echo "  All local checks passed. CI also runs the browser and interop"
    echo "  suites, the image builds, the Typst CV tests, the safe-Rust check,"
    echo "  the MSRV and reproducible builds, CodeQL and the database tests."
else
    echo "  $FAIL check(s) failed."
fi
if [ "$QUICK" = true ]; then
    echo "  (--quick: the frontend, end-to-end and slow docker checks were skipped.)"
fi
echo "=============================="

exit "$FAIL"
