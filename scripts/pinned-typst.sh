#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes
#
# The Typst the server image ships, as the Dockerfile's typst stage names
# it, for CI and the injection check to test against.
#
#   scripts/pinned-typst.sh image          print the stage's image, tag and digest
#   scripts/pinned-typst.sh install [DIR]  copy its typst binary into DIR
#                                          (default /usr/local/bin), then print
#                                          the binary's version
#
# Read from the Dockerfile rather than pinned again here. An unpinned tag
# would let the compiler under test change without the test changing, and
# a second copy of the digest is no better: Dependabot's docker ecosystem
# reads Dockerfiles, not shell scripts, so a bump would move the runtime
# and leave every check validating the old compiler.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"

image() {
    local found
    found="$(sed -n 's/^FROM \(ghcr\.io\/typst\/typst:[^ ]*\) AS typst$/\1/p' \
        "$REPO_ROOT/Dockerfile")"
    if [ -z "$found" ]; then
        echo "pinned-typst: no typst stage in the Dockerfile" >&2
        return 1
    fi
    if [ "$(printf '%s\n' "$found" | wc -l)" -ne 1 ]; then
        echo "pinned-typst: more than one typst stage in the Dockerfile" >&2
        return 1
    fi
    printf '%s\n' "$found"
}

install_binary() {
    local dir="${1:-/usr/local/bin}" pinned
    pinned="$(image)"
    # Global, for the trap, which runs after this function has returned.
    container="$(docker create "$pinned")"
    trap 'docker rm "$container" >/dev/null' EXIT
    docker cp "$container:/bin/typst" "$dir/typst"
    "$dir/typst" --version
}

case "${1:-}" in
    image) image ;;
    install) install_binary "${2:-}" ;;
    *)
        echo "usage: ${0##*/} {image|install [DIR]}" >&2
        exit 2
        ;;
esac
