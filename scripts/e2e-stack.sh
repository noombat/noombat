#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes
#
# Raise or tear down the minimal stack an end-to-end run needs.
#
#   scripts/e2e-stack.sh up      services, assets, stand-in ORCID, server, Caddy, seed
#   scripts/e2e-stack.sh down    Caddy, stand-in ORCID, server, containers, volumes
#   scripts/e2e-stack.sh status  what is currently running
#
# This wraps `compose.yml` plus `compose.dev.yml` rather than replacing
# them: that overlay exists to publish Postgres, Redis and Meilisearch on
# host ports, which is exactly what a run from the host needs. Only those
# three services are started. A bare `up -d` would also build and start
# `noombat` and `chatmail`, and building the server image is the
# expensive path when the debug binary already on disk serves Playwright
# identically.
#
# WHAT IS DELIBERATELY NOT PERSISTENT. Containers and the database
# volume are torn down by `down`, every time. Migrations run at server
# boot and the seed below is two INSERTs, so there is nothing in them
# worth keeping, and an accumulating stack is what filled the
# maintainer's disk on 2026-08-11. What persists is this file, on the
# host mount, so it survives a sandbox rebuild.
#
# THE FRONTEND BUILD IS REQUIRED, not optional. Without
# `frontend/dist/assets-manifest.json` the served manifest 404s and the
# asset-provenance test SKIPS rather than fails, which reads as a pass.
# `up` builds the front end when there is no build or any file the build
# reads is newer than it, and says which, so a run never tests a bundle
# older than the source.
#
# Two traps this script encodes, both learned the hard way:
#   - Never `pkill -f target/debug/noombat`. The pattern matches the
#     invoking shell's own command line and kills it. A PID file is used
#     instead.
#   - Chromium cannot be installed in the sandbox: its download redirects
#     to a host the firewall denies. Run Playwright with
#     `--project=firefox`.

set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUN_DIR="${E2E_RUN_DIR:-${TMPDIR:-/tmp}/noombat-e2e}"
PID_FILE="$RUN_DIR/server.pid"
LOG_FILE="$RUN_DIR/server.log"
STAND_IN_PID_FILE="$RUN_DIR/stand-in-orcid.pid"
STAND_IN_PORT=8790
# The suite's origin, served over TLS by Caddy in front of the server,
# which listens on NOOMBAT_PORT.
PUBLIC_PORT=8443
CADDY_NAME=noombat-e2e-caddy

# A project of its own, so `down -v` removes this stack's volumes and
# leaves a developer's, which the same files would otherwise share.
COMPOSE=(docker compose -p noombat-e2e -f "$REPO/compose.yml" -f "$REPO/compose.dev.yml")
SERVICES=(db redis meilisearch)

# The seeded posts' primary keys, fixed so the specs can address the
# permalinks without discovering them first.
#
# Both values are hard-coded in .github/workflows/ci-e2e.yml, in
# tests/e2e/smoke.spec.ts, in tests/e2e/accessibility.spec.ts, in
# tests/e2e/security-headers.spec.ts and in tests/e2e/reflow.spec.ts.
# Nothing gates the drift, so change them everywhere together.
#
# Two posts, not one, because `post_type` selects the template:
# posts.rs renders article.html for 'article' and post.html for anything
# else. Seeding only an article leaves post.html rendered by nothing,
# which is the state that let a broken article.html ship.
ARTICLE_ID="00000000-0000-4000-8000-000000000001"
NOTE_ID="00000000-0000-4000-8000-000000000002"

# The administrator the admin accessibility group signs in as. Both
# values are duplicated in tests/e2e/session.ts and in ci-e2e.yml, and
# all three have to agree.
E2E_ADMIN_USER="e2e_admin"
# Read by crates/noombat-identity/tests/interop_fixture.rs, not here.
# shellcheck disable=SC2034
E2E_AUTH_KEY="e2e5e551043a4d7b8c6f1e2d3c4b5a69788796a5b4c3d2e1f00112233445566f"
# The Argon2id hash of the key above, which is what login verifies
# against. Committed because this script cannot run Argon2; pinned by
# `cargo test -p noombat-identity interop_fixture`, which reads it back
# out of this file.
E2E_AUTH_KEY_HASH='$argon2id$v=19$m=19456,t=2,p=1$CJK75/eF2NFDNvNV5I+DGQ$Eqae0tHj4wJ7vBCko4z+1OXz6HVocGWc8K3NAJibjL8'

# The two-factor walkthrough's accounts (tests/e2e/sign-in-code.spec.ts),
# one per browser project, since each switches its own two-factor sign-in
# on and off while the others run. Unlike the accounts above they sign in
# through the login page, which derives the key from a password, so each
# key is the one CODE_PASSWORD in tests/e2e/two-factor.ts gives its name at
# localhost. frontend/src/auth.spec.ts checks each key against the password,
# and interop_fixture each hash against its key. Duplicated in ci-e2e.yml.
# shellcheck disable=SC2034
E2E_CODE_FIREFOX_AUTH_KEY="3e90c46b7b3be26e230e92d28126a815fd1a7ffa03ec819c791e5087d8e8005c"
E2E_CODE_FIREFOX_AUTH_KEY_HASH='$argon2id$v=19$m=19456,t=2,p=1$HE32wNfJRmvAALwrDLHBvw$nCN8tA/c8pgkHdopxeBcFiwjO3GebBzC0YzvSAqaFbg'
# shellcheck disable=SC2034
E2E_CODE_CHROMIUM_AUTH_KEY="57fd6222672002a663553580ec608438c76fbdc47ebe70b23e79f542c931be83"
E2E_CODE_CHROMIUM_AUTH_KEY_HASH='$argon2id$v=19$m=19456,t=2,p=1$qxUWluTM+OEv5k9dOcWXlQ$rvW8cdtrV9IURg1pAYQqEL6z/RIeGdXy+dzVoOfC3Vg'
# shellcheck disable=SC2034
E2E_CODE_WEBKIT_AUTH_KEY="afa3cf9bd6d7dc17012ae4a7e1fd1fe33e650cab792828f4a1050ae07e754f64"
E2E_CODE_WEBKIT_AUTH_KEY_HASH='$argon2id$v=19$m=19456,t=2,p=1$BUZ1Kipk+wRZDFPmZLpolQ$RGh79YNxAFZw6Y+2GNQLtCDD433MQYe81BpEkMfXCtI'
# shellcheck disable=SC2034
E2E_CODE_FIREFOX_MOBILE_AUTH_KEY="e44da55fb24b61cce0303adc58325bccb9c05620867acaf32c48ab5ce1c979fa"
E2E_CODE_FIREFOX_MOBILE_AUTH_KEY_HASH='$argon2id$v=19$m=19456,t=2,p=1$K7itvA3al4k2DTzuNOGmMQ$G9FMwHl4PtzbuKkgcCplR6puLB76XP/YVKM9gdUWjaE'
# shellcheck disable=SC2034
E2E_CODE_CHROMIUM_MOBILE_AUTH_KEY="36847b7f807c0bfe5f3d4b27003db74f1ce58c9409a8094f873f6df8f3f1c6dd"
E2E_CODE_CHROMIUM_MOBILE_AUTH_KEY_HASH='$argon2id$v=19$m=19456,t=2,p=1$tAtwzo0I11Abwe9LxOo8HQ$5frfMsjcIoimvU750tnfH+WVmFTpiXlw7cWo8QhYR7E'
# shellcheck disable=SC2034
E2E_CODE_WEBKIT_MOBILE_AUTH_KEY="84fa70cc75e83dbb87d93de248a8537f7f29f29c3936b1567e41564e12ff587a"
E2E_CODE_WEBKIT_MOBILE_AUTH_KEY_HASH='$argon2id$v=19$m=19456,t=2,p=1$tBOoeAvR3E/vo3JzKX8KXA$7Iqhswfakec0jKcNsUnoh40jhwzuuz8z9iYZfwGEpB8'

# Matches compose.dev.yml's published ports and ci-e2e.yml's values.
export NOOMBAT_DATABASE_URL="postgres://noombat:noombat@localhost:5432/noombat"
# The domain and port set outright: the Caddyfile serves
# https://localhost:8443 and proxies to 8444, and the public origin must name
# the domain's host.
export NOOMBAT_DOMAIN="localhost"
export NOOMBAT_HOST="0.0.0.0"
export NOOMBAT_PORT="8444"
export NOOMBAT_PUBLIC_ORIGIN="https://localhost:$PUBLIC_PORT"
export NOOMBAT_REDIS_URL="redis://localhost:6379"
export NOOMBAT_MEILI_URL="http://localhost:7700"
export NOOMBAT_MEILI_KEY="${MEILI_MASTER_KEY:-noombat-dev-key}"
# Session authentication, which the server enables only when this is
# set, and which is now the only way a caller is identified at all. The
# suite signs a fixture account in to reach the pages behind
# `require_auth`.
export NOOMBAT_JWT_SECRET="${NOOMBAT_JWT_SECRET:-ci-e2e-jwt-secret-at-least-32-bytes-long}"
# Effectively disable per-IP limiting: a run makes many requests from one
# address, and the production figures are not test figures.
export NOOMBAT_RATE_LIMIT="10000"
export NOOMBAT_FED_RATE_LIMIT="10000"
# ORCID pointed at a stand-in the stack starts, so oauth-start.spec.ts
# follows the login page's ORCID button to a provider. Set outright, as
# the rate limits are: the spec fails against any other ORCID.
export NOOMBAT_ORCID_CLIENT_ID="stand-in-client"
export NOOMBAT_ORCID_CLIENT_SECRET="stand-in-secret"
export NOOMBAT_ORCID_BASE_URI="http://localhost:$STAND_IN_PORT"
export NOOMBAT_CV_DOWNLOAD_LIMIT="10000"

say() { printf '  %s\n' "$*"; }

host_free() { df -Ph "$REPO" | awk 'NR==2 {print $4}'; }

# For each place `pnpm build` reads, the first entry newer than the file
# `$1`: in the source and in the folders a stylesheet names with
# `@source` (whose class names Tailwind compiles in), a file or a folder,
# so a deleted file counts too; among the front end's own top-level files
# (its build script and configs, package.json, the lockfile), a file.
# Nothing printed means the build is current.
frontend_inputs_newer_than() {
  local stamp="$1" css source dir
  find "$REPO/frontend/src" -newer "$stamp" -print -quit
  find "$REPO/frontend" -maxdepth 1 -type f -newer "$stamp" -print -quit
  while IFS= read -r css; do
    while IFS= read -r source; do
      dir="$(cd "$(dirname "$css")/$source" 2>/dev/null && pwd)" || continue
      find "$dir" -newer "$stamp" -print -quit
    done < <(sed -n 's|^@source "\([^*"]*\)/\*[^"]*";$|\1|p' "$css")
  done < <(find "$REPO/frontend/src" -name '*.css')
}

# Build the front end unless its build is newer than everything it reads.
build_frontend() {
  local manifest="$REPO/frontend/dist/.vite/manifest.json" newer
  if [ -f "$manifest" ]; then
    newer="$(frontend_inputs_newer_than "$manifest" | head -1)"
    if [ -z "$newer" ]; then
      say "front end: the build is newer than every file it reads; not rebuilt"
      return 0
    fi
    say "front end: rebuilding, ${newer#"$REPO"/} is newer than the build"
  else
    say "front end: building, there is no build yet"
  fi
  mkdir -p "$RUN_DIR"
  ( cd "$REPO/frontend" && pnpm build ) > "$RUN_DIR/frontend-build.log" 2>&1 || {
    say "the front-end build failed; see $RUN_DIR/frontend-build.log"; return 1
  }
  say "front end built"
}

wait_for() {
  local what="$1" tries="$2"; shift 2
  local i
  for ((i = 0; i < tries; i++)); do
    if "$@" >/dev/null 2>&1; then return 0; fi
    sleep 1
  done
  say "TIMED OUT waiting for $what"
  return 1
}

up() {
  say "host disk before: $(host_free) free"

  say "starting $(printf '%s ' "${SERVICES[@]}")"
  local out
  if ! out=$("${COMPOSE[@]}" up -d "${SERVICES[@]}" 2>&1); then
    say "compose up failed:"; printf '%s\n' "$out" | tail -n 5 >&2
    say "stop any stack that holds 5432, 6379 or 7700 first (scripts/dev-setup.sh leaves one up)"
    return 1
  fi
  wait_for "postgres" 60 "${COMPOSE[@]}" exec -T db pg_isready -U noombat || return 1
  say "services up"

  say "building the server (debug: the release profile costs ~9 GB more for no test benefit)"
  ( cd "$REPO" && CARGO_INCREMENTAL=0 cargo build --bin noombat ) >/dev/null 2>&1 || {
    say "cargo build failed"; return 1
  }

  build_frontend || return 1
  "$REPO/scripts/asset-manifest.sh" > "$REPO/frontend/dist/assets-manifest.json" || {
    say "asset manifest generation failed"; return 1
  }
  say "asset manifest generated (without it the provenance test skips silently)"

  mkdir -p "$RUN_DIR"

  # Refuse rather than start a second server. The readiness check below
  # cannot tell this one from one already holding the port, so the second
  # process dies with EADDRINUSE, the check passes against the first, and
  # the pid file ends up naming something dead. `down` can then never
  # stop the survivor, and it keeps serving the binary built first: every
  # rebuild after that is verified against code that is not running.
  if curl -fsS -o /dev/null --max-time 2 "http://localhost:$NOOMBAT_PORT/" 2>/dev/null \
    || (exec 3<>"/dev/tcp/127.0.0.1/$PUBLIC_PORT") 2>/dev/null; then
    say "something is already serving on :$NOOMBAT_PORT or :$PUBLIC_PORT"
    say "  run 'scripts/e2e-stack.sh down' first, or 'pgrep -a noombat' to find it"
    return 1
  fi
  # The stand-in ORCID, refused likewise: a second one would die on the
  # port and leave its pid file naming the dead one.
  if curl -sS -o /dev/null --max-time 2 "http://127.0.0.1:$STAND_IN_PORT/" 2>/dev/null; then
    say "something is already serving on :$STAND_IN_PORT; run 'scripts/e2e-stack.sh down' first"
    return 1
  fi
  node "$REPO/tests/e2e/stand-in-orcid.mjs" "$STAND_IN_PORT" \
    > "$RUN_DIR/stand-in-orcid.log" 2>&1 &
  echo $! > "$STAND_IN_PID_FILE"
  wait_for "the stand-in ORCID on :$STAND_IN_PORT" 10 \
    curl -sS -o /dev/null "http://127.0.0.1:$STAND_IN_PORT/" || {
    say "the stand-in ORCID did not come up; see $RUN_DIR/stand-in-orcid.log"; return 1
  }

  # `exec` matters. Without it, `( cd ... && nohup ... & )` records the
  # PID of the subshell, and the server is that subshell's child, so
  # `down` kills the wrapper and orphans a server still holding its port.
  # With `exec` the subshell is replaced by the server, so the PID in
  # the file is the server's own.
  # The default media root is /var/lib/noombat/media, which a container
  # provides and a developer's machine does not.
  ( cd "$REPO" && export NOOMBAT_MEDIA_ROOT="$RUN_DIR/media" \
    && exec nohup ./target/debug/noombat > "$LOG_FILE" 2>&1 ) &
  local server_pid=$!
  echo "$server_pid" > "$PID_FILE"
  # Assert on the process as well as the port, so a server that exited
  # cannot be reported as up by whatever answers next.
  wait_for "the server on :$NOOMBAT_PORT" 60 \
    curl -fsS -o /dev/null "http://localhost:$NOOMBAT_PORT/" || {
    say "server did not come up; see $LOG_FILE"; return 1
  }
  if ! kill -0 "$server_pid" 2>/dev/null; then
    say "the server exited while :$NOOMBAT_PORT answered; see $LOG_FILE"
    rm -f "$PID_FILE"
    return 1
  fi

  # Caddy in front, serving the suite over TLS as production does: WebKit
  # keeps no Secure cookie over plain HTTP. Production's image, read from
  # compose.prod.yml so that the two cannot drift apart.
  local caddy_image
  caddy_image=$(sed -n 's/^ *image: \(docker\.io\/library\/caddy:[^ ]*\)$/\1/p' \
    "$REPO/compose.prod.yml" | head -1)
  docker rm -f "$CADDY_NAME" >/dev/null 2>&1
  docker run -d --name "$CADDY_NAME" --network host \
    -v "$REPO/tests/e2e/Caddyfile:/etc/caddy/Caddyfile:ro" "$caddy_image" >/dev/null || {
    say "Caddy did not start (image: ${caddy_image:-none named in compose.prod.yml})"; return 1
  }
  wait_for "Caddy on :$PUBLIC_PORT" 15 \
    curl -fsSk -o /dev/null "https://localhost:$PUBLIC_PORT/healthz" || {
    say "Caddy did not come up; see 'docker logs $CADDY_NAME'"; return 1
  }
  say "server up (pid $server_pid, log $LOG_FILE)"

  seed
  seed_admin
  say "host disk after: $(host_free) free"
  say ""
  say "run the suite with:"
  say "  cd tests/e2e && CI=true pnpm exec playwright test --project=firefox"
}

seed() {
  # All three statements go in one `-c`, so psql wraps them in a single
  # transaction: the posts select the actor's generated id, and a
  # half-applied seed would fail the permalink tests for a reason two
  # steps removed from the cause.
  #
  # One post of each type, because post_type selects the template: the
  # route renders article.html for 'article' and post.html for anything
  # else. content_md carries headings because the table of contents is
  # derived from the Markdown, not from content_html.
  "${COMPOSE[@]}" exec -T -e PGPASSWORD=noombat db \
    psql -U noombat -d noombat -q -c "
      INSERT INTO actors
        (actor_type, ap_id, username, domain, public_key_pem, is_local)
      VALUES
        ('individual', 'http://localhost:$PUBLIC_PORT/users/testuser',
         'testuser', '$NOOMBAT_DOMAIN',
         '-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0placeholder
-----END PUBLIC KEY-----',
         TRUE)
      ON CONFLICT (ap_id) DO NOTHING;

      INSERT INTO posts
        (id, actor_id, ap_id, post_type, title, content_md, content_html,
         visibility, ap_object)
      SELECT
        '$ARTICLE_ID',
        a.id,
        'http://localhost:$PUBLIC_PORT/users/testuser/posts/$ARTICLE_ID',
        'article',
        'Seeded Test Article',
        E'## Introduction\n\nThis article is seeded so the permalink has something to render.'
        '\n\n## Second section\n\n'
        'A second heading, so the table of contents holds more than one entry.',
        '<h2 id=\"introduction\">Introduction</h2>'
        '<p>This article is seeded so the permalink has something to render.</p>'
        '<h2 id=\"second-section\">Second section</h2>'
        '<p>A second heading, so the table of contents holds more than one entry.</p>',
        'public',
        jsonb_build_object(
          '@context', 'https://www.w3.org/ns/activitystreams',
          'type', 'Create',
          'actor', 'http://localhost:$PUBLIC_PORT/users/testuser',
          'object', jsonb_build_object(
            'id', 'http://localhost:$PUBLIC_PORT/users/testuser/posts/$ARTICLE_ID',
            'type', 'Article',
            'name', 'Seeded Test Article',
            'attributedTo', 'http://localhost:$PUBLIC_PORT/users/testuser',
            'to', jsonb_build_array('https://www.w3.org/ns/activitystreams#Public')))
      FROM actors a
      WHERE a.username = 'testuser' AND a.is_local
      ON CONFLICT DO NOTHING;

      INSERT INTO posts
        (id, actor_id, ap_id, post_type, content_md, content_html,
         visibility, ap_object)
      SELECT
        '$NOTE_ID',
        a.id,
        'http://localhost:$PUBLIC_PORT/users/testuser/posts/$NOTE_ID',
        'note',
        E'A seeded note, so post.html is rendered by something.',
        '<p>A seeded note, so post.html is rendered by something.</p>',
        'public',
        jsonb_build_object(
          '@context', 'https://www.w3.org/ns/activitystreams',
          'type', 'Create',
          'actor', 'http://localhost:$PUBLIC_PORT/users/testuser',
          'object', jsonb_build_object(
            'id', 'http://localhost:$PUBLIC_PORT/users/testuser/posts/$NOTE_ID',
            'type', 'Note',
            'attributedTo', 'http://localhost:$PUBLIC_PORT/users/testuser',
            'to', jsonb_build_array('https://www.w3.org/ns/activitystreams#Public')))
      FROM actors a
      WHERE a.username = 'testuser' AND a.is_local
      ON CONFLICT DO NOTHING;" >/dev/null 2>&1 \
    && say "test actor, article and note seeded" \
    || say "seeding failed (the authenticated groups and the permalink tests will fail)"

  # Confirmed, not assumed. `INSERT ... SELECT` inserts nothing and still
  # exits 0 when the actor lookup matches no row, so the message above
  # would report a seed that did not happen.
  local found
  found="$("${COMPOSE[@]}" exec -T -e PGPASSWORD=noombat db \
    psql -U noombat -d noombat -tAc \
    "SELECT count(*) FROM posts
      WHERE (id = '$ARTICLE_ID' AND post_type = 'article')
         OR (id = '$NOTE_ID' AND post_type = 'note');" \
    2>/dev/null | tr -d '[:space:]')"
  if [ "$found" = "2" ]; then
    say "article permalink: /@testuser/posts/$ARTICLE_ID"
    say "note permalink:    /@testuser/posts/$NOTE_ID"
  else
    say "POSTS NOT SEEDED (found $found of 2): the permalink tests will fail"
  fi
}

# The administrator the admin accessibility group needs.
#
# Registered through the API rather than by INSERT, so the auth key is
# hashed the way the login route expects, then promoted by UPDATE because
# `instance_role` is settable through no API a test can reach. Without the
# promotion `require_admin` redirects every admin page to `/`, and the
# scans pass having measured the feed under five other pages' names.
seed_admin() {
  # Seeded in SQL rather than through `POST /api/v1/auth/register`,
  # which refuses with 503 unless an SMTP relay is configured: that path
  # mints a password and awaits the recovery challenge, so an instance
  # that cannot send mail does not offer it. This stack configures no
  # relay, so the register call could only ever fail, and it did so
  # behind a `|| true` that left the fixture missing and the admin
  # group failing for a reason two steps removed from the cause.
  #
  # `auth_key_hash` is the Argon2id hash of E2E_AUTH_KEY above, which is
  # what `POST /api/v1/auth/login` verifies against. Regenerate it, and
  # prove it still verifies, with:
  #
  #     cargo test -p noombat-identity interop_fixture
  # The session accounts come with it, and for the same reason: the suite
  # signs in to them rather than registering them, so they have to exist
  # first. Four, matching `SESSION_ACCOUNTS` in tests/e2e/session.ts, which
  # is also what playwright.config.ts caps the worker count to. So do the
  # six code-step accounts, each with the hash of its own key.
  "${COMPOSE[@]}" exec -T -e PGPASSWORD=noombat db \
    psql -U noombat -d noombat -q -c "
      INSERT INTO actors
        (actor_type, ap_id, username, domain, public_key_pem, is_local,
         instance_role, auth_key_hash)
      SELECT 'individual',
             'http://localhost:$PUBLIC_PORT/users/' || u.name,
             u.name, '$NOOMBAT_DOMAIN',
             '-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0placeholder
-----END PUBLIC KEY-----',
             TRUE, u.role, u.hash
        FROM (VALUES ('$E2E_ADMIN_USER', 'admin', '$E2E_AUTH_KEY_HASH'),
                     ('e2e_session_w0', 'user', '$E2E_AUTH_KEY_HASH'),
                     ('e2e_session_w1', 'user', '$E2E_AUTH_KEY_HASH'),
                     ('e2e_session_w2', 'user', '$E2E_AUTH_KEY_HASH'),
                     ('e2e_session_w3', 'user', '$E2E_AUTH_KEY_HASH'),
                     ('e2e_code_firefox', 'user', '$E2E_CODE_FIREFOX_AUTH_KEY_HASH'),
                     ('e2e_code_chromium', 'user', '$E2E_CODE_CHROMIUM_AUTH_KEY_HASH'),
                     ('e2e_code_webkit', 'user', '$E2E_CODE_WEBKIT_AUTH_KEY_HASH'),
                     ('e2e_code_firefox_mobile', 'user', '$E2E_CODE_FIREFOX_MOBILE_AUTH_KEY_HASH'),
                     ('e2e_code_chromium_mobile', 'user',
                      '$E2E_CODE_CHROMIUM_MOBILE_AUTH_KEY_HASH'),
                     ('e2e_code_webkit_mobile', 'user', '$E2E_CODE_WEBKIT_MOBILE_AUTH_KEY_HASH'))
             AS u(name, role, hash)
      ON CONFLICT (ap_id) DO UPDATE
        SET instance_role = EXCLUDED.instance_role,
            auth_key_hash = EXCLUDED.auth_key_hash;
      -- A walkthrough stopped part way leaves its account with two-factor on.
      DELETE FROM totp_secrets t USING actors a
       WHERE t.actor_id = a.id AND a.is_local AND a.username LIKE 'e2e_code_%';" >/dev/null 2>&1

  # Read back, because a statement reports success against zero rows.
  # The credential is counted alongside the role: without it an account
  # exists and is an admin and still cannot sign in, which the admin
  # group would report as a redirect rather than as a missing fixture.
  local seeded
  seeded="$("${COMPOSE[@]}" exec -T -e PGPASSWORD=noombat db \
    psql -U noombat -d noombat -tAc \
    "SELECT count(*) FILTER (WHERE auth_key_hash IS NOT NULL) || ':' ||
            count(*) FILTER (WHERE username = '$E2E_ADMIN_USER'
                               AND instance_role = 'admin')
       FROM actors
       WHERE is_local
         AND (username = '$E2E_ADMIN_USER' OR username LIKE 'e2e_session_w%'
              OR username LIKE 'e2e_code_%');" \
    2>/dev/null | tr -d '[:space:]')"
  if [ "$seeded" = "11:1" ]; then
    say "admin, session and code-step fixtures seeded ($E2E_ADMIN_USER plus 10)"
  else
    say "FIXTURES NOT SEEDED (got '${seeded:-none}', wanted '11:1'):" \
        "the authenticated groups will fail"
  fi
}

down() {
  if docker rm -f "$CADDY_NAME" >/dev/null 2>&1; then
    say "Caddy stopped"
  fi
  if [ -f "$STAND_IN_PID_FILE" ]; then
    local stand_in j
    stand_in="$(cat "$STAND_IN_PID_FILE")"
    kill "$stand_in" 2>/dev/null
    for ((j = 0; j < 5; j++)); do
      kill -0 "$stand_in" 2>/dev/null || break
      sleep 1
    done
    if kill -0 "$stand_in" 2>/dev/null; then
      kill -9 "$stand_in" 2>/dev/null
      say "stand-in ORCID did not stop on SIGTERM; killed (pid $stand_in)"
    else
      say "stand-in ORCID stopped (pid $stand_in)"
    fi
    rm -f "$STAND_IN_PID_FILE"
  fi
  if [ -f "$PID_FILE" ]; then
    local pid i
    pid="$(cat "$PID_FILE")"
    # By PID, never by pattern: `pkill -f target/debug/noombat` matches
    # the invoking shell's own command line and kills it.
    kill "$pid" 2>/dev/null
    # Verify rather than assume. Reporting "stopped" while the port is
    # still held is worse than reporting nothing, because the next `up`
    # then fails to bind and the cause is two steps back.
    for ((i = 0; i < 10; i++)); do
      kill -0 "$pid" 2>/dev/null || break
      sleep 1
    done
    if kill -0 "$pid" 2>/dev/null; then
      kill -9 "$pid" 2>/dev/null
      sleep 1
      say "server did not stop on SIGTERM; killed (pid $pid)"
    else
      say "server stopped (pid $pid)"
    fi
    rm -f "$PID_FILE"
  else
    say "no server pid file; nothing to stop"
  fi

  # Last check on the thing that actually matters: is the port free?
  if (exec 3<>"/dev/tcp/127.0.0.1/$PUBLIC_PORT") 2>/dev/null; then
    say "WARNING: something is still serving on :$PUBLIC_PORT"
  fi
  if curl -fsS -o /dev/null --max-time 2 "http://localhost:$NOOMBAT_PORT/" 2>/dev/null; then
    say "WARNING: something is still serving on :$NOOMBAT_PORT"
    say "  find it with: pgrep -a noombat"
  fi
  if curl -sS -o /dev/null --max-time 2 "http://127.0.0.1:$STAND_IN_PORT/" 2>/dev/null; then
    say "WARNING: something is still serving on :$STAND_IN_PORT"
  fi

  # -v drops the database volume too. Nothing in it survives a run that
  # is worth keeping: migrations run at boot and `seed` rebuilds its rows.
  "${COMPOSE[@]}" down -v --remove-orphans >/dev/null 2>&1 \
    && say "containers and volumes removed"

  say "host disk: $(host_free) free"
  say "images kept. To reclaim ~400 MB: docker image prune -af"
}

status() {
  say "host disk: $(host_free) free"
  if [ -f "$PID_FILE" ] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
    say "server: running (pid $(cat "$PID_FILE"))"
  else
    say "server: not running"
  fi
  if [ -f "$STAND_IN_PID_FILE" ] && kill -0 "$(cat "$STAND_IN_PID_FILE")" 2>/dev/null; then
    say "stand-in ORCID: running (pid $(cat "$STAND_IN_PID_FILE"))"
  else
    say "stand-in ORCID: not running"
  fi
  if [ -n "$(docker ps -q --filter "name=^${CADDY_NAME}\$")" ]; then
    say "Caddy: running, serving https://localhost:$PUBLIC_PORT"
  else
    say "Caddy: not running"
  fi
  "${COMPOSE[@]}" ps --format '  {{.Service}}  {{.Status}}' 2>/dev/null \
    || say "no compose project running"
}

case "${1:-}" in
  up) up ;;
  down) down ;;
  status) status ;;
  *)
    echo "usage: ${BASH_SOURCE[0]##*/} {up|down|status}" >&2
    exit 2
    ;;
esac
