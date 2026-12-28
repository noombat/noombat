# noombat

*The Fediverse professional networking platform.*

The project mascot is the [**Numbat**](https://en.wikipedia.org/wiki/Numbat) (*Myrmecobius fasciatus*), a diurnal marsupial and the sole surviving member of its taxonomic family.
It is also the faunal emblem of Western Australia.

The **noombat** spelling comes from the Aboriginal Australian **[Noongar](https://en.wikipedia.org/wiki/Noongar)** peoples' pronunciation.
We acknowledge and credit its linguistic heritage and treat it with care.
We do not claim Noongar identity.

The project implements the ActivityPub protocol and is built primarily in Rust.

- **Source code:** <https://github.com/noombat/noombat>
- **Project website:** <https://noombat.org> (To be developed and deployed)
- **Flagship instance:** <https://noombat.social> (To be developed and deployed)

## Security

Chat is end-to-end encrypted, but the web client executes JavaScript the instance operator serves, which bounds what that encryption can promise:
confidentiality against a passive server holds, integrity against an active one does not.
[`SECURITY.md`](SECURITY.md) states the threat model, the vulnerability reporting process, and the three available responses, including using Delta Chat against the same account to remove the operator from the code-supply path.

Releases publish a Sigstore-signed manifest of every served asset;
[`docs/verifying-builds.md`](docs/verifying-builds.md) explains how to check an instance against it.

## Goals

The project's main (ambitious?) goals are to interoperate with the broader Fediverse while enabling users to:
maintain professional profiles;
generate PDF curricula vitae based on their professional profiles;
search and publish employment opportunities;
reference scholarly publications via DOI;
publish long-form articles;
participate in professional groups;
organise events;
and exchange end-to-end encrypted direct messages via an integrated Chatmail relay.

## Federation

The instance speaks ActivityPub (Server-to-Server), WebFinger, HTTP Signatures, and NodeInfo 2.1, and implements FEP-8b32 object integrity proofs, FEP-521a actor keys, and FEP-dc88 mathematics.
[`FEDERATION.md`](FEDERATION.md) documents this in the form [FEP-67ff](https://codeberg.org/fediverse/fep/src/branch/main/fep/67ff/fep-67ff.md) prescribes:
the endpoints, the activities accepted and sent in each direction, the `noombat:` extension properties, the NodeInfo metadata, and the limits a peer will meet.
It closes with what is advertised but not reached from any call site, so that a peer does not plan around it.

## Prerequisites

These are the versions CI exercises and the Compose stack pins. Older ones may work
and are not tested. PostgreSQL will not start on an older major's data directory, while
Meilisearch, as `compose.yml` starts it, upgrades one from v1.12 or later in place.

- Rust ≥ 1.101.0
- PostgreSQL ≥ 19
- Redis ≥ 8
- Meilisearch ≥ 1.60
- Node.js 26 (pinned in `.nvmrc`; `frontend/package.json` declares `>=26 <27`)
- pnpm 12, the release the `packageManager` field pins: `scripts/install-pnpm.sh` installs it
  and checks it against the hash pinned there, and the native executable it runs against the hash
  pnpm locks in `pnpm-lock.yaml`
- Podman with `podman-compose` or Docker with Docker Compose

## Quick Start

```sh
# Clone and enter the repository.
git clone https://github.com/noombat/noombat.git
cd noombat

# Copy the example environment file and adjust values.
cp .env.example .env

# Start the infrastructure services (or: podman-compose ... up -d db redis meilisearch).
# The dev override exposes host ports for psql, redis-cli, and the Meilisearch dashboard,
# and sets Meilisearch to development mode.
# Note: encrypted chat requires the chatmail service (see the Deployment section).
# For development without chat, the three services below are sufficient.
docker compose -f compose.yml -f compose.dev.yml up -d db redis meilisearch

# Install sqlx-cli for migration management.
cargo install sqlx-cli --no-default-features --features rustls,postgres

# Create the database and run migrations.
sqlx database create --database-url postgres://noombat:noombat@localhost/noombat
sqlx migrate run --source migrations/

# Build the frontend assets.
cd frontend
pnpm install
pnpm build
cd ..

# Build and run the server.
cargo run --bin noombat
```

The server listens on `http://localhost:8443` by default.

## Project Structure

```
noombat/
├── Cargo.toml                    # Workspace root.
├── crates/
│   ├── noombat-core/             # Core domain types, error types, and extension-point traits.
│   ├── noombat-ap/               # ActivityPub serialisation, vocabulary extensions, and JSON-LD error bodies.
│   ├── noombat-markup/           # (Markdown and LaTeX) to HTML pipeline and Markdown to Typst converter.
│   ├── noombat-federation/       # ActivityPub S2S federation: inbox, outbox, delivery, WebFinger, NodeInfo, HTTP Signatures.
│   ├── noombat-identity/         # Auth (local, Mastodon OAuth, ORCID), profiles, CV generation, DOI resolution.
│   ├── noombat-jobs/             # Job posting CRUD, search, and matching.
│   ├── noombat-groups/           # Group actor logic, membership, and redistribution.
│   ├── noombat-events/           # Event CRUD, RSVP, and calendar feeds.
│   ├── noombat-chat/             # IMAP/SMTP ciphertext relay for Chatmail, provisioning, moderation.
│   ├── noombat-chatmail-admin/   # Chatmail relay admin sidecar daemon (independent binary).
│   ├── noombat-api/              # Axum routes, Askama templates, session cookies, middleware, i18n.
│   └── noombat-server/           # Binary entry point, configuration, and migration runner.
├── frontend/                     # SolidJS islands, HTMX assets, and auth scripts (pnpm).
│   └── src/
│       ├── auth.ts               # Client-side split key derivation.
│       ├── chat/                 # SolidJS chat island, OpenPGP.js crypto, Autocrypt state machine, credential blob.
│       ├── editor/               # SolidJS (Markdown and LaTeX) editor island.
│       └── htmx.ts               # HTMX bundled entry point.
├── migrations/                   # SQL migrations (sqlx).
├── templates/                    # Typst CV templates.
├── tests/
│   ├── chat-interop/             # Chat tests against a Chatmail relay.
│   ├── e2e/                      # Playwright end-to-end tests.
│   └── interop/                  # Federation tests against GoToSocial.
├── compose.yml
├── noombat.toml                  # Default configuration.
├── Dockerfile                    # Server container image.
├── Dockerfile.chatmail           # (Chatmail relay and admin sidecar) container image.
└── chatmail-config/              # Postfix, Dovecot, and s6-overlay configuration for the Chatmail container.
```

## Configuration

Configuration is loaded from `noombat.toml` and environment variables prefixed with `NOOMBAT_`.
Environment variables take precedence.

### Required settings

| Key             | Env Var                 | Description                                                                                    |
|-----------------|-------------------------|------------------------------------------------------------------------------------------------|
| `domain`        | `NOOMBAT_DOMAIN`        | Instance domain.                                                                               |
| `database_url`  | `NOOMBAT_DATABASE_URL`  | PostgreSQL connection URL.                                                                     |
| `host`          | `NOOMBAT_HOST`          | Listen address (default `0.0.0.0`).                                                            |
| `port`          | `NOOMBAT_PORT`          | Listen port (default `8443`).                                                                  |
| `public_origin` | `NOOMBAT_PUBLIC_ORIGIN` | A local instance's origin behind a TLS proxy, as `https://localhost:8443`; local domains only. |

### Authentication

| Key                | Env Var                    | Description                                                                                                                                           |
|--------------------|----------------------------|-------------------------------------------------------------------------------------------------------------------------------------------------------|
| `jwt_secret`       | `NOOMBAT_JWT_SECRET`       | JWT signing secret (HS256, ≥ 32 bytes). Required for production.                                                                                      |
| `access_ttl_secs`  | `NOOMBAT_ACCESS_TTL_SECS`  | How long one access token lasts, in seconds (default `900`): how often a browser renews its session, and how long a bearer token reads.               |
| `refresh_ttl_secs` | `NOOMBAT_REFRESH_TTL_SECS` | How long a browser stays signed in without a request, in seconds (default `2592000`); the administrator's session age limit can end a session sooner. |

### Mail

| Key             | Env Var                 | Description                                                                                                                                                                                         |
|-----------------|-------------------------|-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `smtp_host`     | `NOOMBAT_SMTP_HOST`     | Mail server for the address verification message and the security notices (a way in added, two-factor turned on or off, wrong codes). Without it password sign-up is refused and no notice is sent. |
| `smtp_port`     | `NOOMBAT_SMTP_PORT`     | Its port (default `587`).                                                                                                                                                                           |
| `smtp_username` | `NOOMBAT_SMTP_USERNAME` | User name for the mail server, if it needs one.                                                                                                                                                     |
| `smtp_password` | `NOOMBAT_SMTP_PASSWORD` | Password for the mail server, if it needs one.                                                                                                                                                      |
| `smtp_from`     | `NOOMBAT_SMTP_FROM`     | The envelope sender (default `noreply@{domain}`).                                                                                                                                                   |
| `smtp_starttls` | `NOOMBAT_SMTP_STARTTLS` | `true` (default) upgrades with STARTTLS, as port 587 expects; `false` connects already wrapped, as 465 expects.                                                                                     |

### Registration and federation

| Key                  | Env Var                      | Description                                                                |
|----------------------|------------------------------|----------------------------------------------------------------------------|
| `open_registrations` | `NOOMBAT_OPEN_REGISTRATIONS` | Enable open registration (default `true`).                                 |
| `redis_url`          | `NOOMBAT_REDIS_URL`          | Redis connection URL (rate-limit counters shared across server processes). |

### CVs

| Key               | Env Var                   | Description                                                                                                                                                                           |
|-------------------|---------------------------|---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `cv_template_dir` | `NOOMBAT_CV_TEMPLATE_DIR` | Folder of the Typst CV templates, for CV downloads and the CV sent with a job application (default `templates`, read from the server's working directory, where the image puts them). |

### ORCID integration

| Key                   | Env Var                       | Description                                                                   |
|-----------------------|-------------------------------|-------------------------------------------------------------------------------|
| `orcid_client_id`     | `NOOMBAT_ORCID_CLIENT_ID`     | ORCID OAuth application ID (from <https://orcid.org/developer-tools>).        |
| `orcid_client_secret` | `NOOMBAT_ORCID_CLIENT_SECRET` | ORCID OAuth application secret.                                               |
| `orcid_base_uri`      | `NOOMBAT_ORCID_BASE_URI`      | ORCID's address (default `https://orcid.org`), for its sandbox or a stand-in. |
| `orcid_pub_api_uri`   | `NOOMBAT_ORCID_PUB_API_URI`   | ORCID's public API (default `https://pub.orcid.org`), for its sandbox.        |

### Encrypted chat (Chatmail)

| Key                     | Env Var                         | Description                                                                            |
|-------------------------|---------------------------------|----------------------------------------------------------------------------------------|
| `chatmail_domain`       | `NOOMBAT_CHATMAIL_DOMAIN`       | Co-deployed Chatmail relay domain (e.g. `chat.noombat.social`).                        |
| `chatmail_available`    | `NOOMBAT_CHATMAIL_AVAILABLE`    | Enable Chatmail integration (default `false`).                                         |
| `chatmail_admin_url`    | `NOOMBAT_CHATMAIL_ADMIN_URL`    | Admin sidecar REST API URL (internal-only, TLS, e.g. `https://chat.example.com:9100`). |
| `chatmail_admin_secret` | `NOOMBAT_CHATMAIL_ADMIN_SECRET` | Shared secret for admin sidecar authentication.                                        |

The `CHATMAIL_ALLOWLIST_URL` variable is configured on the Chatmail relay container (not the noombat application server).

### TLS trust

Outbound TLS, for federation and for the Chatmail connector alike, resolves its roots from the platform trust store, so a default deployment needs no configuration.

| Variable                | Effect                                               |
|-------------------------|------------------------------------------------------|
| `NOOMBAT_EXTRA_CA_FILE` | **Adds** a PEM file of roots, for the Chatmail relay |
| `SSL_CERT_DIR`          | **Adds** a directory of certificates to the roots    |
| `SSL_CERT_FILE`         | **Replaces** the trust store with a single file      |

To trust a relay certificate issued by your own authority, set `NOOMBAT_EXTRA_CA_FILE`. It adds those roots to the platform store, leaving the public CAs in place.

Do not use `SSL_CERT_FILE` for this. It replaces the trust store rather than extending it, and it governs federation as well as chat, so pointing it at a private relay CA also stops federation with the public fediverse. See [TLS trust](docs/deployment.md#tls-trust-outbound).

## Endpoints

### Pages (HTML, server-rendered)

| Path                        | Description                                                                       |
|-----------------------------|-----------------------------------------------------------------------------------|
| `/`                         | Home feed.                                                                        |
| `/@{username}`              | Profile (human-facing URL).                                                       |
| `/auth/login`               | Sign-in page.                                                                     |
| `/auth/register`            | Registration page.                                                                |
| `/auth/sign-in/code`        | The two-factor code step every sign-in by an account with two-factor finishes at. |
| `/auth/totp`                | TOTP two-factor authentication: setup, switching off, and recovery codes.         |
| `/auth/upgrade`             | Set password for OAuth-only accounts.                                             |
| `/chat`                     | Encrypted chat interface.                                                         |
| `/compose`                  | Post composer.                                                                    |
| `/search/html`              | Search results.                                                                   |
| `/settings`                 | Settings hub.                                                                     |
| `/settings/profile`         | Edit profile.                                                                     |
| `/settings/experience`      | Add work experience.                                                              |
| `/settings/education`       | Add education.                                                                    |
| `/settings/skills`          | Manage skills.                                                                    |
| `/settings/publications`    | Add publication by DOI.                                                           |
| `/settings/links`           | Manage verified links.                                                            |
| `/settings/jobs/new`        | Post a job posting.                                                               |
| `/settings/privacy`         | Privacy and safety settings.                                                      |
| `/settings/blocked`         | Blocked and muted accounts.                                                       |
| `/settings/follow-requests` | Pending follow requests.                                                          |
| `/settings/chat`            | Chat credential export.                                                           |
| `/settings/migrate`         | Account migration (aliases and Move).                                             |

### API (JSON)

| Path                                         | Method | Description                                                                                                                                                                                                                     |
|----------------------------------------------|--------|---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `/api/v1/auth/register`                      | POST   | Register a local account (sets the session cookies).                                                                                                                                                                            |
| `/api/v1/auth/login`                         | POST   | Log in (returns session tokens and sets the session cookies). An account with two-factor that sends no `totp_code` gets 400 `TOTP_REQUIRED` and the code page's cookie; codes sent here count toward the same wrong-code limit. |
| `/api/v1/auth/refresh`                       | POST   | Refresh session tokens, once per refresh token (also sets the session cookies, ending another session the browser held).                                                                                                        |
| `/api/v1/auth/logout`                        | POST   | End a session: the one a JSON `refresh_token` names, or the browser's, with the page's token.                                                                                                                                   |
| `/api/v1/auth/sign-in/code`                  | POST   | Finish a pending sign-in with a two-factor or recovery `code` (the code page's form).                                                                                                                                           |
| `/api/v1/auth/password`                      | POST   | Set password (OAuth account upgrade).                                                                                                                                                                                           |
| `/api/v1/auth/totp/enrol`                    | POST   | Begin TOTP enrolment.                                                                                                                                                                                                           |
| `/api/v1/auth/totp/verify`                   | POST   | Verify and enable TOTP (with `auth_key` for an account with a password); answers the ten recovery codes, once.                                                                                                                  |
| `/api/v1/auth/totp`                          | DELETE | Disable TOTP, with a current `code` in JSON.                                                                                                                                                                                    |
| `/api/v1/auth/totp/disable`                  | POST   | Disable TOTP, with a current `code` or a recovery code (the settings page's form).                                                                                                                                              |
| `/api/v1/auth/totp/recovery-codes`           | POST   | Replace the recovery codes, with a current `code` or a recovery code; answers the new ones, once.                                                                                                                               |
| `/api/v1/auth/mastodon`                      | POST   | Initiate Mastodon OAuth sign-in.                                                                                                                                                                                                |
| `/api/v1/auth/mastodon/link`                 | POST   | Link a Mastodon account (with `auth_key` for an account with a password and no second factor).                                                                                                                                  |
| `/api/v1/auth/mastodon/callback`             | GET    | Mastodon OAuth callback.                                                                                                                                                                                                        |
| `/api/v1/auth/orcid`                         | POST   | Initiate ORCID OAuth sign-in.                                                                                                                                                                                                   |
| `/api/v1/auth/orcid/link`                    | POST   | Link an ORCID iD (with `auth_key` for an account with a password and no second factor).                                                                                                                                         |
| `/api/v1/auth/orcid/callback`                | GET    | ORCID OAuth callback.                                                                                                                                                                                                           |
| `/api/v1/me/chatmail_cred`                   | GET    | Retrieve encrypted credential blob.                                                                                                                                                                                             |
| `/api/v1/me/chatmail_cred`                   | PUT    | Store encrypted credential blob.                                                                                                                                                                                                |
| `/api/v1/me/chat_peer_state`                 | GET    | Retrieve the encrypted peer state, with its revision and the current chat setup.                                                                                                                                                |
| `/api/v1/me/chat_peer_state`                 | PUT    | Store the encrypted peer state, naming the chat setup and the revision read.                                                                                                                                                    |
| `/api/v1/me/chat_history_key`                | GET    | Retrieve the encrypted history key, with its revision and the current chat setup.                                                                                                                                               |
| `/api/v1/me/chat_history_key`                | PUT    | Store the encrypted history key, once, naming the chat setup and the revision read.                                                                                                                                             |
| `/api/v1/me/chat_key`                        | PUT    | Publish your chat public key.                                                                                                                                                                                                   |
| `/api/v1/chat/keys/{address}`                | GET    | Read a member's published chat key.                                                                                                                                                                                             |
| `/api/v1/chat/keys/by-handle/{handle}`       | GET    | Read a chat key by `@user@domain`.                                                                                                                                                                                              |
| `/api/v1/chat/reports`                       | POST   | Submit a chat message report.                                                                                                                                                                                                   |
| `/api/v1/chat/ws`                            | GET    | Chat WebSocket (upgrade).                                                                                                                                                                                                       |
| `/api/v1/admin/actors/{id}/suspend`          | POST   | Suspend an actor (moderator/admin).                                                                                                                                                                                             |
| `/api/v1/admin/actors/{id}/unsuspend`        | POST   | Unsuspend an actor (moderator/admin; not an erased one).                                                                                                                                                                        |
| `/api/v1/admin/users/{username}/totp/remove` | POST   | Remove a member's second factor (admin, with their own current `code`; the users page's form, or JSON).                                                                                                                         |
| `/api/v1/admin/settings/session-limit`       | POST   | Set the session age limit (admin; the settings page's form, with the value it showed).                                                                                                                                          |
| `/api/v1/admin/chat-reports/{id}/resolve`    | POST   | Resolve a chat report (moderator/admin).                                                                                                                                                                                        |
| `/api/v1/admin/chat-reports`                 | GET    | List open chat reports (moderator/admin).                                                                                                                                                                                       |
| `/api/v1/admin/reports`                      | GET    | List open AP reports (moderator/admin).                                                                                                                                                                                         |

### ActivityPub and discovery

| Path                                            | Method | Description                      |
|-------------------------------------------------|--------|----------------------------------|
| `/users/{username}`                             | GET    | Actor (AP JSON or HTML profile). |
| `/users/{username}`                             | PATCH  | Update actor.                    |
| `/users/{username}`                             | DELETE | Delete actor.                    |
| `/users/{username}/inbox`                       | POST   | ActivityPub S2S inbox.           |
| `/users/{username}/outbox`                      | GET    | ActivityPub outbox collection.   |
| `/users/{username}/outbox`                      | POST   | Create Note (C2S).               |
| `/users/{username}/followers`                   | GET    | Followers collection.            |
| `/users/{username}/following`                   | GET    | Following collection.            |
| `/users/{username}/following`                   | POST   | Initiate outbound follow.        |
| `/users/{username}/pending_follows/{id}/accept` | POST   | Accept pending follow.           |
| `/users/{username}/pending_follows/{id}/reject` | POST   | Reject pending follow.           |
| `/users/{username}/aliases`                     | POST   | Add account alias (migration).   |
| `/users/{username}/aliases/{id}`                | DELETE | Remove account alias.            |
| `/users/{username}/move`                        | POST   | Initiate account Move.           |
| `/users/{username}/links`                       | POST   | Add verified link.               |
| `/users/{username}/experiences`                 | POST   | Add work experience.             |
| `/users/{username}/educations`                  | POST   | Add education.                   |
| `/users/{username}/publications`                | POST   | Add publication by DOI.          |
| `/users/{username}/jobs`                        | POST   | Create job posting.              |
| `/users/{username}/posts/{id}`                  | GET    | Single post (AP JSON or HTML).   |
| `/.well-known/webfinger`                        | GET    | Actor discovery (RFC 7033).      |
| `/.well-known/nodeinfo`                         | GET    | NodeInfo discovery.              |
| `/nodeinfo/2.1`                                 | GET    | NodeInfo 2.1 document.           |
| `/healthz`                                      | GET    | Health check.                    |

## Development

### Running tests

```sh
# Unit and integration tests across the workspace.
cargo test --workspace

# Formatting and lints.
cargo fmt --all -- --check
cargo clippy --workspace -- -D warnings

# REUSE licensing compliance (requires: pipx install reuse).
reuse lint

# Prepare sqlx offline query data (requires a running database).
cargo sqlx prepare --workspace
```

### Frontend development

```sh
cd frontend

# Install dependencies.
pnpm install

# Start the Vite dev server (hot-reload for SolidJS islands).
pnpm dev

# Production build (outputs to frontend/dist/).
pnpm build
```

### Chat interoperability tests

```sh
# Start the test environment and seed the accounts it signs in as.
docker compose -p chat-interop -f tests/chat-interop/compose.yml up -d --build --wait
# noombat migrates before it serves: seed once it answers.
until curl -sf http://localhost:8443/healthz >/dev/null; do sleep 2; done
tests/chat-interop/seed.sh tests/chat-interop/compose.yml

# Run the tests. Checks 17 and 19 to 21 need packages installed first: see
# tests/chat-interop/README.md.
tests/chat-interop/run.sh http://localhost:8443

# Tear down.
docker compose -p chat-interop -f tests/chat-interop/compose.yml down -v
```

### Federation interoperability tests

```sh
# Start the federation test environment (noombat + GotoSocial + Caddy).
docker compose -f tests/interop/compose.yml up -d --build

# Run the tests.
tests/interop/run.sh

# Tear down.
docker compose -f tests/interop/compose.yml down -v
```

### End-to-end browser tests

```sh
cd tests/e2e
pnpm install
pnpm exec playwright install --with-deps

# Run against the stack scripts/e2e-stack.sh up serves at https://localhost:8443.
pnpm exec playwright test
```

## Deployment

### Container (recommended)

```sh
# Build the container images.
docker build -t noombat .

# Or with podman:
podman build -t noombat .
```

Use `compose.yml` for production deployment with PostgreSQL, Redis, Meilisearch, and the Chatmail relay.
Set `NOOMBAT_JWT_SECRET` to a random string of at least 32 bytes: it is what identifies a
caller, so without it every route that acts for an account is unreachable.

### Chatmail (encrypted messaging)

Every noombat instance co-deploys its own Chatmail relay (`noombat-chatmail`) with a `noombat-chatmail-admin` sidecar daemon.
The Chatmail relay is a standard upstream Chatmail deployment (Postfix + Dovecot + `filtermail` + OpenDKIM) packaged with the admin sidecar in a single container.
A closed federation policy restricts message exchange to registered noombat Chatmail domains via Postfix `transport_maps` allowlist.
The admin sidecar exposes a private REST API for account lifecycle operations (password rotation, session termination, maildir deletion, access map management) required by the moderation layer.

**Requirements:**

- A hosting provider that permits outbound port 25 (e.g. Hetzner).
- DNS records: A/AAAA for `chat.{DOMAIN}`; MX for `chat.{DOMAIN}` pointing to itself; DKIM TXT record under the `chat.{DOMAIN}` zone.
- Registration of the Chatmail domain in the project-maintained allowlist at `https://noombat.org/chatmail-allowlist.json` before inter-instance messaging is functional.

**Setup:**

1. Configure the `chatmail` service in `compose.yml`. Set `MAIL_DOMAIN` to `chat.{DOMAIN}` and `CHATMAIL_ADMIN_SECRET` to a random secret shared with the noombat application server.
2. Provision DNS records: A/AAAA for `chat.{DOMAIN}`, MX for `chat.{DOMAIN}` pointing to itself, and a DKIM TXT record under the `chat.{DOMAIN}` zone.
3. Verify that the hosting provider permits outbound connections on port 25 and that the DNS records resolve correctly.
4. Register the Chatmail domain in the project allowlist for inter-instance messaging.
5. Set the following environment variables on the noombat application server: `NOOMBAT_CHATMAIL_DOMAIN=chat.{DOMAIN}`, `NOOMBAT_CHATMAIL_AVAILABLE=true`, `NOOMBAT_CHATMAIL_ADMIN_URL=https://chat.{DOMAIN}:9100`, and `NOOMBAT_CHATMAIL_ADMIN_SECRET` (matching the value from step 1).
6. Mount a valid TLS certificate and key at `/etc/ssl/certs/chatmail.pem` and `/etc/ssl/private/chatmail.key` in the chatmail container. If no certificate is mounted, the entrypoint generates a self-signed certificate suitable only for development.

## Changelog

[`CHANGELOG.md`](CHANGELOG.md) records every change from the first commit, grouped by development stage.
It opens with the implementation status of each subsystem, separating what is complete from what is partly built and what has not been started, so that a section's presence in this README is not read as a claim that it is finished.

## Licence

AGPL-3.0-or-later.
This project is [REUSE-compliant](https://reuse.software/).
See `LICENSES/AGPL-3.0-or-later.txt` for the full text.
