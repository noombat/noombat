# Chat Interoperability Tests

This directory contains the test environment and runner for verifying noombat's Chatmail integration.

## Components

| File                   | Purpose                                              |
|------------------------|------------------------------------------------------|
| `compose.yml`          | Compose stack: noombat, relay, databases, Caddy      |
| `Caddyfile`            | HTTPS at `test.local` for the browser check          |
| `run.sh`               | Test runner: 37 assertions (see below)               |
| `build-local.sh`       | Build the binary for the local loop                  |
| `compose.localbin.yml` | Overlay for the local loop                           |
| `fixtures/`            | Bob's throwaway key and one message encrypted to it  |
| `deltachat-probe.py`   | Delta Chat's half of check 20                        |
| `mailbox-probe.py`     | Fills bob's mailbox for check 21, over IMAP          |

## Running

```sh
# Build and start the test environment.
docker compose -p chat-interop -f tests/chat-interop/compose.yml up -d --build --wait
# noombat migrates before it serves: seed once it answers.
until curl -sf http://localhost:8443/healthz >/dev/null; do sleep 2; done

# Seed the accounts the suite signs in as.
tests/chat-interop/seed.sh tests/chat-interop/compose.yml

# Checks 17, 20 and 21 run the frontend's modules, so install its packages.
(cd frontend && pnpm install --frozen-lockfile)

# Check 19 drives one browser through Playwright, from tests/e2e: firefox unless
# CHAT_BROWSER names chromium or webkit (install that one instead). WebKit also
# needs `127.0.0.1 test.local` in /etc/hosts.
(cd tests/e2e && pnpm install --frozen-lockfile && pnpm exec playwright install --with-deps firefox)

# Check 20 runs Delta Chat: its RPC server on PATH, its Python client importable,
# from a venv of their own outside the repository, as CI installs them.
python3 -m venv "${TMPDIR:-/tmp}/deltachat"
"${TMPDIR:-/tmp}/deltachat/bin/pip" install --require-hashes --only-binary=:all: \
    -r .github/deltachat/requirements.txt
export PATH="${TMPDIR:-/tmp}/deltachat/bin:$PATH"

# Run the tests.
tests/chat-interop/run.sh http://localhost:8443

# Tear down.
docker compose -p chat-interop -f tests/chat-interop/compose.yml down -v
```

CI runs the same steps, installing the frontend's packages before `run.sh` for checks 17, 20, and 21, `tests/e2e`'s with the leg's browser for check 19 (the job is a matrix over Firefox, Chromium and WebKit, each on a fresh stack, since the check needs accounts no earlier run used; the WebKit leg maps `test.local` in `/etc/hosts`), and Delta Chat's two packages for check 20 (hash-pinned in `.github/deltachat/requirements.txt`, into a venv of their own), in the `chat-interop` job of `.github/workflows/ci-e2e.yml`. Pin `-p chat-interop` as above: the project name decides the network and volume names, and the job depends on them.

## Local loop

`build-local.sh` and `compose.localbin.yml` exist so that changing Rust source or a Chatmail script does not cost an image build. The binary is compiled in the same builder image the Dockerfile uses, then mounted over the image's copy along with the relay's entrypoint and its Postfix, Dovecot, and OpenDKIM configuration.

```sh
tests/chat-interop/build-local.sh
docker compose -p chat-interop \
    -f tests/chat-interop/compose.yml \
    -f tests/chat-interop/compose.localbin.yml up -d --wait
```

Its limits are worth knowing before trusting a result. Templates, migrations, and the built frontend still come from the image, so a change to any of those makes the loop invalid. Nothing in either Dockerfile is exercised, `.dockerignore` included. CI builds the Dockerfile, so confirm a fix with a real build before shipping it.

## Configuration

The instance domain is `test.local`, which is not `localhost`, so the server's production guard rails run in full and abort the process on any documented default. `compose.yml` therefore has to supply four values: a JWT secret of at least 32 bytes, a database credential that is not `noombat:noombat`, a KEK, and a Chatmail admin secret that is not the documented one. Miss any of them and the container exits before it binds a listener, which reads as a readiness timeout rather than as a configuration error. They are fixtures for a stack that lives for the length of one `docker compose up`, not secrets.

Check 19 loads the chat page at `https://test.local`, on port 443, through Caddy, because the page derives each member's keys from their password and the host it is served from, and opens its WebSocket at `wss://` on the instance's domain. Firefox and Chromium are told to map `test.local` to this machine, WebKit needs a hosts entry for it, and each accepts any certificate, as Caddy's own CA signs this one. The other checks reach noombat on 8443 directly.

## Chatmail Relay Container

The `chatmail` service builds `Dockerfile.chatmail`, the same image the release workflow publishes, so the relay under test is the shipped one rather than a substitute. It runs on a test mail domain with allowlist polling disabled.

Its entrypoint generates a local certificate authority and a leaf signed by it, rather than one self-signed certificate. A self-signed certificate produced by `openssl req -x509` is marked `CA:TRUE`, and a CA certificate offered as a server's own leaf is refused whatever the client trusts. The CA travels to noombat through the `chatmail-ca` volume and is trusted through `SSL_CERT_FILE`, which is the same arrangement `tests/interop/compose.yml` uses for Caddy. noombat waits for the relay to report healthy before starting, because `SSL_CERT_FILE` is read once when the HTTP client is built and a path that does not exist yet aborts the process.

The admin sidecar's port is published because `run.sh` runs on the host. Its liveness is asserted directly: every admin route requires the shared secret and there is no health route, so an unauthenticated 401 is the signal that the process is up. The container healthcheck cannot substitute for this, being an IMAP NOOP that Dovecot answers whether or not the sidecar is running.

## Coverage

Provisioning is exercised end to end: the runner asks noombat to provision a Chatmail account, which reaches the relay over IMAP with implicit TLS, so the assertion passes only if the certificate the relay serves verifies against the CA noombat was given.

Check 20 exchanges messages with Delta Chat 2.69 itself: `deltachat-probe.py` makes it a mailbox on the relay through the admin sidecar, and `frontend/interop/deltachat.interop.ts` writes to it as a web member and reads its reply. The probe checks what Delta Chat shows, one line each, and `run.sh` prints the lines that failed; the pass line names the Delta Chat version that ran.

A skipped assertion exits non-zero when `CI` is set. Locally a skip is a convenience; under CI a suite that skips everything would report success while asserting nothing.

## Test Cases

Sections 10, 11, 13, 16 and 18 carry several assertions each, so twenty-two sections produce thirty-seven assertions. Checks 17, 20 and 21 run the web client's own modules under Node (`frontend/interop/`), so they need the frontend's packages installed. Check 19 runs the page itself in two browser contexts of the browser `CHAT_BROWSER` names (`tests/e2e/chat/`), so it needs `tests/e2e`'s packages and that browser from Playwright. Check 20 also needs Delta Chat's RPC server and client.

| #  | Section           | Assertion                                           |
|----|-------------------|-----------------------------------------------------|
| 0  | Chatmail admin    | Sidecar is serving (401 without the secret)         |
| 1  | Registration      | Password sign-up refused without a mailer (503)     |
| 2  | Login             | alice signs in                                      |
| 3  | Login             | bob signs in                                        |
| 4  | Login             | Wrong credentials refused (401 or 403)              |
| 5  | Chat WebSocket    | WebSocket route exists (non-404 response)           |
| 6  | Chat reports      | Report endpoint exists                              |
| 7  | Auth pages        | Login page renders (200)                            |
| 8  | Auth pages        | Register page renders (200)                         |
| 9  | Closed federation | Chat page loads for a signed-in member              |
| 10 | NodeInfo          | Chatmail advertised as available                    |
| 10 | NodeInfo          | Configured Chatmail domain named                    |
| 11 | Provisioning      | Chat provisioned against the relay (200)            |
| 11 | Provisioning      | Credential page names the domain afterwards         |
| 11 | Provisioning      | An IMAP login for an unknown address is refused     |
| 11 | Provisioning      | An IMAP login does not create an address            |
| 11 | Provisioning      | A squat attempt does not stop provisioning          |
| 12 | Sending           | alice's message to bob leaves over SMTP             |
| 13 | Delivery          | The message reaches bob's mailbox                   |
| 13 | Delivery          | It is OpenPGP that bob's key opens                  |
| 13 | Delivery          | Its outer headers arrive as the server wrote them   |
| 14 | Plain text        | A plain-text body is refused before sending         |
| 15 | Sender binding    | alice cannot send as bob                            |
| 16 | First contact     | bob publishes his key (204)                         |
| 16 | First contact     | bob's handle answers with his chat address          |
| 16 | First contact     | alice reads it by address, byte for byte            |
| 16 | First contact     | alice reads it by handle, byte for byte             |
| 16 | First contact     | bob's actor document carries the same key           |
| 16 | First contact     | alice cannot publish bob's key as hers (400)        |
| 17 | Web client        | carol writes first on dave's key; he reads it       |
| 18 | Set up again      | alice's mailbox gets a new password                 |
| 18 | Set up again      | The relay takes the new one, refuses the old        |
| 18 | Set up again      | An account the relay made, never recorded, taken up |
| 18 | Set up again      | The setup pushes alice's actor document             |
| 19 | Two browsers      | frank writes first on grace's key; she replies      |
| 20 | Delta Chat        | carol and Delta Chat each read what the other sent  |
| 21 | Batches           | 110 messages arrive whole, in order, marked as seen |
