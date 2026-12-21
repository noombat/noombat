# End-to-End Tests

Playwright suite driving real browsers against a running noombat stack. It covers the three things the Rust and unit suites cannot reach: what a browser actually renders, what headers the server actually sends, and whether the pages are accessible.

## Components

| File                        | Purpose                                                           |
| --------------------------- | ----------------------------------------------------------------- |
| `smoke.spec.ts`             | Pages render and permalinks resolve                               |
| `accessibility.spec.ts`     | WCAG 2.2 AA, asserted with axe-core                               |
| `security-headers.spec.ts`  | Response headers and the CSP                                      |
| `settings-lists.spec.ts`    | A settings list's add and remove, as htmx swaps them              |
| `compose-form.spec.ts`      | The compose page's plain form, with its CSRF token                |
| `reflow.spec.ts`            | No page scrolls sideways at 320 px; the navigation menu           |
| `island-styles.spec.ts`     | The chat and editor islands' stylesheets reach their pages        |
| `oauth-start.spec.ts`       | The login page's ORCID button reaches the provider                |
| `session-renewal.spec.ts`   | A lapsed access cookie renewed on the next page; Sign out         |
| `sign-in-code.spec.ts`      | Two-factor sign-in through the form and the code page             |
| `registration-form.spec.ts` | What the registration form posts (two known defects)              |
| `session-ended.spec.ts`     | An htmx part asked for after the session ended says so            |
| `htmx-fragments.spec.ts`    | What a modified server could send htmx, and what reaches the page |
| `trusted-types.spec.ts`     | Trusted Types, as the server's policy requires them               |
| `step-up-form.spec.ts`      | The TOTP form's password step-up through htmx, with no stack      |
| `two-factor.ts`             | The walkthrough's accounts, their keys, and TOTP codes            |
| `known-defect.ts`           | `knownDefect`: a known defect scoped to the step it breaks        |
| `session.ts`                | Signs the seeded accounts in, and out through the navigation bar  |
| `axe-fixture.ts`            | Wires axe-core into the Playwright fixture                        |
| `playwright.config.ts`      | Six browser projects, three desktop and three mobile              |
| `Caddyfile`                 | The stack's TLS front, on the host network (Linux only)           |
| `playwright.chat.config.ts` | The chat stack's config, for `chat/` alone                        |
| `chat/two-browsers.chat.ts` | Chat in two contexts: chat-interop check 19                       |

This directory is its own pnpm project, `noombat-e2e`, separate from `frontend/` and with its own lockfile, `tsconfig.json`, and ESLint config. Run `pnpm lint` and `pnpm typecheck` here; the frontend's do not cover it.

## Running

```sh
# Raise PostgreSQL, Redis, Meilisearch, noombat and Caddy, and seed the fixtures.
# The front end is built first when its build is missing or older than its source.
scripts/e2e-stack.sh up

# Once, to install the suite's own dependencies.
pnpm --dir tests/e2e install --frozen-lockfile

# Everything, one browser, or one spec.
pnpm --dir tests/e2e test
pnpm --dir tests/e2e test:firefox
pnpm --dir tests/e2e exec playwright test security-headers.spec.ts --project=firefox

scripts/e2e-stack.sh down
```

`scripts/e2e-stack.sh` also takes `status`.

`step-up-form.spec.ts` needs no stack, only a front-end build (`pnpm --dir frontend build`): it serves its page, the built bundles, and the form's answers itself, and refuses every other request.

The stack serves the suite at `https://localhost:8443` through Caddy (`Caddyfile` here), with the server behind it on 8444, as production serves it behind TLS: WebKit keeps no `Secure` cookie over plain HTTP, so the session cookie would never reach it there.

## Fixtures the specs and the stack have to agree on

The suite does not create its own data, but for `settings-lists.spec.ts`, which adds two skills to a seeded account and removes them, `compose-form.spec.ts`, which publishes one note to followers each run and leaves it, posts having no route that deletes them, and `sign-in-code.spec.ts`, which switches two-factor sign-in on for its account and changes its password, then puts both back. `scripts/e2e-stack.sh` seeds it and the specs address it by hard-coded value, so changing one place and not the others breaks the run as a timeout or a missing element rather than as a visible mismatch.

| Fixture                                          | Also hard-coded in                                                                                                                                                                     |
| ------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `e2e_admin` and its auth key                     | `session.ts`, `scripts/e2e-stack.sh`, and the workflow's seeding step                                                                                                                  |
| The code-step accounts, their password, and keys | `two-factor.ts`, `scripts/e2e-stack.sh` (the keys and their hashes), the workflow's seeding step (the hashes), `frontend/src/auth.spec.ts`, and `interop_fixture.rs` (both check them) |
| The article permalink id                         | `smoke.spec.ts`, `accessibility.spec.ts`, `security-headers.spec.ts`, `reflow.spec.ts`, `scripts/e2e-stack.sh`, and the workflow's seeding step                                        |
| The note permalink id                            | `smoke.spec.ts`, `accessibility.spec.ts`, `security-headers.spec.ts`, `reflow.spec.ts`, `scripts/e2e-stack.sh`, and the workflow's seeding step                                        |

The ids are fixed so that a spec can address a permalink without discovering it first. Article and note are separate fixtures because a note permalink takes a different template branch, and exercising only one of them leaves the other template rendered by nothing.

There is one code-step account per browser project, since the projects run at once and each walkthrough switches its own account's two-factor sign-in on and off. They sign in through the login page, which derives the key from the password, so each name has a key of its own; the stack seeds the hash of each, and clears any two-factor secret a stopped run left.

The administrator exists because `require_admin` redirects every admin page to `/`, so without it the admin accessibility group would measure the feed under other pages' names and still pass.

## Two rules this directory enforces through CI

**Markdown here is Prettier-governed.** `.prettierignore` excludes everything, then adds `/frontend` and `/tests/e2e` back, so this README is checked by `prettier --check` while the READMEs in `tests/interop` and `tests/chat-interop` are not. After editing it, run:

```sh
pnpm --dir frontend exec prettier --write --ignore-path ../.prettierignore ../tests/e2e/README.md
```

**An assertion helper must be named `expectSomething`.** `playwright/expect-expect` is configured with `assertFunctionPatterns: ["^expect[A-Z]"]` and does not look inside a callee, so a helper named anything else makes every test that delegates to it report as having no assertions. The lint then fails on tests that do assert.

## CI

The `e2e` job in `.github/workflows/ci-e2e.yml` runs `security-headers.spec.ts` on Firefox first and on its own, then the full cross-browser matrix, which includes that spec again. Reporting it separately keeps a header or CSP regression from being buried in the matrix.

## Coverage

Accessibility is asserted against WCAG 2.2 AA and fails on any violation axe-core returns. Anything axe cannot decide is not asserted, so a passing run means nothing automatically detectable is wrong, not that a page is accessible.
