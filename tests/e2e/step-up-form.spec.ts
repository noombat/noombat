// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

/**
 * The step-up script's htmx branch (`setupStepUpForms` in
 * frontend/src/auth.ts), on the one htmx form that takes it: the TOTP
 * verify form at /auth/totp, which asks for the password again.
 *
 * Needs no stack, only a front-end build (`pnpm --dir frontend build`).
 * The spec serves the page itself: that form's markup, the built htmx and
 * auth bundles the build's manifest names, and the form's answer. Every
 * other request is refused and recorded, so nothing reaches a network.
 * The bundles are the ones the server would serve, so what is checked is
 * what a member's browser does: the key the password gives is sent, never
 * the password, and only once the key is in; the password is cleared; a
 * refused password is said so above the form; and an accepted one's
 * recovery codes are swapped in through the front end's parse.
 */

import { readFileSync } from "node:fs";
import path from "node:path";
import type { Page } from "@playwright/test";
import { test, expect } from "@playwright/test";
import { deriveAuthKey } from "./two-factor";

const ORIGIN = "https://noombat.test";
const PAGE = "/auth/totp";
const VERIFY = "/api/v1/auth/totp/verify";
const USERNAME = "e2e_step_up";
const PASSWORD = "e2e-step-up-password";
const CODE = "123456";
const CSRF = "e2e-step-up-csrf-token";
const DIST = path.resolve(__dirname, "../../frontend/dist");

/** The policy the server sends with its pages, so the answer is parsed under Trusted Types. */
const POLICY =
  "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; " +
  "img-src 'self' data:; font-src 'self'; require-trusted-types-for 'script'; " +
  "trusted-types noombat-parse noombat-solid default; frame-ancestors 'none'; " +
  "base-uri 'self'; form-action 'self'";

/** Deriving a key from a password in the page takes a while in some browsers. */
const SLOW = { timeout: 20_000 };

const RECOVERY_CODES = [
  "0123-4567-89ab-cdef",
  "ghjk-mnpq-rstv-wxyz",
  "a1b2-c3d4-e5f6-g7h8",
  "j9k8-m7n6-p5q4-r3s2",
  "t1v2-w3x4-y5z6-0a1b",
  "c2d3-e4f5-g6h7-j8k9",
  "m0n1-p2q3-r4s5-t6v7",
  "w8x9-y0z1-a2b3-c4d5",
  "e6f7-g8h9-j0k1-m2n3",
  "p4q5-r6s7-t8v9-w0x1",
];
const NOW_ON = "Two-factor authentication is now enabled.";

/** The server's answer to an accepted code and password, as the route builds it. */
const ACCEPTED =
  `<div class="bg-bg-success-subtle border border-border-success text-text-success rounded px-4 py-3 text-sm mb-4" role="status">${NOW_ON}</div>` +
  `<h2 class="text-lg font-semibold mb-2">Your recovery codes</h2>` +
  `<p class="text-sm mb-2">Each signs you in once if you lose your authenticator. Keep them somewhere safe: they are shown only now.</p>` +
  `<ul class="font-mono text-sm mb-4 select-all">${RECOVERY_CODES.map((code) => `<li>${code}</li>`).join("")}</ul>`;

/** The server's answer to a refused password. */
const REFUSED = JSON.stringify({
  type: "Error",
  summary: "bad_request",
  content: "forbidden",
  "noombat:errorCode": "BAD_REQUEST",
});

/** The front end's build: the two entries' URLs, and every file the manifest names. */
function readBuild(): { htmx: string; auth: string; files: Set<string> } {
  const at = path.join(DIST, ".vite", "manifest.json");
  let manifest: Record<string, { file: string }>;
  try {
    manifest = JSON.parse(readFileSync(at, "utf8"));
  } catch {
    throw new Error(`no front-end build at ${at}: run 'pnpm --dir frontend build' first`);
  }
  const entry = (name: string) => {
    const chunk = manifest[`src/${name}.ts`];
    if (!chunk) throw new Error(`the front-end build has no ${name} entry`);
    return `/${chunk.file}`;
  };
  return {
    htmx: entry("htmx"),
    auth: entry("auth"),
    files: new Set(Object.values(manifest).map((chunk) => `/${chunk.file}`)),
  };
}

/** The page: base.html's token and script, and totp.html's verify form, as rendered. */
function markup(build: { htmx: string; auth: string }): string {
  return `<!DOCTYPE html>
<html lang="en-US">
<head>
<meta charset="utf-8">
<meta name="csrf-token" content="${CSRF}">
<link rel="icon" href="data:,">
<title>Two-factor authentication</title>
<script type="module" src="${build.htmx}"></script>
<script type="module" src="${build.auth}"></script>
</head>
<body>
<main id="main-content">
<div id="totp-enrolment">
<form method="post" action="${VERIFY}" hx-post="${VERIFY}" hx-target="#totp-enrolment"
      hx-swap="innerHTML" data-step-up="${USERNAME}">
  <input type="hidden" name="csrf_token" value="${CSRF}">
  <label for="totp-code">Verification code</label>
  <input id="totp-code" name="code" type="text" required inputmode="numeric"
         autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6">
  <label for="totp-password">Your password</label>
  <input id="totp-password" type="password" required autocomplete="current-password"
         data-step-up-password>
  <input type="hidden" name="auth_key" data-step-up-key>
  <button type="submit">Verify and enable</button>
</form>
</div>
</main>
</body>
</html>`;
}

interface Served {
  /** The verify form's requests: their bodies, and every header. */
  sent: { body: string; headers: Record<string, string> }[];
  /** Requests for anything else, refused. */
  refused: string[];
  /** What `fragment.ts` reported removing from an answer. */
  removed: string[];
}

/** Serve the page, its bundles, and `answer` to the form; refuse the rest. */
async function serve(
  page: Page,
  answer: { status: number; contentType: string; body: string },
): Promise<Served> {
  const build = readBuild();
  const served: Served = { sent: [], refused: [], removed: [] };
  page.on("console", (message) => {
    if (message.text().startsWith("noombat: removed")) served.removed.push(message.text());
  });
  await page.route("**/*", async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    const here = url.origin === ORIGIN;
    if (here && request.method() === "GET" && url.pathname === PAGE) {
      return route.fulfill({
        contentType: "text/html; charset=utf-8",
        headers: { "Content-Security-Policy": POLICY },
        body: markup(build),
      });
    }
    if (here && request.method() === "GET" && build.files.has(url.pathname)) {
      return route.fulfill({
        contentType: url.pathname.endsWith(".css") ? "text/css" : "text/javascript",
        body: readFileSync(path.join(DIST, url.pathname)),
      });
    }
    if (here && request.method() === "POST" && url.pathname === VERIFY) {
      served.sent.push({ body: request.postData() ?? "", headers: await request.allHeaders() });
      return route.fulfill(answer);
    }
    served.refused.push(`${request.method()} ${request.url()}`);
    return route.abort("blockedbyclient");
  });
  return served;
}

/** Type the code and the password into the form and press its button. */
async function submit(page: Page): Promise<void> {
  await page.goto(`${ORIGIN}${PAGE}`);
  await page.locator("#totp-code").fill(CODE);
  await page.locator("#totp-password").fill(PASSWORD);
  await page.getByRole("button", { name: "Verify and enable" }).click();
}

let expectedKey: string | null = null;
/** The key the password gives on this page, as the login page derives it. */
function keyOfPassword(): string {
  expectedKey ??= deriveAuthKey(PASSWORD, USERNAME, new URL(ORIGIN).hostname);
  return expectedKey;
}

/**
 * One request reached the form's route, through htmx, holding the code and
 * the key the password gives, and the password went nowhere.
 */
async function expectOneRequestWithTheKey(served: Served): Promise<void> {
  await expect
    .poll(() => served.sent.length, { ...SLOW, message: "the form's request was never sent" })
    .toBeGreaterThan(0);
  expect(served.sent, "the form was sent more than once").toHaveLength(1);
  const [{ body, headers }] = served.sent;
  const fields = new URLSearchParams(body);
  expect([...fields.keys()].sort()).toEqual(["auth_key", "code", "csrf_token"]);
  expect(fields.get("auth_key"), "the key was not in when the form was sent").toBe(keyOfPassword());
  expect(fields.get("code")).toBe(CODE);
  expect(headers["hx-request"], "sent by htmx").toBe("true");
  expect(JSON.stringify(served), "the password left the page").not.toContain(PASSWORD);
  expect(served.refused, "requests the page should not have made").toEqual([]);
}

test.describe("the TOTP verify form's password step-up, with htmx", () => {
  test("a refused password sends the key, never the password, and says so above the form", async ({
    page,
  }) => {
    const served = await serve(page, {
      status: 403,
      contentType: "application/json",
      body: REFUSED,
    });
    await submit(page);
    await expectOneRequestWithTheKey(served);
    const form = page.locator("form[data-step-up]");
    await expect(form.locator("[role=alert]")).toHaveText("That password is not right.");
    await expect(page.locator("#totp-password"), "the password was left in the page").toHaveValue(
      "",
    );
    await expect(page.locator("#totp-code")).toHaveValue(CODE);
    expect(served.sent).toHaveLength(1);
    expect(served.refused, "requests the page should not have made").toEqual([]);
  });

  test("an accepted password's codes are swapped in through the front end's parse", async ({
    page,
  }) => {
    // One element the parse removes rides along, so the swap is seen to go through it.
    const served = await serve(page, {
      status: 200,
      contentType: "text/html; charset=utf-8",
      body: `${ACCEPTED}<iframe srcdoc="<p>framed</p>"></iframe>`,
    });
    await submit(page);
    await expectOneRequestWithTheKey(served);
    const enrolment = page.locator("#totp-enrolment");
    await expect(enrolment.locator("li")).toHaveText(RECOVERY_CODES);
    await expect(enrolment.locator("[role=status]")).toHaveText(NOW_ON);
    await expect(enrolment.locator("form"), "the form is replaced by the answer").toHaveCount(0);
    await expect(page.locator("iframe")).toHaveCount(0);
    await expect
      .poll(() => served.removed)
      .toEqual(["noombat: removed from a server answer: <iframe>"]);
    expect(served.sent).toHaveLength(1);
    expect(served.refused, "requests the page should not have made").toEqual([]);
  });
});
