// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

/**
 * What the registration form sends, and what it does with an account that
 * waits for an administrator. Registration needs an email address, and on
 * an instance that approves accounts the server answers 202 with no
 * session. The form's request is answered here (`page.route`), so the
 * stack needs no mail relay and no approval mode, and nothing is created.
 *
 * Both are known defects: the form has no email input, so it posts no
 * address, and it takes the 202 for a sign-in and moves on to the home
 * page. Each is wrapped in `knownDefect`, which passes while its step fails
 * and fails once it passes; every other step must pass.
 */

import { test, expect } from "@playwright/test";
import { knownDefect } from "./known-defect";

const USERNAME = "e2e_registrant";
const PASSWORD = "e2e-registration-password";
const EMAIL = "e2e_registrant@example.com";
const PENDING = "Your account waits for an administrator's approval.";

test("the registration form posts the address, and a pending account is not signed in", async ({
  page,
}) => {
  const posted: Record<string, unknown>[] = [];
  await page.route("**/api/v1/auth/register", async (route) => {
    posted.push(route.request().postDataJSON() as Record<string, unknown>);
    await route.fulfill({
      status: 202,
      contentType: "application/json",
      body: JSON.stringify({ username: USERNAME, status: "pending", detail: PENDING }),
    });
  });

  await page.goto("/auth/register");
  await expect(page.locator("#register-form")).toBeVisible();

  await knownDefect("the registration form asks for no email address", async () => {
    await page.locator('#register-form input[type="email"]').fill(EMAIL, { timeout: 2_000 });
  });

  await page.locator("#reg-username").fill(USERNAME);
  await page.locator("#reg-password").fill(PASSWORD);
  await page.locator("#reg-password-confirm").fill(PASSWORD);
  await page.locator("#register-form button[type=submit]").click();
  // Read once the route above has run: Playwright reports a request to
  // its listeners before it hands the request to a route. Deriving the key
  // first takes a while in some browsers.
  await expect.poll(() => posted.length, { timeout: 30_000 }).toBe(1);

  expect(posted[0].username).toBe(USERNAME);
  expect(posted[0].auth_key, "the key derived from the password").toMatch(/^[0-9a-f]{64}$/);
  expect(JSON.stringify(posted[0]), "the password itself is never sent").not.toContain(PASSWORD);

  await knownDefect("the registration form posts no email address", async () => {
    expect(posted[0].email).toBe(EMAIL);
  });

  await knownDefect("the registration form takes a pending account for a sign-in", async () => {
    await expect(page.getByText(PENDING)).toBeVisible({ timeout: 5_000 });
    await expect(page).toHaveURL(/\/auth\/register$/, { timeout: 1_000 });
  });
});
