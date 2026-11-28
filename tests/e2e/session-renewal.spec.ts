// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

/**
 * A browser stays signed in once its access cookie has lapsed, and Sign out
 * ends the session. Signing in sets two cookies: the access token's, which
 * lasts as long as one access token, and the refresh token's, which lasts
 * for the refresh token's 30 days. A page load without a usable access
 * cookie renews the session from the refresh cookie, so a member who comes
 * back after the first has gone is still signed in. Dropping the access
 * cookie stands in for waiting it out.
 */

import { test, expect, type BrowserContext } from "@playwright/test";
import { requireBrowserSession, signOut } from "./session";

const SESSION = "__Host-noombat_session";
const REFRESH = "__Host-noombat_refresh";
const THIRTY_DAYS_SECS = 30 * 24 * 60 * 60;

async function cookie(context: BrowserContext, name: string) {
  return (await context.cookies()).find((held) => held.name === name);
}

test("a lapsed access cookie is renewed at the next page, and Sign out ends it", async ({
  context,
  page,
}, testInfo) => {
  await requireBrowserSession(context, testInfo.workerIndex);

  const refresh = await cookie(context, REFRESH);
  expect(refresh, "the sign-in set the refresh cookie").toBeDefined();
  expect(refresh?.httpOnly, "a script cannot read it").toBe(true);
  expect(refresh?.secure).toBe(true);
  expect(refresh?.sameSite).toBe("Lax");
  expect(refresh?.path).toBe("/");
  const lifetime = (refresh?.expires ?? 0) - Date.now() / 1000;
  expect(lifetime, "it lasts as long as the refresh token").toBeGreaterThan(THIRTY_DAYS_SECS - 300);
  expect(lifetime).toBeLessThanOrEqual(THIRTY_DAYS_SECS + 60);

  expect((await cookie(context, SESSION))?.value, "the sign-in set the access cookie").toBeTruthy();
  await context.clearCookies({ name: SESSION });
  expect(await cookie(context, SESSION)).toBeUndefined();

  const settings = await page.goto("/settings");
  expect(settings?.status()).toBe(200);
  await expect(page).toHaveURL(/\/settings$/);
  await expect(page.locator('form[action="/api/v1/auth/logout"]')).toHaveCount(1);
  // Two tokens minted in one second are the same, so the new cookie is
  // told by its being there again, not by its value.
  expect(
    (await cookie(context, SESSION))?.value,
    "the page load set the access cookie",
  ).toBeTruthy();
  expect((await cookie(context, REFRESH))?.value, "the refresh token is not replaced").toBe(
    refresh?.value,
  );

  await signOut(page);
  await expect(page.locator('form[action="/api/v1/auth/logout"]')).toHaveCount(0);
  await expect(page.locator('a[href="/auth/login"]').first()).toBeAttached();
  const held = (await context.cookies()).map((each) => each.name);
  expect(held).not.toContain(SESSION);
  expect(held).not.toContain(REFRESH);

  await page.goto("/settings");
  await expect(page).toHaveURL(/\/auth\/login/);
  await expect(page.locator("#login-form")).toBeVisible();
});
