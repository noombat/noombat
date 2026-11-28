// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

/**
 * Two-factor sign-in, walked through as a member would: switch it on at
 * /auth/totp, giving the password again; sign in through the login form,
 * which sends a two-factor account on to the code page; get a code wrong,
 * then right; change the password; sign in again with the new one and a
 * fresh code; change it back; and switch two-factor off with a code.
 *
 * Each browser project has an account of its own (two-factor.ts), since
 * the projects run at once. No page changes a password yet, so the change
 * goes to the API from the signed-in page, with keys derived as the page
 * derives them. If a step fails, the account is put back through the API
 * (its first password, two-factor off), so a retry starts clean.
 */

import type { APIRequestContext, Page } from "@playwright/test";
import { test, expect, expectNoViolations } from "./axe-fixture";
import { signOut } from "./session";
import { Authenticator, CODE_PASSWORD, codeAccount, deriveAuthKey } from "./two-factor";

const BASE_URL = process.env.BASE_URL ?? "https://localhost:8443";
const NEW_PASSWORD = "e2e-code-step-password-changed";
const CODE_PAGE = "/auth/sign-in/code";
const SIGN_OUT = 'form[action="/api/v1/auth/logout"]';

/** Deriving a key from a password in the page takes a while in some browsers. */
const SLOW = { timeout: 30_000 };

async function submitLogin(page: Page, username: string, password: string): Promise<void> {
  await page.goto("/auth/login");
  await page.locator("#login-username").fill(username);
  await page.locator("#login-password").fill(password);
  await page.locator("#login-form button[type=submit]").click();
}

async function submitCode(page: Page, code: string): Promise<void> {
  await page.locator("#sign-in-code").fill(code);
  await page.locator(`form[action="/api/v1${CODE_PAGE}"] button[type=submit]`).click();
}

/** Change the password from the signed-in page, as a page would; the answer's status. */
async function changePassword(
  page: Page,
  username: string,
  from: string,
  to: string,
): Promise<number> {
  const domain = new URL(page.url()).hostname;
  const body = {
    old_auth_key: deriveAuthKey(from, username, domain),
    auth_key: deriveAuthKey(to, username, domain),
  };
  return page.evaluate(async (sent) => {
    const token = document.querySelector<HTMLMetaElement>('meta[name="csrf-token"]')?.content;
    const answer = await fetch("/api/v1/auth/password", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": token ?? "" },
      body: JSON.stringify(sent),
    });
    return answer.status;
  }, body);
}

/**
 * Open the enrolment form at /auth/totp and return the secret it shows for
 * manual entry. A run stopped before its first code leaves a secret waiting
 * to be confirmed, which the page shows again without the start button.
 */
async function startEnrolment(page: Page): Promise<string> {
  await page.goto("/auth/totp");
  const start = page.getByRole("button", { name: "Generate a setup code" });
  if (await start.isVisible()) await start.click();
  return ((await page.locator("main details code").textContent()) ?? "").trim();
}

/** The page's width is within 320 CSS pixels, with the viewport that narrow. */
async function expectReflowsAt320(page: Page): Promise<void> {
  const viewport = page.viewportSize();
  await page.setViewportSize({ width: 320, height: 640 });
  const width = await page.evaluate(() => document.documentElement.scrollWidth);
  if (viewport) await page.setViewportSize(viewport);
  expect(width, "the code page scrolls sideways at 320 pixels").toBeLessThanOrEqual(320);
}

/**
 * Put the account back as the seed left it, whichever password it holds:
 * the first password, and two-factor off; nothing once the walkthrough
 * finished, which leaves it so itself.
 */
async function restore(
  request: APIRequestContext,
  username: string,
  authenticator: Authenticator | null,
  finished: boolean,
): Promise<void> {
  if (finished) return;
  const domain = new URL(BASE_URL).hostname;
  const first = deriveAuthKey(CODE_PASSWORD, username, domain);
  for (const key of [first, deriveAuthKey(NEW_PASSWORD, username, domain)]) {
    let signedIn = await request.post("/api/v1/auth/login", {
      data: { username, auth_key: key },
    });
    if (signedIn.status() === 400 && authenticator) {
      signedIn = await request.post("/api/v1/auth/login", {
        data: { username, auth_key: key, totp_code: await authenticator.nextCode() },
      });
    }
    if (signedIn.status() !== 200) continue;
    const headers = { Authorization: `Bearer ${(await signedIn.json()).access_token}` };
    if (key !== first) {
      await request.post("/api/v1/auth/password", {
        headers,
        data: { auth_key: first, old_auth_key: key },
      });
    }
    if (authenticator) {
      await request.delete("/api/v1/auth/totp", {
        headers,
        data: { code: await authenticator.nextCode() },
      });
    }
    return;
  }
}

test("two-factor sign-in, from switching it on to switching it off", async ({
  page,
  request,
  axeScan,
}, testInfo) => {
  // Each accepted code needs a later time step than the one before, so the
  // walkthrough waits up to a step for each of its four.
  test.setTimeout(240_000);
  const username = codeAccount(testInfo.project.name);
  let authenticator: Authenticator | null = null;
  let finished = false;

  try {
    await test.step("sign in through the form, before two-factor", async () => {
      await submitLogin(page, username, CODE_PASSWORD);
      await page.waitForURL((url) => url.pathname === "/", SLOW);
      await expect(page.locator(SIGN_OUT)).toHaveCount(1);
    });

    await test.step("switch two-factor on, with the password", async () => {
      const secret = await startEnrolment(page);
      expect(secret, "the page shows the secret for manual entry").toMatch(/^[A-Z2-7]+=*$/);
      authenticator = new Authenticator(secret);
      await page.locator("#totp-code").fill(await authenticator.nextCode());
      await page.locator("#totp-password").fill(CODE_PASSWORD);
      await page.getByRole("button", { name: "Verify and enable" }).click();
      await expect(page.locator("#totp-enrolment li"), "the ten recovery codes").toHaveCount(
        10,
        SLOW,
      );
      await expect(page.locator("#totp-password")).toHaveCount(0);
    });

    await test.step("sign out", async () => {
      await signOut(page);
      await expect(page.locator(SIGN_OUT)).toHaveCount(0);
    });

    await test.step("the login form leads to the code page", async () => {
      await submitLogin(page, username, CODE_PASSWORD);
      await page.waitForURL((url) => url.pathname === CODE_PAGE, SLOW);
      await expect(page.locator("main")).toContainText(`@${username}`);
      await expect(page.locator(SIGN_OUT)).toHaveCount(0);
      expectNoViolations(await axeScan());
      await expectReflowsAt320(page);
    });

    await test.step("a wrong code asks again, saying why", async () => {
      await submitCode(page, authenticator!.wrongCode());
      await page.waitForURL((url) => url.searchParams.get("error") === "wrong");
      await expect(page.locator("#code-error[role=alert]")).toBeVisible();
      await expect(page.locator("#sign-in-code")).toHaveAttribute("aria-invalid", "true");
      await expect(page.locator("#sign-in-code")).toHaveAttribute("aria-describedby", "code-error");
      expectNoViolations(await axeScan());
    });

    await test.step("the right code signs in", async () => {
      await submitCode(page, await authenticator!.nextCode());
      await page.waitForURL((url) => url.pathname === "/");
      await expect(page.locator(SIGN_OUT)).toHaveCount(1);
    });

    await test.step("change the password", async () => {
      expect(await changePassword(page, username, CODE_PASSWORD, NEW_PASSWORD)).toBe(204);
      await signOut(page);
    });

    await test.step("sign in with the new password and a fresh code", async () => {
      await submitLogin(page, username, NEW_PASSWORD);
      await page.waitForURL((url) => url.pathname === CODE_PAGE, SLOW);
      await submitCode(page, await authenticator!.nextCode());
      await page.waitForURL((url) => url.pathname === "/");
      await expect(page.locator(SIGN_OUT)).toHaveCount(1);
    });

    await test.step("change the password back", async () => {
      expect(await changePassword(page, username, NEW_PASSWORD, CODE_PASSWORD)).toBe(204);
    });

    await test.step("switch two-factor off with a code", async () => {
      await page.goto("/auth/totp");
      await page.locator("#totp-disable-code").fill(await authenticator!.nextCode());
      await page.getByRole("button", { name: "Disable", exact: true }).click();
      await page.waitForURL((url) => url.searchParams.get("disable") === "off");
      await expect(page.locator("main [role=status]")).toContainText("disabled");
      await expect(page.getByRole("button", { name: "Generate a setup code" })).toBeVisible();
    });

    finished = true;
  } finally {
    await restore(request, username, authenticator, finished);
  }
});
