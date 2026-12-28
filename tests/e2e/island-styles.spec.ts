// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

/**
 * The chat and editor islands' stylesheets reach their pages. A script
 * entry does not load its own stylesheet: the server links it, by its
 * hashed name, from Vite's manifest.
 */

import { test, expect } from "@playwright/test";
import { authenticateBrowser, requireSession } from "./session";

test.beforeEach(async ({ context, request }, testInfo) => {
  const token = await requireSession(request, testInfo.workerIndex);
  await authenticateBrowser(context, token);
});

for (const [path, entry] of [
  ["/chat", "chat"],
  ["/compose", "editor"],
  ["/settings/profile", "editor"],
] as const) {
  test(`${path} links the ${entry} island's stylesheet`, async ({ page }) => {
    await page.goto(path);
    const link = page.locator(`link[rel="stylesheet"][href^="/assets/${entry}-"]`);
    await expect(link).toHaveCount(1);
    // Loaded and parsed, not only named: a missing or refused file
    // leaves the link without rules.
    const rules = await link.evaluate(
      (element) => (element as HTMLLinkElement).sheet?.cssRules.length ?? 0,
    );
    expect(rules, `${path}: the ${entry} stylesheet has no rules`).toBeGreaterThan(0);
  });
}

// The contact list is a drawer on a narrow screen. It is positioned from
// the side the text starts, so its closed state must slide it off that
// side in both directions. The chat shows it only once set up, which this
// stack cannot do, so the test measures a stand-in under the page's own
// built stylesheet.
for (const dir of ["ltr", "rtl"] as const) {
  test(`the chat's contact drawer hides off the start side, ${dir}`, async ({ page }) => {
    await page.setViewportSize({ width: 360, height: 640 });
    await page.goto("/chat");
    await expect(page.locator('link[rel="stylesheet"][href^="/assets/chat-"]')).toHaveCount(1);
    const { width, outer, closed, open } = await page.evaluate((direction) => {
      document.documentElement.dir = direction;
      const measure = (className: string) => {
        const aside = document.createElement("aside");
        aside.className = className;
        document.body.append(aside);
        const box = aside.getBoundingClientRect();
        aside.remove();
        return { left: box.left, right: box.right };
      };
      return {
        // Without the scrollbar, and with it, which a right-to-left page
        // may put on the left.
        width: document.documentElement.clientWidth,
        outer: window.innerWidth,
        closed: measure("noombat-chat__contacts"),
        open: measure("noombat-chat__contacts noombat-chat__contacts--open"),
      };
    }, dir);
    if (dir === "ltr") {
      expect(closed.right, "closed, it still shows at the left").toBeLessThanOrEqual(0.5);
    } else {
      expect(closed.left, "closed, it still shows at the right").toBeGreaterThanOrEqual(
        width - 0.5,
      );
    }
    expect(open.left, "open, it starts off the screen").toBeGreaterThanOrEqual(-0.5);
    expect(open.right, "open, it ends off the screen").toBeLessThanOrEqual(outer + 0.5);
  });
}

test("an asset keeps its year's caching when a member fetches it", async ({ page }) => {
  // The session's `private, no-store` covers what a route leaves open, and
  // `/assets` says how its files are cached.
  await page.goto("/chat");
  const href = await page
    .locator('link[rel="stylesheet"][href^="/assets/chat-"]')
    .getAttribute("href");
  const res = await page.request.get(href ?? "");
  expect(res.ok()).toBeTruthy();
  expect(res.headers()["cache-control"]).toBe("public, max-age=31536000, immutable");
});
