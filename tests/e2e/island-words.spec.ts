// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

/**
 * The islands' words come from the server's locale files, rendered into the
 * page in the language it is served in: the editor's placeholder and the
 * chat page's heading, in English and in Portuguese. Each island shows the
 * words its page carries, not words of its own.
 */

import { test, expect } from "@playwright/test";
import { authenticateBrowser, requireSession } from "./session";

const LANGUAGES = [
  {
    language: "en-US",
    heading: "Messages",
    placeholder: "Write Markdown here… Use $…$ for inline math, $$…$$ for display math.",
  },
  {
    language: "pt-BR",
    heading: "Mensagens",
    placeholder:
      "Escreva Markdown aqui… Use $…$ para fórmulas em linha, $$…$$ para fórmulas em destaque.",
  },
];

for (const { language, heading, placeholder } of LANGUAGES) {
  test.describe(language, () => {
    // The browser's language, which it sends as Accept-Language.
    test.use({ locale: language });

    test(`the islands speak ${language}`, async ({ context, page, request }, testInfo) => {
      await authenticateBrowser(context, await requireSession(request, testInfo.workerIndex));
      await page.goto("/compose");
      await expect(page.locator(".noombat-editor textarea").first()).toHaveAttribute(
        "placeholder",
        placeholder,
      );
      await page.goto("/chat");
      await expect(page.locator("#chat-mount h2").first()).toHaveText(heading);
    });
  });
}

test("each island shows the words its page carries", async ({
  context,
  page,
  request,
}, testInfo) => {
  await authenticateBrowser(context, await requireSession(request, testInfo.workerIndex));
  // Each page's words are changed on their way to the browser, so an island
  // that brought words of its own would show those instead.
  await page.route(
    (url) => url.pathname === "/chat" || url.pathname === "/compose",
    async (route) => {
      const response = await route.fetch();
      const body = (await response.text()).replace(/data-strings="[^"]*"/, (words) =>
        words
          // The heading's entry, its quotes escaped as the template escapes them.
          .replace(
            /(heading(?:&#34;|&quot;):(?:&#34;|&quot;))Messages/,
            "$1A heading from the page",
          )
          .replace("Write Markdown here", "A placeholder from the page"),
      );
      const headers = { ...response.headers() };
      delete headers["content-encoding"];
      delete headers["content-length"];
      await route.fulfill({ response, body, headers });
    },
  );
  await page.goto("/compose");
  await expect(page.locator(".noombat-editor textarea").first()).toHaveAttribute(
    "placeholder",
    /^A placeholder from the page… /,
  );
  await page.goto("/chat");
  await expect(page.locator("#chat-mount h2").first()).toHaveText("A heading from the page");
});
