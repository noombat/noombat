// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

/**
 * Known answers for the password key derivation, and what the login and
 * step-up forms do with the keys.
 *
 * The server keeps only a hash of the login key, and the chat credential
 * blob is sealed under the chat key. A change to the iteration count, the
 * salt, an HKDF label or an output length therefore locks out every
 * password account and leaves every stored blob unreadable, and nothing
 * else fails when it happens. The expected values were computed apart from
 * this module, with Node's own PBKDF2, HKDF and AES-GCM.
 */

import { readFileSync } from "node:fs";
import { describe, it, expect, vi } from "vitest";

// auth.ts registers a DOMContentLoaded listener when it loads, and these
// suites run under Node, which has no document.
vi.stubGlobal("document", { addEventListener: () => undefined });
const {
  afterLogin,
  deriveAuthKey,
  deriveBlobKey,
  deriveBothKeys,
  errorContent,
  sendStepUp,
  stepUpRefusal,
} = await import("./auth");

const PASSWORD = "correct horse battery staple";
// Mixed case, because the salt is the lower-cased username at the domain.
const USERNAME = "Alice";
const DOMAIN = "noombat.example";

// PBKDF2-SHA256 over 600,000 iterations with salt "alice@noombat.example",
// then HKDF-SHA256 with an empty salt and info "noombat-auth", 32 bytes.
const LOGIN_KEY_HEX = "02cddc698fbce782cd4243ebb84449a456eee265cd40b012e99b0781f3d291d7";

// The chat key is not extractable, so it is pinned through one AES-256-GCM
// encryption under it: HKDF info "noombat-chat-crypto", a zero IV, and this
// plaintext. The last 16 bytes are the tag.
const IV = new Uint8Array(12);
const PLAINTEXT = new TextEncoder().encode("noombat known answer");
const SEALED_HEX = "9be9d31a6cea2c2f400f3b3934e1c300b5f532e477e3bccf695e10838ad880c49daaba1c";

function hex(buf: ArrayBuffer): string {
  return Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, "0")).join("");
}

async function sealedUnder(key: CryptoKey): Promise<string> {
  return hex(await crypto.subtle.encrypt({ name: "AES-GCM", iv: IV }, key, PLAINTEXT));
}

describe("password key derivation", () => {
  it("derives the login key sent to the server", async () => {
    expect(await deriveAuthKey(PASSWORD, USERNAME, DOMAIN)).toBe(LOGIN_KEY_HEX);
  });

  it("derives the chat key kept in the browser", async () => {
    const blobKey = await deriveBlobKey(PASSWORD, USERNAME, DOMAIN);
    expect(await sealedUnder(blobKey)).toBe(SEALED_HEX);
  });

  it("derives the same pair in a single pass", async () => {
    const { authKey, blobKey } = await deriveBothKeys(PASSWORD, USERNAME, DOMAIN);
    expect(authKey).toBe(LOGIN_KEY_HEX);
    expect(await sealedUnder(blobKey)).toBe(SEALED_HEX);
  });
});

describe("the chat interop stack's browser members", () => {
  // Their keys are committed beside their passwords, for the stack's seed;
  // the login page derives the keys it sends from the passwords.
  const fixture = readFileSync(
    new URL("../../tests/chat-interop/fixture-credential.sh", import.meta.url),
    "utf8",
  );
  const value = (name: string): string => {
    const found = new RegExp(`^${name}="([^"]*)"$`, "m").exec(fixture);
    if (!found) throw new Error(`${name} is not in fixture-credential.sh`);
    return found[1];
  };

  it.each(["frank", "grace"])("%s signs in with the key the login page derives", async (name) => {
    const upper = name.toUpperCase();
    const derived = await deriveAuthKey(value(`CHAT_${upper}_PASSWORD`), name, "test.local");
    expect(derived, `commit CHAT_${upper}_AUTH_KEY="${derived}"`).toBe(
      value(`CHAT_${upper}_AUTH_KEY`),
    );
  });
});

describe("the end-to-end stack's code-step accounts", () => {
  // The two-factor walkthrough signs in through the login page with one
  // password; the stack seeds the hash of the key it gives each account.
  const stack = readFileSync(new URL("../../scripts/e2e-stack.sh", import.meta.url), "utf8");
  const walkthrough = readFileSync(
    new URL("../../tests/e2e/two-factor.ts", import.meta.url),
    "utf8",
  );
  const password = /^export const CODE_PASSWORD = "([^"]*)";$/m.exec(walkthrough)?.[1];
  const projects = [
    "firefox",
    "chromium",
    "webkit",
    "firefox-mobile",
    "chromium-mobile",
    "webkit-mobile",
  ];

  it.each(projects)(
    "%s's account signs in with the key the login page derives",
    async (project) => {
      if (!password) throw new Error("CODE_PASSWORD is not in tests/e2e/two-factor.ts");
      const name = project.replaceAll("-", "_");
      const variable = `E2E_CODE_${name.toUpperCase()}_AUTH_KEY`;
      const committed = new RegExp(`^${variable}="([^"]*)"$`, "m").exec(stack)?.[1];
      const derived = await deriveAuthKey(password, `e2e_code_${name}`, "localhost");
      expect(derived, `commit ${variable}="${derived}"`).toBe(committed);
    },
  );
});

describe("a login answer", () => {
  it("leads home once signed in", () => {
    expect(afterLogin(200, { access_token: "t" })).toEqual({ go: "/" });
  });

  it("leads a two-factor account to the code page", () => {
    const body = { content: "TOTP code required", "noombat:errorCode": "TOTP_REQUIRED" };
    expect(afterLogin(400, body)).toEqual({ go: "/auth/sign-in/code" });
  });

  it("shows the server's words for any other refusal", () => {
    const body = {
      content: "auth_key must be 64 hex characters",
      "noombat:errorCode": "BAD_REQUEST",
    };
    expect(afterLogin(400, body)).toEqual({ message: "auth_key must be 64 hex characters" });
    expect(afterLogin(429, { content: "try again later" })).toEqual({ message: "try again later" });
    expect(afterLogin(500, null)).toEqual({ message: null });
  });

  it("leaves a refused password to the form's own message", () => {
    expect(afterLogin(403, { content: "forbidden" })).toEqual({ message: null });
  });

  it("is read from the error body's content alone", () => {
    expect(errorContent({ content: "no", summary: "Bad Request" })).toBe("no");
    expect(errorContent({ error: "TOTP code required" })).toBeNull();
    expect(errorContent({ content: "" })).toBeNull();
    expect(errorContent(null)).toBeNull();
  });
});

describe("a step-up form", () => {
  /** A form for `username` holding `fields`, found by their marking attribute. */
  function form(username: string | undefined, fields: Record<string, { value: string }>) {
    return {
      dataset: username === undefined ? {} : { stepUp: username },
      querySelector: (selector: string) => (fields[selector] ?? null) as unknown as Element | null,
    };
  }

  it("sends the key the password gives, never the password", async () => {
    const password = { value: PASSWORD };
    const key = { value: "" };
    const sent: string[] = [];
    const filled = await sendStepUp(
      form(USERNAME, { "[data-step-up-password]": password, "[data-step-up-key]": key }),
      DOMAIN,
      () => sent.push(key.value),
    );
    expect(filled).toBe(true);
    expect(sent).toEqual([LOGIN_KEY_HEX]);
    expect(password.value).toBe("");
  });

  it("sends before it clears the password, which htmx checks as it sends", async () => {
    // The password field is required, and htmx drops a request whose form
    // has an empty required field, saying nothing on the page.
    const password = { value: PASSWORD };
    const key = { value: "" };
    const atSend: string[] = [];
    await sendStepUp(
      form(USERNAME, { "[data-step-up-password]": password, "[data-step-up-key]": key }),
      DOMAIN,
      () => atSend.push(password.value),
    );
    expect(atSend, "the password was cleared before the form was sent").toEqual([PASSWORD]);
    expect(password.value).toBe("");
  });

  it("says a refused password is wrong, and shows the server's words otherwise", () => {
    expect(stepUpRefusal(403, { content: "forbidden" })).toBe("That password is not right.");
    const wrongCode = "That code is not right. Enter the code your authenticator app shows now.";
    expect(stepUpRefusal(400, { content: wrongCode })).toBe(wrongCode);
    expect(stepUpRefusal(500, null)).toBe("That did not work. Please try again.");
  });

  it("sends a form that asks for no password as it is, filling nothing", async () => {
    const key = { value: "" };
    let sent = 0;
    const filled = await sendStepUp(form(USERNAME, { "[data-step-up-key]": key }), DOMAIN, () => {
      sent += 1;
    });
    expect(filled).toBe(false);
    expect(key.value).toBe("");
    expect(sent).toBe(1);
  });
});
