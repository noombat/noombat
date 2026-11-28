// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

/**
 * Client-side split key derivation for Noombat authentication, and the
 * forms that send a password-derived key.
 *
 * Derives a master key from the user's password via PBKDF2-SHA256
 * (600,000 iterations), then splits it into two independent keys
 * via HKDF-Expand:
 *
 * 1. Authentication key ("noombat-auth"): sent to the server,
 *    which stores its Argon2id hash.
 * 2. Blob encryption key ("noombat-chat-crypto"): never leaves
 *    the browser; used to encrypt/decrypt the Chatmail credential
 *    blob.
 *
 * The raw password is never transmitted to the server.
 *
 * The session itself is the server's: signing in sets cookies the script
 * cannot read, and the server renews them on page loads, so nothing here
 * stores a token or refreshes one. A two-factor account's sign-in finishes
 * on the server's code page. A form marked `data-step-up` asks for the
 * password again before a step that adds or removes a way in, and sends
 * only the key derived from it.
 */

import { provisionChat } from "./chat/provision";
import { holdBearer } from "./chat/session";
import { refusalMessage } from "./csrf";
import { showFormAlert as showError } from "./ui/alert";

const PBKDF2_ITERATIONS = 600_000;
const KEY_LENGTH_BYTES = 32;

/** Derive the master key from a password and deterministic salt. */
async function deriveMasterKey(
  password: string,
  username: string,
  domain: string,
): Promise<CryptoKey> {
  const enc = new TextEncoder();
  const salt = enc.encode(`${username.toLowerCase()}@${domain}`);

  const keyMaterial = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, [
    "deriveBits",
  ]);

  const masterBits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt, iterations: PBKDF2_ITERATIONS, hash: "SHA-256" },
    keyMaterial,
    KEY_LENGTH_BYTES * 8,
  );

  return crypto.subtle.importKey("raw", masterBits, "HKDF", false, ["deriveBits"]);
}

/** HKDF-Expand the master key with an info string. */
async function hkdfExpand(masterKey: CryptoKey, info: string): Promise<ArrayBuffer> {
  const enc = new TextEncoder();
  return crypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: new Uint8Array(0),
      info: enc.encode(info),
    },
    masterKey,
    KEY_LENGTH_BYTES * 8,
  );
}

/** Encode an ArrayBuffer as a hex string. */
function bufToHex(buf: ArrayBuffer): string {
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/**
 * Derive the authentication key from a password.
 *
 * Returns a 64-character hex string (32 bytes).
 */
export async function deriveAuthKey(
  password: string,
  username: string,
  domain: string,
): Promise<string> {
  const masterKey = await deriveMasterKey(password, username, domain);
  const authBits = await hkdfExpand(masterKey, "noombat-auth");
  return bufToHex(authBits);
}

/**
 * Derive the blob encryption key from a password.
 *
 * Returns a CryptoKey suitable for AES-GCM encryption/decryption.
 * This key never leaves the browser.
 */
export async function deriveBlobKey(
  password: string,
  username: string,
  domain: string,
): Promise<CryptoKey> {
  const masterKey = await deriveMasterKey(password, username, domain);
  const blobBits = await hkdfExpand(masterKey, "noombat-chat-crypto");
  return crypto.subtle.importKey("raw", blobBits, "AES-GCM", false, ["encrypt", "decrypt"]);
}

/**
 * Derive both the authentication key and the blob encryption key
 * from a single PBKDF2 master-key derivation.
 *
 * Use this when both keys are needed in the same flow (e.g. chat
 * credential provisioning) to avoid paying the 600,000-iteration
 * PBKDF2 cost twice.
 */
export async function deriveBothKeys(
  password: string,
  username: string,
  domain: string,
): Promise<{ authKey: string; blobKey: CryptoKey }> {
  const masterKey = await deriveMasterKey(password, username, domain);

  const authBits = await hkdfExpand(masterKey, "noombat-auth");
  const authKey = bufToHex(authBits);

  const blobBits = await hkdfExpand(masterKey, "noombat-chat-crypto");
  const blobKey = await crypto.subtle.importKey("raw", blobBits, "AES-GCM", false, [
    "encrypt",
    "decrypt",
  ]);

  return { authKey, blobKey };
}

// ..... Form interception .....

/** Extract the instance domain from the page URL. */
function getInstanceDomain(): string {
  return window.location.hostname;
}

/** The page that asks a two-factor account for its code. */
export const CODE_PAGE = "/auth/sign-in/code";

/** The server's own words in an error body, when it sent any. */
export function errorContent(body: unknown): string | null {
  const content = (body as { content?: unknown } | null)?.content;
  return typeof content === "string" && content.length > 0 ? content : null;
}

/**
 * Where a login answer leads: home once signed in, the code page when the
 * account has two-factor sign-in on, or a message, `null` meaning the
 * form's own. A refused password is answered with a bare "forbidden",
 * which the form's own message says better.
 */
export function afterLogin(
  status: number,
  body: unknown,
): { go: string } | { message: string | null } {
  if (status >= 200 && status < 300) return { go: "/" };
  const code = (body as Record<string, unknown> | null)?.["noombat:errorCode"];
  if (status === 400 && code === "TOTP_REQUIRED") return { go: CODE_PAGE };
  if (status === 403) return { message: null };
  return { message: errorContent(body) };
}

/**
 * Intercept the login form: derive the auth key from the password
 * and populate the hidden field before submission.
 */
function setupLoginForm(): void {
  const form = document.getElementById("login-form") as HTMLFormElement | null;
  if (!form) return;

  form.addEventListener("submit", async (e) => {
    e.preventDefault();

    const usernameInput = document.getElementById("login-username") as HTMLInputElement;
    const passwordInput = document.getElementById("login-password") as HTMLInputElement;
    const authKeyInput = document.getElementById("login-auth-key") as HTMLInputElement;

    const username = usernameInput.value.trim();
    const password = passwordInput.value;

    if (!username || !password) return;

    const authKey = await deriveAuthKey(password, username, getInstanceDomain());
    authKeyInput.value = authKey;

    // Clear the raw password from the DOM before submission.
    passwordInput.value = "";

    try {
      const resp = await fetch("/api/v1/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username, auth_key: authKey }),
      });
      const next = afterLogin(resp.status, await resp.json().catch(() => null));
      if ("go" in next) {
        window.location.assign(next.go);
      } else {
        showError(form, next.message ?? "Invalid username or password.");
      }
    } catch {
      showError(form, "Network error. Please try again.");
    }
  });
}

/**
 * Intercept the registration form: validate password confirmation,
 * derive the auth key, and submit.
 */
function setupRegisterForm(): void {
  const form = document.getElementById("register-form") as HTMLFormElement | null;
  if (!form) return;

  form.addEventListener("submit", async (e) => {
    e.preventDefault();

    const usernameInput = document.getElementById("reg-username") as HTMLInputElement;
    const passwordInput = document.getElementById("reg-password") as HTMLInputElement;
    const confirmInput = document.getElementById("reg-password-confirm") as HTMLInputElement;
    const displayNameInput = document.getElementById("reg-display-name") as HTMLInputElement;
    const authKeyInput = document.getElementById("reg-auth-key") as HTMLInputElement;

    const username = usernameInput.value.trim();
    const password = passwordInput.value;
    const confirm = confirmInput.value;

    if (password !== confirm) {
      showError(
        form,
        document.documentElement.dataset.passwordMismatch || "Passwords do not match.",
      );
      return;
    }

    // Derive both the auth key and the blob encryption key from a
    // single PBKDF2 pass so we have the blob key available for
    // chat provisioning without paying the 600k-iteration cost
    // twice.
    const { authKey, blobKey } = await deriveBothKeys(password, username, getInstanceDomain());
    authKeyInput.value = authKey;

    // Clear the raw password from the DOM (the local `password`
    // variable still holds the value for the provisioning step).
    passwordInput.value = "";
    confirmInput.value = "";

    const body: Record<string, string> = {
      username,
      auth_key: authKey,
    };
    const displayName = displayNameInput?.value.trim();
    if (displayName) {
      body.display_name = displayName;
    }

    try {
      const resp = await fetch("/api/v1/auth/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });

      if (resp.ok || resp.status === 201) {
        const data = await resp.json();
        // This page carries no CSRF token, so setting chat up below
        // authenticates with the access token the answer carries.
        holdBearer(typeof data.access_token === "string" ? data.access_token : null);

        // Provision the Chatmail account and generate the
        // credential blob. This is best-effort: if it fails
        // (Chatmail not configured, network error), the user
        // can set chat up later from the chat page.
        await provisionChat(blobKey, authKey).catch(() => {
          // Non-fatal: account is created, chat is deferred.
        });

        window.location.href = "/";
      } else {
        const data = await resp.json().catch(() => null);
        showError(form, errorContent(data) ?? "Registration failed.");
      }
    } catch {
      showError(form, "Network error. Please try again.");
    }
  });
}

// ..... Step-up forms .....

/** The parts of a step-up form read here. */
export interface StepUpForm {
  dataset: DOMStringMap;
  querySelector(selector: string): Element | null;
}

/**
 * Fill a step-up form's hidden `auth_key` from the password typed into it,
 * as the login form derives its key, then `send` the form and clear the
 * password. The password is cleared only after `send`, because htmx checks
 * the form's fields again as it sends, and the password field is required;
 * it has no name, so it is never part of what is sent. A form that asks
 * for no password is sent with nothing filled, resolving to false.
 */
export async function sendStepUp(
  form: StepUpForm,
  domain: string,
  send: () => void,
): Promise<boolean> {
  const password = form.querySelector("[data-step-up-password]") as HTMLInputElement | null;
  const key = form.querySelector("[data-step-up-key]") as HTMLInputElement | null;
  const username = form.dataset.stepUp;
  if (!password || !key || !username) {
    send();
    return false;
  }
  key.value = await deriveAuthKey(password.value, username, domain);
  send();
  password.value = "";
  return true;
}

/**
 * What to tell a member whose step-up form the server refused: a refused
 * password is answered with a bare "forbidden", and anything else with the
 * server's own words when it sent any.
 */
export function stepUpRefusal(status: number, body: unknown): string {
  if (status === 403) return "That password is not right.";
  return errorContent(body) ?? "That did not work. Please try again.";
}

/** The parts of htmx's `htmx:confirm` detail read here. */
interface HtmxConfirmDetail {
  issueRequest: (skipConfirmation?: boolean) => void;
}

/**
 * Derive the key before each step-up form is sent. An htmx form's request
 * is held at `htmx:confirm` and sent once the key is in; a plain form is
 * submitted again by script. A refusal htmx would not swap in is shown
 * above the form, but for those the page already shows at its top (an
 * ended session, a CSRF refusal).
 */
function setupStepUpForms(): void {
  for (const form of document.querySelectorAll<HTMLFormElement>("form[data-step-up]")) {
    if (!form.querySelector("[data-step-up-password]")) continue;

    if (form.hasAttribute("hx-post")) {
      form.addEventListener("htmx:confirm", (event) => {
        if (event.target !== form) return;
        event.preventDefault();
        const { issueRequest } = (event as CustomEvent<HtmxConfirmDetail>).detail;
        void sendStepUp(form, getInstanceDomain(), () => issueRequest(true));
      });
      form.addEventListener("htmx:responseError", (event) => {
        const xhr = (event as CustomEvent<{ xhr: XMLHttpRequest }>).detail.xhr;
        if (refusalMessage(xhr) !== null) return;
        let body: unknown = null;
        try {
          body = JSON.parse(xhr.responseText);
        } catch {
          // Not an error document: the fallback says all there is.
        }
        showError(form, stepUpRefusal(xhr.status, body));
      });
      continue;
    }

    form.addEventListener("submit", (event) => {
      event.preventDefault();
      void sendStepUp(form, getInstanceDomain(), () => form.submit());
    });
  }
}

// ..... Initialisation .....

document.addEventListener("DOMContentLoaded", () => {
  setupLoginForm();
  setupRegisterForm();
  setupStepUpForms();
});
