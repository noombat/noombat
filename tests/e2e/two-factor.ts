// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

// The two-factor walkthrough's accounts, and what it computes in Node that
// a member's browser and authenticator app would: the auth key a password
// gives, as frontend/src/auth.ts derives it, and the six-digit codes, as
// RFC 6238 defines them with the server's parameters (HMAC-SHA1, 30-second
// steps).

import { createHmac, hkdfSync, pbkdf2Sync } from "node:crypto";

/**
 * The password of every code-step account. scripts/e2e-stack.sh and
 * ci-e2e.yml seed each account with the Argon2id hash of the key it gives,
 * which crates/noombat-identity/tests/interop_fixture.rs and
 * frontend/src/auth.spec.ts pin.
 */
export const CODE_PASSWORD = "e2e-code-step-password";

/**
 * The account the walkthrough uses in the browser project `project`: one
 * each, since projects run at once and each switches its account's
 * two-factor sign-in on and off.
 */
export function codeAccount(project: string): string {
  return `e2e_code_${project.replaceAll("-", "_")}`;
}

/** The auth key `password` gives `username` on `domain`, as the login page derives it. */
export function deriveAuthKey(password: string, username: string, domain: string): string {
  const salt = `${username.toLowerCase()}@${domain}`;
  const master = pbkdf2Sync(password, salt, 600_000, 32, "sha256");
  return Buffer.from(hkdfSync("sha256", master, Buffer.alloc(0), "noombat-auth", 32)).toString(
    "hex",
  );
}

const STEP_SECS = 30;

function base32(secret: string): Buffer {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const char of secret.toUpperCase().replace(/[\s=]/g, "")) {
    const value = alphabet.indexOf(char);
    if (value < 0) throw new Error(`not base32: ${char}`);
    bits += value.toString(2).padStart(5, "0");
  }
  const bytes = bits.match(/.{8}/g) ?? [];
  return Buffer.from(bytes.map((byte) => parseInt(byte, 2)));
}

/** The code for time step `step` of `secret`, a base32 string. */
export function codeAt(secret: string, step: number): string {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const mac = createHmac("sha1", base32(secret)).update(counter).digest();
  const offset = mac[mac.length - 1] & 0x0f;
  const value = mac.readUInt32BE(offset) & 0x7fffffff;
  return String(value % 1_000_000).padStart(6, "0");
}

function currentStep(): number {
  return Math.floor(Date.now() / 1000 / STEP_SECS);
}

/**
 * An authenticator app for one secret. The server takes a code once, and
 * only for a step later than the last it took, from one step before the
 * current one to one after; so each code here is for a step after every
 * code already given out, waiting for the clock when that step would be
 * too far ahead.
 */
export class Authenticator {
  private lastStep = -1;
  readonly secret: string;

  constructor(secret: string) {
    this.secret = secret;
  }

  /** A code the server has not seen, for a step after every earlier one. */
  async nextCode(): Promise<string> {
    while (currentStep() < this.lastStep) {
      const untilNext = STEP_SECS * 1000 - (Date.now() % (STEP_SECS * 1000));
      await new Promise((resolve) => setTimeout(resolve, untilNext + 250));
    }
    this.lastStep = Math.max(currentStep(), this.lastStep + 1);
    return codeAt(this.secret, this.lastStep);
  }

  /** A six-digit code that no nearby step gives. */
  wrongCode(): string {
    const now = currentStep();
    const right = new Set([-2, -1, 0, 1, 2].map((offset) => codeAt(this.secret, now + offset)));
    let guess = 0;
    while (right.has(String(guess).padStart(6, "0"))) guess += 1;
    return String(guess).padStart(6, "0");
  }
}
