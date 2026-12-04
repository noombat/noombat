// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

/**
 * Credential blob encryption and decryption.
 *
 * The blob contains the Chatmail password and the OpenPGP key pair. It is
 * encrypted with an AES-256-GCM key derived from the user's Noombat
 * password via the split key derivation chain:
 * PBKDF2 to HKDF-Expand("noombat-chat-crypto"). The peer state and the
 * history key are sealed under the same key in columns of their own
 * (`sealed.ts`).
 *
 * The encrypted blob is stored server-side in `actors.chatmail_cred`
 * (BYTEA). The server cannot decrypt it.
 *
 * Wire format: `iv (12 bytes) || ciphertext || tag (16 bytes)`
 * (AES-GCM output from Web Crypto; the tag is appended automatically).
 */

import { CHAT_REVISION_HEADER, CHAT_SETUP_HEADER, openBytes, sealBytes } from "./sealed";
import { authHeaders } from "./session";

/** The plaintext contents of the credential blob. */
export interface CredentialBlob {
  /** The Chatmail IMAP/SMTP password. */
  chatmailPassword: string;
  /** The OpenPGP private key bytes (base64-encoded). */
  privateKeyB64: string;
  /** The OpenPGP public key bytes (base64-encoded). */
  publicKeyB64: string;
}

/**
 * The AAD (Additional Authenticated Data) binds the ciphertext to the
 * owner's Chatmail address, preventing a blob-swapping attack in which a
 * compromised server substitutes one user's encrypted blob for another's.
 */
function aad(chatmailAddr: string): string {
  return `noombat-chatmail-cred:${chatmailAddr}`;
}

/**
 * Encrypt a credential blob with the given AES-GCM key.
 *
 * Returns the raw bytes (`iv || ciphertext || tag`) suitable for storage
 * in the `chatmail_cred` BYTEA column. `chatmailAddr` is bound as AAD.
 */
export async function encryptBlob(
  blobKey: CryptoKey,
  blob: CredentialBlob,
  chatmailAddr: string,
): Promise<Uint8Array> {
  return sealBytes(blobKey, new TextEncoder().encode(JSON.stringify(blob)), aad(chatmailAddr));
}

/**
 * Decrypt a credential blob with the given AES-GCM key.
 *
 * `encrypted` is the raw bytes from the `chatmail_cred` column
 * (`iv || ciphertext || tag`). `chatmailAddr` is the AAD and must match
 * the value used to encrypt. Any field besides the three a blob holds is
 * left out.
 */
export async function decryptBlob(
  blobKey: CryptoKey,
  encrypted: Uint8Array,
  chatmailAddr: string,
): Promise<CredentialBlob> {
  const plaintext = await openBytes(blobKey, encrypted, aad(chatmailAddr));
  const { chatmailPassword, privateKeyB64, publicKeyB64 } = JSON.parse(
    new TextDecoder().decode(plaintext),
  ) as CredentialBlob;
  return { chatmailPassword, privateKeyB64, publicKeyB64 };
}

// ..... Server round-trips .....

/**
 * How storing the blob ended. `"superseded"`: a newer setup, in another
 * tab or on another device, has replaced the one it belongs to, so it
 * holds a relay password that no longer works.
 */
export type StoreBlobResult = "stored" | "superseded" | "failed";

/**
 * Store the encrypted blob on the server, for chat setup `setup`, over
 * `revision`, the revision read or the one setting up answered.
 *
 * `PUT /api/v1/me/chatmail_cred` with the raw bytes as the body.
 */
export async function storeBlob(
  encrypted: Uint8Array,
  setup: number,
  revision: number,
): Promise<StoreBlobResult> {
  // The `as ArrayBuffer` assertion is safe: the Uint8Array produced
  // by Web Crypto (AES-GCM) is always backed by an ArrayBuffer, not
  // a SharedArrayBuffer. TypeScript 5.7+ models Uint8Array as
  // Uint8Array<ArrayBufferLike>, which is not assignable to BlobPart
  // due to the SharedArrayBuffer half of the union.
  const resp = await fetch("/api/v1/me/chatmail_cred", {
    method: "PUT",
    headers: authHeaders({
      "Content-Type": "application/octet-stream",
      [CHAT_SETUP_HEADER]: String(setup),
      [CHAT_REVISION_HEADER]: String(revision),
    }),
    body: new Blob([encrypted.buffer as ArrayBuffer]),
  });
  if (resp.ok) return "stored";
  return resp.status === 409 ? "superseded" : "failed";
}

/**
 * Discriminated result type for {@link fetchBlob}.
 *
 * - `"ok"`: the blob was retrieved successfully, with the number of the
 *   setup it belongs to, which every later write must name.
 * - `"not_provisioned"`: HTTP 404; the blob does not exist (chat
 *   has not been provisioned).
 * - `"auth_error"`: HTTP 401 or 403; the access token has expired
 *   or is invalid.
 * - `"error"`: any other non-success HTTP status.
 */
export type FetchBlobResult =
  | { status: "ok"; data: Uint8Array; setup: number }
  | { status: "not_provisioned" }
  | { status: "auth_error" }
  | { status: "error"; httpStatus: number };

/**
 * Retrieve the encrypted blob from the server.
 *
 * `GET /api/v1/me/chatmail_cred` returns the raw bytes on success.
 * The caller receives a discriminated result so that "token expired"
 * (401/403), "blob absent" (404), and other failures are
 * distinguishable.
 */
export async function fetchBlob(): Promise<FetchBlobResult> {
  const resp = await fetch("/api/v1/me/chatmail_cred", {
    headers: authHeaders(),
  });

  if (resp.ok) {
    // Digits only: `Number` reads a missing or empty header as 0.
    const header = resp.headers.get(CHAT_SETUP_HEADER) ?? "";
    const setup = /^[0-9]{1,15}$/.test(header) ? Number(header) : NaN;
    if (Number.isNaN(setup)) return { status: "error", httpStatus: resp.status };
    const buf = await resp.arrayBuffer();
    return { status: "ok", data: new Uint8Array(buf), setup };
  }

  if (resp.status === 404) {
    return { status: "not_provisioned" };
  }

  if (resp.status === 401 || resp.status === 403) {
    return { status: "auth_error" };
  }

  return { status: "error", httpStatus: resp.status };
}
