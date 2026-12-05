// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

/**
 * A received message opened: decrypted, its inner message read, the
 * Autocrypt header it brings applied to the peer state, and its signature
 * checked against the key then held for the sender.
 */

import {
  PeerStateTable,
  parseAutocryptHeader,
  type AutocryptHeader,
  type UpdateResult,
} from "./autocrypt";
import { checkPublishedKey, decryptAndVerify, decryptMessage } from "./crypto";
import { applicableAutocrypt, readMessage } from "./mime";

export interface Arrived {
  from: string;
  ciphertext: Uint8Array;
  /** The base64 Autocrypt header value found outside the encryption. */
  autocryptB64: string | null;
  /** When the relay received it, in Unix seconds. */
  timestamp: number;
}

export interface Opened {
  /** The text to show; `null` when the message was not decrypted. */
  text: string | null;
  signatureVerified: boolean | null;
  /** What its Autocrypt header did to the peer state. */
  update: UpdateResult;
}

/** Whether two byte arrays hold the same bytes. */
function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((byte, i) => byte === b[i]);
}

/** The Autocrypt header in `b64`, or `null` for none that reads. */
function outerHeader(b64: string | null): AutocryptHeader | null {
  if (!b64) return null;
  try {
    return parseAutocryptHeader(
      new TextDecoder().decode(Uint8Array.from(atob(b64), (c) => c.charCodeAt(0))),
    );
  } catch {
    return null;
  }
}

/**
 * Open `message` with `privateKey`, if there is one, and apply the
 * Autocrypt header it brings to `peers`: one among its protected headers,
 * else the one outside, and only when its key passes the check a published
 * key does, for the sender's address. Its signature is checked against the
 * key held for the sender before, and again against a key the message
 * itself brought, first or in place of another.
 */
export async function openMessage(
  privateKey: Uint8Array | null,
  peers: PeerStateTable | null,
  message: Arrived,
): Promise<Opened> {
  const held = (): Uint8Array | null => peers?.getPublicKey(message.from) ?? null;
  let autocrypt = outerHeader(message.autocryptB64);
  let text: string | null = null;
  let signatureVerified: boolean | null = null;
  const checkedWith = held();

  if (privateKey) {
    try {
      let decrypted: string;
      if (checkedWith) {
        try {
          const result = await decryptAndVerify(privateKey, checkedWith, message.ciphertext);
          decrypted = result.plaintext;
          signatureVerified = result.signatureVerified;
        } catch {
          // The held key may not read; open the message anyway, so that a
          // key it brings can replace that one and be checked below.
          decrypted = new TextDecoder().decode(
            await decryptMessage(privateKey, message.ciphertext),
          );
          signatureVerified = false;
        }
      } else {
        decrypted = new TextDecoder().decode(await decryptMessage(privateKey, message.ciphertext));
      }
      // The text of a MIME message, or the whole of one sent without headers.
      const inner = readMessage(decrypted);
      text = inner ? inner.text : decrypted;
      autocrypt = applicableAutocrypt(autocrypt, inner, message.from);
    } catch {
      text = null;
    }
  }

  if (autocrypt && !(await checkPublishedKey(autocrypt.publicKey, message.from))) {
    autocrypt = null;
  }
  let update: UpdateResult = { mutated: false, keyChanged: false };
  if (peers && autocrypt) {
    try {
      update = peers.update({
        from: message.from,
        effectiveDate: message.timestamp,
        autocryptHeader: autocrypt,
      });
    } catch {
      // Best-effort: the peer state keeps what it held.
    }
  }

  const heldNow = held();
  if (privateKey && text !== null && heldNow && !(checkedWith && sameBytes(checkedWith, heldNow))) {
    try {
      signatureVerified = (await decryptAndVerify(privateKey, heldNow, message.ciphertext))
        .signatureVerified;
    } catch {
      signatureVerified = false;
    }
  }
  return { text, signatureVerified, update };
}

/**
 * A queue that runs each task once every earlier one has settled. Received
 * messages go through it in the order they arrived, since the key a
 * signature is checked against is the one the earlier messages left.
 */
export function inOrder(): (task: () => Promise<void> | void) => Promise<void> {
  let queue: Promise<unknown> = Promise.resolve();
  return (task) => {
    const run = queue.then(task);
    queue = run.catch(() => undefined);
    return run;
  };
}
