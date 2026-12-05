// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

/**
 * What the chat page sends the server for one message: the text under its
 * real headers, the sender's key among them, encrypted to the recipient,
 * the outer date and the message id the protected headers name. As with
 * Delta Chat, the key travels only inside the encryption.
 */

import { encryptMessage } from "./crypto";
import { buildMessage, chooseOuterDate, newMessageId } from "./mime";
import { uint8ToBase64 } from "./provision";

/** The `send` message the page writes to the chat socket. */
export interface SendFrame {
  type: "send";
  /** The page's own name for this send, under which the server answers. */
  client_id: string;
  to: string;
  body_b64: string;
  outer_date: number;
  /** The `Message-ID`, without angle brackets. */
  message_id: string;
}

export interface Compose {
  from: string;
  to: string;
  text: string;
  recipientKey: Uint8Array;
  privateKey: Uint8Array;
  /** The sender's public key, or `null` when the page holds none. */
  publicKey: Uint8Array | null;
  /** The time of sending, in Unix seconds. */
  now: number;
}

/** The `send` frame for `message`, under a new name each time. */
export async function composeSend(message: Compose): Promise<SendFrame> {
  const autocrypt =
    message.publicKey && message.publicKey.length > 0
      ? `addr=${message.from}; prefer-encrypt=mutual; keydata=${uint8ToBase64(message.publicKey)}`
      : null;
  const outerDate = chooseOuterDate(message.now);
  const messageId = newMessageId();
  const plain = buildMessage({
    from: message.from,
    to: message.to,
    messageId,
    text: message.text,
    autocrypt,
    date: message.now,
    outerDate,
  });
  const cipher = await encryptMessage(message.recipientKey, message.privateKey, plain);
  return {
    type: "send",
    client_id: crypto.randomUUID(),
    to: message.to,
    body_b64: uint8ToBase64(cipher),
    outer_date: outerDate,
    message_id: messageId,
  };
}
