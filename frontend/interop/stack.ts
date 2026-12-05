// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

/**
 * What the interop scripts share: acting as a member's browser against
 * the chat interop stack, setting chat up as the page does, and the
 * member's chat WebSocket.
 *
 * Needs NOOMBAT_URL and CHAT_DOMAIN.
 */

import { vi } from "vitest";
import { decryptBlob, fetchBlob, type CredentialBlob } from "../src/chat/blob";
import type { SendFrame } from "../src/chat/outgoing";
import { provisionChat } from "../src/chat/provision";
import { holdBearer } from "../src/chat/session";

export function need(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is not set`);
  return value;
}

const realFetch = globalThis.fetch;

export interface Member {
  token: string;
  address: string;
  blob: CredentialBlob;
}

export interface ServerMsg {
  type: string;
  uid?: number;
  from?: string;
  body_b64?: string;
  autocrypt_header_b64?: string | null;
  timestamp?: number;
  /** For `batch_end`, the newest UID looked at, and whether any is past it. */
  through_uid?: number;
  more?: boolean;
  /** For `acked`, the messages marked as seen. */
  uids?: number[];
  /** For `sent`, and an error that answers a send, the send's own name. */
  client_id?: string;
  message?: string;
}

export const bytes = (b64: string): Uint8Array =>
  Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));

/** Act as the browser of the member `token` signs in: the page's relative
 *  URLs reach the instance, and the session is theirs. */
export function signInAs(token: string): void {
  holdBearer(token);
  vi.stubGlobal("fetch", (url: string, init?: RequestInit) =>
    realFetch(new URL(url, need("NOOMBAT_URL")), init),
  );
}

/** Provision `name` as the chat page's setup does, with a blob key of its
 *  own and the member's auth key, and read back what was stored. */
export async function provision(name: string, token: string, authKey: string): Promise<Member> {
  signInAs(token);
  const blobKey = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, [
    "encrypt",
    "decrypt",
  ]);
  const provisioned = await provisionChat(blobKey, authKey);
  if (provisioned.status !== "set_up")
    throw new Error(`${name} was not set up: ${provisioned.status}`);
  const address = `${name}@${need("CHAT_DOMAIN")}`;
  const stored = await fetchBlob();
  if (stored.status !== "ok") throw new Error(`${name}'s blob was not stored: ${stored.status}`);
  return { token, address, blob: await decryptBlob(blobKey, stored.data, address) };
}

/** What {@link chatSocket} needs of a member. */
export interface Signed {
  token: string;
  address: string;
  blob: Pick<CredentialBlob, "chatmailPassword">;
}

/** The member's chat WebSocket, signed in to their Chatmail account. */
export async function chatSocket(member: Signed) {
  const url = new URL("/api/v1/chat/ws", need("NOOMBAT_URL"));
  url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
  // Node's WebSocket takes headers, which a browser sends as the cookie.
  const init = { headers: { Cookie: `__Host-noombat_session=${member.token}` } };
  const ws = new WebSocket(url, init as unknown as string[]);
  const received: ServerMsg[] = [];
  ws.onmessage = (event) => received.push(JSON.parse(String(event.data)) as ServerMsg);
  await new Promise((resolve, reject) => {
    ws.onopen = resolve;
    ws.onerror = () => reject(new Error(`the chat WebSocket did not open for ${member.address}`));
  });
  const send = (msg: object): void => ws.send(JSON.stringify(msg));
  async function waitFor(found: (msg: ServerMsg) => boolean, ms = 15_000): Promise<ServerMsg> {
    // Only what arrives from now on, each once and in order: an earlier
    // error must not end a later wait.
    let at = received.length;
    for (const end = Date.now() + ms; Date.now() < end;) {
      for (; at < received.length; at++) {
        const msg = received[at];
        if (found(msg)) return msg;
        if (msg.type === "error") throw new Error(`the server answered: ${msg.message}`);
      }
      await new Promise((resolve) => setTimeout(resolve, 200));
    }
    throw new Error(`nothing arrived for ${member.address}: ${JSON.stringify(received)}`);
  }
  /** The next batch of messages to end from now on, or the next that holds
   *  one `holding` finds, with its end. */
  async function nextBatch(
    holding?: (msg: ServerMsg) => boolean,
    ms = 15_000,
  ): Promise<{ messages: ServerMsg[]; throughUid: number; more: boolean }> {
    let messages: ServerMsg[] = [];
    const end = await waitFor((msg) => {
      if (msg.type === "message") messages.push(msg);
      if (msg.type !== "batch_end") return false;
      if (!holding || messages.some(holding)) return true;
      messages = [];
      return false;
    }, ms);
    if (end.through_uid === undefined || end.more === undefined)
      throw new Error(`an incomplete batch_end: ${JSON.stringify(end)}`);
    return { messages, throughUid: end.through_uid, more: end.more };
  }
  /** Send `frame`, and wait until the server says the relay took it. */
  async function deliver(frame: SendFrame, ms = 15_000): Promise<void> {
    const sent = waitFor((m) => m.type === "sent" && m.client_id === frame.client_id, ms);
    send(frame);
    await sent;
  }
  send({ type: "auth", password: member.blob.chatmailPassword });
  await waitFor((m) => m.type === "ready");
  return { send, waitFor, nextBatch, deliver, close: () => ws.close() };
}
