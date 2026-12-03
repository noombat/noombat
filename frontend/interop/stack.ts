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

/** The member's chat WebSocket, signed in to their Chatmail account. */
export async function chatSocket(member: Member) {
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
    // Only what arrives from now on: an earlier error must not end a later wait.
    const from = received.length;
    for (const end = Date.now() + ms; Date.now() < end;) {
      const fresh = received.slice(from);
      const msg = fresh.find(found);
      if (msg) return msg;
      const error = fresh.find((m) => m.type === "error");
      if (error) throw new Error(`the server answered: ${error.message}`);
      await new Promise((resolve) => setTimeout(resolve, 200));
    }
    throw new Error(`nothing arrived for ${member.address}: ${JSON.stringify(received)}`);
  }
  send({ type: "auth", password: member.blob.chatmailPassword });
  await waitFor((m) => m.type === "ready");
  return { send, waitFor, close: () => ws.close() };
}
