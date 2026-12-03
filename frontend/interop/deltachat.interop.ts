// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

/**
 * The web member's half of a round trip with Delta Chat, against the chat
 * interop stack. Run by `tests/chat-interop/run.sh` (check 20), whose
 * `deltachat-probe.py` is the other half: it signs Delta Chat in to a
 * mailbox on the relay and leaves its vCard, with its key, in
 * DELTACHAT_DIR. carol writes to it with the page's own modules, as the
 * page composes a message, and records what she sent; the probe checks
 * what Delta Chat shows and replies; carol opens the reply as the page
 * does, holding no key for Delta Chat but the one its reply brings.
 *
 * Needs DELTACHAT_DIR, NOOMBAT_URL, CHAT_DOMAIN, CAROL_TOKEN and
 * CAROL_AUTH_KEY; skipped without DELTACHAT_DIR, as when check 17 runs
 * every script here.
 */

import { existsSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { expect, it } from "vitest";
import { PeerStateTable } from "../src/chat/autocrypt";
import { openMessage } from "../src/chat/incoming";
import { composeSend } from "../src/chat/outgoing";
import { bytes, chatSocket, need, provision, type ServerMsg } from "./stack";

const DIR = process.env.DELTACHAT_DIR;

/** What carol writes: several lines, letters outside ASCII, a lone `-- `
 *  that Delta Chat would take as the start of a footer unless escaped,
 *  and lines that it would cut or take as a quote in classic email. */
const TEXT = [
  "Olá, Delta Chat: ç, ü, 中文 ✓",
  "-- ",
  "a line after a lone marker, which is no footer",
  "-- a typed line, not a footer",
  "---",
  "below a rule",
  "=====",
  "> a line that is no quote",
].join("\n");

/** The contents of `path` once it exists, within `ms`. */
async function whenWritten(path: string, ms: number): Promise<string> {
  for (const end = Date.now() + ms; Date.now() < end;) {
    if (existsSync(path)) return readFileSync(path, "utf-8");
    await new Promise((resolve) => setTimeout(resolve, 500));
  }
  throw new Error(`${path} was not written within ${ms / 1000} s`);
}

/** Write `text` to `path` so that a reader never sees it half written. */
function writeWhole(path: string, text: string): void {
  writeFileSync(`${path}.partial`, text);
  renameSync(`${path}.partial`, path);
}

/** The address and key in a vCard Delta Chat made. */
function fromVcard(vcard: string): { address: string; key: Uint8Array } {
  const lines = vcard.replace(/\r?\n[ \t]/g, "").split(/\r?\n/);
  const address = lines.find((l) => /^EMAIL[;:]/.test(l))?.replace(/^[^:]*:/, "");
  const key = lines
    .find((l) => l.startsWith("KEY"))
    ?.match(/data:application\/pgp-keys;base64\\?,(.+)$/)?.[1];
  if (!address || !key) throw new Error(`no address or key in the vCard: ${vcard}`);
  return { address, key: bytes(key) };
}

it.runIf(DIR)(
  "carol and Delta Chat 2.69 each read what the other writes",
  async () => {
    const dir = DIR!;
    const carol = await provision("carol", need("CAROL_TOKEN"), need("CAROL_AUTH_KEY"));
    const deltachat = fromVcard(await whenWritten(join(dir, "deltachat.vcf"), 120_000));

    const socket = await chatSocket(carol);
    const now = Math.floor(Date.now() / 1000);
    const frame = await composeSend({
      from: carol.address,
      to: deltachat.address,
      text: TEXT,
      recipientKey: deltachat.key,
      privateKey: bytes(carol.blob.privateKeyB64),
      publicKey: bytes(carol.blob.publicKeyB64),
      now,
    });
    socket.send(frame);
    await socket.waitFor((m) => m.type === "sent", 30_000);
    writeWhole(
      join(dir, "sent.json"),
      JSON.stringify({
        from: carol.address,
        text: TEXT,
        sent_at: now,
        message_id: frame.message_id,
      }),
    );

    // Delta Chat's reply, pushed to the open session or found by a fetch.
    const fromDeltachat = (m: ServerMsg): boolean =>
      m.type === "message" && m.from === deltachat.address;
    const arriving = socket.waitFor(fromDeltachat, 180_000);
    socket.send({ type: "fetch", since_uid: 0 });
    const reply = await arriving;
    socket.close();
    const expected = JSON.parse(await whenWritten(join(dir, "reply.json"), 30_000)) as {
      text: string;
    };
    if (!reply.body_b64 || !reply.from)
      throw new Error(`an incomplete reply: ${JSON.stringify(reply)}`);

    const peers = new PeerStateTable();
    const opened = await openMessage(bytes(carol.blob.privateKeyB64), peers, {
      from: reply.from,
      ciphertext: bytes(reply.body_b64),
      autocryptB64: reply.autocrypt_header_b64 ?? null,
      timestamp: reply.timestamp ?? now,
    });
    expect(opened.text).toBe(expected.text);
    expect(opened.signatureVerified).toBe(true);
    // The key its reply brought is the one its vCard carries.
    expect(peers.getPublicKey(deltachat.address)).toEqual(deltachat.key);
  },
  300_000,
);
