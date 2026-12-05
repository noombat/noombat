// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

import { beforeAll, describe, expect, it } from "vitest";
import { decryptAndVerify, generateKeyPair, type KeyPair } from "./crypto";
import { isMessageId, mailDate, OUTER_DATE_SPREAD_SECS, readMessage } from "./mime";
import { composeSend } from "./outgoing";
import { uint8ToBase64 } from "./provision";

const ALICE = "alice@chat.example";
const BOB = "bob@chat.example";
/** Tuesday 1 December 2026, 08:09:10 UTC: a day the server writes unpadded. */
const NOW = Date.UTC(2026, 11, 1, 8, 9, 10) / 1000;

let alice: KeyPair;
let bob: KeyPair;

beforeAll(async () => {
  alice = await generateKeyPair(ALICE);
  bob = await generateKeyPair(BOB);
});

/** The frame's message decrypted by Bob and checked against Alice's key. */
async function opened(body: string): Promise<{ text: string; verified: boolean | null }> {
  const ciphertext = Uint8Array.from(atob(body), (c) => c.charCodeAt(0));
  const result = await decryptAndVerify(bob.privateKey, alice.publicKey, ciphertext);
  return { text: result.plaintext, verified: result.signatureVerified };
}

/** The unfolded value of the first `name` field in a header block. */
function field(message: string, name: string): string | null {
  const head = message.split(/\r?\n\r?\n/)[0].replace(/\r?\n /g, " ");
  const line = head.split(/\r?\n/).find((l) => l.startsWith(`${name}: `));
  return line === undefined ? null : line.slice(name.length + 2);
}

describe("composeSend", () => {
  const compose = (publicKey: Uint8Array | null) =>
    composeSend({
      from: ALICE,
      to: BOB,
      text: "Olá, Bob.\nSecond line.",
      recipientKey: bob.publicKey,
      privateKey: alice.privateKey,
      publicKey,
      now: NOW,
    });

  it("sends the text under its real headers, the key inside only", async () => {
    const frame = await compose(alice.publicKey);
    expect(Object.keys(frame).sort()).toEqual([
      "body_b64",
      "client_id",
      "message_id",
      "outer_date",
      "to",
      "type",
    ]);
    expect(frame.type).toBe("send");
    expect(frame.to).toBe(BOB);
    const { text, verified } = await opened(frame.body_b64);
    expect(verified).toBe(true);
    expect(field(text, "From")).toBe(`<${ALICE}>`);
    expect(field(text, "To")).toBe(`<${BOB}>`);
    expect(field(text, "Date")).toBe("Tue, 1 Dec 2026 08:09:10 +0000");
    expect(text).toContain('protected-headers="v1"; hp="cipher"');
    expect(field(text, "Chat-Version")).toBe("1.0");
    const keydata = uint8ToBase64(alice.publicKey);
    const autocrypt = `addr=${ALICE}; prefer-encrypt=mutual; keydata=${keydata}`;
    const inner = readMessage(text);
    expect(inner?.text.replace(/\r\n/g, "\n")).toBe("Olá, Bob.\nSecond line.");
    // Autocrypt readers drop the spaces the key data is split by.
    const unsplit = (value: string) =>
      value.replace(/keydata=(.*)$/, (_, k: string) => `keydata=${k.replace(/ /g, "")}`);
    expect(inner?.autocrypt.map(unsplit)).toEqual([autocrypt]);
  });

  it("names in HP-Outer the outer date it sends, within six days before sending", async () => {
    for (let i = 0; i < 20; i++) {
      const frame = await compose(alice.publicKey);
      expect(frame.outer_date).toBeLessThanOrEqual(NOW);
      expect(frame.outer_date).toBeGreaterThan(NOW - OUTER_DATE_SPREAD_SECS);
      const { text } = await opened(frame.body_b64);
      const outer = text
        .split(/\r?\n/)
        .find((l) => l.startsWith("HP-Outer: Date: "))
        ?.slice("HP-Outer: Date: ".length);
      expect(outer).toBe(mailDate(frame.outer_date));
    }
  });

  it("names inside, and sends the server, one fresh message id of Delta Chat's form", async () => {
    const first = await compose(alice.publicKey);
    const second = await compose(alice.publicKey);
    for (const frame of [first, second]) {
      expect(isMessageId(frame.message_id)).toBe(true);
      const { text } = await opened(frame.body_b64);
      expect(field(text, "Message-ID")).toBe(`<${frame.message_id}>`);
      expect(text.split(/\r?\n/)).toContain(`HP-Outer: Message-ID: <${frame.message_id}>`);
    }
    expect(first.message_id).not.toBe(second.message_id);
  });

  it("names each send with a new UUID, which is in neither message", async () => {
    const first = await compose(alice.publicKey);
    const second = await compose(alice.publicKey);
    for (const frame of [first, second]) {
      expect(frame.client_id).toMatch(
        /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
      );
      expect(frame.message_id).not.toContain(frame.client_id);
      expect((await opened(frame.body_b64)).text).not.toContain(frame.client_id);
    }
    expect(first.client_id).not.toBe(second.client_id);
  });

  it("sends no Autocrypt header without a public key", async () => {
    const frame = await compose(null);
    const { text } = await opened(frame.body_b64);
    expect(field(text, "Autocrypt")).toBeNull();
    expect(readMessage(text)?.autocrypt).toEqual([]);
  });
});

describe("mailDate", () => {
  it("writes the day unpadded, as the server writes the outer Date", () => {
    expect(mailDate(NOW)).toBe("Tue, 1 Dec 2026 08:09:10 +0000");
    expect(mailDate(NOW + 10 * 86400)).toBe("Fri, 11 Dec 2026 08:09:10 +0000");
    // The instant the server's own test writes as its outer Date.
    expect(mailDate(1_799_485_200)).toBe("Sat, 9 Jan 2027 09:00:00 +0000");
  });
});
