// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

/**
 * First contact between two members who use only the web client, against
 * the chat interop stack. Run by `tests/chat-interop/run.sh`, not by the
 * unit tests.
 *
 * The web client's own modules provision both members and publish their
 * keys. carol writes first: she names dave by handle, and the page's own
 * resolver finds his address and the key his instance publishes. She sends
 * over the chat WebSocket a message the page composes, her key only among
 * its protected headers; dave fetches it there with no Autocrypt header
 * outside, and opens it as the page does: decrypted, her key taken from
 * inside, her signature verified against it. Her second message reaches
 * his open session with nothing asked, and asking after it returns
 * an empty batch. The page's wiring around these modules is not run here.
 *
 * Needs NOOMBAT_URL, NOOMBAT_DOMAIN (the instance's, for handles),
 * CHAT_DOMAIN, and for carol and dave a session token
 * and the auth key their password gives: CAROL_TOKEN, CAROL_AUTH_KEY,
 * DAVE_TOKEN and DAVE_AUTH_KEY.
 */

import { expect, it } from "vitest";
import { PeerStateTable } from "../src/chat/autocrypt";
import { openMessage } from "../src/chat/incoming";
import { composeSend } from "../src/chat/outgoing";
import { KeyLookups, resolveRecipient } from "../src/chat/recipient";
import { bytes, chatSocket, need, provision, signInAs, type ServerMsg } from "./stack";

const INSTANCE = need("NOOMBAT_DOMAIN");

it("carol writes to dave first, on the key his instance publishes, and he reads it", async () => {
  const carol = await provision("carol", need("CAROL_TOKEN"), need("CAROL_AUTH_KEY"));
  const dave = await provision("dave", need("DAVE_TOKEN"), need("DAVE_AUTH_KEY"));

  // carol has never heard from dave and names him by handle, as on the
  // page: the instance gives her his address and his key, the very bytes
  // his client made and published, and she holds it from then on.
  signInAs(carol.token);
  const carolPeers = new PeerStateTable();
  const resolved = await resolveRecipient(`@dave@${INSTANCE}`, carolPeers, new KeyLookups());
  if (resolved.status !== "ready") throw new Error(`dave was not found: ${resolved.result.status}`);
  expect(resolved.address).toBe(dave.address);
  expect(resolved.key).toEqual(bytes(dave.blob.publicKeyB64));
  expect(resolved.adopted).not.toBeNull();
  expect(carolPeers.getPublicKey(dave.address)).toEqual(resolved.key);

  const daveKey = resolved.key;
  const carolSocket = await chatSocket(carol);
  async function sendToDave(text: string): Promise<void> {
    await carolSocket.deliver(
      await composeSend({
        from: carol.address,
        to: dave.address,
        text,
        recipientKey: daveKey,
        privateKey: bytes(carol.blob.privateKeyB64),
        publicKey: bytes(carol.blob.publicKeyB64),
        now: Math.floor(Date.now() / 1000),
      }),
    );
  }
  const plaintext = `first contact through the instance, ${Date.now()}`;
  await sendToDave(plaintext);

  // dave asks for what his mailbox holds, as the chat page does when it
  // connects, and the server pushes what arrives after.
  const daveSocket = await chatSocket(dave);
  const fromCarol = (m: ServerMsg): boolean => m.type === "message" && m.from === carol.address;
  const first = daveSocket.nextBatch(fromCarol, 30_000);
  daveSocket.send({ type: "fetch", since_uid: 0 });
  const [message] = (await first).messages;
  const pushed = daveSocket.nextBatch(fromCarol, 30_000);
  await sendToDave("a second message, pushed");
  const [second] = (await pushed).messages;
  expect(second.uid).toBeGreaterThan(message.uid ?? 0);
  // Asked while the session idles, a fetch is answered: after the first
  // message, with the second alone; after the second, with nothing.
  for (const [after, uids] of [
    [message.uid, [second.uid]],
    [second.uid, []],
  ]) {
    const again = daveSocket.nextBatch();
    daveSocket.send({ type: "fetch", since_uid: after });
    const { messages, throughUid, more } = await again;
    expect(messages.map((m) => m.uid)).toEqual(uids);
    expect([throughUid, more]).toEqual([second.uid, false]);
  }
  daveSocket.close();
  carolSocket.close();
  if (!message.body_b64 || !message.from) {
    throw new Error(`carol's message reached dave incomplete: ${JSON.stringify(message)}`);
  }
  // Nothing of her key crossed outside the encryption.
  expect(message.autocrypt_header_b64 ?? null).toBeNull();

  // dave opens it as the page does, holding no key for her yet: decrypted,
  // her key learnt from the protected Autocrypt header, and her signature
  // verified against it.
  const davePeers = new PeerStateTable();
  const opened = await openMessage(bytes(dave.blob.privateKeyB64), davePeers, {
    from: message.from,
    ciphertext: bytes(message.body_b64),
    autocryptB64: message.autocrypt_header_b64 ?? null,
    timestamp: message.timestamp ?? Math.floor(Date.now() / 1000),
  });
  expect(opened.text?.replace(/\r\n/g, "\n")).toBe(plaintext);
  expect(opened.signatureVerified).toBe(true);
  expect(davePeers.getPublicKey(carol.address)).toEqual(bytes(carol.blob.publicKeyB64));
}, 120_000);
