// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

/**
 * Tests for opening a received message: the key it brings, inside the
 * encryption or outside, learnt and its signature checked against it,
 * and messages opened in the order they arrived.
 */

import { beforeAll, describe, expect, it } from "vitest";
import { PeerStateTable } from "./autocrypt";
import { encryptMessage, generateKeyPair, type KeyPair } from "./crypto";
import { inOrder, openMessage, type Arrived } from "./incoming";
import { buildMessage, newMessageId } from "./mime";

const ALICE = "alice@chat.example";
const BOB = "bob@chat.example";
const T = 1_800_000_000;

let alice: KeyPair;
let alice2: KeyPair;
let bob: KeyPair;
let mallory: KeyPair;

beforeAll(async () => {
  [alice, alice2, bob, mallory] = await Promise.all([
    generateKeyPair(ALICE),
    generateKeyPair(ALICE),
    generateKeyPair(BOB),
    generateKeyPair("mallory@chat.example"),
  ]);
});

function base64(bytes: Uint8Array): string {
  return btoa(Array.from(bytes, (byte) => String.fromCharCode(byte)).join(""));
}

function autocryptFor(key: Uint8Array): string {
  return `addr=${ALICE}; prefer-encrypt=mutual; keydata=${base64(key)}`;
}

/** A message from Alice to Bob, signed with `signer`, carrying `inner`
 *  among its protected headers and `outer` outside; with neither, as a
 *  page sends it that writes no inner headers. */
async function fromAlice(
  text: string,
  signer: KeyPair,
  { inner = null, outer = null }: { inner?: string | null; outer?: string | null } = {},
  timestamp = T,
): Promise<Arrived> {
  const plain =
    inner === null
      ? new TextEncoder().encode(text)
      : buildMessage({
          from: ALICE,
          to: BOB,
          messageId: newMessageId(),
          text,
          autocrypt: inner,
          date: T,
          outerDate: T,
        });
  return {
    from: ALICE,
    ciphertext: await encryptMessage(bob.publicKey, signer.privateKey, plain),
    autocryptB64: outer === null ? null : btoa(outer),
    timestamp,
  };
}

describe("openMessage", () => {
  it("applies no header whose key names another address, inside or outside", async () => {
    const forged = `addr=${ALICE}; prefer-encrypt=mutual; keydata=${base64(mallory.publicKey)}`;
    for (const where of [{ inner: forged }, { outer: forged }]) {
      const peers = new PeerStateTable();
      const opened = await openMessage(
        bob.privateKey,
        peers,
        await fromAlice("Hello Bob.", alice, where),
      );
      expect(opened.text).toBe("Hello Bob.");
      expect(opened.update).toEqual({ mutated: false, keyChanged: false });
      expect(peers.getPublicKey(ALICE)).toBeNull();
    }
  });

  it("learns a key carried only inside the encryption, and verifies against it", async () => {
    const peers = new PeerStateTable();
    const message = await fromAlice("Hello Bob.", alice, { inner: autocryptFor(alice.publicKey) });
    const opened = await openMessage(bob.privateKey, peers, message);
    expect(opened.text).toBe("Hello Bob.");
    expect(opened.signatureVerified).toBe(true);
    expect(opened.update).toEqual({ mutated: true, keyChanged: false });
    expect(peers.getPublicKey(ALICE)).toEqual(alice.publicKey);
  });

  it("prefers the key inside the encryption to the one outside", async () => {
    const peers = new PeerStateTable();
    const message = await fromAlice("Hi.", alice, {
      inner: autocryptFor(alice.publicKey),
      outer: autocryptFor(mallory.publicKey),
    });
    const opened = await openMessage(bob.privateKey, peers, message);
    expect(peers.getPublicKey(ALICE)).toEqual(alice.publicKey);
    expect(opened.signatureVerified).toBe(true);
  });

  it("opens a message without inner headers as it is, its key from outside", async () => {
    const peers = new PeerStateTable();
    const text = "Re: lunch\n\nsee you at one";
    const message = await fromAlice(text, alice, { outer: autocryptFor(alice.publicKey) });
    const opened = await openMessage(bob.privateKey, peers, message);
    expect(opened.text).toBe(text);
    expect(opened.signatureVerified).toBe(true);
    expect(peers.getPublicKey(ALICE)).toEqual(alice.publicKey);
  });

  it("leaves a message unverified when no key is held or brought", async () => {
    const opened = await openMessage(
      bob.privateKey,
      new PeerStateTable(),
      await fromAlice("x", alice),
    );
    expect(opened.text).toBe("x");
    expect(opened.signatureVerified).toBeNull();
  });

  it("verifies against the key already held when the message brings none", async () => {
    const peers = new PeerStateTable();
    await openMessage(
      bob.privateKey,
      peers,
      await fromAlice("1", alice, { inner: autocryptFor(alice.publicKey) }),
    );
    const opened = await openMessage(bob.privateKey, peers, await fromAlice("2", alice));
    expect(opened.update).toEqual({ mutated: false, keyChanged: false });
    expect(opened.signatureVerified).toBe(true);
  });

  it("verifies against a new key the message brings, and reports the change", async () => {
    const peers = new PeerStateTable();
    await openMessage(
      bob.privateKey,
      peers,
      await fromAlice("1", alice, { inner: autocryptFor(alice.publicKey) }),
    );
    const opened = await openMessage(
      bob.privateKey,
      peers,
      await fromAlice("2", alice2, { inner: autocryptFor(alice2.publicKey) }, T + 1),
    );
    expect(opened.update.keyChanged).toBe(true);
    expect(opened.signatureVerified).toBe(true);
  });

  it("fails a signature by a key other than the one the message brings", async () => {
    const message = await fromAlice("x", mallory, { inner: autocryptFor(alice.publicKey) });
    const opened = await openMessage(bob.privateKey, new PeerStateTable(), message);
    expect(opened.text).toBe("x");
    expect(opened.signatureVerified).toBe(false);
  });

  it("opens, unverified, a message checked against a held key that does not read", async () => {
    const peers = new PeerStateTable();
    peers.adoptPublishedKey(ALICE, Uint8Array.of(1, 2, 3));
    const opened = await openMessage(
      bob.privateKey,
      peers,
      await fromAlice("second", alice, {}, T + 60),
    );
    expect(opened.text).toBe("second");
    expect(opened.signatureVerified).toBe(false);
  });

  it("applies no header whose key does not read, and checks nothing against it", async () => {
    const message = await fromAlice("x", alice, { inner: autocryptFor(Uint8Array.of(1, 2, 3)) });
    const peers = new PeerStateTable();
    const opened = await openMessage(bob.privateKey, peers, message);
    expect(opened.text).toBe("x");
    expect(opened.signatureVerified).toBeNull();
    expect(peers.getPublicKey(ALICE)).toBeNull();
  });

  it("replaces a held key that does not read with one a later message brings", async () => {
    const peers = new PeerStateTable();
    peers.adoptPublishedKey(ALICE, Uint8Array.of(1, 2, 3));
    const repaired = await fromAlice(
      "second",
      alice,
      { inner: autocryptFor(alice.publicKey) },
      T + 60,
    );
    const opened = await openMessage(bob.privateKey, peers, repaired);
    expect(opened.text).toBe("second");
    expect(peers.getPublicKey(ALICE)).toEqual(alice.publicKey);
    expect(opened.signatureVerified).toBe(true);
  });

  it("applies the outer key of a message it cannot open", async () => {
    const message = await fromAlice("x", alice, { outer: autocryptFor(alice.publicKey) });
    for (const key of [null, mallory.privateKey]) {
      const peers = new PeerStateTable();
      const opened = await openMessage(key, peers, message);
      expect(opened.text).toBeNull();
      expect(opened.signatureVerified).toBeNull();
      expect(opened.update.mutated).toBe(true);
      expect(peers.getPublicKey(ALICE)).toEqual(alice.publicKey);
    }
  });
});

describe("inOrder", () => {
  it("runs each task after every earlier one, a failed one included", async () => {
    const run = inOrder();
    const done: string[] = [];
    let release!: () => void;
    const held = new Promise<void>((resolve) => (release = resolve));
    const first = run(async () => {
      await held;
      done.push("first");
      throw new Error("first fails");
    });
    const second = run(async () => {
      done.push("second");
    });
    await Promise.resolve();
    expect(done).toEqual([]);
    release();
    await expect(first).rejects.toThrow("first fails");
    await second;
    expect(done).toEqual(["first", "second"]);
  });

  it("verifies each of a batch across a key change against its own key", async () => {
    const peers = new PeerStateTable();
    // The first, much the longer, would finish decrypting last.
    const batch = [
      await fromAlice("old ".repeat(200_000), alice, { inner: autocryptFor(alice.publicKey) }, T),
      await fromAlice("new", alice2, { inner: autocryptFor(alice2.publicKey) }, T + 1),
    ];
    const run = inOrder();
    const verified: (boolean | null)[] = [];
    await Promise.all(
      batch.map((message) =>
        run(async () => {
          verified.push((await openMessage(bob.privateKey, peers, message)).signatureVerified);
        }),
      ),
    );
    expect(verified).toEqual([true, true]);
  });
});
