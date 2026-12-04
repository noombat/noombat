// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

/**
 * Tests for the Autocrypt Level 1 peer state machine.
 *
 * The cases that matter most are the key-replacement ones. An
 * operator able to rewrite Autocrypt headers substitutes its own key
 * for a peer's; the client cannot distinguish that from a legitimate
 * key rotation, but it can and must report that a replacement
 * happened. These tests pin the distinction between first
 * acquisition, which is not reportable, and replacement, which is.
 */

import { describe, it, expect } from "vitest";
import {
  MAX_KEYDATA_BYTES,
  PeerStateTable,
  parseAutocryptHeader,
  type AutocryptHeader,
} from "./autocrypt";
import { uint8ToBase64 as toBase64 } from "./provision";

// ..... Fixtures .....

const ALICE = "alice@chat.example.com";

const KEY_A = new Uint8Array([0x01, 0x02, 0x03, 0x04]);
const KEY_B = new Uint8Array([0x05, 0x06, 0x07, 0x08]);
/** Same bytes as KEY_A in a distinct array, to prove the comparison
 *  is by value rather than by reference. */
const KEY_A_COPY = new Uint8Array([0x01, 0x02, 0x03, 0x04]);

function header(publicKey: Uint8Array, addr = ALICE): AutocryptHeader {
  return { addr, publicKey, preferEncrypt: "mutual" };
}

function message(publicKey: Uint8Array, effectiveDate: number, from = ALICE) {
  return { from, effectiveDate, autocryptHeader: header(publicKey, from) };
}

// ..... Header parsing .....

describe("parseAutocryptHeader", () => {
  it("parses addr, prefer-encrypt, and keydata", () => {
    const parsed = parseAutocryptHeader(`addr=${ALICE}; prefer-encrypt=mutual; keydata=AQIDBA==`);
    expect(parsed).not.toBeNull();
    expect(parsed!.addr).toBe(ALICE);
    expect(parsed!.preferEncrypt).toBe("mutual");
    expect(Array.from(parsed!.publicKey)).toEqual([1, 2, 3, 4]);
  });

  it("rejects a header carrying an unknown critical attribute", () => {
    // Autocrypt Level 1 §2.1: an attribute whose name does not begin
    // with an underscore is critical, and an unrecognised critical
    // attribute invalidates the entire header.
    expect(parseAutocryptHeader(`addr=${ALICE}; unknown=x; keydata=AQIDBA==`)).toBeNull();
  });

  it("ignores an unknown non-critical attribute", () => {
    expect(parseAutocryptHeader(`addr=${ALICE}; _draft=x; keydata=AQIDBA==`)).not.toBeNull();
  });

  it("rejects a header with no keydata", () => {
    expect(parseAutocryptHeader(`addr=${ALICE}; prefer-encrypt=mutual`)).toBeNull();
  });

  it("rejects keydata over 8 KiB, as a published key would be", () => {
    const keydata = (bytes: number): string => toBase64(new Uint8Array(bytes).fill(0x99));
    const at = parseAutocryptHeader(`addr=${ALICE}; keydata=${keydata(MAX_KEYDATA_BYTES)}`);
    expect(at?.publicKey.length).toBe(8192);
    expect(parseAutocryptHeader(`addr=${ALICE}; keydata=${keydata(8193)}`)).toBeNull();
  });
});

// ..... Direct key updates .....

describe("PeerStateTable.update", () => {
  it("reports first acquisition as a mutation but not a key change", () => {
    const table = new PeerStateTable();
    const result = table.update(message(KEY_A, 1000));

    expect(result.mutated).toBe(true);
    // There is no prior value to contradict, so nothing is reportable.
    expect(result.keyChanged).toBe(false);
    expect(table.get(ALICE)!.lastKeyChangeAt).toBeNull();
  });

  it("reports replacement of a known key by different key material", () => {
    const table = new PeerStateTable();
    table.update(message(KEY_A, 1000));

    const result = table.update(message(KEY_B, 2000));

    expect(result.mutated).toBe(true);
    expect(result.keyChanged).toBe(true);
    expect(table.get(ALICE)!.lastKeyChangeAt).toBe(2000);
    expect(Array.from(table.getPublicKey(ALICE)!)).toEqual(Array.from(KEY_B));
  });

  it("does not report a repeated key as a change", () => {
    const table = new PeerStateTable();
    table.update(message(KEY_A, 1000));

    // Distinct array, identical bytes: comparison must be by value.
    const result = table.update(message(KEY_A_COPY, 2000));

    // The timestamp advanced, so the state is still dirty.
    expect(result.mutated).toBe(true);
    expect(result.keyChanged).toBe(false);
    expect(table.get(ALICE)!.lastKeyChangeAt).toBeNull();
  });

  it("ignores an older message and leaves the key intact", () => {
    const table = new PeerStateTable();
    table.update(message(KEY_A, 2000));

    const result = table.update(message(KEY_B, 1000));

    expect(result.keyChanged).toBe(false);
    expect(Array.from(table.getPublicKey(ALICE)!)).toEqual(Array.from(KEY_A));
  });

  it("ignores a header whose addr does not match the sender", () => {
    const table = new PeerStateTable();
    table.update(message(KEY_A, 1000));

    const result = table.update({
      from: ALICE,
      effectiveDate: 2000,
      autocryptHeader: header(KEY_B, "mallory@chat.example.com"),
    });

    expect(result.keyChanged).toBe(false);
    expect(Array.from(table.getPublicKey(ALICE)!)).toEqual(Array.from(KEY_A));
  });

  it("advances lastSeen for a message with no header, marking state dirty", () => {
    const table = new PeerStateTable();
    table.update(message(KEY_A, 1000));

    const result = table.update({ from: ALICE, effectiveDate: 2000, autocryptHeader: null });

    // lastSeen overtaking lastSeenAutocrypt downgrades the
    // recommendation to "discourage", so it must be persisted.
    expect(result.mutated).toBe(true);
    expect(result.keyChanged).toBe(false);
    expect(table.get(ALICE)!.lastSeen).toBe(2000);
  });

  it("canonicalises the address before matching", () => {
    const table = new PeerStateTable();
    table.update(message(KEY_A, 1000, ALICE));

    const result = table.update(message(KEY_B, 2000, `  ${ALICE.toUpperCase()}  `));

    expect(result.keyChanged).toBe(true);
    expect(table.get(ALICE)!.lastKeyChangeAt).toBe(2000);
  });
});

// ..... Gossip key updates .....

// These are specification tests, not regression tests: `updateGossip`
// has no caller. It pins the Autocrypt Level 1 semantics for whenever
// group messaging lands, and the method's own documentation lists the
// six preconditions that must hold before anything may call it.
describe("PeerStateTable.updateGossip", () => {
  it("reports first gossip acquisition as a mutation but not a change", () => {
    const table = new PeerStateTable();
    const result = table.updateGossip(ALICE, KEY_A, 1000);

    expect(result.mutated).toBe(true);
    expect(result.keyChanged).toBe(false);
  });

  it("reports replacement of a gossiped key", () => {
    const table = new PeerStateTable();
    table.updateGossip(ALICE, KEY_A, 1000);

    const result = table.updateGossip(ALICE, KEY_B, 2000);

    expect(result.mutated).toBe(true);
    expect(result.keyChanged).toBe(true);
    expect(table.get(ALICE)!.lastKeyChangeAt).toBe(2000);
  });

  it("respects gossip timestamp precedence", () => {
    const table = new PeerStateTable();
    table.updateGossip(ALICE, KEY_A, 2000);

    const result = table.updateGossip(ALICE, KEY_B, 1000);

    expect(result.mutated).toBe(false);
    expect(result.keyChanged).toBe(false);
    expect(table.get(ALICE)!.gossipKey).toEqual(toBase64(KEY_A));
  });

  it("keeps gossip key material separate from the direct key", () => {
    const table = new PeerStateTable();
    table.update(message(KEY_A, 1000));
    table.updateGossip(ALICE, KEY_B, 1000);

    // getPublicKey returns the directly advertised key; a gossiped
    // key is weaker evidence and must not displace it.
    expect(Array.from(table.getPublicKey(ALICE)!)).toEqual(Array.from(KEY_A));
    expect(table.get(ALICE)!.gossipKey).toEqual(toBase64(KEY_B));
  });
});

// ..... Serialisation .....

describe("PeerStateTable serialisation", () => {
  it("round-trips lastKeyChangeAt through what is stored", () => {
    const table = new PeerStateTable();
    table.update(message(KEY_A, 1000));
    table.update(message(KEY_B, 2000));

    const restored = PeerStateTable.fromObject(JSON.parse(table.toJson()));

    expect(restored.get(ALICE)!.lastKeyChangeAt).toBe(2000);
    expect(Array.from(restored.getPublicKey(ALICE)!)).toEqual(Array.from(KEY_B));
  });

  it("stores keys as base64 text", () => {
    const table = new PeerStateTable();
    table.update(message(KEY_A, 1000));
    expect(table.toObject()[ALICE].publicKey).toBe("AQIDBA==");
  });

  it("leaves out an entry whose key is not base64 text", () => {
    const bob = "bob@chat.example.com";
    const stored = {
      [ALICE]: { lastSeen: 1000, lastSeenAutocrypt: 1000, publicKey: Array.from(KEY_A) },
      [bob]: { lastSeen: 1000, lastSeenAutocrypt: 1000, publicKey: toBase64(KEY_A) },
    };
    const table = PeerStateTable.fromObject(stored);
    expect(table.get(ALICE)).toBeUndefined();
    expect(table.getPublicKey(bob)).toEqual(KEY_A);
  });
});

// ..... Merging what another tab stored .....

describe("PeerStateTable.absorb", () => {
  it("keeps the key from the newer header, and the latest of each time", () => {
    const mine = new PeerStateTable();
    mine.update(message(KEY_A, 1000));
    mine.update({ from: ALICE, effectiveDate: 3000, autocryptHeader: null });
    const theirs = new PeerStateTable();
    theirs.update(message(KEY_A, 500));
    theirs.update(message(KEY_B, 2000));

    mine.absorb(theirs);

    const merged = mine.get(ALICE)!;
    expect(merged.publicKey).toBe(toBase64(KEY_B));
    expect(merged.lastSeenAutocrypt).toBe(2000);
    expect(merged.lastSeen).toBe(3000);
    expect(merged.lastKeyChangeAt).toBe(2000);
  });

  it("keeps this tab's key when its header is the newer", () => {
    const mine = new PeerStateTable();
    mine.update(message(KEY_B, 2000));
    const theirs = new PeerStateTable();
    theirs.update(message(KEY_A, 1000));
    mine.absorb(theirs);
    expect(mine.get(ALICE)!.publicKey).toBe(toBase64(KEY_B));
  });

  it("keeps whichever holds the later of each time, and the newer gossip", () => {
    // One table is later in what it last saw, the other in its key change
    // and its gossip; merged either way, each later value is kept.
    const early = (): PeerStateTable => {
      const table = new PeerStateTable();
      table.update(message(KEY_A, 1000));
      table.update(message(KEY_B, 1200));
      table.update({ from: ALICE, effectiveDate: 4000, autocryptHeader: null });
      table.updateGossip(ALICE, KEY_A, 10);
      return table;
    };
    const late = (): PeerStateTable => {
      const table = new PeerStateTable();
      table.update(message(KEY_A, 1000));
      table.update(message(KEY_B, 1500));
      table.updateGossip(ALICE, KEY_B, 20);
      return table;
    };
    for (const [mine, theirs] of [
      [early(), late()],
      [late(), early()],
    ]) {
      mine.absorb(theirs);
      const merged = mine.get(ALICE)!;
      expect(merged.lastSeen).toBe(4000);
      expect(merged.lastKeyChangeAt).toBe(1500);
      expect([merged.gossipKey, merged.gossipTimestamp]).toEqual([toBase64(KEY_B), 20]);
    }
  });

  it("takes in peers only the other holds, and a key where this tab holds none", () => {
    const mine = new PeerStateTable();
    mine.updateGossip(ALICE, KEY_A, 1);
    const theirs = new PeerStateTable();
    theirs.adoptPublishedKey(ALICE, KEY_B);
    theirs.update(message(KEY_A, 1000, "bob@chat.example.com"));
    // Neither saw a header from Alice; only the other holds a key for her.
    mine.absorb(theirs);
    expect(mine.get(ALICE)!.publicKey).toBe(toBase64(KEY_B));
    expect(mine.get(ALICE)!.keyOrigin).toBe("instance");
    expect(mine.get(ALICE)!.gossipKey).toBe(toBase64(KEY_A));
    expect(mine.getPublicKey("bob@chat.example.com")).toEqual(KEY_A);
  });
});

// ..... The cap on what is stored .....

describe("PeerStateTable.prune", () => {
  const peer = (n: number): string => `peer${n}@chat.example.com`;

  it("drops the least recently seen beyond the most peers held", () => {
    const table = new PeerStateTable();
    for (let n = 1; n <= 5; n++) table.update(message(KEY_A, 1000 + n, peer(n)));
    // The first peer wrote again, without a header, most recently of all.
    table.update({ from: peer(1), effectiveDate: 9000, autocryptHeader: null });

    table.prune(3, Infinity);

    expect(Object.keys(table.toObject()).sort()).toEqual([peer(1), peer(4), peer(5)]);
  });

  it("keeps every peer at the cap", () => {
    const table = new PeerStateTable();
    for (let n = 1; n <= 3; n++) table.update(message(KEY_A, n, peer(n)));
    table.prune(3, Infinity);
    expect(Object.keys(table.toObject())).toHaveLength(3);
  });

  it("drops the least recently seen until the table fits its bytes", () => {
    const table = new PeerStateTable();
    const big = new Uint8Array(3000).fill(7);
    for (let n = 1; n <= 4; n++) table.update(message(big, n, peer(n)));
    const entry = new TextEncoder().encode(JSON.stringify(table.toObject()[peer(1)])).length;

    table.prune(1000, 2 * (entry + 40));

    expect(Object.keys(table.toObject()).sort()).toEqual([peer(3), peer(4)]);
    expect(new TextEncoder().encode(table.toJson()).length).toBeLessThanOrEqual(2 * (entry + 40));
  });
});

// ..... Keys an instance published .....

describe("adoptPublishedKey", () => {
  it("fills an empty entry and marks where the key came from", () => {
    const table = new PeerStateTable();
    expect(table.adoptPublishedKey("Alice@Chat.Example.com", KEY_A)).toBe(true);
    expect(Array.from(table.getPublicKey(ALICE)!)).toEqual(Array.from(KEY_A));
    expect(table.get(ALICE)!.keyOrigin).toBe("instance");
    expect(table.get(ALICE)!.lastSeenAutocrypt).toBe(0);
    expect(table.get(ALICE)!.preferEncrypt).toBe("nopreference");
  });

  it("never replaces a key an earlier answer gave", () => {
    const table = new PeerStateTable();
    table.adoptPublishedKey(ALICE, KEY_A);
    expect(table.adoptPublishedKey(ALICE, KEY_B)).toBe(false);
    expect(Array.from(table.getPublicKey(ALICE)!)).toEqual(Array.from(KEY_A));
  });

  it("never replaces a key the peer's own header gave", () => {
    const table = new PeerStateTable();
    table.update(message(KEY_A, 1000));
    expect(table.adoptPublishedKey(ALICE, KEY_B)).toBe(false);
    expect(Array.from(table.getPublicKey(ALICE)!)).toEqual(Array.from(KEY_A));
    expect(table.get(ALICE)!.keyOrigin).toBe("autocrypt");
  });

  it("gives way to the peer's first header, which confirms the same bytes quietly", () => {
    const table = new PeerStateTable();
    table.adoptPublishedKey(ALICE, KEY_A);
    const result = table.update(message(KEY_A_COPY, 1000));
    expect(result.keyChanged).toBe(false);
    expect(table.get(ALICE)!.keyOrigin).toBe("autocrypt");
    expect(table.get(ALICE)!.lastKeyChangeAt).toBeNull();
  });

  it("raises the key-change notice when the peer's header carries other bytes", () => {
    const table = new PeerStateTable();
    table.adoptPublishedKey(ALICE, KEY_A);
    const result = table.update(message(KEY_B, 1000));
    expect(result.keyChanged).toBe(true);
    expect(table.get(ALICE)!.lastKeyChangeAt).toBe(1000);
    expect(Array.from(table.getPublicKey(ALICE)!)).toEqual(Array.from(KEY_B));
  });

  it("keeps the origin across serialisation", () => {
    const table = new PeerStateTable();
    table.adoptPublishedKey(ALICE, KEY_A);
    const restored = PeerStateTable.fromObject(JSON.parse(table.toJson()));
    expect(restored.get(ALICE)!.keyOrigin).toBe("instance");
  });
});
