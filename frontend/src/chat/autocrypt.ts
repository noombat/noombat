// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

/**
 * Autocrypt Level 1 state machine.
 *
 * This module implements the Autocrypt Level 1 peer state update
 * algorithm and the encryption recommendation algorithm as specified
 * in https://autocrypt.org/level1.html.
 */

import { uint8ToBase64 } from "./provision";

// ..... Types .....

export type PreferEncrypt = "mutual" | "nopreference";

export interface PeerState {
  /** Timestamp of the most recent message from this peer
   *  (regardless of whether it carried an Autocrypt header). */
  lastSeen: number;
  /** Timestamp of the most recent message that carried a valid
   *  Autocrypt header. */
  lastSeenAutocrypt: number;
  /** The peer's public key (binary OpenPGP Transferable Public Key), in
   *  base64; empty while none is held. */
  publicKey: string;
  /** The peer's stated encryption preference. */
  preferEncrypt: PreferEncrypt;
  /** Gossip key (from Autocrypt-Gossip headers in group messages), in
   *  base64. */
  gossipKey: string | null;
  /** Timestamp of the most recent gossip header. */
  gossipTimestamp: number | null;
  /** Effective date (Unix seconds) of the message that most recently
   *  *replaced* an already-known key for this peer, or `null` if no
   *  replacement has been observed.
   *
   *  Held in the sealed peer state, so the event survives a session.
   *  First acquisition of a key is not a replacement and does not
   *  set this field. */
  lastKeyChangeAt: number | null;
  /** Where `publicKey` came from: the peer's own Autocrypt header, or an
   *  instance's directory before the peer has written. `null` while no
   *  key is held. */
  keyOrigin: KeyOrigin;
}

export type KeyOrigin = "autocrypt" | "instance" | null;

export interface AutocryptHeader {
  /** The canonicalised sender address. */
  addr: string;
  /** The sender's public key bytes. */
  publicKey: Uint8Array;
  /** The sender's prefer-encrypt attribute. */
  preferEncrypt: PreferEncrypt;
}

export interface IncomingMessage {
  /** The canonicalised sender address. */
  from: string;
  /** Effective date of the message (Unix timestamp, in seconds). */
  effectiveDate: number;
  /** The parsed Autocrypt header, if present and valid. */
  autocryptHeader: AutocryptHeader | null;
}

export type Recommendation = "disable" | "discourage" | "available" | "encrypt";

// ..... Canonicalisation .....

function canonicalise(addr: string): string {
  return addr.trim().toLowerCase();
}

// ..... Autocrypt header parser .....

/** The set of attribute names defined by Autocrypt Level 1. */
const KNOWN_ATTRIBUTES = new Set(["addr", "prefer-encrypt", "keydata"]);

/** The most bytes a key in a header may take, as a published key may. */
export const MAX_KEYDATA_BYTES = 8192;

/**
 * Parse a raw Autocrypt header value string (e.g. `addr=alice@example.com;
 * prefer-encrypt=mutual; keydata=<base64>`) and return the parsed components.
 *
 * Returns `null` if:
 * - the header is missing the `keydata` attribute,
 * - the base64 decoding fails,
 * - the key is over {@link MAX_KEYDATA_BYTES}, or
 * - the header contains a **critical** unknown attribute (an
 *   attribute whose name does not begin with an underscore),
 *   per Autocrypt Level 1 §2.1: "If an attribute name does not
 *   begin with an underscore, it is critical. If an implementation
 *   does not understand a critical attribute, the entire header
 *   MUST be treated as invalid."
 *
 * Non-critical (underscore-prefixed) unknown attributes are ignored.
 */
export function parseAutocryptHeader(headerValue: string): AutocryptHeader | null {
  let addr: string | null = null;
  let keydataB64: string | null = null;
  let preferEncrypt: PreferEncrypt = "nopreference";

  for (const part of headerValue.split(";")) {
    const trimmed = part.trim();
    const eqIdx = trimmed.indexOf("=");
    if (eqIdx === -1) continue;

    const key = trimmed.slice(0, eqIdx).trim().toLowerCase();
    const value = trimmed.slice(eqIdx + 1).trim();

    switch (key) {
      case "addr":
        addr = value;
        break;
      case "prefer-encrypt":
        if (value.toLowerCase() === "mutual") {
          preferEncrypt = "mutual";
        }
        break;
      case "keydata":
        keydataB64 = value;
        break;
      default:
        // Autocrypt Level 1 §2.1: attributes whose name does NOT
        // begin with an underscore are "critical". If unrecognised,
        // the entire header must be treated as invalid.
        // Underscore-prefixed attributes are non-critical and may
        // be safely ignored.
        if (!key.startsWith("_") && !KNOWN_ATTRIBUTES.has(key)) {
          return null;
        }
        break;
    }
  }

  if (!keydataB64) return null;

  // Strip any whitespace that may remain from MIME header
  // unfolding. atob() does not tolerate embedded spaces.
  const cleaned = keydataB64.replace(/\s/g, "");

  let publicKey: Uint8Array;
  try {
    const bin = atob(cleaned);
    publicKey = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      publicKey[i] = bin.charCodeAt(i);
    }
  } catch {
    return null;
  }

  if (publicKey.length === 0 || publicKey.length > MAX_KEYDATA_BYTES) return null;

  return {
    addr: addr ?? "",
    publicKey,
    preferEncrypt,
  };
}

// ..... Peer state table .....

/**
 * Outcome of applying an incoming message to the peer state table.
 */
export interface UpdateResult {
  /** Whether any persisted field changed, so that the caller marks
   *  peer state dirty. Timestamp-only advances count: they alter the
   *  encryption recommendation. */
  mutated: boolean;
  /** Whether an already-known key for this peer was replaced by
   *  different key material.
   *
   *  This is the event an operator-in-the-middle attack produces: the
   *  server strips the peer's Autocrypt header and substitutes its
   *  own key, and the client silently adopts it. Surfacing the
   *  replacement is what lets a user notice. First acquisition of a
   *  key is not a replacement and does not set this flag, since there
   *  is no prior value to contradict. */
  keyChanged: boolean;
}

function fromBase64(b64: string): Uint8Array {
  return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
}

/** The most peers the stored state holds. */
export const MAX_PEERS = 1000;

/** When a peer was last seen, by any message or header. */
function seenAt(entry: PeerState): number {
  return Math.max(entry.lastSeen, entry.lastSeenAutocrypt);
}

/** The later of two times either of which may be missing. */
function later(a: number | null, b: number | null): number | null {
  if (a === null) return b;
  if (b === null) return a;
  return Math.max(a, b);
}

/** Construct a peer entry with no key material. */
function emptyPeerState(): PeerState {
  return {
    lastSeen: 0,
    lastSeenAutocrypt: 0,
    publicKey: "",
    preferEncrypt: "nopreference",
    gossipKey: null,
    gossipTimestamp: null,
    lastKeyChangeAt: null,
    keyOrigin: null,
  };
}

export class PeerStateTable {
  private peers: Map<string, PeerState>;

  constructor() {
    this.peers = new Map();
  }

  /** Apply the Autocrypt Level 1 update algorithm on receipt of an
   *  incoming message.
   *  See {@link UpdateResult}. */
  update(msg: IncomingMessage): UpdateResult {
    const addr = canonicalise(msg.from);

    // If no Autocrypt header is present, or the addr attribute does
    // not match the sender, update only lastSeen. A mismatched addr
    // makes the whole header inapplicable to this peer.
    const header = msg.autocryptHeader;
    if (!header || canonicalise(header.addr) !== addr) {
      const entry = this.peers.get(addr);
      let mutated = false;
      if (entry && msg.effectiveDate > entry.lastSeen) {
        entry.lastSeen = msg.effectiveDate;
        // lastSeen advancing past lastSeenAutocrypt downgrades the
        // recommendation to "discourage", so it must be persisted.
        mutated = true;
      }
      return { mutated, keyChanged: false };
    }

    let entry = this.peers.get(addr);
    let created = false;
    if (!entry) {
      entry = emptyPeerState();
      this.peers.set(addr, entry);
      created = true;
    }

    // Update timestamps and key only if the message is newer.
    if (msg.effectiveDate > entry.lastSeen) {
      entry.lastSeen = msg.effectiveDate;
    }

    let keyMutated = false;
    let keyChanged = false;
    if (msg.effectiveDate > entry.lastSeenAutocrypt) {
      // A replacement only exists if key material was already held.
      // An empty publicKey means this is first acquisition, which is
      // not a change to report.
      const hadKey = entry.publicKey.length > 0;
      const publicKey = uint8ToBase64(header.publicKey);
      keyChanged = hadKey && entry.publicKey !== publicKey;

      entry.lastSeenAutocrypt = msg.effectiveDate;
      entry.publicKey = publicKey;
      entry.preferEncrypt = header.preferEncrypt;
      entry.keyOrigin = "autocrypt";
      keyMutated = true;

      if (keyChanged) {
        entry.lastKeyChangeAt = msg.effectiveDate;
      }
    }

    return { mutated: created || keyMutated, keyChanged };
  }

  /** Apply a gossip header update (from Autocrypt-Gossip).
   *
   *  Gossip keys are replaced under the same reporting rule as
   *  direct keys: substituting a gossiped key is as effective an
   *  attack as substituting a directly advertised one.
   *
   *  **This method has no caller, deliberately.** Gossip belongs with
   *  group messaging and cannot be made sound before it. Six preconditions
   *  must hold, and three of them presuppose group support:
   *
   *  1. The signature must verify against a key already established
   *     directly. Autocrypt signatures establish continuity, not
   *     identity, so this only excludes strangers, not the operator.
   *  2. The payload must be framed as MIME out of band. Any in-band
   *     test is spoofable by the sender, who is the party being
   *     constrained, and the page tells MIME from typed text in band,
   *     by the header block it starts with.
   *  3. The gossiped address must be a confirmed co-recipient of the
   *     message. This is the legitimacy condition for gossip in
   *     Autocrypt Level 1 §4.1, and it is unverifiable here: incoming
   *     messages carry no recipient set.
   *  4. Gossip provenance must be visible wherever a fingerprint is,
   *     so a user comparing out of band knows the key came via a third
   *     party.
   *  5. A gossiped key must never raise the encryption recommendation
   *     to `encrypt`.
   *  6. Gossip must not let a sender fill the stored peer state, which
   *     is capped at {@link MAX_PEERS} entries: the least recently seen
   *     are dropped, and gossip could otherwise push real peers out.
   *
   *  Note also that `getPublicKey` returns the direct key only, so a
   *  stored gossip key is never used for encryption. Adding a fallback
   *  would turn an inert record into a live encryption key, and an
   *  injected one into a confidentiality breach.
   *  See {@link UpdateResult}. */
  updateGossip(addr: string, key: Uint8Array, timestamp: number): UpdateResult {
    const canonical = canonicalise(addr);
    let entry = this.peers.get(canonical);
    if (!entry) {
      entry = emptyPeerState();
      this.peers.set(canonical, entry);
    }

    const dominated = entry.gossipTimestamp === null || timestamp > entry.gossipTimestamp;
    if (!dominated) {
      return { mutated: false, keyChanged: false };
    }

    const hadKey = entry.gossipKey !== null && entry.gossipKey.length > 0;
    const gossipKey = uint8ToBase64(key);
    const keyChanged = hadKey && entry.gossipKey !== gossipKey;

    entry.gossipKey = gossipKey;
    entry.gossipTimestamp = timestamp;
    if (keyChanged) {
      entry.lastKeyChangeAt = timestamp;
    }

    return { mutated: true, keyChanged };
  }

  /** Hold `key`, which an instance published for `addr`, unless a key is
   *  already held: a published key never replaces one. It states no
   *  preference and leaves `lastSeenAutocrypt` at 0, so the peer's first
   *  header applies, and different bytes there raise the key-change
   *  notice. Returns whether the key was adopted. */
  adoptPublishedKey(addr: string, key: Uint8Array): boolean {
    const canonical = canonicalise(addr);
    const entry = this.peers.get(canonical) ?? emptyPeerState();
    if (entry.publicKey.length > 0) return false;
    entry.publicKey = uint8ToBase64(key);
    entry.keyOrigin = "instance";
    this.peers.set(canonical, entry);
    return true;
  }

  /** Retrieve the peer state for the given address. */
  get(addr: string): PeerState | undefined {
    return this.peers.get(canonicalise(addr));
  }

  /** Return the peer's public key as a Uint8Array, or null. */
  getPublicKey(addr: string): Uint8Array | null {
    const peer = this.get(addr);
    if (!peer || peer.publicKey.length === 0) return null;
    return fromBase64(peer.publicKey);
  }

  /**
   * Take in `other`, the state another tab or device stored. For a peer
   * both hold, the key from the newer header wins, with the preference
   * and origin it came with (a key where the other holds none, when
   * neither had a header); the latest of each time is kept, and the newer
   * gossip.
   */
  absorb(other: PeerStateTable): void {
    for (const [addr, theirs] of other.peers) {
      const mine = this.peers.get(addr);
      if (!mine) {
        this.peers.set(addr, { ...theirs });
        continue;
      }
      const theirsWins =
        theirs.lastSeenAutocrypt > mine.lastSeenAutocrypt ||
        (theirs.lastSeenAutocrypt === mine.lastSeenAutocrypt &&
          mine.publicKey.length === 0 &&
          theirs.publicKey.length > 0);
      const keyFrom = theirsWins ? theirs : mine;
      const gossipFrom =
        (theirs.gossipTimestamp ?? -1) > (mine.gossipTimestamp ?? -1) ? theirs : mine;
      this.peers.set(addr, {
        lastSeen: Math.max(mine.lastSeen, theirs.lastSeen),
        lastSeenAutocrypt: keyFrom.lastSeenAutocrypt,
        publicKey: keyFrom.publicKey,
        preferEncrypt: keyFrom.preferEncrypt,
        keyOrigin: keyFrom.keyOrigin,
        gossipKey: gossipFrom.gossipKey,
        gossipTimestamp: gossipFrom.gossipTimestamp,
        lastKeyChangeAt: later(mine.lastKeyChangeAt, theirs.lastKeyChangeAt),
      });
    }
  }

  /**
   * Drop the least recently seen peers until at most `maxPeers` are held
   * and the table takes at most `maxBytes` as JSON. A peer dropped is
   * looked up in the directory again before the next message to them.
   */
  prune(maxPeers: number, maxBytes: number): void {
    const oldestFirst = [...this.peers.entries()].sort(
      ([a, x], [b, y]) => seenAt(x) - seenAt(y) || (a < b ? -1 : a > b ? 1 : 0),
    );
    let excess = this.peers.size - maxPeers;
    let bytes = new TextEncoder().encode(this.toJson()).length;
    for (const [addr, entry] of oldestFirst) {
      if (excess <= 0 && bytes <= maxBytes) break;
      this.peers.delete(addr);
      excess -= 1;
      // The entry, its key in quotes and the comma or brace beside it.
      bytes -= new TextEncoder().encode(JSON.stringify({ [addr]: entry })).length - 1;
    }
  }

  /** The table as a plain object, for storing. */
  toObject(): Record<string, PeerState> {
    return Object.fromEntries(this.peers);
  }

  /** Serialise the table to a JSON string. */
  toJson(): string {
    return JSON.stringify(this.toObject());
  }

  /** The table `stored` holds, as {@link toObject} wrote it. An entry
   *  whose key is not text is left out. */
  static fromObject(stored: unknown): PeerStateTable {
    const table = new PeerStateTable();
    if (typeof stored !== "object" || stored === null) return table;
    for (const [k, v] of Object.entries(stored as Record<string, Partial<PeerState>>)) {
      if (typeof v !== "object" || v === null || typeof v.publicKey !== "string") continue;
      table.peers.set(k, { ...emptyPeerState(), ...v });
    }
    return table;
  }
}

// ..... Encryption recommendation .....

/**
 * Compute the encryption recommendation for the given recipients.
 *
 * `senderPrefersMutual` is whether the sender has set
 * `prefer-encrypt: mutual` in their own Autocrypt header.
 */
export function recommend(
  table: PeerStateTable,
  recipients: string[],
  senderPrefersMutual: boolean,
): Recommendation {
  if (recipients.length === 0) return "disable";

  let allMutual = senderPrefersMutual;
  let anyStale = false;

  for (const addr of recipients) {
    const peer = table.get(addr);
    if (!peer) return "disable";
    if (peer.publicKey.length === 0) return "disable";

    // A key is considered stale if the most recent message from the
    // peer is newer than the most recent Autocrypt-bearing message.
    if (peer.lastSeen > peer.lastSeenAutocrypt) {
      anyStale = true;
    }

    if (peer.preferEncrypt !== "mutual") {
      allMutual = false;
    }
  }

  if (anyStale) return "discourage";
  if (allMutual) return "encrypt";
  return "available";
}
