// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

/**
 * The member's sealed chat columns: values this browser encrypts with
 * AES-256-GCM under the key it derives from their password, which the
 * server stores and cannot read.
 *
 * Each column is served with a revision, and a write names the revision
 * it read; the server refuses it with 412 when another tab or device
 * wrote first. {@link SealedStore.update} then reads the newer value,
 * applies the change to it again and writes once more, so no write undoes
 * another. Tabs of one browser take turns under a Web Lock per column.
 * A write also names the chat setup the page unlocked, which a newer
 * setup or a password change moves on; the server then refuses it with
 * 409, and the page writes nothing more. A read is served with the setup
 * number now current, so a page whose number has moved on stops there,
 * before opening a value a password change may have sealed under another
 * key.
 *
 * Wire format of a sealed value: `iv (12 bytes) || ciphertext || tag (16
 * bytes)`, the additional data binding it to its column and its owner.
 */

import { MAX_PEERS, PeerStateTable } from "./autocrypt";
import { uint8ToBase64 } from "./provision";
import { authHeaders } from "./session";

/** The header carrying a sealed column's revision. */
export const CHAT_REVISION_HEADER = "Noombat-Chat-Revision";

/** The header naming the chat setup a write belongs to: the number the
 *  server gave the setup, and serves the credentials with. */
export const CHAT_SETUP_HEADER = "Noombat-Chat-Setup";

/** The columns {@link SealedStore} reads and writes. */
export type Column = "peers" | "historyKey";

interface ColumnSpec {
  path: string;
  /** The most bytes the server stores, sealed. */
  max: number;
  /** The additional data, given the store's owner. */
  aad: (owner: Owner) => string;
  /** Whether updates that keep failing are shown to the member. */
  told: boolean;
}

/** Whose columns these are: the chat address, and the account as
 *  `username@domain`. */
export interface Owner {
  address: string;
  account: string;
}

const COLUMNS: Record<Column, ColumnSpec> = {
  peers: {
    path: "/api/v1/me/chat_peer_state",
    max: 1_048_576,
    aad: (owner) => `noombat-chat-peers:${owner.address}`,
    told: true,
  },
  historyKey: {
    path: "/api/v1/me/chat_history_key",
    max: 4_096,
    aad: (owner) => `noombat-chat-history-key:${owner.account}`,
    // Nothing reads the history key yet, and each sync makes it again
    // until one is stored, so failing to make it loses nothing the member
    // should be told of.
    told: false,
  },
};

/** The most bytes the peer state may take as JSON, so that sealed it stays
 *  within what the server stores. */
const MAX_PEER_STATE_JSON_BYTES = COLUMNS.peers.max - 12 - 16;

/** How many times a write refused as stale is made again. */
export const MAX_RETRIES = 5;

/** How many updates of the peer state in a row may fail before the member
 *  is told, and stays told until one succeeds. */
export const FAILURES_BEFORE_NOTICE = 3;

// ..... Sealing .....

/** Seal `plaintext` under `key`, bound to `aad`. */
export async function sealBytes(
  key: CryptoKey,
  plaintext: Uint8Array,
  aad: string,
): Promise<Uint8Array> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const additionalData = new TextEncoder().encode(aad) as Uint8Array<ArrayBuffer>;
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData },
    key,
    plaintext as Uint8Array<ArrayBuffer>,
  );
  const sealed = new Uint8Array(iv.byteLength + ciphertext.byteLength);
  sealed.set(iv, 0);
  sealed.set(new Uint8Array(ciphertext), iv.byteLength);
  return sealed;
}

/** Open what {@link sealBytes} sealed; rejects when the key or the
 *  additional data differ, or the bytes were altered. */
export async function openBytes(
  key: CryptoKey,
  sealed: Uint8Array,
  aad: string,
): Promise<Uint8Array> {
  const additionalData = new TextEncoder().encode(aad) as Uint8Array<ArrayBuffer>;
  const plaintext = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: sealed.slice(0, 12), additionalData },
    key,
    sealed.slice(12),
  );
  return new Uint8Array(plaintext);
}

/** A revision as the server writes it: digits only. */
export function readRevision(resp: Response): number | null {
  return digits(resp.headers.get(CHAT_REVISION_HEADER));
}

function digits(header: string | null): number | null {
  return header !== null && /^[0-9]{1,15}$/.test(header) ? Number(header) : null;
}

// ..... Reading and writing .....

/** A column as read: its value, `null` when none is stored, and the
 *  revision a write over it names. */
export interface Read {
  value: unknown;
  revision: number;
}

/**
 * How an update ended: written; nothing to write, the change leaving the
 * value as stored; the value stored not opening under this page's key, so
 * nothing is written over it; superseded, a newer setup or a password
 * change having moved the setup number past this page's, so nothing is
 * written from then on; or failed, the server refusing or not answering,
 * or other writes coming first more than {@link MAX_RETRIES} times.
 */
export type UpdateResult =
  | { status: "stored"; value: unknown }
  | { status: "unchanged"; value: unknown }
  | { status: "unreadable" }
  | { status: "superseded" }
  | { status: "failed" };

/** What a {@link SealedStore} tells the page. */
export interface StoreEvents {
  /** `true` once updates of the peer state have failed
   *  {@link FAILURES_BEFORE_NOTICE} times in a row, and `false` once it has
   *  been written again. The history key's failures are not told. */
  failing?: (failing: boolean) => void;
  /** Once, at the first update that finds the setup number moved past this
   *  page's by a newer setup or a password change, as read or as the
   *  server's refusal of a write. */
  superseded?: () => void;
}

/** Runs `task` while no other tab of this browser holds `name`, or at once
 *  where the browser has no Web Locks. */
async function holding<T>(name: string, task: () => Promise<T>): Promise<T> {
  const locks = globalThis.navigator?.locks;
  return locks ? locks.request(name, task) : task();
}

export class SealedStore {
  /** The columns whose last updates failed, each with how many in a row:
   *  only those whose failures the member is told of. */
  private readonly failures = new Map<Column, number>();
  private superseded = false;

  /** `setup` is the chat setup the page unlocked, which every write names. */
  constructor(
    private readonly key: CryptoKey,
    private readonly owner: Owner,
    private readonly setup: number,
    private readonly events: StoreEvents = {},
  ) {}

  /** Read `column`: `"superseded"` when the server names a setup number
   *  other than this page's, `"unreadable"` when what is stored does not
   *  open under this page's key, `"failed"` when the server did not answer
   *  it. */
  async read(column: Column): Promise<Read | "superseded" | "unreadable" | "failed"> {
    const spec = COLUMNS[column];
    let revision: number | null;
    let sealed: Uint8Array;
    try {
      const resp = await fetch(spec.path, { headers: authHeaders() });
      revision = readRevision(resp);
      const setup = digits(resp.headers.get(CHAT_SETUP_HEADER));
      if (revision === null || setup === null || (!resp.ok && resp.status !== 404)) {
        return "failed";
      }
      if (setup !== this.setup) return "superseded";
      if (resp.status === 404) return { value: null, revision };
      sealed = new Uint8Array(await resp.arrayBuffer());
    } catch {
      return "failed";
    }
    try {
      const plaintext = await openBytes(this.key, sealed, spec.aad(this.owner));
      return { value: JSON.parse(new TextDecoder().decode(plaintext)) as unknown, revision };
    } catch {
      return "unreadable";
    }
  }

  /**
   * Change `column` by `mutate`, given the value stored (`null` for none),
   * under this browser's lock for the column. A write another came before
   * is made again over the newer value, by `mutate` again. When `mutate`
   * returns the value it was given, nothing is written. Never rejects: an
   * error on the way is a failed update.
   */
  async update(column: Column, mutate: (stored: unknown) => unknown): Promise<UpdateResult> {
    if (this.superseded) return { status: "superseded" };
    let result: UpdateResult;
    try {
      result = await holding(`noombat-chat-sealed-${column}`, () => this.write(column, mutate));
    } catch {
      result = { status: "failed" };
    }
    if (result.status !== "superseded") {
      if (COLUMNS[column].told) this.count(column, result.status === "failed");
    } else if (!this.superseded) {
      this.superseded = true;
      this.events.superseded?.();
    }
    return result;
  }

  private async write(column: Column, mutate: (stored: unknown) => unknown): Promise<UpdateResult> {
    const spec = COLUMNS[column];
    for (let attempt = 0; attempt <= MAX_RETRIES; attempt++) {
      const read = await this.read(column);
      if (typeof read === "string") return { status: read };
      const value = mutate(read.value);
      if (value === read.value) return { status: "unchanged", value };
      const plaintext = new TextEncoder().encode(JSON.stringify(value));
      const sealed = await sealBytes(this.key, plaintext, spec.aad(this.owner));
      if (sealed.byteLength > spec.max) return { status: "failed" };
      let resp: Response;
      try {
        resp = await fetch(spec.path, {
          method: "PUT",
          headers: authHeaders({
            "Content-Type": "application/octet-stream",
            [CHAT_SETUP_HEADER]: String(this.setup),
            [CHAT_REVISION_HEADER]: String(read.revision),
          }),
          body: new Blob([sealed.buffer as ArrayBuffer]),
        });
      } catch {
        return { status: "failed" };
      }
      if (resp.ok) return { status: "stored", value };
      if (resp.status === 409) return { status: "superseded" };
      if (resp.status !== 412) return { status: "failed" };
    }
    return { status: "failed" };
  }

  /** Count a failed update of `column`, or clear its count, and tell the
   *  page when the notice should show or go. */
  private count(column: Column, failed: boolean): void {
    const wasFailing = this.failing();
    if (failed) this.failures.set(column, (this.failures.get(column) ?? 0) + 1);
    else this.failures.delete(column);
    const failing = this.failing();
    if (failing !== wasFailing) this.events.failing?.(failing);
  }

  private failing(): boolean {
    for (const count of this.failures.values()) {
      if (count >= FAILURES_BEFORE_NOTICE) return true;
    }
    return false;
  }
}

// ..... The history key .....

/** The key that will seal the history the member's browsers keep: a stable
 *  owner key, which names records, and the keys that encrypt them. */
export interface HistoryKey {
  ownerKey: string;
  sealKeys: { id: number; key: string }[];
}

function randomKey(): string {
  return uint8ToBase64(crypto.getRandomValues(new Uint8Array(32)));
}

/** A history key just made, with one seal key. */
export function newHistoryKey(): HistoryKey {
  return { ownerKey: randomKey(), sealKeys: [{ id: 1, key: randomKey() }] };
}

/** Make the member's history key unless one is stored: of two browsers
 *  making one at once, the server keeps the first, and the second reads it. */
export async function ensureHistoryKey(store: SealedStore): Promise<UpdateResult> {
  return store.update("historyKey", (stored) => stored ?? newHistoryKey());
}

// ..... The page's sealed state .....

/**
 * The page's sealed state: the peer state, read from its column at unlock
 * and stored again by {@link sync} while it has changes not yet stored,
 * merged first with what other tabs and devices stored meanwhile and
 * pruned to what the column holds; and the history key, made after unlock
 * unless one is stored, and again at each sync while making it fails.
 */
export class SealedSync {
  /** Changes made to the table, and how many of them are stored. */
  private changes = 0;
  private stored = 0;
  private syncing = false;
  /** Set once the history key is stored, or found, or will not be. */
  private historyKeyDone = false;
  private makingHistoryKey: Promise<void> | null = null;

  private constructor(
    private readonly store: SealedStore,
    readonly table: PeerStateTable,
    /** Set once the stored peer state does not open under this page's key:
     *  nothing is written over it. */
    private stopped: boolean,
    private readonly onStopped: () => void,
  ) {
    if (stopped) onStopped();
  }

  /** The sealed state as stored; `"failed"` when the peer state could not
   *  be read, and `"superseded"` when the setup number has moved on since
   *  the page read the credentials. A peer state that does not open
   *  starts empty, and `onStopped` is told that none will be stored.
   *  Unlocking waits for the peer state, without which a replaced key would
   *  pass unnoticed, and not for the history key, which nothing reads
   *  yet. */
  static async open(
    store: SealedStore,
    onStopped: () => void,
  ): Promise<SealedSync | "failed" | "superseded"> {
    const read = await store.read("peers");
    if (read === "failed" || read === "superseded") return read;
    const sync =
      read === "unreadable"
        ? new SealedSync(store, new PeerStateTable(), true, onStopped)
        : new SealedSync(store, PeerStateTable.fromObject(read.value), false, onStopped);
    void sync.makeHistoryKey();
    return sync;
  }

  /** Note a change to the table, which the next sync stores. */
  changed(): void {
    this.changes += 1;
  }

  /** Store the table's changes, and make the history key if it is still to
   *  be made; whatever fails is left for the next sync. */
  async sync(): Promise<void> {
    await Promise.all([this.storePeers(), this.makeHistoryKey()]);
  }

  /** Store the table, when it has changes not yet stored and no sync is
   *  under way. */
  private async storePeers(): Promise<void> {
    if (this.stopped || this.syncing || this.changes === this.stored) return;
    this.syncing = true;
    // A change made while the write is under way stays unstored.
    let upTo = this.changes;
    try {
      const result = await this.store.update("peers", (stored) => {
        if (stored !== null) this.table.absorb(PeerStateTable.fromObject(stored));
        this.table.prune(MAX_PEERS, MAX_PEER_STATE_JSON_BYTES);
        upTo = this.changes;
        return this.table.toObject();
      });
      if (result.status === "stored") this.stored = upTo;
      if (result.status === "unreadable") {
        this.stopped = true;
        this.onStopped();
      }
    } finally {
      this.syncing = false;
    }
  }

  /** Make the history key unless one is stored; an attempt under way is
   *  waited for rather than made twice. */
  private makeHistoryKey(): Promise<void> {
    if (this.historyKeyDone) return Promise.resolve();
    this.makingHistoryKey ??= ensureHistoryKey(this.store)
      .then((result) => {
        this.historyKeyDone = result.status !== "failed";
      })
      .finally(() => {
        this.makingHistoryKey = null;
      });
    return this.makingHistoryKey;
  }
}
