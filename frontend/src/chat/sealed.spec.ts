// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

/**
 * Tests for the sealed columns: every write names the setup and the
 * revision it read, a write another came before is made again over the
 * newer value, a newer setup or a password change stops the page's writes,
 * as read or as a write refused, the history key is made once, failing
 * peer-state writes are shown, and the page's peer state is read at
 * unlock and stored, merged, as it changes.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { MAX_PEERS, PeerStateTable, type PeerState } from "./autocrypt";
import { uint8ToBase64 } from "./provision";
import {
  ensureHistoryKey,
  FAILURES_BEFORE_NOTICE,
  MAX_RETRIES,
  sealBytes,
  SealedStore,
  SealedSync,
  type HistoryKey,
  type StoreEvents,
} from "./sealed";
import { holdBearer } from "./session";

const OWNER = { address: "alice@chat.example", account: "alice@noombat.example" };
/** The chat setup the page unlocked. */
const SETUP = 7;
const PEERS = "/api/v1/me/chat_peer_state";
const HISTORY_KEY = "/api/v1/me/chat_history_key";

interface Stored {
  bytes: Uint8Array | null;
  revision: number;
}

/** The two routes as the server answers them, in memory. `before` runs
 *  ahead of each write, as another tab's write would. */
class Server {
  columns = new Map<string, Stored>([
    [PEERS, { bytes: null, revision: 0 }],
    [HISTORY_KEY, { bytes: null, revision: 0 }],
  ]);
  /** The newest setup number, which a newer setup or a password change
   *  moves on. */
  setup = SETUP;
  puts: { path: string; setup: string | null; revision: string | null }[] = [];
  gets = 0;
  before: (() => Promise<void>) | null = null;
  refuse: number | null = null;
  /** Answers every read with this status, and no revision. */
  refuseReads: number | null = null;

  async handle(path: string, init: RequestInit = {}): Promise<Response> {
    const column = this.columns.get(path);
    if (!column) throw new Error(`unexpected ${path}`);
    const headers = (init.headers ?? {}) as Record<string, string>;
    if ((init.method ?? "GET") === "GET") {
      this.gets += 1;
      if (this.refuseReads) return new Response(null, { status: this.refuseReads });
      const served = {
        "Noombat-Chat-Revision": String(column.revision),
        "Noombat-Chat-Setup": String(this.setup),
      };
      return column.bytes
        ? new Response(column.bytes.slice(), { headers: served })
        : new Response(null, { status: 404, headers: served });
    }
    const named = headers["Noombat-Chat-Revision"] ?? null;
    const setup = headers["Noombat-Chat-Setup"] ?? null;
    this.puts.push({ path, setup, revision: named });
    if (this.before) await this.before();
    if (this.refuse) return new Response(null, { status: this.refuse });
    if (named === null) return new Response(null, { status: 428 });
    if (setup === null) return new Response(null, { status: 400 });
    if (setup !== String(this.setup)) return new Response(null, { status: 409 });
    const createOnly = path === HISTORY_KEY && column.bytes !== null;
    if (Number(named) !== column.revision || createOnly) {
      return new Response(null, { status: 412 });
    }
    column.bytes = new Uint8Array(await (init.body as Blob).arrayBuffer());
    column.revision += 1;
    return new Response(null, {
      status: 204,
      headers: { "Noombat-Chat-Revision": String(column.revision) },
    });
  }
}

let server: Server;
let key: CryptoKey;

beforeEach(async () => {
  holdBearer("a-token");
  server = new Server();
  key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, [
    "encrypt",
    "decrypt",
  ]);
  vi.stubGlobal("fetch", (path: string, init?: RequestInit) => server.handle(path, init));
});

afterEach(() => {
  holdBearer(null);
  vi.unstubAllGlobals();
});

/** Store `value` in `path` as another tab would, sealed under `key` or
 *  under `under`, as after a password change. */
async function storeElsewhere(
  path: string,
  aad: string,
  value: unknown,
  under: CryptoKey = key,
): Promise<void> {
  const column = server.columns.get(path)!;
  column.bytes = await sealBytes(under, new TextEncoder().encode(JSON.stringify(value)), aad);
  column.revision += 1;
}

const peersAad = `noombat-chat-peers:${OWNER.address}`;
const KEY_A = new Uint8Array([1, 2, 3]);
const KEY_B = new Uint8Array([4, 5, 6]);

function tableWith(from: string, key: Uint8Array, at: number): PeerStateTable {
  const table = new PeerStateTable();
  table.update({
    from,
    effectiveDate: at,
    autocryptHeader: { addr: from, publicKey: key, preferEncrypt: "mutual" },
  });
  return table;
}

describe("SealedStore.update", () => {
  it("writes over the revision it read", async () => {
    const store = new SealedStore(key, OWNER, SETUP);
    await storeElsewhere(PEERS, peersAad, {});
    const result = await store.update("peers", () => ({ a: 1 }));
    expect(result.status).toBe("stored");
    expect(server.puts).toEqual([{ path: PEERS, setup: String(SETUP), revision: "1" }]);
    const read = await store.read("peers");
    expect(read).toEqual({ value: { a: 1 }, revision: 2 });
  });

  it("reads again and changes the newer value when another write came first", async () => {
    const store = new SealedStore(key, OWNER, SETUP);
    server.before = async () => {
      server.before = null;
      await storeElsewhere(PEERS, peersAad, { theirs: 1 });
    };
    const result = await store.update("peers", (stored) => ({ ...(stored ?? {}), mine: 1 }));
    expect(result.status).toBe("stored");
    expect(server.puts.map((put) => put.revision)).toEqual(["0", "1"]);
    expect(await store.read("peers")).toEqual({ value: { theirs: 1, mine: 1 }, revision: 2 });
  });

  it(`gives up after ${MAX_RETRIES} writes again`, async () => {
    const store = new SealedStore(key, OWNER, SETUP);
    server.before = () => storeElsewhere(PEERS, peersAad, {});
    expect((await store.update("peers", () => ({ a: 1 }))).status).toBe("failed");
    expect(server.puts).toHaveLength(MAX_RETRIES + 1);
  });

  it("writes nothing over a value that does not open under this key", async () => {
    await storeElsewhere(PEERS, "noombat-chat-peers:mallory@chat.example", {});
    const store = new SealedStore(key, OWNER, SETUP);
    expect((await store.update("peers", () => ({ a: 1 }))).status).toBe("unreadable");
    expect(server.puts).toHaveLength(0);
  });

  it("fails, rather than rejecting, when the change throws", async () => {
    const store = new SealedStore(key, OWNER, SETUP);
    const result = await store.update("peers", () => {
      throw new Error("a change that breaks");
    });
    expect(result.status).toBe("failed");
  });

  it("takes turns with other tabs under a lock per column", async () => {
    const names: string[] = [];
    vi.stubGlobal("navigator", {
      locks: {
        request: (name: string, task: () => Promise<unknown>) => {
          names.push(name);
          return task();
        },
      },
    });
    const store = new SealedStore(key, OWNER, SETUP);
    await store.update("peers", () => ({}));
    await store.update("historyKey", () => ({}));
    expect(names).toEqual(["noombat-chat-sealed-peers", "noombat-chat-sealed-historyKey"]);
  });
});

describe("SealedStore.read", () => {
  it("fails when the body breaks off", async () => {
    const broken = new ReadableStream({
      start: (controller) => controller.error(new Error("connection reset")),
    });
    vi.stubGlobal(
      "fetch",
      () =>
        new Response(broken, {
          headers: { "Noombat-Chat-Revision": "1", "Noombat-Chat-Setup": String(SETUP) },
        }),
    );
    expect(await new SealedStore(key, OWNER, SETUP).read("peers")).toBe("failed");
  });

  it("fails when the answer names no setup", async () => {
    vi.stubGlobal(
      "fetch",
      () => new Response(null, { status: 404, headers: { "Noombat-Chat-Revision": "0" } }),
    );
    expect(await new SealedStore(key, OWNER, SETUP).read("peers")).toBe("failed");
  });
});

describe("the notice when writes keep failing", () => {
  it(`shows after ${FAILURES_BEFORE_NOTICE} failures in a row and goes at a success`, async () => {
    const told: boolean[] = [];
    const store = new SealedStore(key, OWNER, SETUP, { failing: (failing) => told.push(failing) });
    server.refuse = 500;
    for (let n = 1; n < FAILURES_BEFORE_NOTICE; n++) await store.update("peers", () => ({}));
    expect(told).toEqual([]);
    await store.update("peers", () => ({}));
    expect(told).toEqual([true]);
    await store.update("peers", () => ({}));
    expect(told).toEqual([true]);
    server.refuse = null;
    await store.update("peers", () => ({}));
    expect(told).toEqual([true, false]);
  });
});

describe("ensureHistoryKey", () => {
  const historyAad = `noombat-chat-history-key:${OWNER.account}`;

  it("makes a key when none is stored", async () => {
    const result = await ensureHistoryKey(new SealedStore(key, OWNER, SETUP));
    expect(result.status).toBe("stored");
    expect(server.columns.get(HISTORY_KEY)!.revision).toBe(1);
    const read = await new SealedStore(key, OWNER, SETUP).read("historyKey");
    if (typeof read !== "object") throw new Error(`unread: ${read}`);
    const made = read.value as HistoryKey;
    expect(atob(made.ownerKey)).toHaveLength(32);
    expect(made.sealKeys.map((k) => [k.id, atob(k.key).length])).toEqual([[1, 32]]);
  });

  it("keeps a key that is stored, writing nothing", async () => {
    const winner = { ownerKey: "AAAA", sealKeys: [{ id: 1, key: "BBBB" }] };
    await storeElsewhere(HISTORY_KEY, historyAad, winner);
    const result = await ensureHistoryKey(new SealedStore(key, OWNER, SETUP));
    expect(result).toEqual({ status: "unchanged", value: winner });
    expect(server.puts).toHaveLength(0);
  });

  it("reads the winner's key after losing the race to make one", async () => {
    const winner = { ownerKey: "AAAA", sealKeys: [{ id: 1, key: "BBBB" }] };
    server.before = async () => {
      server.before = null;
      await storeElsewhere(HISTORY_KEY, historyAad, winner);
    };
    const result = await ensureHistoryKey(new SealedStore(key, OWNER, SETUP));
    expect(result).toEqual({ status: "unchanged", value: winner });
    expect(server.puts).toHaveLength(1);
  });
});

// ..... The page's peer state .....

const BOB = "bob@chat.example";
const CAROL = "carol@chat.example";

/** The peer state stored now, as a table. */
async function storedPeers(): Promise<PeerStateTable> {
  const read = await new SealedStore(key, OWNER, SETUP).read("peers");
  if (typeof read !== "object") throw new Error(`unread: ${read}`);
  return PeerStateTable.fromObject(read.value);
}

/** The page's sealed state, opened as at unlock, `events` told what its
 *  store tells. */
async function openSealed(
  onStopped: () => void = () => undefined,
  events: StoreEvents = {},
): Promise<SealedSync> {
  const sync = await SealedSync.open(new SealedStore(key, OWNER, SETUP, events), onStopped);
  if (typeof sync === "string") throw new Error(`the peer state was not opened: ${sync}`);
  return sync;
}

/** As {@link openSealed}, once the history key made after unlock is stored,
 *  the requests that took forgotten. */
async function openPeers(onStopped: () => void = () => undefined): Promise<SealedSync> {
  const sync = await openSealed(onStopped);
  await sync.sync();
  expect(server.columns.get(HISTORY_KEY)!.bytes).not.toBeNull();
  server.puts = [];
  server.gets = 0;
  return sync;
}

/** Note in `sync`'s table a header from `from` with `keyBytes` at `at`. */
function learn(sync: SealedSync, from: string, keyBytes: Uint8Array, at: number): void {
  sync.table.update({
    from,
    effectiveDate: at,
    autocryptHeader: { addr: from, publicKey: keyBytes, preferEncrypt: "mutual" },
  });
  sync.changed();
}

describe("SealedSync, the peer state", () => {
  it("opens the peer state as stored", async () => {
    await storeElsewhere(PEERS, peersAad, tableWith(BOB, KEY_A, 1000).toObject());
    const sync = await openPeers();
    expect(sync.table.getPublicKey(BOB)).toEqual(KEY_A);
  });

  it("opens none when the server does not answer", async () => {
    server.refuseReads = 503;
    const store = new SealedStore(key, OWNER, SETUP);
    expect(await SealedSync.open(store, () => undefined)).toBe("failed");
  });

  it("opens none, and makes no history key, once the setup has moved on", async () => {
    await storeElsewhere(PEERS, peersAad, tableWith(BOB, KEY_A, 1000).toObject());
    server.setup = SETUP + 1;
    const store = new SealedStore(key, OWNER, SETUP);
    expect(await SealedSync.open(store, () => undefined)).toBe("superseded");
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect([server.gets, server.puts.length]).toEqual([1, 0]);
  });

  it("writes nothing while nothing has changed", async () => {
    const sync = await openPeers();
    await sync.sync();
    expect(server.puts).toHaveLength(0);
  });

  it("stores a change, merged with what another tab stored meanwhile", async () => {
    const sync = await openPeers();
    learn(sync, BOB, KEY_A, 1000);
    // Another tab stores carol's key just before this write lands.
    server.before = async () => {
      server.before = null;
      await storeElsewhere(PEERS, peersAad, tableWith(CAROL, KEY_B, 2000).toObject());
    };

    await sync.sync();

    expect(server.puts.map((put) => put.revision)).toEqual(["0", "1"]);
    const stored = await storedPeers();
    expect(stored.getPublicKey(BOB)).toEqual(KEY_A);
    expect(stored.getPublicKey(CAROL)).toEqual(KEY_B);
    // The page holds what the other stored too.
    expect(sync.table.getPublicKey(CAROL)).toEqual(KEY_B);
  });

  it("keeps the key from the newer header for a peer both tabs learnt", async () => {
    const sync = await openPeers();
    learn(sync, BOB, KEY_A, 1000);
    await storeElsewhere(PEERS, peersAad, tableWith(BOB, KEY_B, 2000).toObject());
    await sync.sync();
    expect((await storedPeers()).get(BOB)!.publicKey).toBe(uint8ToBase64(KEY_B));
    expect(sync.table.getPublicKey(BOB)).toEqual(KEY_B);
  });

  it(`stores at most ${MAX_PEERS} peers, the least recently seen dropped`, async () => {
    const many: Record<string, PeerState> = {};
    for (let n = 1; n <= MAX_PEERS; n++) {
      many[`peer${n}@chat.example`] = tableWith(`peer${n}@chat.example`, KEY_A, n).get(
        `peer${n}@chat.example`,
      )!;
    }
    await storeElsewhere(PEERS, peersAad, many);
    const sync = await openPeers();
    learn(sync, BOB, KEY_B, 5000);

    await sync.sync();

    const stored = Object.keys((await storedPeers()).toObject());
    expect(stored).toHaveLength(MAX_PEERS);
    expect(stored).toContain(BOB);
    expect(stored).not.toContain("peer1@chat.example");
  });

  it("makes one write at a time", async () => {
    const sync = await openPeers();
    learn(sync, BOB, KEY_A, 1000);
    await Promise.all([sync.sync(), sync.sync()]);
    expect(server.puts).toHaveLength(1);
  });

  it("stores at the next sync a change made while a write was under way", async () => {
    const sync = await openPeers();
    learn(sync, BOB, KEY_A, 1000);
    server.before = async () => {
      server.before = null;
      learn(sync, CAROL, KEY_B, 2000);
    };
    await sync.sync();
    expect(server.puts).toHaveLength(1);

    await sync.sync();

    expect(server.puts).toHaveLength(2);
    expect((await storedPeers()).getPublicKey(CAROL)).toEqual(KEY_B);
  });

  it("stores nothing, and says so, when what is stored does not open at unlock", async () => {
    const other = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, [
      "encrypt",
      "decrypt",
    ]);
    await storeElsewhere(PEERS, peersAad, {}, other);
    let stopped = 0;
    const sync = await openPeers(() => (stopped += 1));
    expect(stopped).toBe(1);
    learn(sync, BOB, KEY_A, 1000);
    const gets = server.gets;

    await sync.sync();

    expect([server.gets, server.puts.length]).toEqual([gets, 0]);
  });

  it("stops, and says so, once what is stored no longer opens", async () => {
    let stopped = 0;
    const sync = await openPeers(() => (stopped += 1));
    // Sealed under another key, the setup number unchanged.
    const other = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, [
      "encrypt",
      "decrypt",
    ]);
    await storeElsewhere(PEERS, peersAad, {}, other);
    learn(sync, BOB, KEY_A, 1000);

    await sync.sync();
    expect([stopped, server.puts.length]).toEqual([1, 0]);
    const gets = server.gets;
    learn(sync, CAROL, KEY_B, 2000);
    await sync.sync();

    expect([stopped, server.gets, server.puts.length]).toEqual([1, gets, 0]);
  });
});

describe("SealedSync, the history key", () => {
  it("is made after unlock, which does not wait for it", async () => {
    let release: () => void = () => undefined;
    server.before = () =>
      new Promise<void>((resolve) => {
        release = resolve;
      });
    await storeElsewhere(PEERS, peersAad, tableWith(BOB, KEY_A, 1000).toObject());
    // Opening would wait for ever if it waited for the write held here.
    const sync = await openSealed();
    expect(sync.table.getPublicKey(BOB)).toEqual(KEY_A);
    await vi.waitFor(() => expect(server.puts.map((put) => put.path)).toEqual([HISTORY_KEY]));
    expect(server.columns.get(HISTORY_KEY)!.revision).toBe(0);
    server.before = null;
    release();
    await sync.sync();
    expect(server.columns.get(HISTORY_KEY)!.revision).toBe(1);
    expect(server.puts).toHaveLength(1);
  });

  it("is tried again at each sync, and its failures are not told", async () => {
    const told: boolean[] = [];
    server.refuse = 500;
    const sync = await openSealed(undefined, { failing: (failing) => told.push(failing) });
    const made = () => server.puts.filter((put) => put.path === HISTORY_KEY).length;
    for (let n = 0; made() <= FAILURES_BEFORE_NOTICE && n < FAILURES_BEFORE_NOTICE + 3; n++) {
      await sync.sync();
    }
    expect([told, made()]).toEqual([[], FAILURES_BEFORE_NOTICE + 1]);
    server.refuse = null;
    await sync.sync();
    expect([told, made(), server.columns.get(HISTORY_KEY)!.revision]).toEqual([
      [],
      FAILURES_BEFORE_NOTICE + 2,
      1,
    ]);
    // Once stored, it is neither read nor written again.
    const requests = server.gets + server.puts.length;
    await sync.sync();
    expect(server.gets + server.puts.length).toBe(requests);
  });
});

describe("a newer setup or a password change elsewhere", () => {
  it("stops every write at the read that names it, and the page is told once", async () => {
    let superseded = 0;
    const told: boolean[] = [];
    const store = new SealedStore(key, OWNER, SETUP, {
      failing: (failing) => told.push(failing),
      superseded: () => (superseded += 1),
    });
    server.setup = SETUP + 1;
    // Both columns at once, as a sync writes them.
    const first = await Promise.all([
      store.update("peers", () => ({ a: 1 })),
      ensureHistoryKey(store),
    ]);
    expect(first.map((result) => result.status)).toEqual(["superseded", "superseded"]);
    expect(server.puts).toEqual([]);
    const requests = server.gets + server.puts.length;

    for (let n = 0; n <= FAILURES_BEFORE_NOTICE; n++) {
      expect((await ensureHistoryKey(store)).status).toBe("superseded");
    }

    expect(server.gets + server.puts.length).toBe(requests);
    expect([superseded, told]).toEqual([1, []]);
    expect([server.columns.get(PEERS)!.bytes, server.columns.get(HISTORY_KEY)!.bytes]).toEqual([
      null,
      null,
    ]);
  });

  it("stops every write too when the write naming the setup is refused", async () => {
    let superseded = 0;
    const told: boolean[] = [];
    const store = new SealedStore(key, OWNER, SETUP, {
      failing: (failing) => told.push(failing),
      superseded: () => (superseded += 1),
    });
    // The setup moves on between the read and the write.
    server.before = async () => {
      server.before = null;
      server.setup = SETUP + 1;
    };
    expect((await store.update("peers", () => ({ a: 1 }))).status).toBe("superseded");
    expect(server.puts).toEqual([{ path: PEERS, setup: String(SETUP), revision: "0" }]);
    const requests = server.gets + server.puts.length;

    for (let n = 0; n <= FAILURES_BEFORE_NOTICE; n++) {
      expect((await store.update("peers", () => ({ a: n }))).status).toBe("superseded");
    }

    expect(server.gets + server.puts.length).toBe(requests);
    expect([superseded, told, server.columns.get(PEERS)!.bytes]).toEqual([1, [], null]);
  });

  it("says the setup moved, not that saving failed, after a password change", async () => {
    let stopped = 0;
    let superseded = 0;
    const told: boolean[] = [];
    const sync = await openSealed(() => (stopped += 1), {
      failing: (failing) => told.push(failing),
      superseded: () => (superseded += 1),
    });
    await sync.sync();
    server.puts = [];
    // The change seals the peer state under the new password's key and
    // moves the setup number on.
    const other = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, [
      "encrypt",
      "decrypt",
    ]);
    await storeElsewhere(PEERS, peersAad, tableWith(CAROL, KEY_B, 2000).toObject(), other);
    server.setup = SETUP + 1;
    learn(sync, BOB, KEY_A, 1000);

    await sync.sync();
    learn(sync, CAROL, KEY_A, 3000);
    await sync.sync();

    expect([stopped, superseded, told, server.puts.length]).toEqual([0, 1, [], 0]);
  });
});
