// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

/**
 * A mailbox that holds more than one batch of messages, read through the
 * chat WebSocket as the page reads it, against the chat interop stack. Run
 * by `tests/chat-interop/run.sh` (check 21), whose `mailbox-probe.py` has
 * put BATCHES_COUNT messages in it, the n-th from `n<n>@interop.invalid`,
 * and two that are no chat messages. The first arrive whole and in order,
 * batch by batch, and the server confirms that each is marked as seen; the
 * others do not. The probe then counts those not marked.
 *
 * Needs BATCHES_COUNT, NOOMBAT_URL, and the member's BATCHES_TOKEN,
 * BATCHES_ADDRESS and BATCHES_PASSWORD, their chat password; skipped
 * without BATCHES_COUNT, as when check 17 runs every script here.
 */

import { expect, it } from "vitest";
import { Acks } from "../src/chat/acks";
import { Batches } from "../src/chat/batches";
import { Received } from "../src/chat/received";
import { chatSocket, need, type ServerMsg } from "./stack";

const COUNT = Number(process.env.BATCHES_COUNT ?? 0);

it.runIf(COUNT)("a mailbox of several batches arrives whole and in order", async () => {
  const socket = await chatSocket({
    token: need("BATCHES_TOKEN"),
    address: need("BATCHES_ADDRESS"),
    blob: { chatmailPassword: need("BATCHES_PASSWORD") },
  });
  const received = new Received();
  const shown: ServerMsg[] = [];
  const sizes: number[] = [];
  const unconfirmed = new Set<number>();
  const batches = new Batches(socket.send, () => true);
  const acks = new Acks((frame) => {
    for (const uid of frame.uids) unconfirmed.add(uid);
    socket.send(frame);
  });

  let batch = socket.nextBatch();
  batches.start(received.newest);
  for (let more = true; more;) {
    const { messages, throughUid, ...end } = await batch;
    more = end.more;
    sizes.push(messages.length);
    for (const message of messages) {
      expect(received.take(message.uid ?? 0), `${message.uid} came twice`).toBe(true);
      shown.push(message);
      acks.shown(message.uid ?? 0);
    }
    received.through(throughUid);
    expect(batches.ended(throughUid, more)).toBe(true);
    if (messages.length > 0) {
      const confirmed = socket.waitFor((m) => {
        if (m.type === "acked") for (const uid of m.uids ?? []) unconfirmed.delete(uid);
        return unconfirmed.size === 0;
      });
      acks.flush();
      await confirmed;
    }
    if (more) batch = socket.nextBatch();
    batches.next();
  }
  socket.close();

  const senders = shown.map((m) => m.from).filter((from) => from?.endsWith("@interop.invalid"));
  expect(senders).toEqual(Array.from({ length: COUNT }, (_, n) => `n${n + 1}@interop.invalid`));
  const uids = shown.map((m) => m.uid ?? 0);
  expect(uids).toEqual([...uids].sort((a, b) => a - b));
  expect(Math.max(...sizes)).toBe(50);
  expect(sizes.length).toBe(Math.ceil((shown.length + 2) / 50));
});
