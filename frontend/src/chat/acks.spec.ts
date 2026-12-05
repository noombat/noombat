// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

/**
 * Tests for acknowledging the messages shown.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ACK_DELAY_MS, Acks } from "./acks";

/** The UIDs of each ack sent, in order. */
let sent: number[][];
let acks: Acks;

beforeEach(() => {
  vi.useFakeTimers();
  sent = [];
  acks = new Acks((frame) => {
    expect(frame.type).toBe("ack");
    sent.push(frame.uids);
  });
});

afterEach(() => {
  vi.useRealTimers();
});

describe("Acks", () => {
  it("acknowledges what is shown all at once, and each once", () => {
    for (const uid of [3, 4, 9]) acks.shown(uid);
    expect(sent).toEqual([]);
    acks.flush();
    acks.flush();
    expect(sent).toEqual([[3, 4, 9]]);
    acks.shown(10);
    acks.flush();
    expect(sent).toEqual([[3, 4, 9], [10]]);
  });

  it("acknowledges what arrived unasked together, after a short delay", () => {
    acks.shown(3);
    acks.flushSoon();
    vi.advanceTimersByTime(ACK_DELAY_MS - 1);
    acks.shown(4);
    acks.flushSoon();
    expect(sent).toEqual([]);
    vi.advanceTimersByTime(1);
    expect(sent).toEqual([[3, 4]]);
    vi.advanceTimersByTime(10 * ACK_DELAY_MS);
    expect(sent).toEqual([[3, 4]]);
    acks.shown(5);
    acks.flushSoon();
    vi.advanceTimersByTime(ACK_DELAY_MS);
    expect(sent).toEqual([[3, 4], [5]]);
  });

  it("acknowledges again, once connected again, what was not confirmed", () => {
    for (const uid of [3, 4, 9]) acks.shown(uid);
    acks.flush();
    acks.confirmed([4]);
    acks.again();
    expect(sent).toEqual([
      [3, 4, 9],
      [3, 9],
    ]);
    acks.confirmed([3, 9]);
    acks.again();
    expect(sent).toHaveLength(2);
  });

  it("acknowledges on the next connection what was only shown on this one", () => {
    acks.shown(3);
    acks.again();
    expect(sent).toEqual([[3]]);
  });

  it("forgets the messages of a mailbox that was renumbered", () => {
    acks.shown(3);
    acks.flush();
    acks.shown(4);
    acks.flushSoon();
    acks.forget();
    acks.again();
    vi.advanceTimersByTime(ACK_DELAY_MS);
    expect(sent).toEqual([[3]]);
  });

  it("names at most 1000 messages in one ack", () => {
    const uids = Array.from({ length: 2_001 }, (_, i) => i + 1);
    for (const uid of uids) acks.shown(uid);
    acks.flush();
    expect(sent.map((ack) => ack.length)).toEqual([1_000, 1_000, 1]);
    expect(sent.flat()).toEqual(uids);
  });

  it("acknowledges no message without a UID", () => {
    acks.shown(0);
    acks.flush();
    expect(sent).toEqual([]);
  });
});
