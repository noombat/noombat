// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

/**
 * Tests for the messages a page holds: each shown once, the UID to ask
 * after when connecting again, and a mailbox whose UIDs were given again.
 */

import { describe, expect, it } from "vitest";
import { Received } from "./received";

/** A page that holds message 5 of mailbox 41, whose next UID is 6. */
function holdingFive(): Received {
  const received = new Received();
  expect(received.inMailbox(41, 6)).toBe(false);
  received.take(5);
  return received;
}

describe("Received", () => {
  it("takes a message once", () => {
    const received = new Received();
    expect(received.take(5)).toBe(true);
    expect(received.take(5)).toBe(false);
  });

  it("asks after the newest held, whatever order they came in", () => {
    const received = new Received();
    expect(received.newest).toBe(0);
    received.take(7);
    expect(received.take(5)).toBe(true);
    expect(received.newest).toBe(7);
  });

  it("asks after the newest UID the server looked at, shown or not", () => {
    const received = holdingFive();
    received.through(9);
    expect(received.newest).toBe(9);
    received.through(5);
    expect(received.newest).toBe(9);
    expect(received.take(7)).toBe(true);
  });

  it("keeps its UIDs while the mailbox is the same one", () => {
    const received = holdingFive();
    expect(received.inMailbox(41, 6)).toBe(false);
    expect(received.inMailbox(41, 90)).toBe(false);
    expect(received.take(5)).toBe(false);
    expect(received.newest).toBe(5);
    expect(received.mailbox).toBe(0);
  });

  it("forgets its UIDs when the mailbox's UIDVALIDITY changes", () => {
    const received = holdingFive();
    expect(received.inMailbox(42, 90)).toBe(true);
    expect(received.newest).toBe(0);
    expect(received.take(5)).toBe(true);
    expect(received.mailbox).toBe(1);
    expect(received.inMailbox(42, 90)).toBe(false);
  });

  it("forgets its UIDs when the next UID is one it has seen given", () => {
    for (const next of [5, 2, 1]) {
      const received = holdingFive();
      expect(received.inMailbox(41, next), String(next)).toBe(true);
      expect(received.newest).toBe(0);
      expect(received.take(5)).toBe(true);
      expect(received.mailbox).toBe(1);
    }
    const looked = holdingFive();
    looked.through(9);
    expect(looked.inMailbox(41, 9)).toBe(true);
  });

  it("changes nothing for an unknown UIDVALIDITY or UIDNEXT", () => {
    for (const unknown of [null, undefined]) {
      const received = holdingFive();
      expect(received.inMailbox(unknown, unknown)).toBe(false);
      expect(received.inMailbox(41, unknown)).toBe(false);
      expect(received.newest).toBe(5);
      // Each is read without the other.
      expect(received.inMailbox(unknown, 5)).toBe(true);
      received.take(5);
      expect(received.inMailbox(42, unknown)).toBe(true);
    }
  });

  it("takes a message without a UID every time, and asks after none for it", () => {
    const received = new Received();
    expect(received.take(0)).toBe(true);
    expect(received.take(0)).toBe(true);
    expect(received.newest).toBe(0);
  });
});
