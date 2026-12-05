// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

/**
 * Tests for the messages the chat socket brings the page, from the frames
 * the server sends to those the page answers with.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ACK_DELAY_MS } from "./acks";
import { Feed, type FeedFrame } from "./feed";

/** A page with a feed: what it writes to the socket, a fetch as the UID it
 *  asks after and an ack as the UIDs it names, and what it shows. */
class Page {
  wrote: (number | number[])[] = [];
  shown: number[] = [];
  visible = true;
  /** While set, the next message to be read waits for it. */
  reading: Promise<void> | undefined;

  readonly feed = new Feed<FeedFrame>({
    write: (frame) => this.wrote.push(frame.type === "fetch" ? frame.since_uid : frame.uids),
    visible: () => this.visible,
    read: async (message) => {
      await this.reading;
      return () => this.shown.push(message.uid ?? 0);
    },
    renumbered: () => {
      this.shown = [];
    },
  });

  ready(uidNext = 100, uidValidity = 41): void {
    this.feed.heard({ type: "ready", uid_validity: uidValidity, uid_next: uidNext });
  }

  /** The server sends `uids`, then the end of the batch. */
  batch(uids: number[], more = false, throughUid = uids.at(-1) ?? 0): void {
    for (const uid of uids) this.feed.heard({ type: "message", uid });
    this.feed.heard({ type: "batch_end", through_uid: throughUid, more });
  }

  acked(...uids: number[]): void {
    this.feed.heard({ type: "acked", uids });
  }

  /** What the page wrote since this was last asked, once it has shown all
   *  it was sent. */
  async writes(): Promise<(number | number[])[]> {
    await vi.advanceTimersByTimeAsync(0);
    return this.wrote.splice(0);
  }
}

let page: Page;

beforeEach(() => {
  vi.useFakeTimers();
  page = new Page();
});

afterEach(() => {
  vi.useRealTimers();
});

describe("Feed", () => {
  it("asks for the mailbox batch by batch, each acknowledged once shown", async () => {
    page.ready();
    expect(await page.writes()).toEqual([0]);
    page.batch([1, 2, 5], true);
    expect(await page.writes()).toEqual([[1, 2, 5], 5]);
    page.batch([6, 8]);
    expect(await page.writes()).toEqual([[6, 8]]);
    expect(page.shown).toEqual([1, 2, 5, 6, 8]);
  });

  it("asks after the newest UID looked at, whether or not it was sent", async () => {
    page.ready();
    page.batch([1, 2], true, 7);
    expect(await page.writes()).toEqual([0, [1, 2], 7]);
    page.batch([], false, 9);
    page.ready();
    expect(await page.writes()).toEqual([9, [1, 2]]);
  });

  it("acknowledges a batch, and asks for the next, only once the last is shown", async () => {
    let read = (): void => undefined;
    page.reading = new Promise((resolve) => {
      read = resolve;
    });
    page.ready();
    page.batch([1, 2], true);
    page.feed.pageVisible();
    expect(await page.writes()).toEqual([0]);
    read();
    expect(await page.writes()).toEqual([[1, 2], 2]);
  });

  it("asks for the next batch once the page is visible, and not before", async () => {
    page.visible = false;
    page.ready();
    page.batch([1, 2], true);
    expect(await page.writes()).toEqual([0, [1, 2]]);
    page.visible = true;
    page.feed.pageVisible();
    expect(await page.writes()).toEqual([2]);
    page.feed.pageVisible();
    expect(await page.writes()).toEqual([]);
  });

  it("acknowledges what arrives unasked together, and asks for what it leaves", async () => {
    page.ready();
    page.batch([1]);
    expect(await page.writes()).toEqual([0, [1]]);
    page.batch([2]);
    page.batch([3], true);
    expect(await page.writes()).toEqual([3]);
    await vi.advanceTimersByTimeAsync(ACK_DELAY_MS);
    expect(page.wrote).toEqual([[2, 3]]);
  });

  it("shows a message sent twice once", async () => {
    page.ready();
    page.batch([1, 2]);
    page.ready();
    page.batch([2, 3]);
    await page.writes();
    expect(page.shown).toEqual([1, 2, 3]);
  });

  it("asks after the newest held, and acknowledges again, once connected again", async () => {
    page.ready();
    page.batch([1, 2, 3]);
    await page.writes();
    page.acked(1, 3);
    page.ready();
    expect(await page.writes()).toEqual([3, [2]]);
    page.acked(2);
    page.ready();
    expect(await page.writes()).toEqual([3]);
  });

  it("starts anew in a mailbox that was renumbered", async () => {
    for (const renumbered of [() => page.ready(3), () => page.ready(100, 42)]) {
      page = new Page();
      page.ready();
      page.batch([1, 2, 3]);
      await page.writes();
      renumbered();
      expect(page.shown).toEqual([]);
      // Nothing is acknowledged again: 1 to 3 name other messages now.
      expect(await page.writes()).toEqual([0]);
      page.batch([1, 2]);
      expect(await page.writes()).toEqual([[1, 2]]);
      expect(page.shown).toEqual([1, 2]);
    }
  });

  it("leaves out what it was reading as the mailbox was renumbered", async () => {
    let read = (): void => undefined;
    page.reading = new Promise((resolve) => {
      read = resolve;
    });
    page.ready();
    page.batch([7]);
    await page.writes();
    page.ready(3, 42);
    read();
    expect(await page.writes()).toEqual([0]);
    expect(page.shown).toEqual([]);
    page.batch([1]);
    expect(await page.writes()).toEqual([[1]]);
    expect(page.shown).toEqual([1]);
  });
});
