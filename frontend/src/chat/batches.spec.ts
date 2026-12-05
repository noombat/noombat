// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

/**
 * Tests for asking for the mailbox's messages a batch at a time.
 */

import { describe, expect, it } from "vitest";
import { Batches, type FetchFrame } from "./batches";

/** A page's batches, the frames it sent, and whether it is visible. */
function page(): {
  batches: Batches;
  asked: () => number[];
  frames: FetchFrame[];
  show: (visible: boolean) => void;
} {
  const frames: FetchFrame[] = [];
  let visible = true;
  return {
    batches: new Batches(
      (frame) => frames.push(frame),
      () => visible,
    ),
    frames,
    asked: () => frames.map((frame) => frame.since_uid),
    show: (now) => {
      visible = now;
    },
  };
}

describe("Batches", () => {
  it("asks for 50 messages or 8 MiB at a time", () => {
    const { batches, frames } = page();
    batches.start(7);
    expect(frames).toEqual([
      { type: "fetch", since_uid: 7, max_count: 50, max_bytes: 8 * 1024 * 1024 },
    ]);
  });

  it("asks for the next batch while one leaves more, and then for none", () => {
    const { batches, asked } = page();
    batches.start(0);
    batches.ended(50, true);
    expect(asked(), "not before it is told to").toEqual([0]);
    batches.next();
    expect(asked()).toEqual([0, 50]);
    batches.next();
    expect(asked(), "once each").toEqual([0, 50]);
    batches.ended(62, false);
    batches.next();
    expect(asked()).toEqual([0, 50]);
  });

  it("asks for the next batch only once the page is visible", () => {
    const { batches, asked, show } = page();
    show(false);
    batches.start(0);
    expect(asked(), "the first, since nothing is sent before one").toEqual([0]);
    batches.ended(50, true);
    batches.next();
    expect(asked()).toEqual([0]);
    show(true);
    batches.next();
    expect(asked()).toEqual([0, 50]);
  });

  it("asks for what messages that arrived unasked leave", () => {
    const { batches, asked } = page();
    batches.start(0);
    batches.ended(3, false);
    batches.ended(53, true);
    batches.next();
    expect(asked()).toEqual([0, 53]);
  });

  it("tells a batch it asked for from one that arrived", () => {
    const { batches } = page();
    batches.start(0);
    expect(batches.ended(50, true)).toBe(true);
    batches.next();
    expect(batches.ended(62, false)).toBe(true);
    expect(batches.ended(63, false)).toBe(false);
  });

  it("asks anew on each connection, and not for the rest as well", () => {
    const { batches, asked } = page();
    batches.start(0);
    batches.ended(50, true);
    batches.start(50);
    batches.next();
    expect(asked()).toEqual([0, 50]);
  });
});
