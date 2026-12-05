// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

/**
 * Tests for what each bubble the member sent says of itself.
 */

import { describe, expect, it } from "vitest";
import {
  canTryAgain,
  connectionClosed,
  sendAnswered,
  sendBegun,
  stateAfterError,
  type SendState,
  type SendStates,
} from "./sends";

const NONE: SendStates = new Map();

/** The states as plain pairs, in the order the sends began. */
const pairs = (states: SendStates): [string, SendState][] => [...states];

describe("the states of the messages sent", () => {
  it("is on its way from the send until the answer that names it", () => {
    const begun = sendBegun(NONE, "a");
    expect(pairs(begun)).toEqual([["a", "sending"]]);
    expect(pairs(sendAnswered(begun, "a", "sent"))).toEqual([["a", "sent"]]);
    expect(pairs(sendAnswered(begun, "a", "refused"))).toEqual([["a", "refused"]]);
  });

  it("tells two sends apart, whichever is answered first", () => {
    const both = sendBegun(sendBegun(NONE, "a"), "b");
    const refused = sendAnswered(both, "b", "refused");
    expect(pairs(refused)).toEqual([
      ["a", "sending"],
      ["b", "refused"],
    ]);
    expect(pairs(sendAnswered(refused, "a", "sent"))).toEqual([
      ["a", "sent"],
      ["b", "refused"],
    ]);
  });

  it("changes nothing for an answer that names none of the page's", () => {
    const begun = sendBegun(NONE, "a");
    expect(sendAnswered(begun, undefined, "refused")).toBe(begun);
    expect(sendAnswered(begun, "b", "sent")).toBe(begun);
  });

  it("is unconfirmed once the connection closes before the answer", () => {
    let states = NONE;
    for (const id of ["a", "b", "c"]) states = sendBegun(states, id);
    states = sendAnswered(states, "a", "sent");
    states = sendAnswered(states, "b", "refused");
    const closed = connectionClosed(states);
    expect(pairs(closed)).toEqual([
      ["a", "sent"],
      ["b", "refused"],
      ["c", "unconfirmed"],
    ]);
    expect(pairs(connectionClosed(closed))).toEqual(pairs(closed));
  });

  it("is unconfirmed when the server lost the relay, and refused by any other error", () => {
    expect(stateAfterError("send_unconfirmed")).toBe("unconfirmed");
    for (const code of ["send_failed", "blocked", "session_ended", "internal", undefined]) {
      expect(stateAfterError(code), code).toBe("refused");
    }
    const lost = sendAnswered(sendBegun(NONE, "a"), "a", "unconfirmed");
    expect(pairs(lost)).toEqual([["a", "unconfirmed"]]);
  });

  it("offers to try again what was refused or may not have gone", () => {
    const offered: [SendState | undefined, boolean][] = [
      ["sending", false],
      ["sent", false],
      ["refused", true],
      ["unconfirmed", true],
      [undefined, false],
    ];
    for (const [state, again] of offered) expect(canTryAgain(state), state).toBe(again);
  });

  it("forgets a send that another takes the place of", () => {
    const refused = sendAnswered(sendBegun(sendBegun(NONE, "a"), "b"), "a", "refused");
    expect(pairs(sendBegun(refused, "c", "a"))).toEqual([
      ["b", "sending"],
      ["c", "sending"],
    ]);
  });
});
