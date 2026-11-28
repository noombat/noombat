// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

/**
 * The chat calls' credentials: the page's CSRF token beside the session
 * cookie, or a bearer token only while the page holds one. Nothing is read
 * from storage, where a token left from an earlier page would win over the
 * cookie. The suite runs without a DOM, so the page's meta tag is stubbed.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { authHeaders, holdBearer } from "./session";

const JSON_TYPE = { "Content-Type": "application/json" };

beforeEach(() => {
  vi.stubGlobal("document", {
    querySelector: (selector: string) =>
      selector === 'meta[name="csrf-token"]' ? { content: "t0k" } : null,
  });
  const untouchable = () => {
    throw new Error("session storage was read");
  };
  vi.stubGlobal("sessionStorage", { getItem: untouchable, setItem: untouchable });
  vi.stubGlobal("localStorage", { getItem: untouchable, setItem: untouchable });
});

afterEach(() => {
  vi.unstubAllGlobals();
  holdBearer(null);
});

describe("authHeaders", () => {
  it("sends the page's CSRF token when no bearer token is held", () => {
    expect(authHeaders(JSON_TYPE)).toEqual({ ...JSON_TYPE, "X-CSRF-Token": "t0k" });
  });

  it("sends the held bearer token, and the CSRF token again once it is released", () => {
    holdBearer("b34r");
    expect(authHeaders(JSON_TYPE)).toEqual({ ...JSON_TYPE, Authorization: "Bearer b34r" });
    holdBearer(null);
    expect(authHeaders(JSON_TYPE)).toEqual({ ...JSON_TYPE, "X-CSRF-Token": "t0k" });
  });

  it("holds no bearer for an empty token", () => {
    holdBearer("");
    expect(authHeaders()).toEqual({ "X-CSRF-Token": "t0k" });
  });
});
