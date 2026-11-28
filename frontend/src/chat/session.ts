// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

/**
 * Session header construction for authenticated API requests.
 *
 * Noombat accepts two session carriers: an `Authorization: Bearer`
 * header and the `__Host-noombat_session` cookie. The server reads the
 * header first and falls back to the cookie when it names no token, as an
 * empty `Bearer ` does once `fetch` trims it, and a write the cookie
 * authenticates must also carry the page's CSRF token.
 *
 * The cookie is the session on every page. Registration's page carries no
 * CSRF token, so it holds the access token it was answered in memory, for
 * setting chat up before it moves on; nothing is stored, so a stale token
 * can never win over a fresh cookie. This helper sends the held bearer
 * token while there is one, and otherwise the CSRF token, leaving the
 * cookie to authenticate. Cookies are attached automatically because
 * `fetch` defaults to `credentials: "same-origin"`.
 */

import { withCsrf } from "../csrf";

/** The bearer token held for this page, if any. */
let bearer: string | null = null;

/** Hold `token` as this page's bearer token, or release it with `null`. */
export function holdBearer(token: string | null): void {
  bearer = token && token.length > 0 ? token : null;
}

/**
 * Build request headers for an authenticated API call, merging `extra`:
 * the bearer token while one is held, and otherwise, the session cookie
 * authenticating the call, the page's CSRF token.
 */
export function authHeaders(extra: Record<string, string> = {}): Record<string, string> {
  return bearer ? { ...extra, Authorization: `Bearer ${bearer}` } : withCsrf(extra);
}
