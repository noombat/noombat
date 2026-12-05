// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

/** The chat page's words for the errors its server reports. */
export interface ServerErrorStrings {
  loginFailed: string;
  connectFailed: string;
  idleTimeout: string;
  blocked: string;
  sendFailed: string;
  /** What the bubble of a message that may have been sent says too. */
  sendStates: { unconfirmed: string };
  fetchFailed: string;
  sessionEnded: string;
  serverFault: (detail: string) => string;
}

/** A chat server error in the member's language, chosen by its `code`,
 *  which the server spells in snake case. The server's own `message` is
 *  English and technical, so it is shown only for errors a member is not
 *  expected to meet. */
export function describeServerError(
  strings: ServerErrorStrings,
  code: string | undefined,
  message: string | undefined,
): string {
  switch (code) {
    case "login_failed":
      return strings.loginFailed;
    case "connect_failed":
      return strings.connectFailed;
    case "idle_timeout":
      return strings.idleTimeout;
    case "blocked":
      return strings.blocked;
    case "send_failed":
      return strings.sendFailed;
    case "send_unconfirmed":
      return strings.sendStates.unconfirmed;
    case "fetch_failed":
      return strings.fetchFailed;
    case "session_ended":
      return strings.sessionEnded;
    default:
      return strings.serverFault(message ?? "");
  }
}

/** Whether the page connects again after the server closed on `code`: not
 *  once the relay refused the password or the member's session ended, which
 *  asking again cannot change. */
export function reconnectsAfter(code: string | undefined): boolean {
  return code !== "login_failed" && code !== "session_ended";
}
