// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

/**
 * What became of each message the page sent, by the `client_id` it gave
 * the send, under which the server answers: two messages to one address
 * are told apart. Kept apart from the page, so it is tested without one.
 */

/**
 * - `sending`: no answer yet.
 * - `sent`: the relay took it.
 * - `refused`: it was not sent.
 * - `unconfirmed`: a connection closed before the answer, the page's to the
 *   server or the server's to the relay, so it may have been sent or not.
 */
export type SendState = "sending" | "sent" | "refused" | "unconfirmed";

export type SendStates = ReadonlyMap<string, SendState>;

/** `clientId` is on its way, in place of `replaced`, a send tried again. */
export function sendBegun(states: SendStates, clientId: string, replaced?: string): SendStates {
  const next = new Map(states);
  if (replaced !== undefined) next.delete(replaced);
  return next.set(clientId, "sending");
}

/** What an error the server answers a send with, by its `code`, says of it. */
export function stateAfterError(code: string | undefined): "refused" | "unconfirmed" {
  return code === "send_unconfirmed" ? "unconfirmed" : "refused";
}

/** The server answered the send `clientId`; an answer that names none of
 *  the page's changes nothing. */
export function sendAnswered(
  states: SendStates,
  clientId: string | undefined,
  answer: "sent" | "refused" | "unconfirmed",
): SendStates {
  if (clientId === undefined || !states.has(clientId)) return states;
  return new Map(states).set(clientId, answer);
}

/** The connection closed: no send still on its way will be answered. */
export function connectionClosed(states: SendStates): SendStates {
  return new Map(
    [...states].map(([id, state]) => [id, state === "sending" ? "unconfirmed" : state]),
  );
}

/** Whether a message in this state is offered to be sent again. */
export function canTryAgain(state: SendState | undefined): boolean {
  return state === "refused" || state === "unconfirmed";
}
