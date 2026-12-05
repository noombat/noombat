// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

/**
 * Acknowledging the messages shown, several at once, until the server
 * confirms that each is marked as seen. Kept apart from the page, so it is
 * tested without one.
 */

/** The most UIDs the server takes in one `ack`. */
const MAX_UIDS = 1_000;
/** How long messages that arrived unasked wait to be acknowledged, for
 *  others to join them. */
export const ACK_DELAY_MS = 1_000;

/** The `ack` message the page writes to the chat socket. */
export interface AckFrame {
  type: "ack";
  uids: number[];
}

export class Acks {
  /** The messages shown and not confirmed, by UID, and whether each is
   *  still to be acknowledged on this connection. */
  private readonly unconfirmed = new Map<number, boolean>();
  private timer: ReturnType<typeof setTimeout> | undefined;

  constructor(private readonly send: (frame: AckFrame) => void) {}

  /** The message `uid` is shown. One without a UID (0) has none to name. */
  shown(uid: number): void {
    if (uid > 0) this.unconfirmed.set(uid, true);
  }

  /** Acknowledges what is shown and not yet acknowledged, all at once. */
  flush(): void {
    clearTimeout(this.timer);
    this.timer = undefined;
    const due = [...this.unconfirmed].filter(([, isDue]) => isDue).map(([uid]) => uid);
    for (const uid of due) this.unconfirmed.set(uid, false);
    for (let at = 0; at < due.length; at += MAX_UIDS) {
      this.send({ type: "ack", uids: due.slice(at, at + MAX_UIDS) });
    }
  }

  /** As {@link flush}, shortly, with what else is shown by then. */
  flushSoon(): void {
    this.timer ??= setTimeout(() => this.flush(), ACK_DELAY_MS);
  }

  /** The server marked the messages `uids` as seen. */
  confirmed(uids: number[]): void {
    for (const uid of uids) this.unconfirmed.delete(uid);
  }

  /** The page connected again: acknowledges everything not confirmed, what
   *  an earlier connection may have lost included. */
  again(): void {
    for (const uid of this.unconfirmed.keys()) this.unconfirmed.set(uid, true);
    this.flush();
  }

  /** The mailbox was renumbered: the UIDs held name other messages now. */
  forget(): void {
    this.unconfirmed.clear();
  }
}
