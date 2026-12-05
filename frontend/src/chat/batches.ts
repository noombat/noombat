// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

/**
 * Asking for the mailbox's messages a batch at a time. The server ends
 * each batch by saying whether it left any; the page asks for those only
 * while it is visible, so a tab nobody looks at does not work through a
 * full mailbox. Kept apart from the page, so it is tested without one.
 */

/** The most messages, and the most bytes of mail, a batch may hold. */
const MAX_COUNT = 50;
const MAX_BYTES = 8 * 1024 * 1024;

/** The `fetch` message the page writes to the chat socket. */
export interface FetchFrame {
  type: "fetch";
  /** The UID after which to look, 0 for every message. */
  since_uid: number;
  max_count: number;
  max_bytes: number;
}

export class Batches {
  /** The UID to ask after, while the last batch left messages. */
  private restAfter: number | null = null;
  /** Whether a batch was asked for and has not ended. */
  private asked = false;

  constructor(
    private readonly send: (frame: FetchFrame) => void,
    private readonly visible: () => boolean,
  ) {}

  /** A connection is ready: asks for the first batch after `sinceUid`,
   *  visible or not, since the server sends new mail only after one. What
   *  an earlier connection left is asked for with it. */
  start(sinceUid: number): void {
    this.ask(sinceUid);
  }

  /** A batch ended at `throughUid`, leaving `more` or none. Whether the
   *  page had asked for it, rather than its messages having just arrived. */
  ended(throughUid: number, more: boolean): boolean {
    const asked = this.asked;
    this.asked = false;
    this.restAfter = more ? throughUid : null;
    return asked;
  }

  /** Asks for what the last batch left, if anything, once: to be called
   *  when its messages are shown, and when the page becomes visible. */
  next(): void {
    if (this.restAfter !== null && this.visible()) this.ask(this.restAfter);
  }

  private ask(sinceUid: number): void {
    this.restAfter = null;
    this.asked = true;
    this.send({
      type: "fetch",
      since_uid: sinceUid,
      max_count: MAX_COUNT,
      max_bytes: MAX_BYTES,
    });
  }
}
