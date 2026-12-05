// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

/**
 * The messages the chat socket brings the page, across connections: asked
 * for batch by batch, shown one at a time in the order they came, each
 * once, and acknowledged once shown. Kept apart from the page, so it is
 * tested without one.
 */

import { Acks, type AckFrame } from "./acks";
import { Batches, type FetchFrame } from "./batches";
import { inOrder } from "./incoming";
import { Received } from "./received";

/** The frames of the server's that {@link Feed} reads, each with only some
 *  of the fields. */
export interface FeedFrame {
  type: string;
  /** For `message`, its UID, 0 for none. */
  uid?: number;
  /** For `ready`, the mailbox's UIDVALIDITY and UIDNEXT. */
  uid_validity?: number | null;
  uid_next?: number | null;
  /** For `batch_end`, the newest UID looked at, and whether any is past it. */
  through_uid?: number;
  more?: boolean;
  /** For `acked`, the messages marked as seen. */
  uids?: number[];
}

/** What {@link Feed} needs of the page. */
export interface FeedPage<Message extends FeedFrame> {
  /** Writes `frame` to the socket, or drops it while no connection is ready. */
  write(frame: FetchFrame | AckFrame): void;
  visible(): boolean;
  /** Reads `message`, and returns what shows it. */
  read(message: Message): Promise<() => void>;
  /** Drops the received messages shown, which the mailbox gives again. */
  renumbered(): void;
}

export class Feed<Message extends FeedFrame> {
  private readonly received = new Received();
  private readonly acks: Acks;
  private readonly batches: Batches;
  private readonly inArrivalOrder = inOrder();

  constructor(private readonly page: FeedPage<Message>) {
    this.acks = new Acks((frame) => page.write(frame));
    this.batches = new Batches(
      (frame) => page.write(frame),
      () => page.visible(),
    );
  }

  /** The server sent `frame`, of any type. */
  heard(frame: Message): void {
    if (frame.type === "ready") this.ready(frame);
    if (frame.type === "message" && this.received.take(frame.uid ?? 0)) this.take(frame);
    if (frame.type === "batch_end") this.batchEnded(frame.through_uid ?? 0, frame.more === true);
    if (frame.type === "acked") this.acks.confirmed(frame.uids ?? []);
  }

  /** The page became visible: asks for the messages left waiting, if any,
   *  once those that came are shown. */
  pageVisible(): void {
    void this.inArrivalOrder(() => this.batches.next());
  }

  private ready(frame: Message): void {
    if (this.received.inMailbox(frame.uid_validity, frame.uid_next)) {
      this.acks.forget();
      this.page.renumbered();
    }
    this.batches.start(this.received.newest);
    this.acks.again();
  }

  private take(message: Message): void {
    const mailbox = this.received.mailbox;
    void this.inArrivalOrder(async () => {
      const show = await this.page.read(message);
      // Renumbered meanwhile, the mailbox gives this message again.
      if (this.received.mailbox !== mailbox) return;
      show();
      this.acks.shown(message.uid ?? 0);
    });
  }

  private batchEnded(throughUid: number, more: boolean): void {
    this.received.through(throughUid);
    const asked = this.batches.ended(throughUid, more);
    // Once its messages are shown. Those that arrived unasked come one by
    // one, and are acknowledged together.
    void this.inArrivalOrder(() => {
      if (asked) this.acks.flush();
      else this.acks.flushSoon();
      this.batches.next();
    });
  }
}
