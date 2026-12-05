// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

/**
 * The messages a page holds, by IMAP UID, so that connecting again asks
 * only for newer ones and none is shown twice. Kept apart from the page,
 * so it is tested without one.
 */
export class Received {
  private readonly held = new Set<number>();
  private newestUid = 0;
  private uidValidity: number | undefined;
  private renumberings = 0;

  /** Records what the mailbox says of itself, and when its messages were
   *  given other UIDs, forgets every UID held, which name other messages
   *  now. Whether they were: its UIDVALIDITY changed, or the next UID it
   *  will give, its UIDNEXT, is one the page has seen given already. An
   *  unknown one says nothing. */
  inMailbox(uidValidity: number | null | undefined, uidNext: number | null | undefined): boolean {
    const validity = uidValidity ?? this.uidValidity;
    const changed = this.uidValidity !== undefined && this.uidValidity !== validity;
    this.uidValidity = validity;
    const renumbered = changed || (uidNext ?? Infinity) <= this.newestUid;
    if (renumbered) {
      this.held.clear();
      this.newestUid = 0;
      this.renumberings += 1;
    }
    return renumbered;
  }

  /** How many times the mailbox was renumbered: a message read before the
   *  last time is fetched again, under another UID. */
  get mailbox(): number {
    return this.renumberings;
  }

  /** Whether the message `uid` is new to the page, which holds it from
   *  then on. One without a UID (0) is always new. */
  take(uid: number): boolean {
    if (uid <= 0) return true;
    if (this.held.has(uid)) return false;
    this.held.add(uid);
    this.newestUid = Math.max(this.newestUid, uid);
    return true;
  }

  /** The server sent every message up to `uid`, mail it does not pass on
   *  to the page aside. */
  through(uid: number): void {
    this.newestUid = Math.max(this.newestUid, uid);
  }

  /** The newest UID the page knows of, after which to ask; 0 for none. */
  get newest(): number {
    return this.newestUid;
  }
}
