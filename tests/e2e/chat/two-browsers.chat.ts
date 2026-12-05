// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

// Two members who use only the chat page, each in a browser context of
// their own, against the chat interop stack: tests/chat-interop/run.sh
// runs this as its check 19, with the members' passwords from
// fixture-credential.sh.
//
// grace sets chat up while her key cannot be published, and unlocking
// later publishes it. frank writes to her first, by handle, on the key her
// instance publishes; the page tells him so, with its fingerprint, and his
// panel shows that fingerprint as the instance's, while grace's shows it
// as her own. grace reads his message, signed, as it arrives, and her
// reply reaches him. grace's page makes her history key, reads her peer
// state at unlock, and stores it, sealed, once his message has changed it;
// frank's stores his once it holds her published key, before her reply
// reaches it. Each of these is awaited as the page's own request.
//
// Each message he sends says what became of it. The server refuses one of
// two, which says it was not sent; one whose answer is lost with the
// connection, his or the server's to the relay, says it may not have been.
// "Try again" sends either as a new message, whose bubble replaces the
// failed one, and leaves his draft alone.
//
// Connected again, grace's page asks only for messages newer than it
// holds, and for what a batch left only once it is visible; it
// acknowledges again what the server has not confirmed, and new mail still
// reaches it as it arrives. Told that the mailbox's UIDs were assigned
// again, it asks for every message; either way it shows each once. Signed
// out in another tab, frank's open chat stops at his next message.
//
// Last, grace's page meets a setup number moved on, as after chat was set
// up again or her password changed elsewhere: at unlock it says so in the
// unlock form, which her next attempt clears; once unlocked, in a lasting
// alert. An attempt to unlock that gets no answer says so too, as it does
// on her Chat credentials page, where the next attempt reveals the relay
// password.

import {
  expect,
  test,
  type Browser,
  type Page,
  type Route,
  type WebSocketRoute,
} from "@playwright/test";
import { signOut } from "../session";

const DOMAIN = process.env.NOOMBAT_DOMAIN ?? "test.local";
const CHAT_DOMAIN = process.env.CHAT_DOMAIN ?? "chat.test.local";
const GRACE = `grace@${CHAT_DOMAIN}`;
const FRANK = `frank@${CHAT_DOMAIN}`;

/** Deriving keys from a password and a relay round trip take a while. */
const SLOW = { timeout: 60_000 };

const SET_UP_ELSEWHERE = "Chat was set up in another tab or on another device.";
const UNLOCK_FAILED = "Chat could not be unlocked just now. Try again.";
const CREDENTIALS_FAILED = "Your chat credentials could not be fetched just now. Try again.";
const WRONG_PASSWORD = "Incorrect password, or the credentials could not be decrypted.";

function password(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is not set: run this through tests/chat-interop/run.sh`);
  return value;
}

/** A browser context of `username`'s own, signed in through the login page. */
async function signIn(browser: Browser, username: string, secret: string): Promise<Page> {
  const page = await (await browser.newContext()).newPage();
  await page.goto("/auth/login");
  await page.locator("#login-username").fill(username);
  await page.locator("#login-password").fill(secret);
  await page.locator("#login-form button[type=submit]").click();
  await page.waitForURL((url) => url.pathname === "/", SLOW);
  return page;
}

interface Frame {
  type?: string;
  client_id?: string;
  code?: string;
  message?: string;
  since_uid?: number;
  uids?: number[];
  uid_validity?: number | null;
  uid_next?: number | null;
  through_uid?: number;
  more?: boolean;
  message_id?: string;
}

/** Makes another frame of one on its way, or none, as when it is lost. */
type Change = (frame: Frame) => Frame | null;

const LOST: Change = () => null;

/** The page's chat WebSocket, passed through to the server frame by frame,
 *  so that the test sees what each side sends, can change the next frame of
 *  a type, and can drop the connection as a network failure would. */
async function routeChatSocket(page: Page) {
  const opened: WebSocketRoute[] = [];
  const said: Frame[] = [];
  const heard: Frame[] = [];
  const toServer = new Map<string, Change>();
  const toPage = new Map<string, Change>();
  /** Passes `data` on with `send`, unless a change waits for its type. */
  function pass(
    data: string | Buffer,
    log: Frame[],
    changes: Map<string, Change>,
    send: (data: string | Buffer) => void,
  ): void {
    const frame = JSON.parse(String(data)) as Frame;
    log.push(frame);
    const change = changes.get(frame.type ?? "");
    if (!change) return send(data);
    changes.delete(frame.type ?? "");
    const changed = change(frame);
    if (changed) send(JSON.stringify(changed));
  }
  await page.routeWebSocket("**/api/v1/chat/ws", (socket) => {
    const server = socket.connectToServer();
    socket.onMessage((data) => pass(data, said, toServer, (out) => server.send(out)));
    server.onMessage((data) => pass(data, heard, toPage, (out) => socket.send(out)));
    opened.push(socket);
  });
  const uidsOf = (frames: Frame[], type: string): number[][] =>
    frames.filter((frame) => frame.type === type).map((frame) => frame.uids ?? []);
  return {
    /** The `since_uid` of each fetch the page sent. */
    asked: () => said.filter((f) => f.type === "fetch").map((f) => f.since_uid ?? -1),
    /** The UIDs each ack the page sent named. */
    acks: () => uidsOf(said, "ack"),
    /** The UIDs the page acknowledged and the server has not confirmed,
     *  whether or not the page heard it. */
    unconfirmed: () => {
      const confirmed = new Set(uidsOf(heard, "acked").flat());
      return uidsOf(said, "ack")
        .flat()
        .filter((uid) => !confirmed.has(uid));
    },
    /** The frames of a type the server sent, as it sent them. */
    heard: (type: string) => heard.filter((frame) => frame.type === type),
    /** Changes the next frame of `type` the page sends, or is sent. */
    changeNextSaid: (type: string, change: Change) => toServer.set(type, change),
    changeNextHeard: (type: string, change: Change) => toPage.set(type, change),
    drop: async () => opened.at(-1)?.close(),
  };
}

/** Has `page` believe that it is visible, or hidden, as when its tab is
 *  switched to or away from. */
async function setVisible(page: Page, visible: boolean): Promise<void> {
  await page.evaluate(
    (state) => {
      Object.defineProperty(document, "visibilityState", { configurable: true, get: () => state });
      document.dispatchEvent(new Event("visibilitychange"));
    },
    visible ? "visible" : "hidden",
  );
}

/** The page's next answer to a `method` request for the sealed column at
 *  `path`. */
function sealedAnswer(page: Page, method: string, path: string) {
  return page.waitForResponse(
    (resp) => resp.request().method() === method && new URL(resp.url()).pathname === path,
    { timeout: 90_000 },
  );
}

/** Answers a read of a sealed column as the server does once the setup
 *  number has moved past `setup`, by a newer setup or a password change. */
function movedOn(setup: number) {
  return (route: Route) =>
    route.request().method() === "GET"
      ? route.fulfill({
          status: 404,
          headers: { "Noombat-Chat-Revision": "0", "Noombat-Chat-Setup": String(setup + 1) },
        })
      : route.fallback();
}

/** Waits for the chat page's own view, which shows once chat is unlocked. */
async function chatOpen(page: Page): Promise<void> {
  await expect(page.getByPlaceholder("Write a message…")).toBeVisible(SLOW);
}

async function setUpChat(page: Page, secret: string): Promise<void> {
  await page.goto("/chat");
  await page.getByPlaceholder("Password").fill(secret);
  await page.getByRole("button", { name: "Set up chat" }).click();
  await chatOpen(page);
}

/** Unlocks the chat page already loaded. */
async function unlock(page: Page, secret: string): Promise<void> {
  await page.getByPlaceholder("Password").fill(secret);
  await page.getByRole("button", { name: "Unlock" }).click();
  await chatOpen(page);
}

/** The status of the instance's answer for `address`'s published key,
 *  asked from the page, as the chat page asks. */
async function keyLookup(page: Page, address: string): Promise<number> {
  return page.evaluate(
    async (url) => (await fetch(url)).status,
    `/api/v1/chat/keys/${encodeURIComponent(address)}`,
  );
}

async function send(page: Page, to: string, body: string): Promise<void> {
  await page.locator(".noombat-chat__recipient").fill(to);
  await page.getByPlaceholder("Write a message…").fill(body);
  await page.getByRole("button", { name: "Send", exact: true }).click();
}

/** The fingerprint the open verification panel shows in the row `label`. */
function fingerprintIn(page: Page, label: string) {
  return page
    .locator("#chat-verify-panel .noombat-chat__verify-row", { hasText: label })
    .locator("code");
}

/** A message received, decrypted, with its signature verified. */
function received(page: Page, body: string) {
  return page.locator(".noombat-chat__bubble", { hasText: body }).filter({ hasText: "verified" });
}

/** Every bubble showing `body`. */
function shown(page: Page, body: string) {
  return page.locator(".noombat-chat__bubble", { hasText: body });
}

/** The button that sends the message `body` again. */
function tryAgain(page: Page, body: string) {
  return shown(page, body).getByRole("button", { name: "Try again" });
}

test("first contact on a published key, with its fingerprint, and a reply", async ({ browser }) => {
  // Two pages' syncs, every 30 seconds, and ten attempts to unlock.
  test.setTimeout(240_000);
  const gracePassword = password("CHAT_GRACE_PASSWORD");
  const frankPassword = password("CHAT_FRANK_PASSWORD");

  // grace's key fails to publish at setup; her next unlock publishes it.
  const grace = await signIn(browser, "grace", gracePassword);
  const graceSocket = await routeChatSocket(grace);
  await grace.route("**/api/v1/me/chat_key", (route) => route.abort());
  // Unlocking after setup makes the key her browsers will seal history under.
  const historyKeyMade = sealedAnswer(grace, "PUT", "/api/v1/me/chat_history_key");
  await setUpChat(grace, gracePassword);
  expect((await historyKeyMade).status()).toBe(204);
  expect(await keyLookup(grace, GRACE)).toBe(404);
  // A new page load first, so nothing the setup's page still had to send
  // gets through: only the unlock below can publish.
  await grace.goto("/chat");
  await grace.unroute("**/api/v1/me/chat_key");
  // Unlocking reads her peer state, none yet; the first sync after a
  // change stores it.
  const peersRead = sealedAnswer(grace, "GET", "/api/v1/me/chat_peer_state");
  await unlock(grace, gracePassword);
  expect((await peersRead).status()).toBe(404);
  const setup = Number(await (await peersRead).headerValue("noombat-chat-setup"));
  expect(setup, "the read names the setup").toBeGreaterThan(0);
  const peersStored = sealedAnswer(grace, "PUT", "/api/v1/me/chat_peer_state");
  await expect.poll(() => keyLookup(grace, GRACE), SLOW).toBe(200);

  const frank = await signIn(browser, "frank", frankPassword);
  const frankSocket = await routeChatSocket(frank);
  await setUpChat(frank, frankPassword);
  const frankPeersStored = sealedAnswer(frank, "PUT", "/api/v1/me/chat_peer_state");

  // frank names grace by handle; the page finds her address and the key
  // her instance publishes, and says so with its fingerprint.
  await send(frank, `@grace@${DOMAIN}`, "Hello grace, from frank.");
  const notice = frank.locator(".noombat-chat__notice", {
    hasText: `Using the key published for ${GRACE}, fingerprint`,
  });
  await expect(notice).toBeVisible(SLOW);
  const announced = /fingerprint ([0-9A-Fa-f ]+)\./.exec((await notice.textContent()) ?? "")?.[1];
  expect(announced, "the notice names a fingerprint").toBeTruthy();
  await expect(frank.locator(".noombat-chat__recipient")).toHaveValue(GRACE);

  // His panel shows that key as the instance's; hers, as her own.
  await frank.getByRole("button", { name: "Verify keys" }).click();
  await expect(fingerprintIn(frank, "Their fingerprint")).toHaveText(announced ?? "", SLOW);
  await expect(
    frank.getByText("Provided by this instance; not yet seen in a message from them."),
  ).toBeVisible();
  await grace.getByRole("button", { name: "Verify keys" }).click();
  await expect(fingerprintIn(grace, "Your fingerprint")).toHaveText(announced ?? "", SLOW);

  // grace reads it, signed by frank, and answers from her contacts. Before
  // she does, his page has stored the key it adopted, the only change it
  // has made.
  await expect(received(grace, "Hello grace, from frank.")).toBeVisible(SLOW);
  expect((await frankPeersStored).status()).toBe(204);
  await expect(shown(frank, "Hello grace, from frank.")).toContainText("Sent", SLOW);
  await grace.getByRole("button", { name: FRANK }).click();
  await grace.getByPlaceholder("Write a message…").fill("Hello frank, from grace.");
  await grace.getByRole("button", { name: "Send", exact: true }).click();
  await expect(received(frank, "Hello frank, from grace.")).toBeVisible(SLOW);
  // Her key for him came with his message, not from the instance.
  await expect(grace.locator(".noombat-chat__notice", { hasText: "Using the key" })).toHaveCount(0);

  // grace's page stores the key frank's messages brought, sealed, at its
  // next sync, which runs every 30 seconds.
  expect((await peersStored).status()).toBe(204);

  // The server refuses one of two messages to grace, whose id is not of the
  // form the page makes: that one says it was not sent, and the other that
  // it was.
  frankSocket.changeNextSaid("send", (frame) => ({ ...frame, message_id: "no id" }));
  await send(frank, GRACE, "Refused once.");
  await expect(shown(frank, "Refused once.")).toContainText("Not sent", SLOW);
  await send(frank, GRACE, "Not refused.");
  await expect(shown(frank, "Not refused.")).toContainText("Sent", SLOW);
  await expect(shown(frank, "Refused once.")).toContainText("Not sent");
  await expect(tryAgain(frank, "Not refused.")).toHaveCount(0);
  await expect(received(grace, "Not refused.")).toBeVisible(SLOW);
  await expect(shown(grace, "Refused once.")).toHaveCount(0);
  // Tried again, it is sent, its new bubble replaces the refused one, and
  // the draft he has begun meanwhile stays.
  await frank.getByPlaceholder("Write a message…").fill("A draft.");
  await tryAgain(frank, "Refused once.").click();
  await expect(shown(frank, "Refused once.")).toContainText("Sent", SLOW);
  await expect(shown(frank, "Refused once.")).toHaveCount(1);
  await expect(tryAgain(frank, "Refused once.")).toHaveCount(0);
  await expect(frank.getByPlaceholder("Write a message…")).toHaveValue("A draft.");
  await expect(received(grace, "Refused once.")).toHaveCount(1, SLOW);

  // Of the next one the server tells his page that it lost the relay before
  // the answer: that one may not have been sent.
  frankSocket.changeNextHeard("sent", ({ client_id }) => ({
    type: "error",
    code: "send_unconfirmed",
    message: "send failed: lost",
    client_id,
  }));
  await send(frank, GRACE, "Relay lost.");
  await expect(shown(frank, "Relay lost.")).toContainText("May not have been sent", SLOW);
  await expect(frank.locator(".noombat-chat__status")).toContainText("May not have been sent");
  await expect(tryAgain(frank, "Relay lost.")).toHaveCount(1);
  await expect(received(grace, "Relay lost.")).toBeVisible(SLOW);

  // The connection closes before his page hears that the next one was sent:
  // it is on its way until then, and afterwards may not have been sent.
  const answers = frankSocket.heard("sent").length;
  frankSocket.changeNextHeard("sent", LOST);
  await send(frank, GRACE, "Answer lost.");
  await expect.poll(() => frankSocket.heard("sent").length, SLOW).toBe(answers + 1);
  await expect(shown(frank, "Answer lost.")).toContainText("Sending…");
  await expect(tryAgain(frank, "Answer lost.")).toHaveCount(0);
  await frankSocket.drop();
  await expect(shown(frank, "Answer lost.")).toContainText("May not have been sent", SLOW);
  await expect(shown(frank, "Not refused.")).toContainText("Sent");
  // The button works once the page has connected again. The server sent the
  // first as well, so grace shows two.
  await tryAgain(frank, "Answer lost.").click(SLOW);
  await expect(shown(frank, "Answer lost.")).toContainText("Sent", SLOW);
  await expect(shown(frank, "Answer lost.")).toHaveCount(1);
  await expect(received(grace, "Answer lost.")).toHaveCount(2, SLOW);
  await expect.poll(() => graceSocket.acks().flat().length, SLOW).toBe(6);
  await expect.poll(() => graceSocket.unconfirmed(), SLOW).toEqual([]);

  // grace's page does not hear that his next message is marked as seen.
  graceSocket.changeNextHeard("acked", LOST);
  await send(frank, GRACE, "Hello again, grace.");
  await expect(received(grace, "Hello again, grace.")).toBeVisible(SLOW);
  await expect.poll(() => graceSocket.acks().flat().length, SLOW).toBe(7);
  await expect.poll(() => graceSocket.unconfirmed(), SLOW).toEqual([]);
  const held = graceSocket.acks().flat();
  let newest = Math.max(...held);

  // Connected again, though hidden, it asks only for what is newer than the
  // newest it holds, and acknowledges that message again. Told that the
  // batch left more, it asks for that once it is visible, and not before.
  await setVisible(grace, false);
  graceSocket.changeNextHeard("acked", LOST);
  graceSocket.changeNextHeard("batch_end", (frame) => ({ ...frame, more: true }));
  let fetches = graceSocket.asked().length;
  let acks = graceSocket.acks().length;
  let batches = graceSocket.heard("batch_end").length;
  await graceSocket.drop();
  await expect.poll(() => graceSocket.acks().slice(acks), SLOW).toEqual([[newest]]);
  await expect.poll(() => graceSocket.heard("batch_end").length, SLOW).toBe(batches + 1);
  expect(graceSocket.heard("batch_end").at(-1)?.through_uid).toBe(newest);
  // Long enough for a page that asked whether or not it is visible.
  await grace.evaluate(() => new Promise((resolve) => setTimeout(resolve, 1_000)));
  expect(graceSocket.asked().slice(fetches)).toEqual([newest]);
  await setVisible(grace, true);
  await expect.poll(() => graceSocket.asked().slice(fetches), SLOW).toEqual([newest, newest]);
  await expect.poll(() => graceSocket.heard("batch_end").length, SLOW).toBe(batches + 2);

  // New mail reaches it on this connection as it did on the first.
  acks = graceSocket.acks().length;
  await send(frank, GRACE, "After reconnecting.");
  await expect(received(grace, "After reconnecting.")).toBeVisible(SLOW);
  await expect.poll(() => graceSocket.acks().slice(acks).flat().length, SLOW).toBe(1);
  held.push(...graceSocket.acks().slice(acks).flat());
  newest = Math.max(...held);

  // Told that the mailbox's UIDs were assigned again, by a next UID it has
  // seen given already or by another UIDVALIDITY, her page forgets those it
  // holds, the one left unconfirmed among them, and asks for every message.
  // Once it has shown each, which it says in one ack, none is shown twice.
  for (const renumbered of [
    (frame: Frame) => ({ ...frame, uid_next: newest }),
    (frame: Frame) => ({ ...frame, uid_validity: (frame.uid_validity ?? 0) + 1 }),
  ]) {
    graceSocket.changeNextHeard("ready", renumbered);
    fetches = graceSocket.asked().length;
    acks = graceSocket.acks().length;
    batches = graceSocket.heard("batch_end").length;
    await graceSocket.drop();
    await expect.poll(() => graceSocket.heard("batch_end").length, SLOW).toBe(batches + 1);
    await expect.poll(() => graceSocket.acks().slice(acks), SLOW).toEqual([held]);
    expect(graceSocket.asked().slice(fetches)).toEqual([0]);
    for (const [body, count] of [
      ["Hello grace, from frank.", 1],
      ["Not refused.", 1],
      ["Refused once.", 1],
      ["Relay lost.", 1],
      ["Answer lost.", 2],
      ["Hello again, grace.", 1],
      ["After reconnecting.", 1],
    ] as const) {
      await expect(shown(grace, body)).toHaveCount(count);
    }
  }
  for (const ready of graceSocket.heard("ready")) {
    expect(typeof ready.uid_validity).toBe("number");
    expect(typeof ready.uid_next).toBe("number");
  }

  // frank signs out in a second tab while his chat is open. His next
  // message is refused because the session has ended, the page says so,
  // the message too, and it does not connect again.
  const tab = await frank.context().newPage();
  await tab.goto("/");
  await signOut(tab);
  const reopened: unknown[] = [];
  frank.on("websocket", (socket) => reopened.push(socket));
  await send(frank, GRACE, "Sent after signing out.");
  await expect(
    frank.getByText("Your session has ended. Sign in again to keep chatting."),
  ).toBeVisible(SLOW);
  await expect(shown(frank, "Sent after signing out.")).toContainText("Not sent");
  // Long enough for the first reconnection, a second or so after a close.
  await frank.waitForEvent("websocket", { timeout: 5_000 }).catch(() => undefined);
  expect(reopened, "the page connected again after its session ended").toHaveLength(0);

  // Unlocking reads the peer state, and stops there.
  await grace.route("**/api/v1/me/chat_peer_state", movedOn(setup));
  await grace.goto("/chat");
  await grace.getByPlaceholder("Password").fill(gracePassword);
  await grace.getByRole("button", { name: "Unlock" }).click();
  await expect(grace.getByText(SET_UP_ELSEWHERE)).toBeVisible(SLOW);
  await expect(grace.getByPlaceholder("Write a message…")).toHaveCount(0);
  // Her next attempt says only what happened to it.
  await grace.getByPlaceholder("Password").fill(`${gracePassword}-not`);
  await grace.getByRole("button", { name: "Unlock" }).click();
  await expect(grace.getByText("Incorrect password.")).toBeVisible(SLOW);
  await expect(grace.getByText(SET_UP_ELSEWHERE)).toHaveCount(0);
  // An attempt that gets no answer, as with no network, says so.
  await grace.route("**/api/v1/me/chatmail_cred", (route) => route.abort());
  await grace.getByRole("button", { name: "Unlock" }).click();
  await expect(grace.getByText(UNLOCK_FAILED)).toBeVisible(SLOW);
  await expect(grace.getByText("Incorrect password.")).toHaveCount(0);
  await grace.unroute("**/api/v1/me/chatmail_cred");
  // Unlocked, the page reads the history key, and stops writing there.
  await grace.unroute("**/api/v1/me/chat_peer_state");
  await grace.route("**/api/v1/me/chat_history_key", movedOn(setup));
  await unlock(grace, gracePassword);
  await expect(grace.getByRole("alert").filter({ hasText: SET_UP_ELSEWHERE })).toBeVisible(SLOW);

  // Her Chat credentials page tells a password that opens nothing from an
  // answer that never came, and only her last attempt speaks.
  await grace.goto("/settings/chat");
  await grace.getByRole("button", { name: "Show password" }).click();
  const reveal = grace.getByRole("button", { name: "Unlock" });
  await grace.getByPlaceholder("Noombat password").fill(`${gracePassword}-not`);
  await reveal.click();
  await expect(grace.getByRole("alert")).toHaveText(WRONG_PASSWORD, SLOW);
  await grace.route("**/api/v1/me/chatmail_cred", (route) => route.abort());
  await grace.getByPlaceholder("Noombat password").fill(gracePassword);
  await reveal.click();
  await expect(grace.getByRole("alert")).toHaveText(CREDENTIALS_FAILED, SLOW);
  await grace.unroute("**/api/v1/me/chatmail_cred");
  await reveal.click();
  await expect(grace.locator("#chatmail-password")).toHaveText(/^\S{8,}$/, SLOW);
  await expect(grace.getByRole("alert")).toHaveCount(0);
});
