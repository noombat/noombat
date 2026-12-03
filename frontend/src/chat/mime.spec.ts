// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

/**
 * Tests for the message inside the encryption: the protected headers
 * written as Delta Chat writes them, read back from noombat's own and
 * from Delta Chat's, and a message without headers shown as it is.
 */

import { beforeAll, describe, expect, it } from "vitest";
import { parseAutocryptHeader, type AutocryptHeader } from "./autocrypt";
import {
  decryptAndVerify,
  decryptMessage,
  encryptMessage,
  generateKeyPair,
  type KeyPair,
} from "./crypto";
import {
  HIDDEN_RECIPIENTS,
  HIDDEN_SUBJECT,
  OUTER_DATE_SPREAD_SECS,
  applicableAutocrypt,
  buildMessage,
  chooseOuterDate,
  isMessageId,
  mailDate,
  newMessageId,
  readMessage,
  type Outgoing,
} from "./mime";

const ALICE = "alice@chat.example";
const BOB = "bob@chat.example";
const SENT = 1_800_000_000;
const OUTER = SENT - 4321;
const ID = "0b6f2c3e-8d41-4a5f-9e27-3c1d5a7b9f02@localhost";

function base64(bytes: Uint8Array): string {
  return btoa(Array.from(bytes, (byte) => String.fromCharCode(byte)).join(""));
}

/** An Autocrypt value carrying `key`, as the chat page writes one. */
function autocryptFor(address: string, key: Uint8Array): string {
  return `addr=${address}; prefer-encrypt=mutual; keydata=${base64(key)}`;
}

function outgoing(fields: Partial<Outgoing> = {}): Outgoing {
  return {
    from: ALICE,
    to: BOB,
    messageId: ID,
    text: "Hello Bob.",
    autocrypt: null,
    date: SENT,
    outerDate: OUTER,
    ...fields,
  };
}

function built(fields: Partial<Outgoing> = {}): string {
  return new TextDecoder().decode(buildMessage(outgoing(fields)));
}

/** The header block of `message`, unfolded, one entry per field. */
function fields(message: string): [string, string][] {
  const block = message.slice(0, message.indexOf("\r\n\r\n"));
  return block
    .replace(/\r\n[ \t]/g, " ")
    .split("\r\n")
    .map((line) => {
      const colon = line.indexOf(":");
      return [line.slice(0, colon), line.slice(colon + 1).trim()];
    });
}

let alice: KeyPair;
let bob: KeyPair;

beforeAll(async () => {
  [alice, bob] = await Promise.all([generateKeyPair(ALICE), generateKeyPair(BOB)]);
});

describe("buildMessage", () => {
  it("writes the real headers inside and records the outer ones", () => {
    expect(fields(built())).toEqual([
      ["From", `<${ALICE}>`],
      ["HP-Outer", `From: <${ALICE}>`],
      ["HP-Outer", `Date: ${mailDate(OUTER)}`],
      ["Message-ID", `<${ID}>`],
      ["HP-Outer", `Message-ID: <${ID}>`],
      ["HP-Outer", `To: ${HIDDEN_RECIPIENTS}`],
      ["HP-Outer", `Subject: ${HIDDEN_SUBJECT}`],
      ["Date", mailDate(SENT)],
      ["To", `<${BOB}>`],
      ["Chat-Version", "1.0"],
      ["Content-Type", 'text/plain; charset="utf-8"; protected-headers="v1"; hp="cipher"'],
      ["Content-Transfer-Encoding", "8bit"],
    ]);
  });

  it("writes the sender's Autocrypt header inside, folded only at spaces", () => {
    const long = "a.member.with.a.rather.long.name@chat.noombat.example";
    const value = autocryptFor(long, alice.publicKey);
    const message = built({ from: long, autocrypt: value, text: "x".repeat(300) });
    const block = message.slice(0, message.indexOf("\r\n\r\n"));
    for (const line of block.split("\r\n")) expect(line.length).toBeLessThanOrEqual(76);
    const [autocrypt] = fields(message).filter(([name]) => name === "Autocrypt");
    expect(autocrypt[1].startsWith(`addr=${long}; prefer-encrypt=mutual; keydata=`)).toBe(true);
    expect(autocrypt[1].replace(/ /g, "")).toBe(value.replace(/ /g, ""));
    const parsed = parseAutocryptHeader(autocrypt[1]);
    expect(parsed?.addr).toBe(long);
    expect(parsed?.preferEncrypt).toBe("mutual");
    expect(parsed?.publicKey).toEqual(alice.publicKey);
  });

  it("splits the key data only, so a long address survives", () => {
    const long = `${"m".repeat(70)}@chat.example`;
    const value = autocryptFor(long, alice.publicKey);
    const [autocrypt] = fields(built({ from: long, autocrypt: value })).filter(
      ([name]) => name === "Autocrypt",
    );
    expect(parseAutocryptHeader(autocrypt[1])?.addr).toBe(long);
    expect(parseAutocryptHeader(autocrypt[1])?.publicKey).toEqual(alice.publicKey);
  });

  it("writes the text as it is after the headers, in CRLF lines", () => {
    expect(built({ text: "Olá, Bob.\nSee you." }).endsWith("\r\n\r\nOlá, Bob.\r\nSee you.")).toBe(
      true,
    );
  });

  it("escapes each line beginning `-- ` as Delta Chat does, so none reads as a footer", () => {
    const text = "-- first\nkeep\n-- \nlast -- not\n--no space\n --x";
    expect(
      built({ text }).endsWith(
        "\r\n\r\n-\u200b- first\r\nkeep\r\n-\u200b- \r\nlast -- not\r\n--no space\r\n --x",
      ),
    ).toBe(true);
  });

  it("refuses a message id of another form than the server takes", () => {
    const upper = ID.toUpperCase().replace("@LOCALHOST", "@localhost");
    for (const id of [
      "",
      upper,
      `<${ID}>`,
      ID.replace("@localhost", "@chat.example"),
      `${ID}\r\nBcc: <x@y.example>`,
      ID.slice(1),
    ]) {
      expect(() => buildMessage(outgoing({ messageId: id }))).toThrow();
    }
    expect(isMessageId(newMessageId())).toBe(true);
    expect(newMessageId()).not.toBe(newMessageId());
  });

  it("refuses an address that cannot stand in a header", () => {
    for (const address of [`${BOB}\r\nBcc: <x@y.example>`, `Bob <${BOB}>`, "bob", ""]) {
      expect(() => buildMessage(outgoing({ to: address }))).toThrow();
      expect(() => buildMessage(outgoing({ from: address }))).toThrow();
    }
  });
});

describe("readMessage", () => {
  it("reads back the text and the Autocrypt header noombat writes", () => {
    const text =
      "Olá, Bob 👋\nA line long enough to need wrapping in base64 many times over, and more.";
    const value = autocryptFor(ALICE, alice.publicKey);
    const read = readMessage(built({ text, autocrypt: value }));
    expect(read?.text).toBe(text);
    expect(read?.autocrypt).toHaveLength(1);
    expect(parseAutocryptHeader(read!.autocrypt[0])?.publicKey).toEqual(alice.publicKey);
  });

  it("reads a message whose lines end in a bare newline", () => {
    const read = readMessage(built({ text: "two\nlines" }).replace(/\r\n/g, "\n"));
    expect(read?.text).toBe("two\nlines");
  });

  it("leaves a message without headers to be shown as it is", () => {
    for (const plain of [
      "hello",
      "",
      "two\nlines",
      "Re: lunch\n\nsee you at one",
      "Note: a header-like first line\nand no blank line",
      "\nContent-Type: text/plain\n\nafter a blank first line",
    ]) {
      expect(readMessage(plain), JSON.stringify(plain)).toBeNull();
    }
  });

  // The next two messages are written after the form chatmail/core's
  // mimefactory.rs gives at v2.69.0, not captured from it; check 20 of
  // tests/chat-interop/run.sh reads real Delta Chat mail.
  it("reads a text message in Delta Chat's form, quoted-printable", () => {
    const message = [
      `From: "Bob" <${BOB}>`,
      `HP-Outer: From: <${BOB}>`,
      "HP-Outer: Date: Mon, 30 Nov 2026 01:02:03 +0000",
      "Message-ID: <5c8e1a0f-3b6d-4f2a-9c71-0e4d2b8a6f13@localhost>",
      "HP-Outer: Message-ID: <5c8e1a0f-3b6d-4f2a-9c71-0e4d2b8a6f13@localhost>",
      "Autocrypt: addr=bob@chat.example; prefer-encrypt=mutual;",
      " keydata=QUJD REVG",
      'HP-Outer: To: "hidden-recipients": ;',
      "HP-Outer: Subject: [...]",
      'Content-Type: text/plain; charset="utf-8"; protected-headers="v1"; hp="cipher"',
      "Content-Transfer-Encoding: quoted-printable",
      "Date: Wed, 02 Dec 2026 04:18:46 +0000",
      `To: <${ALICE}>`,
      "Subject: Message from Bob",
      "Chat-Version: 1.0",
      "",
      "Ol=C3=A1, a soft=",
      " break, =3D and caf=C3=A9",
      "",
    ].join("\r\n");
    const read = readMessage(message);
    expect(read?.text).toBe("Olá, a soft break, = and café\n");
    expect(read?.autocrypt).toEqual([
      "addr=bob@chat.example; prefer-encrypt=mutual; keydata=QUJD REVG",
    ]);
  });

  it("reads the text part of a multipart message in Delta Chat's form, not its attachment", () => {
    const message = [
      `From: <${BOB}>`,
      'Content-Type: multipart/mixed; boundary="Rm9v"; protected-headers="v1"; hp="cipher"',
      "",
      "--Rm9v",
      'Content-Type: image/png; name="avatar.png"',
      'Content-Disposition: attachment; filename="avatar.png"',
      "Content-Transfer-Encoding: base64",
      "",
      "iVBORw0KGgo=",
      "--Rm9v",
      'Content-Type: text/plain; name="notes.txt"',
      'Content-Disposition: attachment; filename="notes.txt"',
      "",
      "An attached file, not the message.",
      "--Rm9v",
      "Content-Type: multipart/alternative; boundary=inner",
      "",
      "--inner",
      "Content-Type: text/plain; charset=utf-8",
      "",
      "Seven bits, as they are.",
      "--inner--",
      "--Rm9v--",
      "",
    ].join("\r\n");
    expect(readMessage(message)).toEqual({ text: "Seven bits, as they are.", autocrypt: [] });
  });

  it("looks for the text eight multiparts deep, and no deeper", () => {
    const nested = (depth: number): string => {
      let part = "Content-Type: text/plain\r\n\r\nDeep.";
      for (let level = depth; level > 0; level--) {
        const boundary = `b${level}`;
        part =
          `Content-Type: multipart/mixed; boundary=${boundary}\r\n\r\n` +
          `--${boundary}\r\n${part}\r\n--${boundary}--\r\n`;
      }
      return part;
    };
    expect(readMessage(nested(8))?.text).toBe("Deep.");
    expect(readMessage(nested(9))?.text).toBe("");
  });

  it("cuts Delta Chat's footer, and nothing from a message without Chat-Version", () => {
    const text = "Hi.\r\n-\u200b- typed\r\n\r\n-- \r\nMy status\r\n-- \r\nmore";
    const message = (chat: string) =>
      `${chat}Content-Type: text/plain; charset=utf-8\r\n\r\n${text}`;
    // The line its sender typed shows as typed, unescaped.
    expect(readMessage(message("Chat-Version: 1.0\r\n"))?.text).toBe("Hi.\n-- typed");
    expect(readMessage(message(""))?.text).toBe("Hi.\n-- typed\n\n-- \nMy status\n-- \nmore");
  });

  it("shows the lines a member typed beginning `-- ` as typed", () => {
    for (const text of ["-- first\nsecond", "a\n-- \nb\n--  c", "-- "]) {
      const message = new TextDecoder().decode(buildMessage(outgoing({ text })));
      expect(readMessage(message)?.text).toBe(text);
    }
  });

  it("shows nothing of a message with no text part", () => {
    const message =
      "Content-Type: image/png\r\nContent-Transfer-Encoding: base64\r\n\r\niVBORw0KGgo=\r\n";
    expect(readMessage(message)).toEqual({ text: "", autocrypt: [] });
  });

  it("decodes a base64 text part", () => {
    const encoded = btoa(String.fromCharCode(...new TextEncoder().encode("Olá\r\nBob")));
    const message =
      "Content-Type: text/plain; charset=utf-8\r\n" +
      `Content-Transfer-Encoding: BASE64\r\n\r\n${encoded.slice(0, 4)}\r\n${encoded.slice(4)}\r\n`;
    expect(readMessage(message)?.text).toBe("Olá\nBob");
  });

  it("decodes a charset other than UTF-8", () => {
    const message =
      "Content-Type: text/plain; charset=iso-8859-1\r\n" +
      "Content-Transfer-Encoding: quoted-printable\r\n\r\ncaf=E9";
    expect(readMessage(message)?.text).toBe("café");
  });
});

describe("applicableAutocrypt", () => {
  const header = (address: string, key: Uint8Array) => autocryptFor(address, key);
  const outer: AutocryptHeader = parseAutocryptHeader(header(ALICE, Uint8Array.of(9)))!;

  it("takes the outer header when the protected headers hold none", () => {
    expect(applicableAutocrypt(outer, null, ALICE)).toBe(outer);
    expect(applicableAutocrypt(outer, { text: "", autocrypt: [] }, ALICE)).toBe(outer);
  });

  it("prefers a protected header to the outer one, the last naming the sender", () => {
    const inner = {
      text: "",
      autocrypt: [
        header(ALICE, Uint8Array.of(1)),
        header(ALICE, Uint8Array.of(2)),
        header("mallory@chat.example", Uint8Array.of(3)),
        "not an autocrypt header",
      ],
    };
    expect(applicableAutocrypt(outer, inner, ` ${ALICE.toUpperCase()} `)?.publicKey).toEqual(
      Uint8Array.of(2),
    );
  });

  it("hands on a protected header naming someone else rather than the outer one", () => {
    const inner = { text: "", autocrypt: [header("mallory@chat.example", Uint8Array.of(3))] };
    expect(applicableAutocrypt(outer, inner, ALICE)?.addr).toBe("mallory@chat.example");
    expect(applicableAutocrypt(outer, { text: "", autocrypt: ["junk"] }, ALICE)).toBeNull();
  });
});

describe("dates", () => {
  it("writes an RFC 5322 date in UTC", () => {
    expect(mailDate(0)).toBe("Thu, 1 Jan 1970 00:00:00 +0000");
    expect(mailDate(SENT)).toBe("Fri, 15 Jan 2027 08:00:00 +0000");
  });

  it("sets the outer date up to six days early, at random", () => {
    const dates = new Set<number>();
    for (let i = 0; i < 200; i++) {
      const date = chooseOuterDate(SENT);
      expect(date).toBeLessThanOrEqual(SENT);
      expect(date).toBeGreaterThan(SENT - OUTER_DATE_SPREAD_SECS);
      dates.add(date);
    }
    expect(dates.size).toBeGreaterThan(190);
  });
});

describe("through the encryption", () => {
  it("carries the text and the key from one member to another, signed", async () => {
    const value = autocryptFor(ALICE, alice.publicKey);
    const plain = buildMessage(outgoing({ text: "Hello\r\nBob", autocrypt: value }));
    const ciphertext = await encryptMessage(bob.publicKey, alice.privateKey, plain);

    const unverified = readMessage(
      new TextDecoder().decode(await decryptMessage(bob.privateKey, ciphertext)),
    );
    const key = applicableAutocrypt(null, unverified, ALICE);
    expect(key?.publicKey).toEqual(alice.publicKey);

    const verified = await decryptAndVerify(bob.privateKey, key!.publicKey, ciphertext);
    expect(verified.signatureVerified).toBe(true);
    expect(readMessage(verified.plaintext)?.text).toBe("Hello\nBob");
  });
});
