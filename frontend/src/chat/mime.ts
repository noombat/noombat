// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

/**
 * The message inside the encryption, as Delta Chat writes and reads it.
 *
 * The server writes placeholders outside the encryption: the bare sender
 * address, hidden recipients, `[...]` for the subject and a date up to six
 * days early. The real headers travel inside, as protected headers
 * (RFC 9788), each placeholder recorded there as an `HP-Outer` field.
 */

import { parseAutocryptHeader, type AutocryptHeader } from "./autocrypt";

/** The outer `To` the server writes. */
export const HIDDEN_RECIPIENTS = '"hidden-recipients": ;';

/** The outer `Subject` the server writes. */
export const HIDDEN_SUBJECT = "[...]";

/** How far back the outer `Date` is set: six days, as the server takes it. */
export const OUTER_DATE_SPREAD_SECS = 6 * 24 * 3600;

/** A time at random up to {@link OUTER_DATE_SPREAD_SECS} before `now`,
 *  both in Unix seconds. */
export function chooseOuterDate(now: number): number {
  const [draw] = crypto.getRandomValues(new Uint32Array(1));
  return now - (draw % OUTER_DATE_SPREAD_SECS);
}

/** `seconds` as an RFC 5322 date, in UTC, the day unpadded, so that it
 *  reads as the server writes the outer `Date` and `HP-Outer: Date` names
 *  it letter for letter. */
export function mailDate(seconds: number): string {
  return new Date(seconds * 1000)
    .toUTCString()
    .replace(/^(\w{3}, )0/, "$1")
    .replace(/GMT$/, "+0000");
}

/** A `Message-ID` as Delta Chat makes one, without its angle brackets: a
 *  random UUID at `localhost`, which names no server. */
export function newMessageId(): string {
  return `${crypto.randomUUID()}@localhost`;
}

/** Whether `id` has the form {@link newMessageId} gives, the one the
 *  server takes. */
export function isMessageId(id: string): boolean {
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}@localhost$/.test(id);
}

export interface Outgoing {
  from: string;
  to: string;
  /** Its `Message-ID`, written inside and outside the encryption. */
  messageId: string;
  text: string;
  /** The sender's Autocrypt header value, if any. */
  autocrypt: string | null;
  /** When it is sent, in Unix seconds. */
  date: number;
  /** The outer `Date` the server is asked to write, in Unix seconds. */
  outerDate: number;
}

/** Whether `address` can stand in a header unquoted. */
function isPlainAddress(address: string): boolean {
  return /^[^\s<>()",;:\\@]+@[^\s<>()",;:\\@]+$/.test(address);
}

/** A header field folded only where a space is, in lines of at most 76
 *  characters but for a word longer than that. The key data alone is
 *  split by spaces, which Autocrypt readers strip from it and from no
 *  other attribute, as Delta Chat splits its own. */
function field(name: string, value: string): string {
  const width = 76;
  const lines: string[] = [];
  let line = `${name}:`;
  for (const word of value.split(" ").filter((w) => w !== "")) {
    const step = word.startsWith("keydata=") ? width - 1 : word.length;
    for (let i = 0; i < word.length; i += step) {
      const piece = word.slice(i, i + step);
      if (line.length + 1 + piece.length > width) {
        lines.push(line);
        line = "";
      }
      line += ` ${piece}`;
    }
  }
  lines.push(line);
  return `${lines.join("\r\n")}\r\n`;
}

/**
 * The message to encrypt: `text` under the real headers, the outer ones
 * recorded as `HP-Outer` fields, as Delta Chat writes them (it puts
 * `Content-Type` before `Date` and `To`, which changes nothing a reader
 * does), with its `Message-ID` and `Chat-Version: 1.0`, so that Delta Chat
 * can refer to the message and reads it as chat, not as classic email.
 * The text goes as it is (8bit), so a reader that does not parse MIME
 * still shows it, after the headers, with each line that begins `-- `
 * escaped as Delta Chat escapes typed ones ([`escapeFooterMarks`]).
 * Throws on an address that cannot stand in a header, or a message id
 * of another form than {@link newMessageId} gives.
 */
export function buildMessage(message: Outgoing): Uint8Array {
  const { from, to, messageId } = message;
  if (!isPlainAddress(from) || !isPlainAddress(to)) {
    throw new Error("an address cannot stand in a header");
  }
  if (!isMessageId(messageId)) throw new Error("not a message id the server takes");
  let headers =
    `From: <${from}>\r\n` +
    `HP-Outer: From: <${from}>\r\n` +
    `HP-Outer: Date: ${mailDate(message.outerDate)}\r\n` +
    `Message-ID: <${messageId}>\r\n` +
    `HP-Outer: Message-ID: <${messageId}>\r\n`;
  if (message.autocrypt !== null) headers += field("Autocrypt", message.autocrypt);
  headers +=
    `HP-Outer: To: ${HIDDEN_RECIPIENTS}\r\n` +
    `HP-Outer: Subject: ${HIDDEN_SUBJECT}\r\n` +
    `Date: ${mailDate(message.date)}\r\n` +
    `To: <${to}>\r\n` +
    "Chat-Version: 1.0\r\n" +
    'Content-Type: text/plain; charset="utf-8";\r\n protected-headers="v1"; hp="cipher"\r\n' +
    "Content-Transfer-Encoding: 8bit\r\n";
  const text = escapeFooterMarks(message.text.replace(/\r\n/g, "\n"));
  return new TextEncoder().encode(`${headers}\r\n${text.replace(/\n/g, "\r\n")}`);
}

/** The zero-width space Delta Chat puts between the dashes of `-- `. */
const ZWSP = "\u200b";

/**
 * `text` (LF lines) with each line that begins `-- ` turned into
 * `-`, a zero-width space, `- `, as Delta Chat escapes what its members
 * type: Delta Chat cuts a message at a line `-- ` and takes what follows
 * as the sender's status, and shows the escaped line as it was typed.
 */
export function escapeFooterMarks(text: string): string {
  const escaped = text.replaceAll("\n-- ", `\n-${ZWSP}- `);
  return escaped.startsWith("-- ") ? `-${ZWSP}- ${escaped.slice(3)}` : escaped;
}

/** The text [`escapeFooterMarks`] escaped, as it was typed. */
export function unescapeFooterMarks(text: string): string {
  const unescaped = text.replaceAll(`\n-${ZWSP}-`, "\n--");
  return unescaped.startsWith(`-${ZWSP}-`) ? `--${unescaped.slice(3)}` : unescaped;
}

// ..... Reading .....

export interface InnerMessage {
  /** The text to show: the first text part's. */
  text: string;
  /** Every `Autocrypt` value among the protected headers. */
  autocrypt: string[];
}

interface Part {
  /** Field names lower-cased, values unfolded. */
  headers: [string, string][];
  body: string;
}

/** A part's headers and body, or `null` when its header block does not
 *  read as one: a line that is no field, or no empty line after it. */
function readPart(text: string): Part | null {
  const headers: [string, string][] = [];
  let at = 0;
  for (;;) {
    const end = text.indexOf("\n", at);
    if (end === -1) return null;
    const line = text.slice(at, end).replace(/\r$/, "");
    at = end + 1;
    if (line === "") return { headers, body: text.slice(at) };
    const last = headers.at(-1);
    if (/^[ \t]/.test(line)) {
      if (!last) return null;
      last[1] += line;
      continue;
    }
    const named = /^([!-9;-~]+)[ \t]*:(.*)$/.exec(line);
    if (!named) return null;
    headers.push([named[1].toLowerCase(), named[2]]);
  }
}

function header(part: Part, name: string): string | undefined {
  return part.headers.find(([key]) => key === name)?.[1].trim();
}

interface ContentType {
  type: string;
  params: Map<string, string>;
}

/** A `Content-Type` value: the type lower-cased, and its parameters,
 *  names lower-cased, quoted values unquoted. */
function contentType(value: string | undefined): ContentType {
  const pieces: string[] = [];
  let piece = "";
  let quoted = false;
  for (let i = 0; i < (value ?? "").length; i++) {
    const char = value![i];
    if (quoted && char === "\\" && i + 1 < value!.length) {
      piece += value![++i];
    } else if (char === '"') {
      quoted = !quoted;
    } else if (char === ";" && !quoted) {
      pieces.push(piece);
      piece = "";
    } else {
      piece += char;
    }
  }
  pieces.push(piece);
  const params = new Map<string, string>();
  for (const parameter of pieces.slice(1)) {
    const equals = parameter.indexOf("=");
    if (equals > 0) {
      params.set(
        parameter.slice(0, equals).trim().toLowerCase(),
        parameter.slice(equals + 1).trim(),
      );
    }
  }
  return { type: pieces[0].trim().toLowerCase() || "text/plain", params };
}

/** The parts of a multipart body between its `boundary` lines. */
function subparts(body: string, boundary: string): string[] {
  const parts: string[] = [];
  let current: string[] | null = null;
  for (const line of body.split("\n")) {
    const bare = line.replace(/\r$/, "").trimEnd();
    if (bare === `--${boundary}--`) break;
    if (bare === `--${boundary}`) {
      if (current) parts.push(joined(current));
      current = [];
    } else if (current) {
      current.push(line);
    }
  }
  if (current) parts.push(joined(current));
  return parts;
}

/** Lines rejoined, without the line break before the next boundary,
 *  which belongs to it. */
function joined(lines: string[]): string {
  return lines.join("\n").replace(/\r$/, "");
}

/** The bytes of a quoted-printable body. */
function fromQuotedPrintable(body: string): Uint8Array {
  const bytes: number[] = [];
  const encoder = new TextEncoder();
  for (let i = 0; i < body.length; i++) {
    const char = body[i];
    if (char === "=") {
      const soft = /^\r?\n/.exec(body.slice(i + 1, i + 3));
      if (soft) {
        i += soft[0].length;
        continue;
      }
      const hex = body.slice(i + 1, i + 3);
      if (/^[0-9A-Fa-f]{2}$/.test(hex)) {
        bytes.push(parseInt(hex, 16));
        i += 2;
        continue;
      }
    }
    bytes.push(...encoder.encode(char));
  }
  return Uint8Array.from(bytes);
}

/** The text of a text part, decoded. */
function textOf(part: Part, type: ContentType): string {
  const encoding = header(part, "content-transfer-encoding")?.toLowerCase();
  let bytes: Uint8Array;
  if (encoding === "base64") {
    try {
      bytes = Uint8Array.from(atob(part.body.replace(/[^A-Za-z0-9+/=]/g, "")), (c) =>
        c.charCodeAt(0),
      );
    } catch {
      return part.body;
    }
  } else if (encoding === "quoted-printable") {
    bytes = fromQuotedPrintable(part.body);
  } else {
    // Already text: the decrypted message was read as UTF-8.
    return part.body.replace(/\r\n/g, "\n");
  }
  let decoder: TextDecoder;
  try {
    decoder = new TextDecoder(type.params.get("charset") ?? "utf-8");
  } catch {
    decoder = new TextDecoder();
  }
  return decoder.decode(bytes).replace(/\r\n/g, "\n");
}

/** How deep in nested multiparts a text part is looked for. */
const MAX_DEPTH = 8;

/** The text of the first text part, depth first, not an attachment. */
function firstText(part: Part, depth: number): string | null {
  const type = contentType(header(part, "content-type"));
  if (type.type.startsWith("multipart/")) {
    const boundary = type.params.get("boundary");
    if (!boundary || depth >= MAX_DEPTH) return null;
    for (const text of subparts(part.body, boundary)) {
      const child = readPart(text);
      const found = child && firstText(child, depth + 1);
      if (found !== null) return found;
    }
    return null;
  }
  const disposition = header(part, "content-disposition")?.toLowerCase() ?? "";
  if (type.type !== "text/plain" || disposition.startsWith("attachment")) return null;
  return textOf(part, type);
}

/** `text` without Delta Chat's footer: the sender's status, after a line
 *  `-- `, which Delta Chat escapes wherever the sender typed one. */
function withoutFooter(text: string): string {
  const lines = text.split("\n");
  const footer = lines.findIndex((line) => line === "-- " || line === "--  ");
  return footer === -1 ? text : lines.slice(0, footer).join("\n").replace(/\n+$/, "");
}

/**
 * A decrypted message read as MIME: its text, and the Autocrypt values
 * among its protected headers. `null` when it is no MIME message, text
 * sent without headers, to be shown as it is. A header block counts only
 * with a `Content-Type` field in it, which typed text seldom starts with.
 */
export function readMessage(decrypted: string): InnerMessage | null {
  const root = readPart(decrypted);
  if (!root || header(root, "content-type") === undefined) return null;
  const text = firstText(root, 0) ?? "";
  return {
    text: unescapeFooterMarks(
      header(root, "chat-version") === undefined ? text : withoutFooter(text),
    ),
    autocrypt: root.headers.filter(([key]) => key === "autocrypt").map(([, value]) => value.trim()),
  };
}

/**
 * The Autocrypt header a message brings from `sender`, as Delta Chat picks
 * it: when its protected headers hold any, the last of them that parses,
 * one naming `sender` before one that does not (which the peer state then
 * treats as it treats such a header outside); otherwise `outer`.
 */
export function applicableAutocrypt(
  outer: AutocryptHeader | null,
  inner: InnerMessage | null,
  sender: string,
): AutocryptHeader | null {
  if (!inner || inner.autocrypt.length === 0) return outer;
  const canonical = sender.trim().toLowerCase();
  let other: AutocryptHeader | null = null;
  for (const value of [...inner.autocrypt].reverse()) {
    const parsed = parseAutocryptHeader(value);
    if (parsed && parsed.addr.trim().toLowerCase() === canonical) return parsed;
    other ??= parsed;
  }
  return other;
}
