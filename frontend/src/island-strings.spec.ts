// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

/**
 * The islands' words come from the server's locale files. In every locale,
 * each key an island reads is there, with exactly the `%{name}` slots the
 * island fills, and each key under the island's prefix is read; and the
 * pages that mount an island render its words.
 */
import { readdirSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { fill, wordsFrom, type Words } from "./i18n";
import { chatStrings } from "./chat/strings";
import { editorStrings } from "./editor/strings";

const API = new URL("../../crates/noombat-api/", import.meta.url);

/** A locale file's `key: "text"` lines. The files hold nothing else but
 *  comments and blank lines, so a line of any other form fails here rather
 *  than being passed over. */
function localeFile(name: string): Map<string, string> {
  const text = readFileSync(new URL(`locales/${name}`, API), "utf8");
  const table = new Map<string, string>();
  for (const line of text.split("\n")) {
    if (line === "" || line.startsWith("#")) continue;
    const match = /^([a-z0-9_]+): ("(?:[^"\\]|\\.)*")$/.exec(line);
    if (match === null) throw new Error(`${name}: a line of another form: ${line}`);
    table.set(match[1], JSON.parse(match[2]) as string);
  }
  return table;
}

const LOCALES = readdirSync(new URL("locales/", API)).filter((name) => name.endsWith(".yml"));

/** The keys under `prefix`, the prefix taken off, as the server sends them. */
function under(table: Map<string, string>, prefix: string): Record<string, string> {
  return Object.fromEntries(
    [...table]
      .filter(([key]) => key.startsWith(prefix))
      .map(([key, text]) => [key.slice(prefix.length), text]),
  );
}

function slots(text: string): string[] {
  return [...text.matchAll(/%\{(\w+)\}/g)].map((match) => match[1]).sort();
}

/** The island's words, each read recorded in `read`, failing on a key the
 *  locale lacks or slots other than the values given. */
function checked(table: Record<string, string>, read: Set<string>, where: string): Words {
  const words = wordsFrom(JSON.stringify(table));
  return (key, values = {}) => {
    read.add(key);
    expect(Object.keys(table), `${where} lacks ${key}`).toContain(key);
    expect(Object.keys(values).sort(), `${where}: the slots of ${key}`).toEqual(slots(table[key]));
    return words(key, values);
  };
}

/** Every text in `strings`, each function called with one value per parameter. */
function texts(strings: object): string[] {
  return Object.values(strings).flatMap((value: unknown) => {
    if (typeof value === "string") return [value];
    if (typeof value === "function") {
      const args = Array.from({ length: value.length }, (_, n) => `value ${n}`);
      return [(value as (...args: string[]) => string)(...args)];
    }
    return texts(value as object);
  });
}

const ISLANDS = [
  { prefix: "chat_island_", build: chatStrings, pages: ["chat.html"] },
  { prefix: "editor_island_", build: editorStrings, pages: ["compose.html", "edit_profile.html"] },
];

describe("the islands' words", () => {
  it("are read from three locale files", () => {
    expect(LOCALES.sort()).toEqual(["en-AU.yml", "en-US.yml", "pt-BR.yml"]);
  });

  for (const name of LOCALES) {
    for (const { prefix, build } of ISLANDS) {
      it(`${prefix} in ${name}: each key read, with its slots, and none left unread`, () => {
        const table = under(localeFile(name), prefix);
        const read = new Set<string>();
        const shown = texts(build(checked(table, read, `${name} ${prefix}`)));
        expect([...read].sort()).toEqual(Object.keys(table).sort());
        for (const text of shown) {
          expect(text).not.toBe("");
          expect(text).not.toContain("%{");
        }
      });
    }

    it(`the Trusted Types notice is in ${name}`, () => {
      expect(localeFile(name).get("policy_missing_notice") ?? "").not.toBe("");
    });
  }

  it("name people in the generic masculine in Portuguese", () => {
    // "qualquer pessoa" (anyone) and "pessoas" (people) are ordinary words;
    // "a pessoa" standing for a member, and "pessoa autora", are not.
    const neutral = /\b(?:a|da|na|pela|com a) pessoa\b|\bpessoa autora\b/;
    const found = [...localeFile("pt-BR.yml")].filter(([, text]) => neutral.test(text));
    expect(found).toEqual([]);
  });

  it("are rendered on the pages that mount each island", () => {
    const template = (page: string) => readFileSync(new URL(`templates/${page}`, API), "utf8");
    for (const { prefix, pages } of ISLANDS) {
      for (const page of pages) {
        expect(template(page), page).toContain(
          `data-strings="{{ i18n.island_strings("${prefix}") }}"`,
        );
      }
    }
    expect(template("base.html")).toContain(
      `data-policy-missing="{{ i18n.t("policy_missing_notice") }}"`,
    );
  });
});

describe("fill", () => {
  it("fills each slot by name, numbers too", () => {
    expect(fill("%{who} at %{n}, %{who}", { who: "ana", n: 3 })).toBe("ana at 3, ana");
  });

  it("does not fill a slot that a value brought in", () => {
    expect(fill("%{who} on %{date}", { who: "%{date}", date: "today" })).toBe("%{date} on today");
  });

  it("leaves a slot with no value as it is", () => {
    expect(fill("hello %{who}", {})).toBe("hello %{who}");
  });
});

describe("wordsFrom", () => {
  it("reads a key the page carries, and shows the name of one it does not", () => {
    const words = wordsFrom(JSON.stringify({ hello: "Olá, %{who}." }));
    expect(words("hello", { who: "ana" })).toBe("Olá, ana.");
    expect(words("goodbye")).toBe("goodbye");
  });

  it("shows every name when the attribute is missing or not JSON", () => {
    expect(wordsFrom(undefined)("hello")).toBe("hello");
    expect(wordsFrom("{not json")("hello")).toBe("hello");
    expect(wordsFrom('"a string"')("hello")).toBe("hello");
  });
});
