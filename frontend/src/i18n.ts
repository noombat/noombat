// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

/**
 * The words an island shows. The server renders them from its locale files
 * into the island's `data-strings` attribute, one JSON object in the page's
 * language, each key without the island's prefix (`chat_island_`,
 * `editor_island_`). A `%{name}` in one is a value the island fills in, as
 * the server's own templates do.
 */

/** The text for `key`, its `%{name}` slots filled from `values`. */
export type Words = (key: string, values?: Readonly<Record<string, string | number>>) => string;

/** The words in `json`, the attribute's text. A key the page does not carry
 *  reads as its own name. */
export function wordsFrom(json: string | undefined): Words {
  let table: Record<string, unknown> = {};
  try {
    const parsed: unknown = JSON.parse(json ?? "{}");
    if (parsed !== null && typeof parsed === "object") table = parsed as Record<string, unknown>;
  } catch {
    // Every key then reads as its name.
  }
  return (key, values) => {
    const text = table[key];
    return typeof text === "string" ? fill(text, values ?? {}) : key;
  };
}

/** `text` with each `%{name}` replaced by `values[name]`, in one pass, so a
 *  value that itself holds a `%{...}` is shown as typed. A slot with no
 *  value is left as it is. */
export function fill(text: string, values: Readonly<Record<string, string | number>>): string {
  return text.replace(/%\{(\w+)\}/g, (slot, name: string) =>
    Object.hasOwn(values, name) ? String(values[name]) : slot,
  );
}
