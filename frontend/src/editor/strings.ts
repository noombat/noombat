// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

/** The editor's words, from the locale files' `editor_island_` keys. */

import type { Words } from "../i18n";

export interface EditorStrings {
  tab_edit: string;
  tab_preview: string;
  placeholder: string;
  preview_unavailable: string;
}

/** Every word the editor shows, read once from the page's `words`. */
export function editorStrings(w: Words): EditorStrings {
  return {
    tab_edit: w("tab_edit"),
    tab_preview: w("tab_preview"),
    placeholder: w("placeholder"),
    preview_unavailable: w("preview_unavailable"),
  };
}
