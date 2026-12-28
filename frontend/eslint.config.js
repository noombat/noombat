// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

// @ts-check

import js from "@eslint/js";
import tseslint from "typescript-eslint";
import solid from "eslint-plugin-solid/configs/typescript";

export default tseslint.config(
  // Global ignores: the build output, and the two folders an interrupted
  // build leaves beside it.
  { ignores: ["dist/**", "dist.next/**", "dist.old/**"] },

  // Base: ESLint recommended rules.
  js.configs.recommended,

  // TypeScript: recommended rules via typescript-eslint.
  ...tseslint.configs.recommended,

  // SolidJS: framework-specific rules (reactivity, no-destructure,
  // jsx-no-undef, no-react-specific-props, etc.).
  //
  // The `rules` spread below is load-bearing. A flat-config object has ONE
  // `rules` key, so writing it after `...solid` replaces the plugin's
  // version outright instead of adding to it. Get that wrong and
  // eslint-plugin-solid is installed, registered, and enforcing nothing:
  // `eslint --print-config` then reports 88 active rules and zero
  // beginning with `solid/`. Nothing fails, because a rule that never
  // runs never complains. If you add a key the plugin's config also sets,
  // spread the plugin's value into it too, and check with:
  //
  //   pnpm exec eslint --print-config src/editor/Editor.tsx
  {
    files: ["src/**/*.{ts,tsx}"],
    ...solid,
    languageOptions: {
      parser: tseslint.parser,
      parserOptions: {
        project: "./tsconfig.json",
      },
    },
    rules: {
      ...solid.rules,
      // Allow unused variables/parameters prefixed with _ (standard
      // TypeScript convention; consistent with Rust's _ prefix).
      "@typescript-eslint/no-unused-vars": [
        "error",
        {
          argsIgnorePattern: "^_",
          varsIgnorePattern: "^_",
        },
      ],
    },
  },
);
