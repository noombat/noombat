// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

// A browser test of a known defect, scoped to the one step the defect
// breaks. Playwright's `test.fail()` passes on any failure at all, so a
// test written with it keeps passing when an unrelated step breaks and
// says nothing when the defect is fixed. Here only the named step may
// fail: the test passes while it fails, and fails with "defect fixed" once
// it passes, so whoever fixes the defect removes the wrapper and the step
// becomes an ordinary one. Every other step of the test must pass as usual.
//
// The step must end on its own: give each action and assertion in it a
// timeout, since a step left waiting runs into the test's timeout, which
// no wrapper can tell from any other failure.

import { test } from "@playwright/test";

export async function knownDefect(defect: string, step: () => Promise<void>): Promise<void> {
  let failure: unknown = undefined;
  let failed = false;

  await test.step(`known defect: ${defect}`, async () => {
    try {
      await step();
    } catch (error) {
      failed = true;
      failure = error;
    }
  });

  if (!failed) {
    throw new Error(
      `defect fixed: "${defect}" now passes; remove its knownDefect wrapper so the step ` +
        "is checked like any other",
    );
  }
  const reason = failure instanceof Error ? failure.message.split("\n")[0] : String(failure);
  test.info().annotations.push({ type: "known defect", description: `${defect}: ${reason}` });
}
