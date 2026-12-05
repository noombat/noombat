// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

/**
 * Chat credentials page: password reveal and QR code rendering.
 *
 * Loaded on `/settings/chat`. Reads `data-*` attributes from the
 * `#cred-data` element (server-rendered by Askama) and orchestrates:
 *
 * 1. Password prompt to PBKDF2 to HKDF to AES-GCM blob decryption.
 * 2. Display the Chatmail password.
 * 3. Render a Delta Chat configuration QR code on the canvas.
 */

import { deriveBlobKey } from "./auth";
import { fetchBlob, decryptBlob } from "./chat/blob";
import QRCode from "qrcode";

document.addEventListener("DOMContentLoaded", () => {
  // ..... Copy-to-clipboard buttons .....
  //
  // Attach click handlers to all `.cred-copy` buttons. Each button
  // carries the value to copy in its `data-value` attribute.
  // Kept out of an inline <script> for CSP compliance
  // (script-src 'self' without 'unsafe-inline').
  document.querySelectorAll<HTMLButtonElement>(".cred-copy").forEach((btn) => {
    btn.addEventListener("click", () => {
      const value = btn.dataset.value;
      if (value && navigator.clipboard) {
        navigator.clipboard.writeText(value).then(() => {
          const orig = btn.textContent;
          btn.textContent = "\u2713";
          setTimeout(() => {
            btn.textContent = orig;
          }, 1500);
        });
      }
    });
  });

  // ..... Password reveal and QR code .....
  const dataEl = document.getElementById("cred-data");
  if (!dataEl) return;

  const username = dataEl.dataset.username ?? "";
  const chatmailAddr = dataEl.dataset.chatmailAddr ?? "";
  const chatmailDomain = dataEl.dataset.chatmailDomain ?? "";
  // In the member's language, rendered by the server beside the values.
  const labels = {
    passwordPlaceholder: dataEl.dataset.labelPasswordPlaceholder ?? "",
    unlock: dataEl.dataset.labelUnlock ?? "",
    decrypting: dataEl.dataset.labelDecrypting ?? "",
    copyPassword: dataEl.dataset.labelCopyPassword ?? "",
    noBlob: dataEl.dataset.labelNoBlob ?? "",
    fetchFailed: dataEl.dataset.labelFetchFailed ?? "",
    sessionExpired: dataEl.dataset.labelSessionExpired ?? "",
    serverError: dataEl.dataset.labelServerError ?? "",
    wrongPassword: dataEl.dataset.labelWrongPassword ?? "",
    qrFailed: dataEl.dataset.labelQrFailed ?? "",
  };

  const revealBtn = document.getElementById("reveal-password-btn");
  const outputEl = document.getElementById("chatmail-password");
  const qrSection = document.getElementById("qr-section");
  if (!revealBtn || !outputEl) return;
  const output = outputEl;

  revealBtn.addEventListener("click", () => {
    // Replace the button with a password prompt.
    const container = revealBtn.parentElement!;
    revealBtn.remove();

    const prompt = document.createElement("div");
    prompt.className = "flex gap-2 items-center mt-2";
    const passwordInput = document.createElement("input");
    passwordInput.type = "password";
    passwordInput.id = "cred-password";
    passwordInput.className =
      "border border-border-default rounded px-3 py-2 text-sm bg-bg-raised text-text-primary";
    const unlockBtn = document.createElement("button");
    unlockBtn.type = "button";
    unlockBtn.id = "cred-unlock";
    unlockBtn.className = "bg-bg-brand text-text-on-brand rounded px-4 py-2 text-sm";
    prompt.append(passwordInput, unlockBtn);
    container.appendChild(prompt);

    passwordInput.placeholder = labels.passwordPlaceholder;
    unlockBtn.textContent = labels.unlock;
    passwordInput.focus();

    async function unlock(): Promise<void> {
      const password = passwordInput.value;
      // Enter in the field reaches here while an attempt is under way.
      if (!password || unlockBtn.disabled) return;

      // What an earlier attempt said does not describe this one.
      clearError(container);
      unlockBtn.disabled = true;
      unlockBtn.textContent = labels.decrypting;

      try {
        const domain = window.location.hostname;
        const blobKey = await deriveBlobKey(password, username, domain);
        const result = await fetchBlob().catch(() => null);
        if (result?.status !== "ok") {
          unlockBtn.disabled = false;
          unlockBtn.textContent = labels.unlock;
          if (result === null) {
            // No answer came, or not all of one, as when the network is down.
            showError(container, labels.fetchFailed);
          } else if (result.status === "not_provisioned") {
            showError(container, labels.noBlob);
          } else if (result.status === "auth_error") {
            showError(container, labels.sessionExpired);
          } else {
            showError(
              container,
              labels.serverError.replace("%{status}", String(result.httpStatus)),
            );
          }
          return;
        }

        const blob = await decryptBlob(blobKey, result.data, chatmailAddr);
        const chatmailPassword = blob.chatmailPassword;

        // Remove the prompt and display the password.
        prompt.remove();
        output.textContent = chatmailPassword;
        output.classList.remove("hidden");

        // Add a copy button next to the password.
        const copyBtn = document.createElement("button");
        copyBtn.type = "button";
        copyBtn.className = "cred-copy text-xs text-text-secondary hover:text-text-primary mt-1";
        copyBtn.textContent = labels.copyPassword;
        copyBtn.addEventListener("click", () => {
          navigator.clipboard.writeText(chatmailPassword).then(() => {
            const orig = copyBtn.textContent;
            copyBtn.textContent = "\u2713";
            setTimeout(() => {
              copyBtn.textContent = orig;
            }, 1500);
          });
        });
        output.after(copyBtn);

        // Render the QR code for Delta Chat import.
        if (qrSection) {
          qrSection.classList.remove("hidden");
          const canvas = document.getElementById("cred-qr") as HTMLCanvasElement | null;
          if (canvas) {
            // Delta Chat DCACCOUNT URI format.
            const uri = `DCACCOUNT:https://${chatmailDomain}?p=${encodeURIComponent(chatmailPassword)}&a=${encodeURIComponent(chatmailAddr)}`;
            try {
              await QRCode.toCanvas(canvas, uri, {
                width: 200,
                margin: 2,
                color: { dark: "#000000", light: "#ffffff" },
              });
            } catch {
              // QR rendering failed; show the URI as fallback text.
              const ctx = canvas.getContext("2d");
              if (ctx) {
                ctx.fillStyle = "#f0f0f0";
                ctx.fillRect(0, 0, 200, 200);
                ctx.fillStyle = "#666";
                ctx.font = "11px sans-serif";
                ctx.textAlign = "center";
                ctx.fillText(labels.qrFailed, 100, 100, 190);
              }
            }

            // Show the URI as a copyable fallback below the QR code.
            const uriDisplay = document.createElement("code");
            uriDisplay.className =
              "block mt-2 text-xs font-mono break-all select-all text-text-secondary";
            uriDisplay.textContent = uri;
            canvas.after(uriDisplay);
          }
        }
      } catch {
        unlockBtn.disabled = false;
        unlockBtn.textContent = labels.unlock;
        showError(container, labels.wrongPassword);
      }
    }

    unlockBtn.addEventListener("click", () => void unlock());
    passwordInput.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        void unlock();
      }
    });
  });
});

/** Show `message`, after any earlier one is cleared. */
function showError(container: HTMLElement, message: string): void {
  const alert = document.createElement("div");
  alert.setAttribute("role", "alert");
  alert.className =
    "bg-bg-danger-subtle border border-border-danger text-text-danger rounded px-4 py-3 mt-2 text-sm";
  alert.textContent = message;
  container.appendChild(alert);
}

function clearError(container: HTMLElement): void {
  container.querySelector("[role=alert]")?.remove();
}
