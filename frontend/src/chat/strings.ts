// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

/** The chat page's words, from the locale files' `chat_island_` keys. */

import type { Words } from "../i18n";
import type { SendState } from "./sends";

export interface ChatStrings {
  heading: string;
  empty: string;
  send: string;
  placeholder: string;
  report: string;
  contacts: string;
  connecting: string;
  disconnected: string;
  notProvisioned: string;
  setupChat: string;
  setUpWithPassword: string;
  password: string;
  setupFailed: string;
  setupTooSoon: string;
  setupError: string;
  setUpElsewhere: string;
  savingFailed: string;
  unlockFailed: string;
  enterPassword: string;
  unlock: string;
  keyChanged: (address: string, date: string) => string;
  verifyDetails: string;
  yourFingerprint: string;
  peerFingerprint: string;
  fingerprintHint: string;
  copy: string;
  copied: string;
  noPeerKey: string;
  usingInstanceKey: (address: string, fingerprint: string) => string;
  noPublishedKey: (who: string) => string;
  noPublishedKeyForHandle: (who: string) => string;
  notAddressOrHandle: (who: string) => string;
  recipientPlaceholder: string;
  invalidPublishedKey: (who: string) => string;
  lookupFailed: string;
  instanceKeyNote: string;
  chatNotSetUp: string;
  sessionExpired: string;
  httpError: (status: number) => string;
  incorrectPassword: string;
  encryptionFailed: (detail: string) => string;
  signatureVerified: string;
  signatureVerifiedBadge: string;
  signatureFailed: string;
  signatureFailedBadge: string;
  encryptedUnverified: string;
  loginFailed: string;
  connectFailed: string;
  idleTimeout: string;
  blocked: string;
  sendFailed: string;
  /** What each bubble the member sent says of itself. */
  sendStates: Record<SendState, string>;
  tryAgain: string;
  fetchFailed: string;
  sessionEnded: string;
  serverFault: (detail: string) => string;
  encryptionUnavailable: string;
  decryptionFailed: string;
  close: string;
}

/** Every word the chat page shows, read once from the page's `words`. */
export function chatStrings(w: Words): ChatStrings {
  return {
    heading: w("heading"),
    empty: w("empty"),
    send: w("send"),
    placeholder: w("placeholder"),
    report: w("report"),
    contacts: w("contacts"),
    connecting: w("connecting"),
    disconnected: w("disconnected"),
    notProvisioned: w("not_provisioned"),
    setupChat: w("setup_chat"),
    setUpWithPassword: w("set_up_with_password"),
    password: w("password"),
    setupFailed: w("setup_failed"),
    setupTooSoon: w("setup_too_soon"),
    setupError: w("setup_error"),
    setUpElsewhere: w("set_up_elsewhere"),
    savingFailed: w("saving_failed"),
    unlockFailed: w("unlock_failed"),
    enterPassword: w("enter_password"),
    unlock: w("unlock"),
    keyChanged: (address, date) => w("key_changed", { address, date }),
    verifyDetails: w("verify_details"),
    yourFingerprint: w("your_fingerprint"),
    peerFingerprint: w("peer_fingerprint"),
    fingerprintHint: w("fingerprint_hint"),
    copy: w("copy"),
    copied: w("copied"),
    noPeerKey: w("no_peer_key"),
    usingInstanceKey: (address, fingerprint) => w("using_instance_key", { address, fingerprint }),
    noPublishedKey: (who) => w("no_published_key", { who }),
    noPublishedKeyForHandle: (who) => w("no_published_key_for_handle", { who }),
    notAddressOrHandle: (who) => w("not_address_or_handle", { who }),
    recipientPlaceholder: w("recipient_placeholder"),
    invalidPublishedKey: (who) => w("invalid_published_key", { who }),
    lookupFailed: w("lookup_failed"),
    instanceKeyNote: w("instance_key_note"),
    chatNotSetUp: w("chat_not_set_up"),
    sessionExpired: w("session_expired"),
    httpError: (status) => w("http_error", { status }),
    incorrectPassword: w("incorrect_password"),
    encryptionFailed: (detail) => w("encryption_failed", { detail }),
    signatureVerified: w("signature_verified"),
    signatureVerifiedBadge: w("signature_verified_badge"),
    signatureFailed: w("signature_failed"),
    signatureFailedBadge: w("signature_failed_badge"),
    encryptedUnverified: w("encrypted_unverified"),
    loginFailed: w("login_failed"),
    connectFailed: w("connect_failed"),
    idleTimeout: w("idle_timeout"),
    blocked: w("blocked"),
    sendFailed: w("send_failed"),
    sendStates: {
      sending: w("send_state_sending"),
      sent: w("send_state_sent"),
      refused: w("send_state_refused"),
      unconfirmed: w("send_state_unconfirmed"),
    },
    tryAgain: w("try_again"),
    fetchFailed: w("fetch_failed"),
    sessionEnded: w("session_ended"),
    serverFault: (detail) => w("server_fault", { detail }),
    encryptionUnavailable: w("encryption_unavailable"),
    decryptionFailed: w("decryption_failed"),
    close: w("close"),
  };
}
