// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

/**
 * SolidJS chat island component.
 *
 * Manages the WebSocket connection to the Noombat chat relay,
 * renders a contact list and conversation view, and delegates
 * cryptographic operations (encryption, decryption, Autocrypt state)
 * to OpenPGP.js and the TypeScript Autocrypt state machine.
 *
 * On narrow viewports the component renders a full-screen
 * conversation view with a drawer-based contact list. On wide
 * viewports it renders a two-column layout.
 */

import { createSignal, onCleanup, onMount, For, Show, type JSX } from "solid-js";
import { keyFingerprint, formatFingerprint } from "./crypto";
import type { PeerStateTable } from "./autocrypt";
import { decryptBlob, fetchBlob, type CredentialBlob } from "./blob";
import { SealedStore, SealedSync } from "./sealed";
import { repairOwnKey, type PublishedKeyResult } from "./directory";
import { KeyLookups, keyShown, resolveRecipient, type FoundKey } from "./recipient";
import { deriveBlobKey, deriveBothKeys } from "../auth";
import { provisionChat, type ProvisionResult } from "./provision";
import { Feed, type FeedFrame } from "./feed";
import { openMessage } from "./incoming";
import { composeSend, type SendFrame } from "./outgoing";
import { reportMessage } from "./report";
import {
  canTryAgain,
  connectionClosed,
  sendAnswered,
  sendBegun,
  stateAfterError,
  type SendState,
  type SendStates,
} from "./sends";
import { describeServerError, reconnectsAfter } from "./server-error";

// ..... Base64 helpers .....

/** Decode a base64 string to a Uint8Array. */
function base64ToUint8(b64: string): Uint8Array {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    bytes[i] = bin.charCodeAt(i);
  }
  return bytes;
}

// ..... i18n .....

interface ChatStrings {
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

const TRANSLATIONS: Record<string, ChatStrings> = {
  "en-US": {
    heading: "Messages",
    empty: "No messages yet.",
    send: "Send",
    placeholder: "Write a message\u2026",
    report: "Report",
    contacts: "Contacts",
    connecting: "Connecting\u2026",
    disconnected: "Disconnected. Reconnecting\u2026",
    notProvisioned: "To send encrypted messages, set a password for your Noombat account.",
    setupChat: "Set up chat",
    password: "Password",
    setUpWithPassword: "Enter your Noombat password to set up encrypted chat on this account.",
    setupFailed: "Chat could not be set up. Check the password and try again.",
    setupTooSoon: "Chat was set up a moment ago. Try again in a minute.",
    setupError: "Chat could not be set up just now. Try again later.",
    setUpElsewhere:
      "Chat was set up in another tab or on another device. Reload this page to unlock it.",
    savingFailed:
      "Your contacts' keys could not be saved. Messages still work, but keys learned on this page may be lost when you close it.",
    unlockFailed: "Chat could not be unlocked just now. Try again.",
    enterPassword: "Enter your Noombat password to unlock encrypted chat.",
    unlock: "Unlock",
    keyChanged: (address, date) =>
      `The encryption key for ${address} changed on ${date}. Verify the new fingerprint out of band if this is unexpected.`,
    verifyDetails: "Verify keys",
    yourFingerprint: "Your fingerprint",
    peerFingerprint: "Their fingerprint",
    fingerprintHint:
      "Compare these over a channel this server does not control, such as in person or by telephone. Matching fingerprints mean no one has substituted a key.",
    copy: "Copy",
    copied: "Copied",
    noPeerKey: "No key is known for this contact yet.",
    usingInstanceKey: (address, fingerprint) =>
      `Using the key published for ${address}, fingerprint ${fingerprint}. Compare it with them over another channel.`,
    noPublishedKeyForHandle: (who) =>
      `No key for ${who}: they have not set up chat, do not share their key with you, or chat here cannot reach their instance. If they have chat, ask them to write to you first.`,
    notAddressOrHandle: (who) => `${who} is neither a chat address nor a handle (@name@instance).`,
    recipientPlaceholder: "recipient@chat.example.com or @name@instance.example",
    noPublishedKey: (who) =>
      `No key for ${who}: they have not set up chat, do not share their key with you, or are on another instance, where their handle (@name@instance) finds them. Ask them to write to you first.`,
    invalidPublishedKey: (who) =>
      `The key this instance gave for ${who} is not valid. Nothing was sent.`,
    lookupFailed: "The key could not be looked up. Nothing was sent; try again.",
    instanceKeyNote: "Provided by this instance; not yet seen in a message from them.",
    chatNotSetUp: "Chat is not set up on this account yet.",
    sessionExpired: "Session expired. Please log in again.",
    httpError: (status) => `Server error (HTTP ${status}).`,
    incorrectPassword: "Incorrect password.",
    encryptionFailed: (detail) => `Encryption failed: ${detail}`,
    signatureVerified: "Signature verified.",
    signatureVerifiedBadge: "Verified.",
    signatureFailed: "Signature verification failed.",
    signatureFailedBadge: "Signature failed.",
    encryptedUnverified: "Encrypted (unverified key).",
    loginFailed: "The chat server did not accept this account's chat password.",
    connectFailed: "The chat server could not be reached. Trying again shortly.",
    idleTimeout: "Disconnected after a period of inactivity.",
    blocked: "Messages to this address are blocked.",
    sendFailed: "The message could not be sent. Try again.",
    sendStates: {
      sending: "Sending\u2026",
      sent: "Sent.",
      refused: "Not sent.",
      unconfirmed: "May not have been sent: the connection closed before the server answered.",
    },
    tryAgain: "Try again",
    fetchFailed: "New messages could not be fetched.",
    sessionEnded: "Your session has ended. Sign in again to keep chatting.",
    serverFault: (detail) => `The chat server reported an error: ${detail}`,
    encryptionUnavailable: "[the encryption module could not be loaded]",
    decryptionFailed: "[this message could not be decrypted]",
    close: "Close",
  },
  "en-AU": {
    heading: "Messages",
    empty: "No messages yet.",
    send: "Send",
    placeholder: "Write a message\u2026",
    report: "Report",
    contacts: "Contacts",
    connecting: "Connecting\u2026",
    disconnected: "Disconnected. Reconnecting\u2026",
    notProvisioned: "To send encrypted messages, set a password for your Noombat account.",
    setupChat: "Set up chat",
    password: "Password",
    setUpWithPassword: "Enter your Noombat password to set up encrypted chat on this account.",
    setupFailed: "Chat could not be set up. Check the password and try again.",
    setupTooSoon: "Chat was set up a moment ago. Try again in a minute.",
    setupError: "Chat could not be set up just now. Try again later.",
    setUpElsewhere:
      "Chat was set up in another tab or on another device. Reload this page to unlock it.",
    savingFailed:
      "Your contacts' keys could not be saved. Messages still work, but keys learnt on this page may be lost when you close it.",
    unlockFailed: "Chat could not be unlocked just now. Try again.",
    enterPassword: "Enter your Noombat password to unlock encrypted chat.",
    unlock: "Unlock",
    keyChanged: (address, date) =>
      `The encryption key for ${address} changed on ${date}. Verify the new fingerprint out of band if this is unexpected.`,
    verifyDetails: "Verify keys",
    yourFingerprint: "Your fingerprint",
    peerFingerprint: "Their fingerprint",
    fingerprintHint:
      "Compare these over a channel this server does not control, such as in person or by telephone. Matching fingerprints mean no one has substituted a key.",
    copy: "Copy",
    copied: "Copied",
    noPeerKey: "No key is known for this contact yet.",
    usingInstanceKey: (address, fingerprint) =>
      `Using the key published for ${address}, fingerprint ${fingerprint}. Compare it with them over another channel.`,
    noPublishedKeyForHandle: (who) =>
      `No key for ${who}: they have not set up chat, do not share their key with you, or chat here cannot reach their instance. If they have chat, ask them to write to you first.`,
    notAddressOrHandle: (who) => `${who} is neither a chat address nor a handle (@name@instance).`,
    recipientPlaceholder: "recipient@chat.example.com or @name@instance.example",
    noPublishedKey: (who) =>
      `No key for ${who}: they have not set up chat, do not share their key with you, or are on another instance, where their handle (@name@instance) finds them. Ask them to write to you first.`,
    invalidPublishedKey: (who) =>
      `The key this instance gave for ${who} is not valid. Nothing was sent.`,
    lookupFailed: "The key could not be looked up. Nothing was sent; try again.",
    instanceKeyNote: "Provided by this instance; not yet seen in a message from them.",
    chatNotSetUp: "Chat is not set up on this account yet.",
    sessionExpired: "Session expired. Please log in again.",
    httpError: (status) => `Server error (HTTP ${status}).`,
    incorrectPassword: "Incorrect password.",
    encryptionFailed: (detail) => `Encryption failed: ${detail}`,
    signatureVerified: "Signature verified.",
    signatureVerifiedBadge: "Verified.",
    signatureFailed: "Signature verification failed.",
    signatureFailedBadge: "Signature failed.",
    encryptedUnverified: "Encrypted (unverified key).",
    loginFailed: "The chat server did not accept this account's chat password.",
    connectFailed: "The chat server could not be reached. Trying again shortly.",
    idleTimeout: "Disconnected after a period of inactivity.",
    blocked: "Messages to this address are blocked.",
    sendFailed: "The message could not be sent. Try again.",
    sendStates: {
      sending: "Sending\u2026",
      sent: "Sent.",
      refused: "Not sent.",
      unconfirmed: "May not have been sent: the connection closed before the server answered.",
    },
    tryAgain: "Try again",
    fetchFailed: "New messages could not be fetched.",
    sessionEnded: "Your session has ended. Sign in again to keep chatting.",
    serverFault: (detail) => `The chat server reported an error: ${detail}`,
    encryptionUnavailable: "[the encryption module could not be loaded]",
    decryptionFailed: "[this message could not be decrypted]",
    close: "Close",
  },
  "pt-BR": {
    heading: "Mensagens",
    empty: "Nenhuma mensagem ainda.",
    send: "Enviar",
    placeholder: "Escreva uma mensagem\u2026",
    report: "Denunciar",
    contacts: "Contatos",
    connecting: "Conectando\u2026",
    disconnected: "Desconectado. Reconectando\u2026",
    notProvisioned:
      "Para enviar mensagens criptografadas, defina uma senha para sua conta Noombat.",
    setupChat: "Configurar chat",
    password: "Senha",
    setUpWithPassword:
      "Digite sua senha do Noombat para configurar o chat criptografado nesta conta.",
    setupFailed: "Não foi possível configurar o chat. Verifique a senha e tente novamente.",
    setupTooSoon: "O chat foi configurado há pouco. Tente novamente daqui a um minuto.",
    setupError: "Não foi possível configurar o chat agora. Tente novamente mais tarde.",
    setUpElsewhere:
      "O chat foi configurado em outra aba ou em outro dispositivo. Recarregue esta página para desbloqueá-lo.",
    savingFailed:
      "Não foi possível salvar as chaves dos seus contatos. As mensagens continuam funcionando, mas as chaves obtidas nesta página podem se perder quando você fechá-la.",
    unlockFailed: "Não foi possível desbloquear o chat agora. Tente novamente.",
    enterPassword: "Digite sua senha Noombat para desbloquear o chat criptografado.",
    unlock: "Desbloquear",
    keyChanged: (address, date) =>
      `A chave de criptografia de ${address} mudou em ${date}. Verifique a nova impressão digital por outro meio se isso for inesperado.`,
    verifyDetails: "Verificar chaves",
    yourFingerprint: "Sua impressão digital",
    peerFingerprint: "Impressão digital do contato",
    fingerprintHint:
      "Compare estes valores por um canal que este servidor não controla, como pessoalmente ou por telefone. Impressões digitais iguais significam que ninguém substituiu uma chave.",
    copy: "Copiar",
    copied: "Copiado",
    noPeerKey: "Nenhuma chave é conhecida para este contato ainda.",
    usingInstanceKey: (address, fingerprint) =>
      `Usando a chave publicada para ${address}, impressão digital ${fingerprint}. Compare-a com a pessoa por outro canal.`,
    noPublishedKeyForHandle: (who) =>
      `Nenhuma chave para ${who}: a pessoa não configurou o chat, não compartilha a chave com você ou o chat daqui não alcança a instância dela. Se ela tiver chat, peça que escreva primeiro.`,
    notAddressOrHandle: (who) =>
      `${who} não é um endereço de chat nem um identificador (@nome@instância).`,
    recipientPlaceholder: "destinatario@chat.example.com ou @nome@instancia.example",
    noPublishedKey: (who) =>
      `Nenhuma chave para ${who}: a pessoa não configurou o chat, não compartilha a chave com você ou está em outra instância, onde o identificador dela (@nome@instância) a encontra. Peça que ela escreva primeiro.`,
    invalidPublishedKey: (who) =>
      `A chave que esta instância forneceu para ${who} não é válida. Nada foi enviado.`,
    lookupFailed: "Não foi possível consultar a chave. Nada foi enviado; tente novamente.",
    instanceKeyNote: "Fornecida por esta instância; ainda não vista em uma mensagem da pessoa.",
    chatNotSetUp: "O chat ainda não está configurado nesta conta.",
    sessionExpired: "Sessão expirada. Entre novamente.",
    httpError: (status) => `Erro do servidor (HTTP ${status}).`,
    incorrectPassword: "Senha incorreta.",
    encryptionFailed: (detail) => `Falha na criptografia: ${detail}`,
    signatureVerified: "Assinatura verificada.",
    signatureVerifiedBadge: "Verificada.",
    signatureFailed: "Falha na verificação da assinatura.",
    signatureFailedBadge: "Falha na assinatura.",
    encryptedUnverified: "Criptografada (chave não verificada).",
    loginFailed: "O servidor de chat não aceitou a senha de chat desta conta.",
    connectFailed: "Não foi possível alcançar o servidor de chat. Tentando novamente em instantes.",
    idleTimeout: "Desconectado após um período de inatividade.",
    blocked: "Mensagens para este endereço estão bloqueadas.",
    sendFailed: "Não foi possível enviar a mensagem. Tente novamente.",
    sendStates: {
      sending: "Enviando\u2026",
      sent: "Enviada.",
      refused: "Não enviada.",
      unconfirmed: "Pode não ter sido enviada: a conexão caiu antes da resposta do servidor.",
    },
    tryAgain: "Tente novamente",
    fetchFailed: "Não foi possível buscar novas mensagens.",
    sessionEnded: "Sua sessão terminou. Entre novamente para continuar conversando.",
    serverFault: (detail) => `O servidor de chat informou um erro: ${detail}`,
    encryptionUnavailable: "[não foi possível carregar o módulo de criptografia]",
    decryptionFailed: "[não foi possível descriptografar esta mensagem]",
    close: "Fechar",
  },
};

function t(locale: string): ChatStrings {
  return TRANSLATIONS[locale] ?? TRANSLATIONS["en-US"];
}

// ..... Types .....

/** A message in the local message list. */
interface ChatMessage {
  id: string;
  uid: number;
  from: string;
  /** Recipient address (for outgoing messages). */
  to: string;
  /** Plaintext body (after client-side decryption). */
  body: string;
  timestamp: number;
  outgoing: boolean;
  /** For one the member sent, the name the page gave the send. */
  clientId?: string;
  /** Whether the embedded signature was verified against the
   *  sender's known public key. `null` if no sender key was
   *  available or the message was not signed. */
  signatureVerified: boolean | null;
  /** A locally generated notice rather than a received message.
   *  Rendered as an inline warning and never reportable. */
  system?: true;
}

/** A message from the relay server. */
interface ServerMsg extends FeedFrame {
  type: "ready" | "message" | "batch_end" | "sent" | "acked" | "error";
  /** For an error, what went wrong; `message` is the detail. */
  code?: string;
  message?: string;
  /** For `sent`, and an error that answers a send, the page's name for it. */
  client_id?: string;
  /** For `message`, its sender, body and time. */
  from?: string;
  body_b64?: string;
  autocrypt_header_b64?: string;
  timestamp?: number;
}

// ..... Component .....

export interface ChatProps {
  wsUrl: string;
  chatmailAddr: string;
  /** The Noombat username (used as the PBKDF2 salt component for
   *  blob encryption key derivation). This may differ from the
   *  Chatmail address local part. */
  username: string;
  locale?: string;
  /** An address with no usable setup: chat is to be set up again. */
  needsSetup?: boolean;
  /** Whether the account has a password to derive the blob key from. */
  hasPassword?: boolean;
}

export default function Chat(props: ChatProps): JSX.Element {
  const strings = () => t(props.locale ?? "en-US");

  const [messages, setMessages] = createSignal<ChatMessage[]>([]);
  const [sends, setSends] = createSignal<SendStates>(new Map());
  const [draft, setDraft] = createSignal("");
  const [recipient, setRecipient] = createSignal("");
  const [contacts, setContacts] = createSignal<string[]>([]);
  const [connected, setConnected] = createSignal(false);
  const [showContacts, setShowContacts] = createSignal(false);
  const [status, setStatus] = createSignal<string>("");
  const [needsUnlock, setNeedsUnlock] = createSignal(false);
  /** The member's chat address, known once chat is set up. */
  // The address the page was given; setting chat up on this page sets it.
  // eslint-disable-next-line solid/reactivity
  const [address, setAddress] = createSignal(props.needsSetup ? "" : props.chatmailAddr);
  const [setupPassword, setSetupPassword] = createSignal("");
  const [unlockPassword, setUnlockPassword] = createSignal("");
  const [showVerify, setShowVerify] = createSignal(false);
  const [ownFingerprint, setOwnFingerprint] = createSignal("");
  const [peerFingerprint, setPeerFingerprint] = createSignal("");
  /** Whether the fingerprint shown is of a key only the instance vouches for. */
  const [peerKeyFromInstance, setPeerKeyFromInstance] = createSignal(false);
  const [copied, setCopied] = createSignal("");

  let ws: WebSocket | null = null;
  let reconnectTimer: ReturnType<typeof setTimeout> | undefined;
  let msgCounter = 0;
  /** The messages this page receives, across connections. */
  const feed = new Feed<ServerMsg>({
    write: (frame) => {
      if (connected() && ws?.readyState === WebSocket.OPEN) ws.send(JSON.stringify(frame));
    },
    visible: () => document.visibilityState === "visible",
    read: readMessage,
    renumbered: () => setMessages((prev) => prev.filter((m) => m.outgoing || m.system)),
  });

  // ..... Reconnection backoff .....

  /** Current backoff delay in milliseconds. Doubles on each
   *  successive failure, capped at MAX_RECONNECT_MS. Reset to
   *  BASE_RECONNECT_MS on a successful connection. */
  let reconnectDelay = 0;
  const BASE_RECONNECT_MS = 1_000;
  const MAX_RECONNECT_MS = 60_000;

  /** Compute the next backoff delay with +/- 25 % jitter. */
  function nextReconnectDelay(): number {
    const base =
      reconnectDelay === 0 ? BASE_RECONNECT_MS : Math.min(reconnectDelay * 2, MAX_RECONNECT_MS);
    const jitter = base * (0.75 + Math.random() * 0.5);
    reconnectDelay = base;
    return Math.round(jitter);
  }

  // Decrypted credential material (held in memory for the session).
  let credentials: CredentialBlob | null = null;
  let privateKeyBytes: Uint8Array | null = null;
  let publicKeyBytes: Uint8Array | null = null;
  let peerState: PeerStateTable | null = null;
  /** Stores the peer state's changes, and the history key, in their
   *  sealed columns. */
  let peerSync: SealedSync | null = null;
  /** The chat setup the credentials belong to, which every write of them,
   *  of the published key or of a sealed column names. */
  let setupNumber = 0;
  /** Whether saving the peer state keeps failing, which stays shown
   *  until a save succeeds; or the stored peer state does not open under
   *  this page's key, so this page stores none. */
  const [savingFails, setSavingFails] = createSignal(false);
  const [peersStopped, setPeersStopped] = createSignal(false);
  /** Set once a newer setup or a password change elsewhere has moved the
   *  setup number past this page's, after which it writes nothing. */
  const [superseded, setSuperseded] = createSignal(false);

  /** Whether a send is under way, a key lookup inside it included. */
  let sending = false;

  /** Whether setting chat up is under way, which disables the button. */
  const [settingUp, setSettingUp] = createSignal(false);

  // ..... Blob decryption .....

  /** Attempt to decrypt the credential blob. Returns `true` on
   *  success; sets `status()` on distinguishable failure modes. */
  async function unlockBlob(password: string): Promise<boolean> {
    const result = await fetchBlob().catch(() => null);

    if (result === null) {
      // No answer came, or not all of one, as when the network is down.
      setStatus(strings().unlockFailed);
      return false;
    }
    if (result.status === "not_provisioned") {
      setStatus(strings().chatNotSetUp);
      return false;
    }
    if (result.status === "auth_error") {
      setStatus(strings().sessionExpired);
      return false;
    }
    if (result.status === "error") {
      setStatus(strings().httpError(result.httpStatus));
      return false;
    }

    const encryptedBlob = result.data;
    setupNumber = result.setup;
    const domain = window.location.hostname;

    try {
      const key = await deriveBlobKey(password, props.username, domain);
      const blob = await decryptBlob(key, encryptedBlob, address());

      const sealed = new SealedStore(
        key,
        { address: address(), account: `${props.username}@${domain}` },
        setupNumber,
        {
          failing: (failing) => setSavingFails(failing),
          superseded: () => setSuperseded(true),
        },
      );
      const opened = await SealedSync.open(sealed, () => setPeersStopped(true));
      if (opened === "failed" || opened === "superseded") {
        setStatus(opened === "failed" ? strings().unlockFailed : strings().setUpElsewhere);
        return false;
      }
      peerSync = opened;
      peerState = opened.table;
      credentials = blob;

      // Decode keys from base64.
      privateKeyBytes = base64ToUint8(blob.privateKeyB64);
      publicKeyBytes = base64ToUint8(blob.publicKeyB64);

      // Derive the user's own fingerprint once, for out-of-band
      // comparison by a peer.
      void keyFingerprint(publicKeyBytes)
        .then((fp) => setOwnFingerprint(formatFingerprint(fp)))
        .catch(() => setOwnFingerprint(""));

      return true;
    } catch {
      return false;
    }
  }

  /** Set chat up, or up again, with the member's password, then unlock it. */
  async function handleSetup(): Promise<void> {
    // Deriving the keys takes a while; a second click must not set up twice.
    if (settingUp()) return;
    setSettingUp(true);
    const password = setupPassword();
    setStatus("");
    let provisioned: ProvisionResult;
    try {
      const { authKey, blobKey } = await deriveBothKeys(
        password,
        props.username,
        window.location.hostname,
      );
      provisioned = await provisionChat(blobKey, authKey);
    } catch {
      provisioned = { status: "failed" };
    } finally {
      setSettingUp(false);
    }
    if (provisioned.status !== "set_up") {
      const why = {
        superseded: strings().setUpElsewhere,
        refused: strings().setupFailed,
        too_soon: strings().setupTooSoon,
        failed: strings().setupError,
      };
      setStatus(why[provisioned.status]);
      return;
    }
    setSetupPassword("");
    setAddress(provisioned.address);
    // The unlock prompt shows should unlocking fail.
    setNeedsUnlock(true);
    setUnlockPassword(password);
    await handleUnlock();
  }

  /** Handle the unlock form submission. */
  async function handleUnlock(): Promise<void> {
    // What an earlier attempt said does not describe this one.
    setStatus("");
    const ok = await unlockBlob(unlockPassword());
    if (ok) {
      // Repairs a key that failed to publish at setup: one lookup, and an
      // upload when the instance serves another key or none.
      if (credentials) void repairOwnKey(address(), credentials, setupNumber);
      setNeedsUnlock(false);
      setUnlockPassword("");
      connect();
      syncTimer = setInterval(() => {
        void peerSync?.sync();
      }, SYNC_INTERVAL_MS);
      document.addEventListener("visibilitychange", handleVisibilityChange);
    } else {
      // unlockBlob sets a message for every failure it can name. Without
      // one, the credentials did not open under this password.
      if (!status()) {
        setStatus(strings().incorrectPassword);
      }
    }
  }

  // ..... WebSocket lifecycle .....

  /** The codes of the errors the server closes the socket after. */
  const CLOSING_CODES = new Set([
    "auth_timeout",
    "auth_required",
    "login_failed",
    "connect_failed",
    "idle_timeout",
    "session_ended",
  ]);
  /** The code the server closed this connection on, if any. */
  let closedFor: string | undefined;

  function connect(): void {
    if (!props.wsUrl || !credentials) return;

    closedFor = undefined;
    setStatus(strings().connecting);

    ws = new WebSocket(props.wsUrl);

    ws.onopen = () => {
      // Send the Auth handshake with the Chatmail password.
      ws?.send(
        JSON.stringify({
          type: "auth",
          password: credentials!.chatmailPassword,
        }),
      );
    };

    ws.onmessage = (event) => {
      const msg: ServerMsg = JSON.parse(event.data);

      if (msg.type === "ready") {
        setConnected(true);
        setStatus("");
        // Reset backoff on successful connection.
        reconnectDelay = 0;
      }
      feed.heard(msg);

      if (msg.type === "sent") setSends((prev) => sendAnswered(prev, msg.client_id, "sent"));

      if (msg.type === "error") {
        setSends((prev) => sendAnswered(prev, msg.client_id, stateAfterError(msg.code)));
        if (msg.code && CLOSING_CODES.has(msg.code)) closedFor = msg.code;
        setStatus(describeServerError(strings(), msg.code, msg.message));
      }
    };

    ws.onclose = () => {
      setConnected(false);
      setSends(connectionClosed);
      if (!reconnectsAfter(closedFor)) return;
      // The error the server closed on stays shown until the next try.
      if (!closedFor) setStatus(strings().disconnected);
      // Reconnect with bounded exponential backoff and jitter.
      const delay = nextReconnectDelay();
      reconnectTimer = setTimeout(connect, delay);
    };

    ws.onerror = () => {
      ws?.close();
    };
  }

  // ..... Incoming message handler (async) .....

  /** Decrypt the received `msg`, and return what shows it. */
  async function readMessage(msg: ServerMsg): Promise<() => void> {
    const sender = msg.from!;
    const ts = msg.timestamp ?? Math.floor(Date.now() / 1000);
    const key = privateKeyBytes;
    const opened = await openMessage(key, peerState, {
      from: sender,
      ciphertext: base64ToUint8(msg.body_b64!),
      autocryptB64: msg.autocrypt_header_b64 ?? null,
      timestamp: ts,
    });
    if (opened.update.mutated) {
      peerSync?.changed();
      // The fingerprint shown, or where its key came from, may
      // now be out of date.
      if (showVerify()) void refreshPeerFingerprint();
    }
    if (opened.update.keyChanged) {
      // An already-known key was replaced. This is what an
      // operator substituting its own key looks like from the
      // client, so it is surfaced in the conversation rather
      // than absorbed silently.
      appendKeyChangeNotice(sender, ts);
    }
    return () => {
      const body = key
        ? (opened.text ?? strings().decryptionFailed)
        : strings().encryptionUnavailable;
      const chatMsg: ChatMessage = {
        id: `msg-${++msgCounter}`,
        uid: msg.uid ?? 0,
        from: sender,
        to: address(),
        body,
        timestamp: ts,
        outgoing: false,
        signatureVerified: opened.signatureVerified,
      };

      setMessages((prev) => [...prev, chatMsg]);

      // Track contacts.
      if (!contacts().includes(sender)) {
        setContacts((prev) => [...prev, sender]);
      }
    };
  }

  // ..... Key verification .....

  function appendKeyChangeNotice(address: string, timestamp: number): void {
    const date = new Date(timestamp * 1000).toLocaleDateString(props.locale);
    appendSystemNotice(address, strings().keyChanged(address, date), timestamp);
  }

  /** Insert a system notice into the conversation with `peer`. */
  function appendSystemNotice(peer: string, body: string, timestamp: number): void {
    setMessages((prev) => [
      ...prev,
      {
        id: `sys-${++msgCounter}`,
        uid: 0,
        from: peer,
        to: address(),
        body,
        timestamp,
        outgoing: false,
        signatureVerified: null,
        system: true,
      },
    ]);
  }

  /** The status for a key lookup that found nothing to send to. */
  function lookupStatus(result: PublishedKeyResult, who: string): string {
    if (result.status === "absent") {
      return who.startsWith("@")
        ? strings().noPublishedKeyForHandle(who)
        : strings().noPublishedKey(who);
    }
    if (result.status === "malformed") return strings().notAddressOrHandle(who);
    if (result.status === "invalid") return strings().invalidPublishedKey(who);
    return strings().lookupFailed;
  }

  /** Say in the conversation that a key the instance published is now
   *  held, with its fingerprint. */
  function noteAdoptedKey(found: FoundKey): void {
    peerSync?.changed();
    appendSystemNotice(
      found.address,
      strings().usingInstanceKey(found.address, formatFingerprint(found.fingerprint)),
      Math.floor(Date.now() / 1000),
    );
  }

  /** The instance's answers while the page is open, shared by the panel
   *  and sending, so a message goes to the key whose fingerprint was shown. */
  const lookups = new KeyLookups();

  /** Counts panel refreshes, so a slow lookup cannot paint over a newer one. */
  let fingerprintRefresh = 0;
  /** The contact whose key the panel last showed. */
  let fingerprintFor = "";

  /** Recompute the fingerprint shown for the selected contact. The
   *  instance is asked for a key none is held for only on request, never
   *  per keystroke, since each would reach the server. */
  async function refreshPeerFingerprint(lookUpMissing = false): Promise<void> {
    const run = ++fingerprintRefresh;
    const typed = recipient().trim();
    // Nothing of the previous contact stays up while this one is looked up.
    if (typed !== fingerprintFor) {
      fingerprintFor = typed;
      setPeerKeyFromInstance(false);
      setPeerFingerprint("");
    }
    const shown =
      typed && peerState ? await keyShown(typed, peerState, lookups, lookUpMissing) : null;
    // Painted only by the newest refresh, for the contact still selected.
    const current = (): boolean => run === fingerprintRefresh && recipient().trim() === typed;
    if (!current()) return;
    let fingerprint = "";
    if (shown) {
      try {
        fingerprint = formatFingerprint(await keyFingerprint(shown.key));
      } catch {
        fingerprint = "";
      }
      if (!current()) return;
    }
    setPeerKeyFromInstance(fingerprint !== "" && !!shown?.fromInstance);
    setPeerFingerprint(fingerprint);
  }

  /** Open the verification panel, refreshing the peer fingerprint. */
  function openVerify(): void {
    void refreshPeerFingerprint(true);
    setShowVerify(true);
  }

  /** Copy `value` to the clipboard and acknowledge briefly. */
  function copyFingerprint(label: string, value: string): void {
    if (!value || !navigator.clipboard) return;
    void navigator.clipboard.writeText(value).then(() => {
      setCopied(label);
      setTimeout(() => setCopied(""), 1500);
    });
  }

  // ..... Peer state synchronisation .....

  let syncTimer: ReturnType<typeof setInterval> | undefined;
  const SYNC_INTERVAL_MS = 30_000;

  // Sync peer state when the tab becomes hidden (mobile browsers
  // may terminate background tabs without firing beforeunload), and ask
  // for the messages left waiting once it is visible again.
  function handleVisibilityChange(): void {
    if (document.visibilityState === "hidden") {
      void peerSync?.sync();
    } else {
      feed.pageVisible();
    }
  }

  onMount(async () => {
    if (!address()) return;

    // Prompt the user for their password to derive the blob key.
    setNeedsUnlock(true);
  });

  onCleanup(() => {
    clearTimeout(reconnectTimer);
    clearInterval(syncTimer);
    document.removeEventListener("visibilitychange", handleVisibilityChange);
    // Final sync on session close.
    void peerSync?.sync();
    ws?.close();
  });

  // ..... Actions .....

  async function sendMessage(): Promise<void> {
    const draftText = draft();
    const body = draftText.trim();
    const typed = recipient().trim();
    // Unless more was typed during a lookup.
    if (body && typed && (await sendOnce(typed, body)) && draft() === draftText) setDraft("");
  }

  /** Send what the compose box holds, `body` to `who`, or the text of
   *  `failed` again, unless another send is under way: a lookup is awaited
   *  inside, and a second click meanwhile must not send twice. Whether it
   *  went to the server. */
  async function sendOnce(who: string, body: string, failed?: ChatMessage): Promise<boolean> {
    if (sending || !ws || ws.readyState !== WebSocket.OPEN || !privateKeyBytes) return false;
    sending = true;
    try {
      return await sendTo(who, body, failed);
    } finally {
      sending = false;
    }
  }

  async function sendTo(who: string, body: string, failed?: ChatMessage): Promise<boolean> {
    // The key held for the recipient, else the one their instance
    // publishes, which first contact trusts; a handle names someone, here
    // or on another instance, whose address the instance looks up too.
    // Without a key nothing is sent: the relay refuses plaintext, and must
    // never see it.
    if (!peerState) return false;
    const resolved = await resolveRecipient(who, peerState, lookups);
    if (resolved.status === "failed") {
      setStatus(lookupStatus(resolved.result, resolved.who));
      return false;
    }
    if (resolved.adopted) noteAdoptedKey(resolved.adopted);
    const to = resolved.address;
    if (!failed) {
      // A member who moved on to someone else during a lookup did not mean
      // this one: nothing is sent, and the draft stays.
      if (recipient().trim() !== who) return false;
      if (to !== who) setRecipient(to);
    }
    if ((resolved.adopted || to !== who) && showVerify()) void refreshPeerFingerprint();
    const recipientKey = resolved.key;

    // The message under its real headers, our key among them, encrypted
    // to the recipient; the frame says the outer date those headers name.
    if (!privateKeyBytes) return false;
    let frame: SendFrame;
    try {
      frame = await composeSend({
        from: address(),
        to,
        text: body,
        recipientKey,
        privateKey: privateKeyBytes,
        publicKey: publicKeyBytes,
        now: Math.floor(Date.now() / 1000),
      });
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      setStatus(strings().encryptionFailed(detail));
      return false;
    }

    // The socket may have closed during a lookup.
    if (!ws || ws.readyState !== WebSocket.OPEN || !privateKeyBytes) {
      setStatus(strings().disconnected);
      return false;
    }
    ws.send(JSON.stringify(frame));

    // One tried again is a new message, whose bubble replaces the failed one.
    setSends((prev) => sendBegun(prev, frame.client_id, failed?.clientId));
    setMessages((prev) => [
      ...prev.filter((m) => m !== failed),
      {
        id: `msg-${++msgCounter}`,
        uid: 0,
        from: address(),
        to,
        body,
        timestamp: Math.floor(Date.now() / 1000),
        outgoing: true,
        clientId: frame.client_id,
        signatureVerified: null,
      },
    ]);

    // Clear any transient error (e.g. a prior "no key" message)
    // now that a send has begun.
    if (status()) {
      setStatus("");
    }
    return true;
  }

  // ..... Render .....

  const filteredMessages = () => {
    // Trimmed, as sending reads it, so a stray space hides nothing sent.
    const shown = recipient().trim();
    return shown
      ? messages().filter((m) => m.from === shown || (m.outgoing && m.to === shown))
      : messages();
  };

  function formatTime(ts: number): string {
    return new Date(ts * 1000).toLocaleTimeString(props.locale, {
      hour: "2-digit",
      minute: "2-digit",
    });
  }

  /** What became of a message the member sent. */
  const sendState = (msg: ChatMessage): SendState | undefined =>
    msg.clientId === undefined ? undefined : sends().get(msg.clientId);

  const needsProvisioning = () => !address();

  return (
    <div class="noombat-chat">
      {/* Not set up, without a password to derive the blob key from. */}
      <Show when={needsProvisioning() && !props.hasPassword}>
        <div class="max-w-md mx-auto py-12 text-center">
          <h2 class="text-lg font-semibold mb-4">{strings().heading}</h2>
          <p class="text-sm text-text-secondary mb-6">{strings().notProvisioned}</p>
          <a
            href="/auth/upgrade"
            class="inline-block bg-bg-brand text-text-on-brand rounded px-6 py-2 no-underline hover:opacity-90"
          >
            {strings().setupChat}
          </a>
        </div>
      </Show>

      {/* Not set up, or set up unusably: set it up with the password. */}
      <Show when={needsProvisioning() && props.hasPassword}>
        <div class="max-w-md mx-auto py-12 text-center">
          <h2 class="text-lg font-semibold mb-4">{strings().heading}</h2>
          <p class="text-sm text-text-secondary mb-6">{strings().setUpWithPassword}</p>
          <Show when={status()}>
            <p class="text-sm text-text-danger mb-4">{status()}</p>
          </Show>
          <div class="flex gap-2 justify-center">
            <input
              type="password"
              class="border border-border-strong rounded px-3 py-2 text-sm"
              placeholder={strings().password}
              value={setupPassword()}
              onInput={(e) => setSetupPassword(e.currentTarget.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") {
                  e.preventDefault();
                  void handleSetup();
                }
              }}
            />
            <button
              type="button"
              class="bg-bg-brand text-text-on-brand rounded px-4 py-2 text-sm disabled:opacity-50"
              disabled={settingUp()}
              onClick={() => void handleSetup()}
            >
              {strings().setupChat}
            </button>
          </div>
        </div>
      </Show>

      {/* Password unlock prompt (OAuth-login sessions). */}
      <Show when={!needsProvisioning() && needsUnlock()}>
        <div class="max-w-md mx-auto py-12 text-center">
          <h2 class="text-lg font-semibold mb-4">{strings().heading}</h2>
          <p class="text-sm text-text-secondary mb-6">{strings().enterPassword}</p>
          <Show when={status()}>
            <p class="text-sm text-text-danger mb-4">{status()}</p>
          </Show>
          <div class="flex gap-2 justify-center">
            <input
              type="password"
              class="border border-border-strong rounded px-3 py-2 text-sm"
              placeholder={strings().password}
              value={unlockPassword()}
              onInput={(e) => setUnlockPassword(e.currentTarget.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") {
                  e.preventDefault();
                  void handleUnlock();
                }
              }}
            />
            <button
              type="button"
              class="bg-bg-brand text-text-on-brand rounded px-4 py-2 text-sm"
              onClick={() => void handleUnlock()}
            >
              {strings().unlock}
            </button>
          </div>
        </div>
      </Show>

      {/* Main chat interface. */}
      <Show when={!needsProvisioning() && !needsUnlock()}>
        {/* Status bar */}
        <Show when={status()}>
          <div class="noombat-chat__status" role="status">
            {status()}
          </div>
        </Show>
        <Show when={savingFails() || peersStopped()}>
          <div class="noombat-chat__status" role="alert">
            {strings().savingFailed}
          </div>
        </Show>
        <Show when={superseded()}>
          <div class="noombat-chat__status" role="alert">
            {strings().setUpElsewhere}
          </div>
        </Show>

        <div class="noombat-chat__layout">
          {/* Contact list (drawer on mobile, sidebar on desktop) */}
          <aside
            class={`noombat-chat__contacts ${showContacts() ? "noombat-chat__contacts--open" : ""}`}
            aria-label={strings().contacts}
          >
            <h2 class="text-sm font-semibold text-text-secondary px-3 py-2">
              {strings().contacts}
            </h2>
            <Show
              when={contacts().length > 0}
              fallback={<p class="px-3 text-sm text-text-secondary">{strings().empty}</p>}
            >
              <ul class="space-y-1">
                <For each={contacts()}>
                  {(addr) => (
                    <li>
                      <button
                        type="button"
                        class={`w-full text-start px-3 py-2 text-sm hover:bg-bg-raised rounded ${
                          recipient() === addr ? "bg-bg-raised font-semibold" : ""
                        }`}
                        onClick={() => {
                          setRecipient(addr);
                          setShowContacts(false);
                          if (showVerify()) void refreshPeerFingerprint();
                        }}
                      >
                        {addr}
                      </button>
                    </li>
                  )}
                </For>
              </ul>
            </Show>
          </aside>

          {/* Conversation */}
          <section class="noombat-chat__conversation" aria-label={strings().heading}>
            {/* Mobile: toggle contact list */}
            <div class="noombat-chat__topbar">
              <button
                type="button"
                class="noombat-chat__drawer-toggle"
                onClick={() => setShowContacts((v) => !v)}
                aria-expanded={showContacts()}
                aria-controls="chat-contacts"
              >
                ☰
              </button>
              <span class="text-sm font-semibold truncate">{recipient() || strings().heading}</span>
              <span class="flex-1" />
              <button
                type="button"
                class="noombat-chat__verify-toggle"
                onClick={() => (showVerify() ? setShowVerify(false) : openVerify())}
                aria-expanded={showVerify()}
                aria-controls="chat-verify-panel"
              >
                {strings().verifyDetails}
              </button>
            </div>

            {/* Fingerprint comparison panel.

                Until SecureJoin is implemented, comparing fingerprints
                over a channel the server does not control is the only
                way a user can detect a substituted key. */}
            <Show when={showVerify()}>
              <section
                id="chat-verify-panel"
                class="noombat-chat__verify"
                aria-label={strings().verifyDetails}
              >
                <p class="noombat-chat__verify-hint">{strings().fingerprintHint}</p>

                <div class="noombat-chat__verify-row">
                  <span class="noombat-chat__verify-label">{strings().yourFingerprint}</span>
                  <code class="noombat-chat__fingerprint">{ownFingerprint()}</code>
                  <button
                    type="button"
                    class="noombat-chat__verify-copy"
                    disabled={!ownFingerprint()}
                    onClick={() => copyFingerprint("own", ownFingerprint())}
                  >
                    {copied() === "own" ? strings().copied : strings().copy}
                  </button>
                </div>

                <div class="noombat-chat__verify-row">
                  <span class="noombat-chat__verify-label">{strings().peerFingerprint}</span>
                  <Show
                    when={peerFingerprint()}
                    fallback={
                      <span class="text-xs text-text-secondary">{strings().noPeerKey}</span>
                    }
                  >
                    <code class="noombat-chat__fingerprint">{peerFingerprint()}</code>
                    <button
                      type="button"
                      class="noombat-chat__verify-copy"
                      onClick={() => copyFingerprint("peer", peerFingerprint())}
                    >
                      {copied() === "peer" ? strings().copied : strings().copy}
                    </button>
                  </Show>
                </div>
                <Show when={peerKeyFromInstance()}>
                  <p class="text-xs text-text-secondary">{strings().instanceKeyNote}</p>
                </Show>

                <button
                  type="button"
                  class="noombat-chat__verify-close"
                  onClick={() => setShowVerify(false)}
                >
                  {strings().close}
                </button>
              </section>
            </Show>

            {/* Message list */}
            <div class="noombat-chat__messages" role="log" aria-live="polite">
              <Show
                when={filteredMessages().length > 0}
                fallback={
                  <p class="text-center text-text-secondary text-sm py-8">{strings().empty}</p>
                }
              >
                <For each={filteredMessages()}>
                  {(msg) => (
                    <Show
                      when={!msg.system}
                      fallback={
                        <p class="noombat-chat__notice" role="status">
                          {msg.body}
                        </p>
                      }
                    >
                      <div
                        class={`noombat-chat__bubble ${msg.outgoing ? "noombat-chat__bubble--outgoing" : ""}`}
                      >
                        <p class="text-sm">{msg.body}</p>
                        <div class="flex flex-wrap items-center gap-2 mt-1">
                          <time class="text-xs noombat-chat__time">
                            {formatTime(msg.timestamp)}
                          </time>
                          {/* Signature / encryption trust indicator */}
                          <Show when={!msg.outgoing}>
                            <Show when={msg.signatureVerified === true}>
                              <span
                                class="text-xs text-text-success"
                                title={strings().signatureVerified}
                              >
                                &#x2713; {strings().signatureVerifiedBadge}
                              </span>
                            </Show>
                            <Show when={msg.signatureVerified === false}>
                              <span
                                class="text-xs text-text-warning"
                                title={strings().signatureFailed}
                              >
                                &#x26A0; {strings().signatureFailedBadge}
                              </span>
                            </Show>
                            <Show when={msg.signatureVerified === null}>
                              <span
                                class="text-xs text-text-secondary"
                                title={strings().encryptedUnverified}
                              >
                                &#x1F512;
                              </span>
                            </Show>
                          </Show>
                          <Show when={sendState(msg)}>
                            {(state) => (
                              <span class="text-xs">{strings().sendStates[state()]}</span>
                            )}
                          </Show>
                          <Show when={canTryAgain(sendState(msg))}>
                            <button
                              type="button"
                              class="noombat-chat__again"
                              disabled={!connected()}
                              onClick={() => void sendOnce(msg.to, msg.body, msg)}
                            >
                              {strings().tryAgain}
                            </button>
                          </Show>
                          <Show when={!msg.outgoing}>
                            <button
                              type="button"
                              class="text-xs text-text-secondary hover:text-text-danger"
                              onClick={() => void reportMessage(msg)}
                            >
                              {strings().report}
                            </button>
                          </Show>
                        </div>
                      </div>
                    </Show>
                  )}
                </For>
              </Show>
            </div>

            {/* Compose */}
            <div class="noombat-chat__compose">
              <input
                type="text"
                class="noombat-chat__recipient"
                placeholder={strings().recipientPlaceholder}
                value={recipient()}
                onInput={(e) => {
                  setRecipient(e.currentTarget.value);
                  if (showVerify()) void refreshPeerFingerprint();
                }}
              />
              <div class="noombat-chat__input-row">
                <input
                  type="text"
                  class="noombat-chat__input"
                  placeholder={strings().placeholder}
                  value={draft()}
                  onInput={(e) => setDraft(e.currentTarget.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" && !e.shiftKey) {
                      e.preventDefault();
                      void sendMessage();
                    }
                  }}
                />
                <button
                  type="button"
                  class="noombat-chat__send"
                  disabled={!connected() || !draft().trim() || !recipient().trim()}
                  onClick={() => void sendMessage()}
                >
                  {strings().send}
                </button>
              </div>
            </div>
          </section>
        </div>
      </Show>
    </div>
  );
}
