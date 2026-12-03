// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes
//! WebSocket <--> IMAP/SMTP ciphertext relay.
//!
//! This module implements the server-side proxy that relays encrypted
//! message traffic between the browser (via WebSocket) and the
//! Chatmail relay (via IMAP/SMTP). The proxy sees only ciphertext
//! and Autocrypt header bytes, i.e. it never decrypts message bodies.

use noombat_core::error::Result;
use serde::{Deserialize, Serialize};

/// A message from the browser to the relay.
#[derive(Deserialize)]
#[serde(tag = "type")]
pub enum ClientMessage {
    /// Session establishment: the browser sends the Chatmail
    /// password (decrypted from the credential blob client-side)
    /// so the relay can authenticate to the Chatmail IMAP/SMTP
    /// server. This must be the first message after connection.
    /// The password is held in server memory only for the
    /// duration of the WebSocket session and discarded on close.
    #[serde(rename = "auth")]
    Auth {
        /// The Chatmail password (plaintext, from the decrypted blob).
        password: String,
    },
    /// Send an encrypted message via SMTP.
    #[serde(rename = "send")]
    Send(Outgoing),
    /// Ask for the messages in the mailbox newer than `since_uid`; from
    /// then on, each new one is sent as it arrives.
    #[serde(rename = "fetch")]
    Fetch {
        /// The IMAP UID of the newest message the page holds, 0 for none.
        since_uid: u32,
    },
    /// Acknowledge receipt of a message (mark as seen in IMAP).
    #[serde(rename = "ack")]
    Ack { uid: u32 },
}

/// A message the browser encrypted, for the relay to send.
#[derive(Debug, Deserialize)]
pub struct Outgoing {
    /// Recipient Chatmail address.
    pub to: String,
    /// Base64-encoded encrypted message body (PGP/MIME). The sender's
    /// Autocrypt header travels inside it; a page loaded before that
    /// change also sends `autocrypt_header_b64`, which is ignored.
    pub body_b64: String,
    /// The outer `Date` the client recorded inside the encryption, in
    /// Unix seconds. Absent from a page that writes no inner headers.
    pub outer_date: Option<i64>,
    /// The `Message-ID` the client wrote inside the encryption, without
    /// its angle brackets. Absent from a page that writes no inner headers.
    pub message_id: Option<String>,
}

// Hand-written so the password never reaches a log.
impl std::fmt::Debug for ClientMessage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Auth { .. } => f
                .debug_struct("Auth")
                .field("password", &"[REDACTED]")
                .finish(),
            Self::Send(outgoing) => f.debug_tuple("Send").field(outgoing).finish(),
            Self::Fetch { since_uid } => f
                .debug_struct("Fetch")
                .field("since_uid", since_uid)
                .finish(),
            Self::Ack { uid } => f.debug_struct("Ack").field("uid", uid).finish(),
        }
    }
}

/// A message from the relay to the browser.
#[derive(Debug, Serialize)]
#[serde(tag = "type")]
pub enum ServerMessage {
    /// Session established: IMAP login succeeded.
    ///
    /// The mailbox's UIDVALIDITY: UIDs from an earlier session name the
    /// same messages only while it is unchanged.
    #[serde(rename = "ready")]
    Ready { uid_validity: Option<u32> },
    /// A new incoming encrypted message.
    #[serde(rename = "message")]
    Message {
        /// IMAP UID for acknowledgement.
        uid: u32,
        /// Sender Chatmail address.
        from: String,
        /// Base64-encoded encrypted message body.
        body_b64: String,
        /// Base64-encoded Autocrypt header value (if present).
        autocrypt_header_b64: Option<String>,
        /// Message timestamp (Unix seconds).
        timestamp: i64,
    },
    /// Confirmation that a message was sent.
    #[serde(rename = "sent")]
    Sent {
        /// The recipient address.
        to: String,
    },
    /// An error occurred: `code` for the client to explain in the
    /// member's language, `message` the detail, in English.
    #[serde(rename = "error")]
    Error { code: ErrorCode, message: String },
}

/// What went wrong, as [`ServerMessage::Error`] names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// No `auth` message arrived in time.
    AuthTimeout,
    /// The first message was not `auth`.
    AuthRequired,
    /// `auth` was sent again on an authenticated session.
    AlreadyAuthenticated,
    /// The relay refused the chat password.
    LoginFailed,
    /// The relay could not be reached.
    ConnectFailed,
    /// The session was closed for inactivity.
    IdleTimeout,
    /// A message the server could not read.
    InvalidMessage,
    /// A send to an address the block list stops.
    Blocked,
    /// The relay did not take a message.
    SendFailed,
    /// Messages could not be fetched from the mailbox.
    FetchFailed,
    /// A fault on the server's side: a reply it could not serialise, or a
    /// web session it could not read.
    Internal,
    /// The web session the socket was opened with has ended: signed out,
    /// suspended, or past the instance's age limit.
    SessionEnded,
}

/// Configuration for the chat relay.
#[derive(Debug, Clone)]
pub struct RelayConfig {
    /// Chatmail IMAP server hostname (e.g. `chat.noombat.social`).
    pub imap_host: String,
    /// Chatmail IMAP port (default: 993).
    pub imap_port: u16,
    /// Chatmail SMTP server hostname (same as IMAP for Chatmail).
    pub smtp_host: String,
    /// Chatmail SMTP port (default: 465, SMTPS).
    pub smtp_port: u16,
    /// Idle timeout in seconds. When the WebSocket session is idle
    /// (no inbound client messages) for longer than this duration,
    /// the server closes the WebSocket, discards the Chatmail
    /// password from memory, and terminates the IMAP session.
    pub idle_timeout_secs: u64,
}

/// Default idle timeout: 900 seconds (15 minutes).
pub const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 900;

impl RelayConfig {
    /// Construct a relay configuration from a Chatmail domain.
    pub fn from_domain(chatmail_domain: &str) -> Self {
        Self {
            imap_host: chatmail_domain.to_owned(),
            imap_port: 993,
            smtp_host: chatmail_domain.to_owned(),
            smtp_port: 465,
            idle_timeout_secs: DEFAULT_IDLE_TIMEOUT_SECS,
        }
    }
}

/// Track the last-activity timestamp for idle timeout enforcement.
///
/// The WebSocket relay handler calls [`IdleTimer::touch`] on every
/// inbound client message and races [`IdleTimer::remaining`] against the
/// socket in a `tokio::select!`. When the sleep wins, the handler closes
/// the WebSocket and clears the Chatmail password from memory.
///
/// There is deliberately no `is_expired` to poll. A poll on an interval
/// tick either wakes a sleeping connection many times an hour to learn
/// nothing, or closes it up to one tick late; sleeping on the remaining
/// duration does neither.
#[derive(Debug)]
pub struct IdleTimer {
    last_activity: std::time::Instant,
    timeout: std::time::Duration,
}

impl IdleTimer {
    /// Create a new idle timer with the given timeout.
    pub fn new(timeout_secs: u64) -> Self {
        Self {
            last_activity: std::time::Instant::now(),
            timeout: std::time::Duration::from_secs(timeout_secs),
        }
    }

    /// Record activity (call on every inbound client message).
    pub fn touch(&mut self) {
        self.last_activity = std::time::Instant::now();
    }

    /// Return the remaining duration before timeout, for use with
    /// `tokio::time::sleep_until`.
    pub fn remaining(&self) -> std::time::Duration {
        self.timeout.saturating_sub(self.last_activity.elapsed())
    }
}

/// Check whether a sender address is blocked for the given actor.
///
/// Queries the `chatmail_blocks` table. Returns `true` if the
/// sender should be rejected.
pub async fn is_sender_blocked(
    pool: &sqlx::PgPool,
    actor_id: uuid::Uuid,
    sender_addr: &str,
) -> bool {
    sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM chatmail_blocks WHERE actor_id = $1 AND blocked_addr = $2)",
    )
    .bind(actor_id)
    .bind(sender_addr)
    .fetch_one(pool)
    .await
    .unwrap_or(false)
}

/// Add a Chatmail address to the actor's block list.
pub async fn block_sender(
    pool: &sqlx::PgPool,
    actor_id: uuid::Uuid,
    blocked_addr: &str,
) -> Result<()> {
    sqlx::query(
        r#"INSERT INTO chatmail_blocks (actor_id, blocked_addr)
           VALUES ($1, $2)
           ON CONFLICT (actor_id, blocked_addr) DO NOTHING"#,
    )
    .bind(actor_id)
    .bind(blocked_addr)
    .execute(pool)
    .await?;
    Ok(())
}

/// Remove a Chatmail address from the actor's block list.
pub async fn unblock_sender(
    pool: &sqlx::PgPool,
    actor_id: uuid::Uuid,
    blocked_addr: &str,
) -> Result<()> {
    sqlx::query("DELETE FROM chatmail_blocks WHERE actor_id = $1 AND blocked_addr = $2")
        .bind(actor_id)
        .bind(blocked_addr)
        .execute(pool)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_output_redacts_the_password() {
        let auth = ClientMessage::Auth {
            password: "relay-password".into(),
        };
        let shown = format!("{auth:?}");
        assert!(!shown.contains("relay-password"), "{shown}");
    }
}
