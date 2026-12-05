// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

#![forbid(unsafe_code)]
//! IMAP/SMTP ciphertext relay for Chatmail.
//!
//! This crate implements a thin server-side proxy that relays traffic
//! between the browser (via WebSocket) and a Chatmail relay (via
//! IMAP/SMTP). It writes the outer headers of outgoing mail and reads
//! those of incoming mail, but never decrypts message bodies.
//!
//! ## Modules
//!
//! - [`keys`]: members' published chat keys.
//! - [`provision`]: Chatmail account provisioning via IMAP first-login.
//! - [`relay`]: WebSocket <--> IMAP/SMTP relay.
//! - [`mime_bridge`]: the sender, outer Autocrypt header and ciphertext
//!   of incoming mail.
//! - [`report`]: Chat moderation report submission.

pub mod admin_client;
pub mod keys;
pub mod mime_bridge;
pub mod provision;
pub mod relay;
pub mod report;
#[cfg(any(test, feature = "test-support"))]
pub mod scripted;
pub mod session;
