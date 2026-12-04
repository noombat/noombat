// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes
//! Application-wide error types.

use thiserror::Error;
use uuid::Uuid;

/// Top-level error type for the Noombat application.
#[derive(Debug, Error)]
pub enum NoombatError {
    #[error("actor not found: {0}")]
    ActorNotFound(String),

    #[error("actor already exists: {0}")]
    ActorAlreadyExists(String),

    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),

    #[error("serialisation error: {0}")]
    Serialisation(#[from] serde_json::Error),

    #[error("federation error: {0}")]
    Federation(String),

    #[error("HTTP signature verification failed")]
    SignatureVerification,

    #[error("resource not found: {entity} / {id}")]
    NotFound { entity: &'static str, id: Uuid },

    #[error("forbidden")]
    Forbidden,

    /// An inbound `Move` this instance refuses to follow.
    ///
    /// Distinct from `BadRequest` because the peer needs to tell a
    /// malformed activity from a well-formed one whose target does not
    /// claim the source: the first is a bug on their side, the second is
    /// a step they have not completed yet, and a generic 400 does not
    /// say which. FEP-c180 gives it its own error code.
    #[error("move rejected: {0}")]
    MoveRejected(String),

    #[error("bad request: {0}")]
    BadRequest(String),

    #[error("internal error: {0}")]
    Internal(String),

    #[error("service unavailable: {0}")]
    ServiceUnavailable(String),

    /// The request was made against state that has since moved on, such as
    /// a write naming a chat setup that a newer one replaced. Answered as
    /// 409, with the detail, so the caller can say what happened.
    #[error("conflict: {0}")]
    Conflict(String),

    /// A write naming a revision of what it replaces that another write
    /// has since moved on. Answered as 412, so the caller reads the newer
    /// value, merges and tries again.
    #[error("stale: {0}")]
    Stale(String),

    /// A write that names no revision of what it replaces. Answered as 428.
    #[error("precondition required: {0}")]
    PreconditionRequired(String),

    /// A per-account ceiling was reached: a quota rather than a refusal.
    ///
    /// Distinct from `Forbidden`, which says the caller may not do this at
    /// all. This says they may, and not yet or not more, so the message
    /// carries which ceiling and the caller can act on it. Answered as 429
    /// rather than 403 for the same reason.
    #[error("quota exceeded: {0}")]
    QuotaExceeded(String),
}

/// Convenience alias.
pub type Result<T> = std::result::Result<T, NoombatError>;
