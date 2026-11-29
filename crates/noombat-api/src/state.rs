// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes
//! Shared application state passed to all Axum handlers.

use std::sync::Arc;

use noombat_chat::admin_client::ChatmailAdminClient;
use noombat_federation::nodeinfo::NodeInfoFeatures;
use noombat_identity::oauth_orcid::OrcidConfig;
use noombat_identity::session::SessionConfig;
use redis::aio::ConnectionManager;
use sqlx::PgPool;

use crate::rate_limit::FallbackRateLimiter;

/// Application-wide state, injected into Axum handlers via [`axum::extract::State`].
#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    pub domain: String,
    /// The listening port, which the browser connects to when no proxy
    /// fronts the instance. Consumed by [`crate::middleware::websocket_origin`]
    /// and [`crate::middleware::http_origin`], which append it for a local
    /// domain carrying no port of its own. A production deployment sits
    /// behind a TLS terminator on 443, so the value is ignored there.
    pub public_port: u16,
    /// The origin browsers reach a local instance at when a TLS proxy
    /// fronts it, as in the end-to-end stack; it replaces the one the
    /// domain and port imply. Checked at startup to name the domain's own
    /// host, and stored in the form a browser sends as `Origin`, which the
    /// origin check compares byte for byte.
    pub public_origin: Option<String>,
    pub http_client: reqwest::Client,
    pub open_registrations: bool,
    /// Search backend (default: Meilisearch).
    pub search: Option<Arc<dyn noombat_core::extension::SearchBackend>>,
    /// Instance-level feature flags exposed via NodeInfo.
    pub nodeinfo_features: NodeInfoFeatures,
    /// Redis connection (optional), where the rate-limit counters are
    /// shared across server processes. `None` when `NOOMBAT_REDIS_URL` is
    /// not configured.
    pub redis: Option<ConnectionManager>,
    /// Session (JWT) configuration. `None` when the JWT secret is
    /// not configured (disables session-based auth).
    pub session_config: Option<SessionConfig>,
    /// ORCID OAuth configuration. `None` when ORCID client
    /// credentials are not configured.
    pub orcid_config: Option<OrcidConfig>,
    /// Outbound mail for verification challenges. `None` when no relay is
    /// configured, and the routes that need it then refuse rather than
    /// accepting a request whose message was never going to be sent.
    pub mailer: Option<noombat_identity::mailer::Mailer>,
    /// Chatmail domain (e.g. `chat.noombat.social`). `None` when
    /// chat is not configured.
    pub chatmail_domain: Option<String>,
    /// Chatmail admin sidecar REST API URL (internal-only).
    pub chatmail_admin_url: Option<String>,
    /// Pre-constructed HTTP client for the Chatmail admin sidecar.
    /// `None` when the sidecar URL or secret is not configured.
    pub chatmail_admin_client: Option<ChatmailAdminClient>,
    /// Administrative contact email address, used as the `mailto`
    /// parameter for the CrossRef polite pool (DOI resolution and
    /// ORCID import). Defaults to `"admin@{domain}"` when not
    /// explicitly configured via `NOOMBAT_CONTACT_EMAIL`.
    pub contact_email: String,
    /// Trending hashtags cache, updated by the background worker.
    pub trending_cache: Option<crate::trending::TrendingCache>,
    /// Analytics backend (default: PostgreSQL counters).
    pub analytics: Option<Arc<dyn noombat_core::extension::AnalyticsBackend>>,
    /// In-process rate limiter used when Redis is unavailable or
    /// unconfigured, preventing fail-open bypass. Shared by every call
    /// site: it holds one governor limiter per distinct quota, so each
    /// caller's ceiling is still its own.
    pub fallback_rate_limiter: FallbackRateLimiter,
    /// Per-IP rate limit ceiling (Redis primary).
    pub rate_limit: i64,
    /// Per-IP rate limit window in seconds (Redis primary).
    pub rate_limit_window_secs: i64,
    /// Per-domain federation rate limit ceiling (Redis primary).
    pub fed_rate_limit: i64,
    /// Per-domain federation rate limit window in seconds (Redis primary).
    pub fed_rate_limit_window_secs: i64,
    /// CV downloads allowed per requester per window. Far below the
    /// instance-wide limit, because each one spawns a Typst compilation.
    pub cv_download_limit: i64,
    /// Window for [`Self::cv_download_limit`], in seconds.
    pub cv_download_window_secs: i64,
    /// The folder of Typst CV templates, for CV downloads and the CV a job
    /// application carries. A relative path is read from the server's
    /// working directory.
    pub cv_template_dir: std::path::PathBuf,
    /// Days between a deletion request and the erasure that completes
    /// it. Quoted to the user by the deletion API and acted on by the
    /// erasure worker, from this one value.
    pub deletion_grace_days: i32,
    /// Whether signed-fetch failures fall back to unsigned GET
    /// (default `false`).
    pub allow_unsigned_fetch: bool,
    /// Where uploaded media rests.
    ///
    /// A backend, not an origin: the browser never addresses it. See
    /// [`crate::media`] for why that is a rule rather than a default.
    pub media: crate::media::MediaStore,
}
