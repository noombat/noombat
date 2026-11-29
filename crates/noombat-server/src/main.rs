// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

#![forbid(unsafe_code)]
//! Noombat server entry point.
//!
//! Loads configuration, runs migrations, spawns the delivery-queue worker,
//! and starts the Axum HTTP listener.

mod secret;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use figment::Figment;
use figment::providers::{Env, Format, Toml};
use serde::Deserialize;
use sqlx::postgres::PgPoolOptions;
use tokio::net::TcpListener;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

use noombat_api::rate_limit::{DEFAULT_RATE_LIMIT, DEFAULT_RATE_WINDOW_SECS, FallbackRateLimiter};
use noombat_api::state::AppState;
use noombat_core::envelope::EnvelopeKey;

use crate::secret::Secret;

/// Top-level configuration, loaded from `noombat.toml` and environment
/// variables prefixed with `NOOMBAT_`.
#[derive(Debug, Deserialize)]
struct Config {
    /// Instance domain (e.g. `noombat.social`).
    domain: String,
    /// PostgreSQL connection URL.
    database_url: Secret,
    /// Listen address (default `0.0.0.0`).
    #[serde(default = "default_host")]
    host: String,
    /// Listen port (default `8443`).
    #[serde(default = "default_port")]
    port: u16,
    /// The origin browsers reach a local instance at when a TLS proxy
    /// fronts it, as `https://localhost:8443`; unset, the domain and
    /// listening port imply it.
    public_origin: Option<String>,
    /// Maximum database connections (default `10`).
    #[serde(default = "default_max_connections")]
    max_connections: u32,
    /// Whether open registration is enabled (default `true`).
    #[serde(default = "default_true")]
    open_registrations: bool,
    /// Meilisearch base URL (e.g. `http://localhost:7700`).
    /// If unset, full-text search is disabled.
    meili_url: Option<String>,
    /// Meilisearch API key (optional).
    meili_key: Option<Secret>,
    /// Interval in seconds between link re-verification sweeps (default 3600).
    #[serde(default = "default_reverify_interval")]
    link_reverify_interval_secs: u64,
    /// Maximum age in days before a verified link is re-checked (default 7).
    #[serde(default = "default_reverify_max_age")]
    link_max_age_days: i32,
    /// Whether the Chatmail sidecar is deployed (default `false`).
    #[serde(default)]
    chatmail_available: bool,
    /// Chatmail domain (e.g. `chat.noombat.social`).
    chatmail_domain: Option<String>,
    /// Chatmail admin sidecar REST API URL (internal-only).
    chatmail_admin_url: Option<String>,
    /// Shared secret for authenticating requests to the admin sidecar.
    chatmail_admin_secret: Option<Secret>,
    /// SMTP relay for instance mail: the address verification challenge,
    /// and the security notices sent to a member's verified address (a
    /// linked account, two-factor changes, repeated wrong codes). Without
    /// a host no notice is sent. Not the Chatmail relay: that carries
    /// end-to-end encrypted bodies between people and is configured
    /// separately, because they share a library and nothing else.
    ///
    /// Without a host, password sign-up is refused: an instance that
    /// cannot send the challenge cannot make a password account
    /// recoverable, and creating one anyway is the failure being avoided.
    smtp_host: Option<String>,
    #[serde(default = "default_smtp_port")]
    smtp_port: u16,
    smtp_username: Option<String>,
    smtp_password: Option<Secret>,
    /// The envelope sender. Defaults to `noreply@{domain}`.
    smtp_from: Option<String>,
    /// `true` upgrades with STARTTLS, which is what 587 expects; `false`
    /// opens the connection already wrapped, which is what 465 expects.
    #[serde(default = "default_smtp_starttls")]
    smtp_starttls: bool,
    /// Administrative contact email address, used as the `mailto`
    /// parameter for the CrossRef polite pool. Defaults to
    /// `admin@{domain}` when not explicitly set.
    contact_email: Option<String>,
    /// Whether group support is enabled (default `false`).
    #[serde(default)]
    groups_enabled: bool,
    /// Whether event support is enabled (default `false`).
    #[serde(default)]
    events_enabled: bool,
    /// Whether article (long-form post) support is enabled (default `false`).
    #[serde(default)]
    articles_enabled: bool,
    /// Redis connection URL (e.g. `redis://redis:6379`), where the
    /// rate-limit counters are shared across server processes. If unset,
    /// each process counts on its own.
    redis_url: Option<Secret>,
    /// JWT signing secret for session tokens (HS256). Must be at
    /// least 32 bytes. If unset or blank, session-based auth is disabled.
    jwt_secret: Option<Secret>,
    /// How long one access token lasts, in seconds (default: 900 = 15
    /// min): how often a browser renews its session, and how long a bearer
    /// token reads.
    #[serde(default = "default_access_ttl")]
    access_ttl_secs: i64,
    /// How long a browser stays signed in without a request, in seconds
    /// (default: 2592000 = 30 days); the administrator's session age limit
    /// can end a session sooner.
    #[serde(default = "default_refresh_ttl")]
    refresh_ttl_secs: i64,
    /// ORCID OAuth client ID.
    orcid_client_id: Option<String>,
    /// ORCID OAuth client secret.
    orcid_client_secret: Option<Secret>,
    /// ORCID's address (default `https://orcid.org`), for its sandbox or a
    /// stand-in.
    orcid_base_uri: Option<String>,
    /// ORCID's public API (default `https://pub.orcid.org`), for its
    /// sandbox.
    orcid_pub_api_uri: Option<String>,
    /// Whether FEP-8b32 integrity proofs (`eddsa-jcs-2022`) are
    /// attached to all outbound activities (default `true`).
    #[serde(default = "default_true")]
    integrity_proofs_enabled: bool,
    /// Relay verification policy: `verify`, `verify-or-fetch`, or
    /// `trust-relay`. `None` when relay support is not activated.
    relay_verification_policy: Option<String>,
    /// Whether signed-fetch failures (missing key or signing error)
    /// silently fall back to unsigned HTTP GET. `false` by default
    /// (recommended for production). Set to `true` only when
    /// federating with implementations that reject signed fetches.
    #[serde(default)]
    allow_unsigned_fetch: bool,
    /// Directory holding uploaded media.
    ///
    /// Local storage is the default and an instance that configures
    /// nothing works: delegation to object storage is opt-in, and must
    /// stay so, because an operator should not acquire a third-party
    /// dependency by accident.
    #[serde(default = "default_media_root")]
    media_root: String,
    /// Per-IP rate limit: maximum requests per window (default 120).
    #[serde(default = "default_rate_limit")]
    rate_limit: u32,
    /// Per-IP rate limit window in seconds (default 60).
    #[serde(default = "default_rate_window")]
    rate_limit_window_secs: i64,
    /// Per-domain federation rate limit: maximum inbound deliveries
    /// per window (default 300).
    #[serde(default = "default_fed_rate_limit")]
    fed_rate_limit: u32,
    /// Per-domain federation rate limit window in seconds (default 60).
    #[serde(default = "default_rate_window")]
    fed_rate_limit_window_secs: i64,
    /// CV downloads allowed per requester per window (default 20).
    /// Keyed per account when authenticated, per address when not.
    #[serde(default = "default_cv_download_limit")]
    cv_download_limit: u32,
    /// CV download rate limit window in seconds (default 3600).
    #[serde(default = "default_cv_download_window")]
    cv_download_window_secs: i64,
    /// Folder of the Typst CV templates (default `templates`, read from
    /// the working directory, which is where the image puts them).
    #[serde(default = "default_cv_template_dir")]
    cv_template_dir: String,
    /// Typst compilations allowed to run at once (default 4). Compiling
    /// is CPU-bound, so this is really "cores you are willing to give
    /// to CV generation".
    #[serde(default = "default_typst_concurrency")]
    typst_max_concurrent: usize,
    /// Seconds a single Typst compilation may run before it is killed
    /// (default 10).
    #[serde(default = "default_typst_timeout")]
    typst_timeout_secs: u64,
    /// Username to promote to administrator at boot, but only when the
    /// instance has no administrator at all. This is the bootstrap for
    /// the first one; every later change goes through the promote route.
    bootstrap_admin: Option<String>,
    /// Days between an account deletion request and the erasure that
    /// completes it (default 30). Read both by the API that quotes the
    /// figure back to the user and by the worker that acts on it, so
    /// the promise and the behaviour cannot drift apart.
    #[serde(default = "default_deletion_grace_days")]
    deletion_grace_days: i32,
    /// Hex-encoded 256-bit key-encryption key (KEK) for envelope
    /// encryption of secrets at rest. 64 hex characters (32 bytes).
    /// Required in production; if unset, secrets are stored as
    /// plaintext (development mode only).
    kek: Option<Secret>,

    /// Base URL of an S3-compatible endpoint, without the bucket.
    ///
    /// This, the bucket and both credentials move uploaded media to
    /// object storage. Unset keeps it on disk, so an operator does not
    /// acquire a third-party dependency by accident.
    ///
    /// Readers never talk to the endpoint whatever the backend, so the
    /// bucket sees this server and never a per-viewer request log.
    s3_endpoint: Option<String>,
    /// Bucket that holds uploaded media.
    s3_bucket: Option<String>,
    /// Region to sign for. Self-hosted endpoints usually ignore it but
    /// still require it in the signature.
    #[serde(default = "default_s3_region")]
    s3_region: String,
    /// Prepended to every object key. For a bucket shared between
    /// deployments; empty otherwise.
    #[serde(default)]
    s3_prefix: String,
    s3_access_key: Option<String>,
    /// The bucket secret.
    ///
    /// Configuration rather than an envelope-encrypted value: the
    /// key-encryption key protects per-row database values, and this is
    /// instance-wide and set at deploy time. Never rendered, never
    /// returned, and redacted from the store's `Debug` output.
    s3_secret_key: Option<Secret>,
    /// `{endpoint}/{bucket}/{key}` rather than
    /// `{bucket}.{endpoint}/{key}`. The default suits the self-hosted
    /// S3-compatible servers this is most likely to point at; set it
    /// false for a provider that requires virtual-hosted addressing.
    #[serde(default = "default_true")]
    s3_path_style: bool,
}

fn default_host() -> String {
    "0.0.0.0".to_owned()
}
fn default_port() -> u16 {
    8443
}
fn default_max_connections() -> u32 {
    10
}
fn default_true() -> bool {
    true
}
fn default_reverify_interval() -> u64 {
    3600
}
fn default_reverify_max_age() -> i32 {
    7
}
fn default_access_ttl() -> i64 {
    900
}
fn default_refresh_ttl() -> i64 {
    2_592_000
}
fn default_rate_limit() -> u32 {
    DEFAULT_RATE_LIMIT
}
fn default_media_root() -> String {
    "/var/lib/noombat/media".to_owned()
}
fn default_s3_region() -> String {
    "us-east-1".to_owned()
}
fn default_fed_rate_limit() -> u32 {
    300
}
fn default_rate_window() -> i64 {
    DEFAULT_RATE_WINDOW_SECS
}
fn default_cv_download_limit() -> u32 {
    20
}
fn default_cv_download_window() -> i64 {
    3600
}
fn default_cv_template_dir() -> String {
    "templates".to_owned()
}
fn default_typst_concurrency() -> usize {
    4
}
fn default_typst_timeout() -> u64 {
    10
}
fn default_deletion_grace_days() -> i32 {
    30
}

/// The submission port, which is where a relay expects STARTTLS.
fn default_smtp_port() -> u16 {
    587
}

fn default_smtp_starttls() -> bool {
    true
}

impl Config {
    /// The key-encryption key, treating blank as absent.
    ///
    /// Compose substitutes an unset host variable with the empty
    /// string rather than omitting it, so `Option::is_none` is not the
    /// question worth asking about any secret that arrives that way:
    /// `NOOMBAT_KEK=` yields `Some("")`, which is not a key and is not
    /// a decision to run without one either.
    fn kek(&self) -> Option<&str> {
        self.kek.as_ref().and_then(Secret::non_empty)
    }

    /// The JWT secret, treating blank as absent for the same reason:
    /// HS256 under an empty key signs tokens anyone can forge.
    fn jwt_secret(&self) -> Option<&str> {
        self.jwt_secret.as_ref().and_then(Secret::non_empty)
    }

    /// ORCID's address, treating blank as absent so the default stands.
    fn orcid_base_uri(&self) -> Option<&str> {
        self.orcid_base_uri
            .as_deref()
            .filter(|uri| !uri.trim().is_empty())
    }

    /// ORCID's public API, likewise.
    fn orcid_pub_api_uri(&self) -> Option<&str> {
        self.orcid_pub_api_uri
            .as_deref()
            .filter(|uri| !uri.trim().is_empty())
    }
}

/// The migration set compiled into this binary.
///
/// Behind the one-liner is a footgun worth naming: `sqlx::migrate!`
/// resolves `migrations/` at compile time, and on stable Rust cargo does
/// not notice when a file is *added* to that directory. `build.rs` is
/// what makes it notice. Going through a named function keeps the boot
/// path and the test below on the same expansion, so the assertion is
/// about the set this binary would actually apply.
fn embedded_migrations() -> sqlx::migrate::Migrator {
    sqlx::migrate!("../../migrations")
}

/// Parse the configured relay verification policy, or explain why it is
/// not one.
///
/// Split out of the boot path so the decision can be tested: the caller
/// exits the process on `Err`, and `Config` is private to this binary, so
/// there is no other seam.
///
/// The failure is loud because this value is published at `/nodeinfo/2.1`
/// as well as enforced. Accepting one the enforcement path cannot parse
/// would advertise a policy the instance does not apply, to every peer
/// that reads the document, with nothing to report it.
fn parse_relay_policy(
    configured: Option<&str>,
) -> Result<Option<noombat_federation::relay_verify::RelayVerificationPolicy>, String> {
    let Some(value) = configured else {
        return Ok(None);
    };
    noombat_federation::relay_verify::RelayVerificationPolicy::from_str_opt(value)
        .map(Some)
        .ok_or_else(|| {
            format!(
                "relay_verification_policy = {value:?} is not a policy. Expected \
                 \"verify\", \"verify-or-fetch\" or \"trust-relay\". Refusing to start: \
                 this value is published at /nodeinfo/2.1, and serving one this instance \
                 cannot enforce misinforms every peer that reads it."
            )
        })
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Load .env (if present) before reading configuration.
    let _ = dotenvy::dotenv();

    // Initialise structured logging.
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("info,noombat=debug,tower_http=debug")),
        )
        .init();

    // Merge configuration: file to environment variables.
    // `_FILE` last, so a value read from a file wins over the same
    // setting given directly. An operator who has moved a credential
    // into a secret store has said which one they mean.
    let from_files = match secret::from_files() {
        Ok(values) => values,
        Err(e) => panic!("{e}"),
    };
    let config: Config = Figment::new()
        .merge(Toml::file("noombat.toml"))
        .merge(Env::prefixed("NOOMBAT_"))
        .merge(figment::providers::Serialized::defaults(from_files))
        .extract()
        .expect("failed to load configuration");

    info!(domain = %config.domain, "starting Noombat server");

    // ..... Production guard rails .....
    //
    // When the domain is not `localhost`, verify that security-
    // critical values are not equal to their documented defaults.
    validate_production_config(&config);

    // ..... Public origin .....
    let public_origin = match public_origin(&config) {
        Ok(origin) => origin,
        Err(problem) => {
            error!("{problem}");
            std::process::exit(1);
        }
    };

    // ..... Frontend build .....
    //
    // Pages name their scripts and stylesheets through Vite's manifest:
    // without a whole one, every page would name files that answer 404.
    if let Err(problem) = noombat_api::assets::check() {
        error!(
            "{problem}. Build the frontend first (`pnpm build` in frontend/), and start \
             the server in the folder that holds frontend/dist."
        );
        std::process::exit(1);
    }

    // ..... Envelope encryption key .....
    //
    // Parse the hex-encoded KEK (if configured) and initialise the
    // process-global envelope key.
    let envelope_key: Option<EnvelopeKey> = match config.kek() {
        Some(hex) => {
            // A clean exit, not a panic. Compose interpolates an unset
            // host variable as the empty string, so a missing KEK
            // arrived here as `Some("")` and produced a stack trace
            // where the operator needed the one-line explanation that
            // `validate_production_config` already knows how to give.
            let key = match EnvelopeKey::from_hex(hex) {
                Ok(key) => key,
                Err(e) => {
                    error!(
                        "NOOMBAT_KEK is not a valid key ({e}). It must be 64 hex \
                         characters (32 bytes); generate one with: openssl rand -hex 32"
                    );
                    std::process::exit(1);
                }
            };
            info!("envelope encryption enabled (KEK configured)");
            Some(key)
        }
        None => {
            info!("no NOOMBAT_KEK configured; envelope encryption disabled (dev-only)");
            None
        }
    };
    // Initialise the process-global key so that `seal_auto` and `open_auto`
    // work from any crate without explicit key threading.
    noombat_core::envelope::init(envelope_key);

    // Database connection pool.
    let pool = PgPoolOptions::new()
        .max_connections(config.max_connections)
        .acquire_timeout(Duration::from_secs(5))
        .connect(config.database_url.expose())
        .await
        .expect("failed to connect to PostgreSQL");

    // Run pending migrations.
    embedded_migrations()
        .run(&pool)
        .await
        .expect("failed to run database migrations");

    info!("database migrations applied");

    // Mint the instance actor before anything can federate.
    //
    // Awaited rather than spawned, unlike the backfill below: until it
    // exists, `find_local_signing_actor` falls back to an ordinary local
    // actor and every outbound fetch in that window discloses whoever it
    // picked. The window is the whole point of closing, so the listener
    // waits for it. It is one indexed read on every boot after the first.
    let instance_actor = noombat_identity::repo::ensure_instance_actor(&pool, &config.domain)
        .await
        .expect("failed to create the instance actor");
    info!(actor_id = %instance_actor, "instance actor ready");

    // Re-derive any stored remote HTML left behind by an older
    // sanitiser policy.
    //
    // Spawned rather than awaited: on an instance with a large federated
    // corpus the first sweep after a policy bump has real work to do,
    // and blocking the listener on it would turn a deploy into an
    // outage. Every subsequent boot finds an empty work list and costs
    // two indexed queries.
    //
    // This is the operator procedure for tightening the allowlist:
    // raise `noombat_markup::sanitise::STRICT_VERSION` and deploy.
    {
        let pool = pool.clone();
        tokio::spawn(async move {
            noombat_federation::backfill::run(&pool).await;
        });
    }

    // The one outbound client for federation, hardened in
    // `noombat_federation::http`: a resolver that refuses private and
    // reserved addresses, a bounded and re-checked redirect policy, and
    // https only. Every federation fetch and every delivery goes through
    // it, so a call site added later inherits the guard instead of having
    // to remember it.
    //
    // The permissive posture is derived from the instance's own domain
    // rather than offered as a setting: an option that switches off an
    // SSRF guard is an option somebody eventually sets in production.
    noombat_federation::http::set_allow_local_targets(noombat_federation::http::domain_is_local(
        &config.domain,
    ));
    let http_client = noombat_federation::http::client(
        format!("Noombat/{}", env!("CARGO_PKG_VERSION")),
        Duration::from_secs(30),
    )
    .expect("failed to build HTTP client");

    // Set the process-global unsigned-fetch policy before any
    // federation activity is processed.
    noombat_federation::signed_fetch::set_allow_unsigned_fetch(config.allow_unsigned_fetch);

    // The instance-wide relay verification default, from the same
    // configuration the NodeInfo document publishes it from. Parsed once,
    // here, and the parsed value is what both the enforcement path and the
    // published document get. Refusing to boot on an unparsable value is
    // deliberate: the key is opt-in, so the only operator affected is one
    // who typed something, and the alternative is advertising a policy to
    // every peer that this instance does not enforce.
    let relay_policy = match parse_relay_policy(config.relay_verification_policy.as_deref()) {
        Ok(parsed) => parsed,
        Err(message) => {
            error!("{message}");
            std::process::exit(1);
        }
    };
    if let Some(parsed) = relay_policy {
        noombat_federation::relay_verify::set_default_policy(parsed);
    }
    if config.allow_unsigned_fetch {
        info!("unsigned-fetch fallback enabled (not recommended for production)");
    }

    // Spawn the delivery-queue background worker.
    //
    // Uses PostgreSQL LISTEN/NOTIFY for near-instant dispatch when new
    // activities are enqueued, with a 30s polling fallback as a
    // safety net.
    {
        let pool = pool.clone();
        let client = http_client.clone();
        tokio::spawn(async move {
            noombat_federation::delivery::run_worker(pool, client, Duration::from_secs(30)).await;
        });
    }

    // Spawn the link re-verification background worker.
    {
        let pool = pool.clone();
        let client = http_client.clone();
        let domain = config.domain.clone();
        let interval = Duration::from_secs(config.link_reverify_interval_secs);
        let max_age = config.link_max_age_days;
        tokio::spawn(async move {
            loop {
                match noombat_identity::verification::reverify_stale_links(
                    &pool, &client, &domain, max_age,
                )
                .await
                {
                    Ok(changed) if !changed.is_empty() => {
                        info!(
                            count = changed.len(),
                            "re-verification sweep: links changed state"
                        );
                        // A link that lapsed may have been the one holding
                        // an organisation's postings up. Refusing new ones
                        // is not enough: the published ones are what
                        // applicants answer.
                        match noombat_identity::verification::demote_lapsed_organizations(&pool)
                            .await
                        {
                            // Demoting locally is only half of it. The
                            // publicising Note is still running on every
                            // peer that received it, under a badge this
                            // instance has just withdrawn, so each
                            // demoted posting gets a Delete.
                            Ok(demoted) => {
                                noombat_api::jobs_federation::announce_withdrawn(&pool, &demoted)
                                    .await;
                            }
                            Err(e) => tracing::warn!(error = %e, "demotion sweep failed"),
                        }
                        // Broadcast an Update activity for each actor
                        // whose verification state changed, so that
                        // followers refresh their cached profile.
                        for actor_id in &changed {
                            match noombat_identity::repo::find_by_id(&pool, *actor_id).await {
                                Ok(actor) => {
                                    noombat_federation::update::enqueue_actor_update(
                                        &pool, &actor, &domain,
                                    )
                                    .await;
                                }
                                Err(e) => {
                                    tracing::warn!(
                                        %actor_id,
                                        error = %e,
                                        "failed to fetch actor for Update after re-verification"
                                    );
                                }
                            }
                        }
                    }
                    Err(e) => {
                        tracing::warn!("link re-verification sweep failed: {e}");
                    }
                    _ => {}
                }
                tokio::time::sleep(interval).await;
            }
        });
    }

    // ..... Build the Axum application .....

    // Meilisearch search backend (optional).
    let search: Option<Arc<dyn noombat_core::extension::SearchBackend>> =
        if let Some(ref meili_url) = config.meili_url {
            match noombat_api::meilisearch::MeilisearchBackend::new(
                meili_url,
                config.meili_key.as_ref().map(Secret::expose),
            ) {
                Ok(backend) => {
                    if let Err(e) = backend.ensure_indices().await {
                        tracing::warn!("Meilisearch index setup failed (search degraded): {e}");
                    } else {
                        info!(url = %meili_url, "Meilisearch search backend connected");
                    }
                    Some(Arc::new(backend))
                }
                Err(e) => {
                    tracing::warn!("Meilisearch client init failed (search disabled): {e}");
                    None
                }
            }
        } else {
            info!("no NOOMBAT_MEILI_URL configured; full-text search disabled");
            None
        };

    // Redis connection (optional).
    let redis: Option<redis::aio::ConnectionManager> =
        if let Some(redis_url) = config.redis_url.as_ref().map(Secret::expose) {
            match redis::Client::open(redis_url) {
                Ok(client) => match redis::aio::ConnectionManager::new(client).await {
                    Ok(mgr) => {
                        info!(url = %redis_url, "Redis connection established");
                        Some(mgr)
                    }
                    Err(e) => {
                        tracing::warn!("Redis connection failed (rate limiting disabled): {e}");
                        None
                    }
                },
                Err(e) => {
                    tracing::warn!("invalid Redis URL (rate limiting disabled): {e}");
                    None
                }
            }
        } else {
            info!("no NOOMBAT_REDIS_URL configured; rate limiting disabled");
            None
        };

    // Session configuration (optional).
    let session_config = session_config(&config);
    if session_config.is_some() {
        info!("JWT session authentication enabled");
    } else {
        info!(
            "no NOOMBAT_JWT_SECRET configured; sessions are disabled, so every route \
             that acts for an account is unreachable"
        );
    }

    // ORCID configuration (optional).
    let orcid_config = orcid_config(&config);
    if orcid_config.is_some() {
        info!("ORCID OAuth enabled");
    } else {
        info!("ORCID OAuth not configured (Sign in with ORCID disabled)");
    }

    // Pre-construct shared resources before AppState consumes pool.
    let trending_cache = noombat_api::trending::TrendingCache::new();
    let analytics_backend: Option<Arc<dyn noombat_core::extension::AnalyticsBackend>> =
        Some(Arc::new(noombat_api::analytics::PgAnalyticsBackend::new(
            pool.clone(),
        )));
    // Clone pool for the trending worker (spawned after AppState is built).
    let trending_pool = pool.clone();
    let trending_cache_for_worker = trending_cache.clone();

    // In-process fallback rate limiters.
    // Activated when Redis is unavailable; prevent fail-open bypass.
    if config.rate_limit == 0 || config.rate_limit_window_secs <= 0 {
        anyhow::bail!(
            "rate_limit ({}) and rate_limit_window_secs ({}) must both be > 0",
            config.rate_limit,
            config.rate_limit_window_secs
        );
    }
    if config.fed_rate_limit == 0 || config.fed_rate_limit_window_secs <= 0 {
        anyhow::bail!(
            "fed_rate_limit ({}) and fed_rate_limit_window_secs ({}) must both be > 0",
            config.fed_rate_limit,
            config.fed_rate_limit_window_secs
        );
    }
    if config.cv_download_limit == 0 || config.cv_download_window_secs <= 0 {
        anyhow::bail!(
            "cv_download_limit ({}) and cv_download_window_secs ({}) must both be > 0",
            config.cv_download_limit,
            config.cv_download_window_secs
        );
    }
    if config.deletion_grace_days < 0 {
        anyhow::bail!(
            "deletion_grace_days ({}) must be >= 0",
            config.deletion_grace_days
        );
    }
    if config.typst_max_concurrent == 0 || config.typst_timeout_secs == 0 {
        anyhow::bail!(
            "typst_max_concurrent ({}) and typst_timeout_secs ({}) must both be > 0",
            config.typst_max_concurrent,
            config.typst_timeout_secs
        );
    }

    // Logged because the quiet failure here is a ceiling set high enough
    // to remove the protection. Nothing else would ever say so: an
    // ineffective limit produces no error, no warning and no metric.
    info!(
        rate_limit = config.rate_limit,
        rate_limit_window_secs = config.rate_limit_window_secs,
        fed_rate_limit = config.fed_rate_limit,
        fed_rate_limit_window_secs = config.fed_rate_limit_window_secs,
        cv_download_limit = config.cv_download_limit,
        cv_download_window_secs = config.cv_download_window_secs,
        typst_max_concurrent = config.typst_max_concurrent,
        typst_timeout_secs = config.typst_timeout_secs,
        deletion_grace_days = config.deletion_grace_days,
        "rate and resource limits in force"
    );

    // Promote the bootstrap administrator, if there is nobody to do it
    // the ordinary way.
    //
    // Guarded on there being no administrator at all, not on the named
    // actor's current role. Without that, leaving the variable set would
    // re-promote on every restart and silently undo a demotion, which
    // makes the promote route a suggestion rather than a decision.
    if let Some(ref username) = config.bootstrap_admin {
        match noombat_identity::repo::count_admins(&pool).await {
            Ok(0) => match noombat_identity::repo::find_local_by_username(&pool, username).await {
                Ok(actor) => {
                    match noombat_identity::repo::set_instance_role(
                        &pool,
                        actor.id,
                        noombat_core::actor::InstanceRole::Admin,
                    )
                    .await
                    {
                        Ok(()) => info!(%username, "promoted the bootstrap administrator"),
                        Err(e) => {
                            error!(%username, "failed to promote the bootstrap administrator: {e}")
                        }
                    }
                }
                Err(_) => error!(
                    %username,
                    "NOOMBAT_BOOTSTRAP_ADMIN names no local account; \
                     register it first, then restart"
                ),
            },
            Ok(n) => info!(
                admins = n,
                "NOOMBAT_BOOTSTRAP_ADMIN is set but the instance already has an \
                 administrator; ignoring it"
            ),
            Err(e) => error!("could not count administrators, skipping the bootstrap: {e}"),
        }
    }

    noombat_identity::cv::init_limits(noombat_identity::cv::TypstLimits {
        max_concurrent: config.typst_max_concurrent,
        timeout: Duration::from_secs(config.typst_timeout_secs),
        ..Default::default()
    });
    // One limiter for every call site. It holds a governor limiter per
    // distinct quota, so the ceilings validated above still apply
    // separately; they travel with each call rather than being baked in
    // here.
    let fallback_rate_limiter = FallbackRateLimiter::new();

    // Fail at boot rather than at the first upload. An unwritable media
    // directory is a deployment mistake, and discovering it when a user
    // tries to set an avatar puts the report in the wrong person's hands.
    //
    // Object storage needs all four. A partial set is refused rather
    // than quietly falling back to disk, which an operator would
    // discover only when the disk filled.
    let s3 = [
        ("NOOMBAT_S3_ENDPOINT", config.s3_endpoint.as_deref()),
        ("NOOMBAT_S3_BUCKET", config.s3_bucket.as_deref()),
        ("NOOMBAT_S3_ACCESS_KEY", config.s3_access_key.as_deref()),
        (
            "NOOMBAT_S3_SECRET_KEY",
            config.s3_secret_key.as_ref().map(Secret::expose),
        ),
    ];
    let missing: Vec<&str> = s3
        .iter()
        .filter(|(_, value)| value.is_none_or(str::is_empty))
        .map(|(name, _)| *name)
        .collect();

    let media_store = if missing.len() == s3.len() {
        noombat_api::media::MediaStore::local(&config.media_root)
            .unwrap_or_else(|e| panic!("media root {} is not usable: {e}", config.media_root))
    } else if missing.is_empty() {
        // The endpoint is not logged: it names the provider.
        info!("media is stored in object storage");
        noombat_api::media::MediaStore::s3(
            config.s3_endpoint.clone().unwrap_or_default(),
            config.s3_bucket.clone().unwrap_or_default(),
            config.s3_region.clone(),
            config.s3_prefix.clone(),
            config.s3_access_key.clone().unwrap_or_default(),
            config
                .s3_secret_key
                .as_ref()
                .map(Secret::expose)
                .unwrap_or_default(),
            config.s3_path_style,
        )
    } else {
        panic!(
            "object storage is half configured: {} is set but {} is not. \
             Set all four, or none of them to keep media on disk.",
            s3.iter()
                .filter(|(name, _)| !missing.contains(name))
                .map(|(name, _)| *name)
                .collect::<Vec<_>>()
                .join(", "),
            missing.join(", ")
        );
    };

    // Built once at boot rather than per request, so that a relay named but
    // unusable stops the instance here with the reason, instead of failing
    // every verification later with the same error one person at a time.
    let mailer = match config.smtp_host.as_deref() {
        Some(host) => {
            let from = config
                .smtp_from
                .clone()
                .unwrap_or_else(|| format!("noreply@{}", config.domain));
            let mailer =
                noombat_identity::mailer::Mailer::new(&noombat_identity::mailer::MailerConfig {
                    host: host.to_owned(),
                    port: config.smtp_port,
                    username: config.smtp_username.clone(),
                    password: config.smtp_password.as_ref().map(|s| s.expose().to_owned()),
                    from: from.clone(),
                    starttls: config.smtp_starttls,
                })
                .expect("SMTP configuration is unusable");
            info!(host, from, "instance mail configured");
            Some(mailer)
        }
        None => {
            // Named at boot so an operator reading the log knows why
            // password sign-up refuses, rather than finding out from a
            // user who could not register.
            tracing::warn!("no NOOMBAT_SMTP_HOST configured; password sign-up is unavailable");
            None
        }
    };

    let state = AppState {
        pool,
        domain: config.domain.clone(),
        public_port: config.port,
        public_origin,
        http_client,
        open_registrations: config.open_registrations,
        search,
        nodeinfo_features: noombat_federation::nodeinfo::NodeInfoFeatures {
            chatmail_available: config.chatmail_available,
            chatmail_domain: config.chatmail_domain.clone(),
            groups_enabled: config.groups_enabled,
            events_enabled: config.events_enabled,
            articles_enabled: config.articles_enabled,
            integrity_proofs_enabled: config.integrity_proofs_enabled,
            relay_verification_policy: relay_policy,
        },
        redis,
        session_config,
        orcid_config,
        mailer,
        chatmail_domain: config.chatmail_domain.clone(),
        chatmail_admin_url: config.chatmail_admin_url.clone(),
        chatmail_admin_client: noombat_chat::admin_client::ChatmailAdminClient::new(
            config.chatmail_admin_url.as_deref(),
            config.chatmail_admin_secret.as_ref().map(Secret::expose),
        ),
        contact_email: config
            .contact_email
            .clone()
            .unwrap_or_else(|| format!("admin@{}", config.domain)),
        trending_cache: Some(trending_cache),
        analytics: analytics_backend,
        fallback_rate_limiter,
        rate_limit: config.rate_limit as i64,
        rate_limit_window_secs: config.rate_limit_window_secs,
        fed_rate_limit: config.fed_rate_limit as i64,
        fed_rate_limit_window_secs: config.fed_rate_limit_window_secs,
        deletion_grace_days: config.deletion_grace_days,
        cv_download_limit: config.cv_download_limit as i64,
        cv_download_window_secs: config.cv_download_window_secs,
        cv_template_dir: config.cv_template_dir.clone().into(),
        allow_unsigned_fetch: config.allow_unsigned_fetch,
        media: media_store,
    };
    // Spawn the account erasure worker before the router, so a restart
    // during a grace period still completes it. Hourly: the grace
    // period is measured in days, so the cost of a slightly late
    // erasure is nil and the cost of a busy loop is not.
    {
        let pool = state.pool.clone();
        let search = state.search.clone();
        let media = state.media.clone();
        let grace_days = config.deletion_grace_days;
        tokio::spawn(async move {
            noombat_api::erasure::run_worker(
                pool,
                search,
                media,
                grace_days,
                Duration::from_secs(3600),
            )
            .await;
        });
    }

    // Spawn the housekeeping worker: expired email challenges and
    // analytics rows past their retention. Both had functions and no
    // caller, so challenges accumulated forever and the instance
    // advertised a retention period it did not honour. Hourly, because
    // both are measured in days.
    {
        let pool = state.pool.clone();
        let media = state.media.clone();
        tokio::spawn(async move {
            noombat_api::housekeeping::run_worker(pool, media, Duration::from_secs(3600)).await;
        });
    }

    // Spawn the search-index worker. Removals are the reason it
    // exists: a search document outlives the row it was built from, so
    // an erasure whose removal failed leaves the writing findable by
    // its text with nothing to say so.
    {
        let pool = state.pool.clone();
        let search = state.search.clone();
        tokio::spawn(async move {
            noombat_api::search_ops::run_worker(pool, search, Duration::from_secs(120)).await;
        });
    }

    // Spawn the remote-image worker, which fetches the pictures a peer's
    // post declared so that readers are served them from here rather
    // than being sent to the peer's storage to be counted.
    //
    // Every minute: the rows carry their own backoff, so a frequent pass
    // costs one query when there is nothing due, and a post whose images
    // appear a minute late is better than one whose delivery waited on
    // somebody else's media server.
    {
        let pool = state.pool.clone();
        let media = state.media.clone();
        let client = state.http_client.clone();
        let domain = state.domain.clone();
        tokio::spawn(async move {
            noombat_api::media_ops::run_worker(
                pool,
                media,
                client,
                domain,
                Duration::from_secs(60),
            )
            .await;
        });
    }

    // Spawn the Chatmail operations worker, which drains the maildir
    // deletions erasure records. Every five minutes rather than hourly:
    // the rows carry their own backoff, so a frequent pass costs one
    // indexed query and lets a short sidecar outage resolve quickly.
    {
        let pool = state.pool.clone();
        let client = state.chatmail_admin_client.clone();
        tokio::spawn(async move {
            noombat_api::chatmail_ops::run_worker(pool, client, Duration::from_secs(300)).await;
        });
    }

    let app = noombat_api::build_router(state);

    // Spawn the trending hashtags background worker.
    tokio::spawn(async move {
        noombat_api::trending::run_worker(
            trending_pool,
            trending_cache_for_worker,
            Duration::from_secs(300), // recompute every 5 minutes
            24,                       // 24-hour rolling window
            20,                       // top 20 tags
        )
        .await;
    });

    // Bind and serve.
    let addr: SocketAddr = format!("{}:{}", config.host, config.port).parse()?;
    let listener = TcpListener::bind(addr).await?;
    info!(%addr, "listening");

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await?;

    info!("server shut down");
    Ok(())
}

// ..... Production guard rails .....

/// Known-insecure default values that must not reach production.
const INSECURE_DB_CRED: &str = "noombat:noombat";
const INSECURE_MEILI_KEY: &str = "noombat-dev-key";
const INSECURE_CHATMAIL_SECRET: &str = "noombat-chatmail-dev-secret";

/// Minimum acceptable length for the JWT signing secret (HS256).
const MIN_JWT_SECRET_LEN: usize = 32;

/// Minimum length for the Chatmail admin secret, the JWT secret's floor;
/// the sidecar holds the same one.
const MIN_CHATMAIL_SECRET_LEN: usize = 32;

/// Validate that security-critical configuration values are not set
/// to their documented defaults when the domain is not `localhost`.
///
/// Emits `error!`-level log messages and aborts the process on
/// violation.
fn validate_production_config(config: &Config) {
    // Development: skip all checks.
    if config.domain == "localhost" || config.domain.starts_with("localhost:") {
        return;
    }

    let mut fatal = false;

    match config.jwt_secret() {
        None => {
            error!(
                "NOOMBAT_JWT_SECRET is not set. Session-based \
                 authentication is the only way to identify a caller, \
                 so every route that acts for an account is \
                 unreachable without it."
            );
            fatal = true;
        }
        Some(s) if s.len() < MIN_JWT_SECRET_LEN => {
            error!(
                "NOOMBAT_JWT_SECRET is too short ({len} bytes, \
                 minimum {MIN_JWT_SECRET_LEN}). Use a secret of at \
                 least {MIN_JWT_SECRET_LEN} bytes (generate with: \
                 openssl rand -base64 48).",
                len = s.len(),
                MIN_JWT_SECRET_LEN = MIN_JWT_SECRET_LEN
            );
            fatal = true;
        }
        Some(_) => {}
    }

    if config.database_url.expose().contains(INSECURE_DB_CRED) {
        error!(
            "DATABASE_URL contains the default credential \
             \"{cred}\". Use a strong, unique password in production.",
            cred = INSECURE_DB_CRED
        );
        fatal = true;
    }

    if config.meili_key.as_ref().map(Secret::expose) == Some(INSECURE_MEILI_KEY) {
        error!(
            "NOOMBAT_MEILI_KEY is set to the documented default \
             (\"{key}\"). Set MEILI_MASTER_KEY to a random value.",
            key = INSECURE_MEILI_KEY
        );
        fatal = true;
    }

    if let Some(problem) =
        chatmail_secret_problem(config.chatmail_admin_secret.as_ref().map(Secret::expose))
    {
        error!("{problem}");
        fatal = true;
    }

    if config.kek().is_none() {
        error!(
            "NOOMBAT_KEK is not set. TOTP secrets and private keys \
             will be stored as plaintext. Set a 64-character hex key \
             (generate with: openssl rand -hex 32)."
        );
        fatal = true;
    }

    for (setting, uri) in [
        ("NOOMBAT_ORCID_BASE_URI", config.orcid_base_uri()),
        ("NOOMBAT_ORCID_PUB_API_URI", config.orcid_pub_api_uri()),
    ] {
        if let Some(problem) = orcid_uri_problem(setting, uri) {
            error!("{problem}");
            fatal = true;
        }
    }

    if fatal {
        error!(
            "aborting: one or more insecure configuration defaults \
             detected with domain = \"{domain}\". Fix the values \
             above or set domain = \"localhost\" for local \
             development.",
            domain = config.domain
        );
        std::process::exit(1);
    }
}

/// Session settings, or `None` when no JWT secret is configured.
fn session_config(config: &Config) -> Option<noombat_identity::session::SessionConfig> {
    config
        .jwt_secret()
        .map(|secret| noombat_identity::session::SessionConfig {
            jwt_secret: secret.to_string(),
            domain: config.domain.clone(),
            access_ttl_secs: config.access_ttl_secs,
            refresh_ttl_secs: config.refresh_ttl_secs,
        })
}

/// What makes the Chatmail admin secret unfit for production, if anything.
fn chatmail_secret_problem(secret: Option<&str>) -> Option<String> {
    let secret = secret?;
    if secret == INSECURE_CHATMAIL_SECRET {
        return Some(format!(
            "NOOMBAT_CHATMAIL_ADMIN_SECRET is set to the documented \
             default (\"{INSECURE_CHATMAIL_SECRET}\"). Set CHATMAIL_ADMIN_SECRET to a \
             random value."
        ));
    }
    (secret.len() < MIN_CHATMAIL_SECRET_LEN).then(|| {
        format!(
            "NOOMBAT_CHATMAIL_ADMIN_SECRET is too short ({} bytes, minimum \
             {MIN_CHATMAIL_SECRET_LEN}). Set CHATMAIL_ADMIN_SECRET to a random value \
             (generate with: openssl rand -hex 32).",
            secret.len()
        )
    })
}

/// The configured public origin, checked and in the one form a browser
/// sends as `Origin`: `http` or `https`, a lowercase host and a port only
/// when not the scheme's default. For a local domain only, naming its own
/// host, so that it can move an instance's scheme and port but never point
/// at another site. Blank counts as unset.
fn public_origin(config: &Config) -> Result<Option<String>, String> {
    let Some(given) = config
        .public_origin
        .as_deref()
        .map(str::trim)
        .filter(|origin| !origin.is_empty())
    else {
        return Ok(None);
    };
    let unfit = || {
        format!("NOOMBAT_PUBLIC_ORIGIN is {given:?}, not an origin such as https://localhost:8443")
    };
    let origin = given.strip_suffix('/').unwrap_or(given);
    let (scheme, default_port, authority) = if let Some(rest) = origin.strip_prefix("https://") {
        ("https", 443, rest)
    } else if let Some(rest) = origin.strip_prefix("http://") {
        ("http", 80, rest)
    } else {
        return Err(unfit());
    };
    if authority.contains(['/', '?', '#', '@']) {
        return Err(unfit());
    }
    let host = host_of(authority);
    let port = match &authority[host.len()..] {
        "" => default_port,
        rest => rest
            .strip_prefix(':')
            .filter(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|digits| digits.parse::<u16>().ok())
            .filter(|port| *port != 0)
            .ok_or_else(unfit)?,
    };
    if host.is_empty() {
        return Err(unfit());
    }
    if !noombat_api::middleware::is_local_domain(&config.domain) {
        return Err(format!(
            "NOOMBAT_PUBLIC_ORIGIN is set for {:?}, which is not a local domain: it is for a \
             local instance behind a TLS proxy.",
            config.domain
        ));
    }
    if !host.eq_ignore_ascii_case(host_of(&config.domain)) {
        return Err(format!(
            "NOOMBAT_PUBLIC_ORIGIN is {given:?}, whose host is not the domain's, {:?}.",
            config.domain
        ));
    }
    let host = host.to_ascii_lowercase();
    Ok(Some(if port == default_port {
        format!("{scheme}://{host}")
    } else {
        format!("{scheme}://{host}:{port}")
    }))
}

/// The host of a `host[:port]`, an IPv6 literal's brackets included.
fn host_of(authority: &str) -> &str {
    match authority.find(']') {
        Some(end) if authority.starts_with('[') => &authority[..=end],
        _ => authority.split(':').next().unwrap_or(authority),
    }
}

/// ORCID's sign-in settings, or `None` when no client is configured, a
/// blank ID or secret counting as none.
fn orcid_config(config: &Config) -> Option<noombat_identity::oauth_orcid::OrcidConfig> {
    let id = config
        .orcid_client_id
        .as_ref()
        .filter(|id| !id.trim().is_empty())?;
    let secret = config
        .orcid_client_secret
        .as_ref()
        .filter(|secret| secret.non_empty().is_some())?;
    let defaults = noombat_identity::oauth_orcid::OrcidConfig::default();
    Some(noombat_identity::oauth_orcid::OrcidConfig {
        client_id: id.clone(),
        client_secret: secret.expose().to_string(),
        base_uri: config
            .orcid_base_uri()
            .map_or(defaults.base_uri, str::to_owned),
        pub_api_uri: config
            .orcid_pub_api_uri()
            .map_or(defaults.pub_api_uri, str::to_owned),
    })
}

/// What makes an ORCID address unfit for production, if anything: the
/// sign-in's code and client secret travel to the one, and the works an
/// import takes in come from the other.
fn orcid_uri_problem(setting: &str, uri: Option<&str>) -> Option<String> {
    let uri = uri?;
    let https = uri
        .get(..8)
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("https://"));
    (!https).then(|| {
        format!(
            "{setting} is {uri:?}, not an https:// address. Point it at ORCID \
             over HTTPS, or set domain = \"localhost\" for a stand-in."
        )
    })
}

/// Wait for SIGINT or SIGTERM for graceful shutdown.
// SPDX-SnippetBegin
// SPDX-License-Identifier: MIT
// SPDX-SnippetCopyrightText: 2019-2025 axum Contributors
// SPDX-SnippetCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes
// From axum's examples/graceful-shutdown/src/main.rs at 57e24559051bd0df2104c70c9a63732ab2ec71bd
async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to install SIGTERM handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => info!("received Ctrl+C"),
        _ = terminate => info!("received SIGTERM"),
    }
}
// SPDX-SnippetEnd

#[cfg(test)]
mod tests {
    use super::{
        Config, INSECURE_CHATMAIL_SECRET, MIN_CHATMAIL_SECRET_LEN, chatmail_secret_problem,
        embedded_migrations, orcid_config, orcid_uri_problem, parse_relay_policy, public_origin,
        session_config,
    };
    use figment::Figment;
    use figment::providers::{Format, Toml};
    use noombat_federation::relay_verify::RelayVerificationPolicy as Policy;
    use sqlx::migrate::{Migration, Migrator};
    use std::path::{Path, PathBuf};

    fn config_with_jwt_secret(secret: &str) -> Config {
        let toml = format!(
            "domain = \"localhost\"\ndatabase_url = \"postgres://db/x\"\njwt_secret = {secret:?}"
        );
        Figment::new().merge(Toml::string(&toml)).extract().unwrap()
    }

    // Compose passes `NOOMBAT_JWT_SECRET=` from an empty `.env` line as
    // `Some("")`, and localhost skips the production checks.
    #[test]
    fn a_blank_jwt_secret_enables_no_sessions() {
        for blank in ["", "   "] {
            assert!(
                session_config(&config_with_jwt_secret(blank)).is_none(),
                "{blank:?}"
            );
        }
        assert!(session_config(&config_with_jwt_secret(&"k".repeat(32))).is_some());
    }

    /// ORCID's addresses as configured, with a client to sign in with.
    fn orcid_addresses(base: &str, pub_api: &str) -> (String, String) {
        let toml = format!(
            "domain = \"localhost\"\ndatabase_url = \"postgres://db/x\"\n\
             orcid_client_id = \"APP-1\"\norcid_client_secret = \"s\"\n\
             orcid_base_uri = {base:?}\norcid_pub_api_uri = {pub_api:?}"
        );
        let config: Config = Figment::new().merge(Toml::string(&toml)).extract().unwrap();
        let orcid = orcid_config(&config).expect("a client configured");
        (orcid.base_uri, orcid.pub_api_uri)
    }

    #[test]
    fn orcids_addresses_are_the_settings_and_blank_leaves_the_default() {
        assert_eq!(
            orcid_addresses("https://sandbox.orcid.org", "https://pub.sandbox.orcid.org"),
            (
                "https://sandbox.orcid.org".to_owned(),
                "https://pub.sandbox.orcid.org".to_owned()
            )
        );
        assert_eq!(
            orcid_addresses(" ", ""),
            (
                "https://orcid.org".to_owned(),
                "https://pub.orcid.org".to_owned()
            )
        );
    }

    /// What the public-origin check makes of `origin` for `domain`.
    fn checked_origin(domain: &str, origin: &str) -> Result<Option<String>, String> {
        let toml = format!(
            "domain = {domain:?}\ndatabase_url = \"postgres://db/x\"\npublic_origin = {origin:?}"
        );
        public_origin(&Figment::new().merge(Toml::string(&toml)).extract().unwrap())
    }

    #[test]
    fn a_public_origin_moves_only_the_scheme_and_port() {
        let kept = |origin: &str| Ok(Some(origin.to_owned()));
        assert_eq!(
            checked_origin("localhost", "https://localhost:8443"),
            kept("https://localhost:8443")
        );
        assert_eq!(
            checked_origin("localhost", "https://localhost:8443/"),
            kept("https://localhost:8443")
        );
        assert_eq!(
            checked_origin("localhost:8444", "https://localhost"),
            kept("https://localhost")
        );
        assert_eq!(
            checked_origin("[::1]", "https://[::1]:8443"),
            kept("https://[::1]:8443")
        );
        assert_eq!(checked_origin("localhost", " "), Ok(None));
        // Stored as a browser sends it, or the comparisons never match.
        assert_eq!(
            checked_origin("localhost", "https://LocalHost:8443"),
            kept("https://localhost:8443")
        );
        assert_eq!(
            checked_origin("localhost", "https://localhost:443"),
            kept("https://localhost")
        );
        assert_eq!(
            checked_origin("localhost", "http://localhost:80"),
            kept("http://localhost")
        );
        assert_eq!(
            checked_origin("localhost", "https://localhost:08443"),
            kept("https://localhost:8443")
        );
        for (domain, refused) in [
            ("localhost", "localhost:8443"),
            ("localhost", "ftp://localhost:8443"),
            ("localhost", "https://localhost:8443/path"),
            ("localhost", "https://user@localhost:8443"),
            ("localhost", "https://localhost:port"),
            ("localhost", "https://localhost:0"),
            ("localhost", "https://localhost:65536"),
            ("localhost", "https://localhost:+8443"),
            ("localhost", "https://localhost:"),
            ("localhost", "https://"),
            ("localhost", "https://elsewhere.example:8443"),
            ("localhost", "https://localhost.example"),
            ("noombat.social", "https://noombat.social"),
        ] {
            assert!(
                checked_origin(domain, refused).is_err(),
                "{refused} for {domain}"
            );
        }
        // Refused as no origin at all, not as another host.
        for refused in [
            "https://localhost/path",
            "https://localhost?x",
            "https://user@localhost",
        ] {
            let problem = checked_origin("localhost", refused).expect_err(refused);
            assert!(problem.contains("not an origin"), "{problem}");
        }
    }

    #[test]
    fn a_blank_orcid_client_enables_no_sign_in() {
        let config = |id: &str, secret: &str| -> Config {
            let toml = format!(
                "domain = \"localhost\"\ndatabase_url = \"postgres://db/x\"\n\
                 orcid_client_id = {id:?}\norcid_client_secret = {secret:?}"
            );
            Figment::new().merge(Toml::string(&toml)).extract().unwrap()
        };
        assert!(orcid_config(&config("APP-1", "s")).is_some());
        assert!(orcid_config(&config(" ", "s")).is_none(), "a blank ID");
        assert!(
            orcid_config(&config("APP-1", "")).is_none(),
            "a blank secret"
        );
    }

    #[test]
    fn only_an_https_orcid_address_is_fit_for_production() {
        assert_eq!(orcid_uri_problem("NOOMBAT_ORCID_BASE_URI", None), None);
        for fit in ["https://sandbox.orcid.org", "HTTPS://orcid.org"] {
            assert_eq!(orcid_uri_problem("NOOMBAT_ORCID_BASE_URI", Some(fit)), None);
        }
        for unfit in ["http://orcid.org", "orcid.org", "https:/orcid.org"] {
            let problem =
                orcid_uri_problem("NOOMBAT_ORCID_BASE_URI", Some(unfit)).expect("refused");
            assert!(
                problem.starts_with("NOOMBAT_ORCID_BASE_URI is") && problem.contains(unfit),
                "{problem}"
            );
        }
    }

    #[test]
    fn a_published_or_short_chatmail_secret_is_unfit_for_production() {
        assert_eq!(chatmail_secret_problem(None), None);
        let published = chatmail_secret_problem(Some(INSECURE_CHATMAIL_SECRET)).unwrap();
        // No message: CodeQL reads this function's output as the secret.
        assert!(published.contains("documented default"));
        let short = chatmail_secret_problem(Some(&"a".repeat(MIN_CHATMAIL_SECRET_LEN - 1)));
        assert!(short.unwrap().contains("too short"));
        assert_eq!(
            chatmail_secret_problem(Some(&"a".repeat(MIN_CHATMAIL_SECRET_LEN))),
            None
        );
    }

    #[test]
    fn an_unset_relay_policy_publishes_nothing() {
        assert_eq!(parse_relay_policy(None), Ok(None));
    }

    #[test]
    fn every_documented_policy_name_parses() {
        // These three strings are also the CHECK constraint on
        // `relay_subscriptions.verification_policy` in
        // migrations/0001_foundation.sql. If they ever diverge, an
        // operator can configure an instance default that the per-relay
        // column rejects.
        assert_eq!(parse_relay_policy(Some("verify")), Ok(Some(Policy::Verify)));
        assert_eq!(
            parse_relay_policy(Some("verify-or-fetch")),
            Ok(Some(Policy::VerifyOrFetch))
        );
        assert_eq!(
            parse_relay_policy(Some("trust-relay")),
            Ok(Some(Policy::TrustRelay))
        );
    }

    #[test]
    fn an_unparsable_relay_policy_is_refused_rather_than_dropped() {
        // "allowlist" is the value the crate's own NodeInfo fixture used
        // to carry. It is not a policy, and the old boot path dropped it
        // silently and published it anyway.
        let err = parse_relay_policy(Some("allowlist")).expect_err("must not parse");
        assert!(err.contains("allowlist"), "the message names the value");
        assert!(
            err.contains("nodeinfo"),
            "the message says why it matters: {err}"
        );
    }

    /// The field names `Config` deserializes, as its derived `Deserialize`
    /// declares them, so a field added later is covered without a list
    /// here to update.
    fn config_field_names() -> &'static [&'static str] {
        use serde::de::{self, Deserialize, Deserializer, Visitor};

        struct Recorder<'a>(&'a mut &'static [&'static str]);

        impl<'de> Deserializer<'de> for Recorder<'_> {
            type Error = de::value::Error;

            fn deserialize_struct<V: Visitor<'de>>(
                self,
                _name: &'static str,
                fields: &'static [&'static str],
                _visitor: V,
            ) -> Result<V::Value, Self::Error> {
                *self.0 = fields;
                Err(de::Error::custom("recorded"))
            }

            fn deserialize_any<V: Visitor<'de>>(
                self,
                _visitor: V,
            ) -> Result<V::Value, Self::Error> {
                Err(de::Error::custom(
                    "Config is no longer deserialized as a struct",
                ))
            }

            serde::forward_to_deserialize_any! {
                bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes
                byte_buf option unit unit_struct newtype_struct seq tuple tuple_struct map
                enum identifier ignored_any
            }
        }

        let mut fields: &'static [&'static str] = &[];
        let _ = Config::deserialize(Recorder(&mut fields));
        fields
    }

    /// A credential by name, by the rule scripts/check-config-secrets.py
    /// applies to the source, with its exceptions: change both together.
    fn is_credential(name: &str) -> bool {
        let shaped = ["secret", "token", "password", "passwd", "credential"]
            .iter()
            .any(|word| name.contains(word))
            || name.ends_with("_key")
            || name.ends_with("_url")
            || name == "key"
            || name == "kek";
        // The search endpoint, whose key is `meili_key`; an internal
        // address; and an access key ID, which every signed request
        // publishes.
        shaped && !["meili_url", "chatmail_admin_url", "s3_access_key"].contains(&name)
    }

    /// No credential set in the configuration appears in its debug output,
    /// in either form, while a setting that is not one does: the derived
    /// `Debug` prints every field, so only `Secret`'s own keeps a value out.
    #[test]
    fn no_credential_reaches_configs_debug_output() {
        let fields = config_field_names();
        for known in ["domain", "jwt_secret", "database_url"] {
            assert!(
                fields.contains(&known),
                "the field list lacks {known}: {fields:?}"
            );
        }
        let credentials: Vec<&str> = fields
            .iter()
            .copied()
            .filter(|f| is_credential(f))
            .collect();
        assert!(
            credentials.len() >= 9,
            "only {credentials:?} look like credentials"
        );

        let marker = |field: &str| format!("marker-{field}-5f3a");
        let mut toml = format!("domain = {:?}\n", marker("domain"));
        for field in &credentials {
            toml.push_str(&format!("{field} = {:?}\n", marker(field)));
        }
        let config: Config = Figment::new()
            .merge(Toml::string(&toml))
            .extract()
            .unwrap_or_else(|e| panic!("a credential field that takes no string? {e}"));

        for rendered in [format!("{config:?}"), format!("{config:#?}")] {
            assert!(
                rendered.contains(&marker("domain")),
                "the debug output prints no settings"
            );
            let printed: Vec<&&str> = credentials
                .iter()
                .filter(|field| rendered.contains(&marker(field)))
                .collect();
            assert!(
                printed.is_empty(),
                "printed in Config's debug output: {printed:?}"
            );
        }
    }

    #[test]
    fn the_variant_names_are_not_accepted_as_configuration() {
        // The enum derives Serialize with no rename, so "VerifyOrFetch"
        // is what a careless `json!(policy)` would emit. It must not be
        // configurable either, or the two spellings would both appear to
        // work while only one reaches the wire.
        assert!(parse_relay_policy(Some("VerifyOrFetch")).is_err());
        assert!(parse_relay_policy(Some("Verify")).is_err());
    }

    /// The template folder a configuration naming none gets is read from
    /// the working directory, so the image must copy the templates there.
    #[test]
    fn the_default_cv_template_folder_is_where_the_image_puts_the_templates() {
        let configured = config_with_jwt_secret("").cv_template_dir;
        let dockerfile = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Dockerfile");
        let dockerfile = std::fs::read_to_string(dockerfile).expect("the Dockerfile");
        let image = &dockerfile[dockerfile.rfind("\nFROM ").expect("an image stage")..];
        let workdir = image
            .lines()
            .rev()
            .find_map(|line| line.strip_prefix("WORKDIR "))
            .expect("the image's working directory");
        let folder = Path::new(workdir).join(&configured);
        let copied = image.lines().any(|line| {
            let words: Vec<&str> = line.split_whitespace().collect();
            words.first() == Some(&"COPY")
                && words.len() >= 3
                && words[words.len() - 2].ends_with("/templates")
                && Path::new(words[words.len() - 1]) == folder
        });
        assert!(
            copied,
            "the image copies no templates to {}, where the default {configured:?} reads",
            folder.display()
        );
    }

    fn migrations_dir() -> PathBuf {
        // From the manifest rather than the working directory, so the
        // test does not depend on where the harness was started.
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../migrations");
        // Only to keep `../..` out of the failure message.
        dir.canonicalize().unwrap_or(dir)
    }

    /// Identity of a migration, for comparison and for error messages.
    ///
    /// Spelled out rather than comparing `Migration` values directly:
    /// its `PartialEq` looks at the version and the type and nothing
    /// else, so two migrations with the same number and different
    /// contents compare equal. That is precisely the case in question.
    fn identity(m: &Migration) -> String {
        format!("{} {} ({:?})", m.version, m.description, m.migration_type)
    }

    /// The binary applies the migrations it was compiled with, not the
    /// ones in the repository. When those differ, a fresh install gets a
    /// schema missing whatever the newest migration adds, the server
    /// reports success, and the failure surfaces later somewhere else
    /// entirely. `build.rs` keeps them in step; this is the assertion
    /// that it did.
    ///
    /// It holds even when the test binary itself is not recompiled: the
    /// directory side is read at run time, so a cached binary carrying a
    /// stale set still fails here rather than shipping.
    #[tokio::test]
    async fn embedded_migrations_match_the_directory() {
        let dir = migrations_dir();
        let on_disk = Migrator::new(dir.as_path())
            .await
            .expect("failed to read the migrations directory");

        let compiled_in = embedded_migrations();

        let compiled_names: Vec<String> = compiled_in.iter().map(identity).collect();
        let disk_names: Vec<String> = on_disk.iter().map(identity).collect();

        assert_eq!(
            compiled_names,
            disk_names,
            "the migration set compiled into this binary does not match {}. \
             Cargo did not re-expand sqlx::migrate!; see build.rs. \
             A clean rebuild of noombat-server will resolve it.",
            dir.display()
        );

        // Same migrations, and also the same bytes. Catches an edit made
        // to a file whose expansion was already cached, which is the
        // other half of the same problem.
        for (compiled, disk) in compiled_in.iter().zip(on_disk.iter()) {
            // `assert!` rather than `assert_eq!`: the digests are 48
            // bytes each and printing both says nothing the name does
            // not already say.
            assert!(
                compiled.checksum == disk.checksum,
                "migration `{}` differs on disk from the copy compiled in. \
                 A clean rebuild of noombat-server will resolve it.",
                identity(disk)
            );
        }
    }
}
