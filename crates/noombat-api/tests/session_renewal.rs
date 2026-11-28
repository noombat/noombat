// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

//! Sessions through the assembled router: the refresh token is stored only
//! as its digest, and a database error while resolving the viewer answers
//! 503 rather than serving the page as anonymous.

use axum::body::Body;
use axum::http::{Request, Response, StatusCode};
use noombat_api::build_router;
use noombat_api::rate_limit::FallbackRateLimiter;
use noombat_api::state::AppState;
use noombat_federation::nodeinfo::NodeInfoFeatures;
use noombat_identity::session::{SessionConfig, SessionContext, SessionTokens};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

const DOMAIN: &str = "noombat.example";
const JWT_SECRET: &str = "test-secret-that-is-at-least-32-bytes-long";
const ACCESS_TTL: i64 = 900;
const REFRESH_TTL: i64 = 2_592_000;
const KEY: &str = "abababababababababababababababababababababababababababababababab";

// ..... Fixtures .....

fn session_config() -> SessionConfig {
    SessionConfig {
        jwt_secret: JWT_SECRET.to_owned(),
        domain: DOMAIN.to_owned(),
        access_ttl_secs: ACCESS_TTL,
        refresh_ttl_secs: REFRESH_TTL,
    }
}

fn test_state(pool: PgPool) -> AppState {
    AppState {
        pool,
        domain: DOMAIN.to_owned(),
        public_port: 8443,
        public_origin: None,
        http_client: reqwest::Client::new(),
        open_registrations: true,
        search: None,
        nodeinfo_features: NodeInfoFeatures::default(),
        redis: None,
        session_config: Some(session_config()),
        orcid_config: None,
        mailer: None,
        chatmail_domain: None,
        chatmail_admin_url: None,
        chatmail_admin_client: None,
        contact_email: format!("admin@{DOMAIN}"),
        trending_cache: None,
        analytics: None,
        fallback_rate_limiter: FallbackRateLimiter::new(),
        rate_limit: 100_000,
        rate_limit_window_secs: 60,
        fed_rate_limit: 100_000,
        fed_rate_limit_window_secs: 60,
        cv_download_limit: 100_000,
        cv_download_window_secs: 60,
        media: noombat_api::media::MediaStore::local(std::env::temp_dir())
            .expect("a local media store over the temp dir"),
        deletion_grace_days: 30,
        allow_unsigned_fetch: false,
    }
}

/// A local account with a password whose auth key is [`KEY`].
async fn person(pool: &PgPool, username: &str) -> Uuid {
    let hash = noombat_identity::registration::hash_auth_key(KEY).expect("the key hashes");
    sqlx::query_scalar(
        "INSERT INTO actors \
             (actor_type, ap_id, username, domain, public_key_pem, is_local, auth_key_hash) \
         VALUES ('individual', $1, $2, $3, 'KEY', TRUE, $4) RETURNING id",
    )
    .bind(format!("https://{DOMAIN}/users/{username}"))
    .bind(username)
    .bind(DOMAIN)
    .bind(hash)
    .fetch_one(pool)
    .await
    .expect("person fixture")
}

async fn sign_in(pool: &PgPool, actor_id: Uuid, username: &str) -> SessionTokens {
    noombat_identity::session::create_session(
        pool,
        &session_config(),
        actor_id,
        username,
        noombat_core::actor::InstanceRole::User,
        SessionContext::sign_in(),
    )
    .await
    .expect("session created")
}

fn access(tokens: &SessionTokens) -> String {
    format!("__Host-noombat_session={}", tokens.access_token)
}

/// A request through the assembled router.
async fn send(
    state: &AppState,
    method: &str,
    uri: &str,
    headers: &[(&str, &str)],
    body: Body,
) -> Response<Body> {
    let mut request = Request::builder().method(method).uri(uri);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    build_router(state.clone())
        .oneshot(request.body(body).expect("request built"))
        .await
        .expect("the router is infallible")
}

/// A top-level page load holding `cookies`.
async fn navigate(state: &AppState, uri: &str, cookies: &str) -> Response<Body> {
    send(
        state,
        "GET",
        uri,
        &[("cookie", cookies), ("sec-fetch-mode", "navigate")],
        Body::empty(),
    )
    .await
}

async fn live_rows(pool: &PgPool, actor_id: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM sessions \
         WHERE actor_id = $1 AND revoked_at IS NULL AND expires_at > now()",
    )
    .bind(actor_id)
    .fetch_one(pool)
    .await
    .expect("sessions countable")
}

/// A database error while resolving the viewer answers 503, never the page
/// as anonymous.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn a_database_error_answers_503(pool: PgPool) {
    let alice = person(&pool, "alice").await;
    let tokens = sign_in(&pool, alice, "alice").await;
    let mut state = test_state(pool.clone());
    state.pool = sqlx::postgres::PgPoolOptions::new()
        .acquire_timeout(std::time::Duration::from_secs(1))
        .connect_lazy("postgres://nobody:nothing@127.0.0.1:1/none")
        .expect("a lazy pool");
    let response = navigate(&state, "/settings", &access(&tokens)).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
}

/// The row keeps only the refresh token's digest, and the token still
/// refreshes and signs out.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn the_stored_refresh_token_is_its_digest(pool: PgPool) {
    let alice = person(&pool, "alice").await;
    let tokens = sign_in(&pool, alice, "alice").await;
    let stored: String = sqlx::query_scalar("SELECT refresh_token FROM sessions WHERE id = $1")
        .bind(tokens.session_id)
        .fetch_one(&pool)
        .await
        .expect("row readable");
    assert_ne!(stored, tokens.refresh_token);
    assert_eq!(stored.len(), 64);
    let next =
        noombat_identity::session::refresh_session(&pool, &session_config(), &tokens.refresh_token)
            .await
            .expect("the token refreshes");
    noombat_identity::session::revoke_session(&pool, &next.refresh_token)
        .await
        .expect("and signs out");
    assert_eq!(live_rows(&pool, alice).await, 0);
}
