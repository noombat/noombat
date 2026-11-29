// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

//! A browser's session renews itself from its refresh cookie, ends at
//! sign-out, and never outlives the instance's age limit.
//!
//! Nothing here sleeps on time passing. A browser that dropped its access
//! cookie is one that does not send it; an expired access token is minted
//! already expired; time passing is a backdated `expires_at` or
//! `created_at`.

use axum::body::Body;
use axum::http::{Request, Response, StatusCode, header};
use noombat_api::build_router;
use noombat_api::rate_limit::FallbackRateLimiter;
use noombat_api::state::AppState;
use noombat_federation::nodeinfo::NodeInfoFeatures;
use noombat_identity::session::{
    ACCESS_TOKEN_LEEWAY_SECS, AccessClaims, SessionConfig, SessionContext, SessionTokens,
    encode_access_token, mask_csrf_token,
};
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
        cv_template_dir: concat!(env!("CARGO_MANIFEST_DIR"), "/../../templates").into(),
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

fn refresh(tokens: &SessionTokens) -> String {
    format!("__Host-noombat_refresh={}", tokens.refresh_token)
}

/// Both cookies, as the browser holds them after a sign-in.
fn both(tokens: &SessionTokens) -> String {
    format!("{}; {}", access(tokens), refresh(tokens))
}

/// An access token for the session `tokens` names, expired `ago` seconds.
fn expired_access(actor_id: Uuid, username: &str, tokens: &SessionTokens, ago: i64) -> String {
    let now = chrono::Utc::now().timestamp();
    let claims = AccessClaims {
        sub: actor_id.to_string(),
        username: username.to_owned(),
        role: "user".to_owned(),
        aud: DOMAIN.to_owned(),
        iat: now - ACCESS_TTL - ago,
        exp: now - ago,
        sid: Some(tokens.session_id.to_string()),
    };
    encode_access_token(&claims, &session_config()).expect("the claims sign")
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

async fn text(response: Response<Body>) -> String {
    let bytes = axum::body::to_bytes(response.into_body(), 4 * 1024 * 1024)
        .await
        .expect("body read");
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Every `Set-Cookie` the answer carries.
fn set_cookies(response: &Response<Body>) -> Vec<String> {
    response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().expect("an ASCII cookie").to_owned())
        .collect()
}

/// The `Set-Cookie` for `name`, if one.
fn set_cookie<'a>(set: &'a [String], name: &str) -> Option<&'a str> {
    set.iter()
        .map(String::as_str)
        .find(|c| c.starts_with(&format!("{name}=")))
}

/// The value a `Set-Cookie` sets.
fn value_of(set_cookie: &str) -> &str {
    let pair = set_cookie.split(';').next().unwrap_or_default();
    pair.split_once('=').map(|(_, v)| v).unwrap_or_default()
}

/// The browser's cookies after taking `set` over `held`.
fn after(held: &str, set: &[String]) -> String {
    let mut jar: Vec<(String, String)> = held
        .split(';')
        .map(str::trim)
        .filter_map(|c| c.split_once('='))
        .map(|(n, v)| (n.to_owned(), v.to_owned()))
        .collect();
    for cookie in set {
        let pair = cookie.split(';').next().unwrap_or_default();
        let Some((name, value)) = pair.split_once('=') else {
            continue;
        };
        jar.retain(|(n, _)| n != name);
        if !value.is_empty() && !cookie.contains("Max-Age=0") {
            jar.push((name.to_owned(), value.to_owned()));
        }
    }
    jar.iter()
        .map(|(n, v)| format!("{n}={v}"))
        .collect::<Vec<_>>()
        .join("; ")
}

/// Whether a page shows `username` signed in: the Sign out control and
/// their own profile link.
fn shown_signed_in(page: &str, username: &str) -> bool {
    page.contains(r#"action="/api/v1/auth/logout""#) && page.contains(&format!("@{username}"))
}

/// Whether the settings page, loaded holding `cookies`, is `username`'s.
async fn settings_shown(state: &AppState, cookies: &str, username: &str) -> bool {
    let response = navigate(state, "/settings", cookies).await;
    response.status() == StatusCode::OK && shown_signed_in(&text(response).await, username)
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

async fn rows(pool: &PgPool, actor_id: Uuid) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM sessions WHERE actor_id = $1")
        .bind(actor_id)
        .fetch_one(pool)
        .await
        .expect("sessions countable")
}

/// Seconds from now to the session's `expires_at`.
async fn seconds_left(pool: &PgPool, session_id: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT floor(EXTRACT(EPOCH FROM expires_at - now()))::bigint FROM sessions WHERE id = $1",
    )
    .bind(session_id)
    .fetch_one(pool)
    .await
    .expect("session readable")
}

async fn set_limit(pool: &PgPool, days: i32) {
    sqlx::query("UPDATE instance_settings SET session_max_age_days = $1")
        .bind(days)
        .execute(pool)
        .await
        .expect("limit set");
}

/// Move the session's sign-in back `days`, keeping its expiry ahead.
async fn signed_in_days_ago(pool: &PgPool, session_id: Uuid, days: i32) {
    sqlx::query(
        "UPDATE sessions SET created_at = now() - make_interval(days => $2), \
                             expires_at = now() + interval '1 day' WHERE id = $1",
    )
    .bind(session_id)
    .bind(days)
    .execute(pool)
    .await
    .expect("session backdated");
}

/// Add a skill with the page's token, holding `cookies`: 201 when it went
/// through as the session's member.
async fn add_skill(state: &AppState, username: &str, cookies: &str, csrf: &str) -> StatusCode {
    let masked = mask_csrf_token(csrf).expect("a token masks");
    send(
        state,
        "POST",
        &format!("/users/{username}/skills"),
        &[
            ("cookie", cookies),
            ("content-type", "application/json"),
            ("sec-fetch-site", "same-origin"),
            ("x-csrf-token", &masked),
            ("hx-request", "true"),
        ],
        Body::from(r#"{"name":"Rust"}"#),
    )
    .await
    .status()
}

/// The navigation bar's Sign out form, posted holding `cookies`.
async fn sign_out(
    state: &AppState,
    cookies: &str,
    site: Option<&str>,
    body: &str,
) -> Response<Body> {
    let mut headers = vec![
        ("cookie", cookies),
        ("content-type", "application/x-www-form-urlencoded"),
    ];
    if let Some(site) = site {
        headers.push(("sec-fetch-site", site));
    }
    send(
        state,
        "POST",
        "/api/v1/auth/logout",
        &headers,
        Body::from(body.to_owned()),
    )
    .await
}

fn token_field(csrf: &str) -> String {
    format!(
        "csrf_token={}",
        mask_csrf_token(csrf).expect("a token masks")
    )
}

// ..... Renewal .....

/// A page load holding only the refresh cookie is signed in, and both
/// cookies come back with their attributes and lifetimes: the same refresh
/// token, slid forward on the same row, and no cache keeping the answer.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn a_page_load_with_only_the_refresh_cookie_renews_the_session(pool: PgPool) {
    let state = test_state(pool.clone());
    let alice = person(&pool, "alice").await;
    let tokens = sign_in(&pool, alice, "alice").await;
    sqlx::query("UPDATE sessions SET expires_at = now() + interval '1 day' WHERE id = $1")
        .bind(tokens.session_id)
        .execute(&pool)
        .await
        .expect("expiry moved close");

    let response = navigate(&state, "/settings", &refresh(&tokens)).await;
    assert_eq!(response.status(), StatusCode::OK);
    let set = set_cookies(&response);
    assert_eq!(
        response
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("private, no-store")
    );
    let session = set_cookie(&set, "__Host-noombat_session").expect("an access cookie");
    let renewed = set_cookie(&set, "__Host-noombat_refresh").expect("a refresh cookie");
    for (cookie, max_age) in [
        (session, format!("Max-Age={ACCESS_TTL}")),
        (renewed, format!("Max-Age={REFRESH_TTL}")),
    ] {
        let attributes: Vec<&str> = cookie.split("; ").collect();
        for wanted in ["HttpOnly", "Secure", "SameSite=Lax", "Path=/", &max_age] {
            assert!(attributes.contains(&wanted), "{cookie} lacks {wanted}");
        }
    }
    assert_eq!(
        value_of(renewed),
        tokens.refresh_token,
        "the refresh token changed"
    );
    assert!(!value_of(session).is_empty());
    assert!(shown_signed_in(&text(response).await, "alice"));
    assert_eq!(rows(&pool, alice).await, 1, "a renewal added a row");
    assert!(
        seconds_left(&pool, tokens.session_id).await > REFRESH_TTL - 60,
        "the expiry did not slide forward"
    );
}

/// An access cookie expired past the leeway, beside the refresh cookie,
/// renews.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn an_expired_access_cookie_beside_the_refresh_cookie_renews(pool: PgPool) {
    let state = test_state(pool.clone());
    let alice = person(&pool, "alice").await;
    let tokens = sign_in(&pool, alice, "alice").await;
    let stale = expired_access(alice, "alice", &tokens, ACCESS_TOKEN_LEEWAY_SECS as i64 + 5);
    let cookies = format!("__Host-noombat_session={stale}; {}", refresh(&tokens));

    let response = navigate(&state, "/settings", &cookies).await;
    let set = set_cookies(&response);
    assert!(set_cookie(&set, "__Host-noombat_session").is_some_and(|c| value_of(c) != stale));
    assert!(shown_signed_in(&text(response).await, "alice"));
}

/// The leeway is the published constant: an access token expired just
/// inside it still reads, without renewing.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn an_access_token_inside_the_leeway_still_reads(pool: PgPool) {
    let state = test_state(pool.clone());
    let alice = person(&pool, "alice").await;
    let tokens = sign_in(&pool, alice, "alice").await;
    let late = expired_access(alice, "alice", &tokens, ACCESS_TOKEN_LEEWAY_SECS as i64 - 5);

    let response = navigate(
        &state,
        "/settings",
        &format!("__Host-noombat_session={late}"),
    )
    .await;
    assert!(set_cookies(&response).is_empty(), "a usable token renewed");
    assert!(shown_signed_in(&text(response).await, "alice"));
}

/// A write after the access cookie lapsed renews, and the token on the
/// page loaded before still works, since a renewal keeps it.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn a_write_after_idle_renews_and_keeps_the_pages_token(pool: PgPool) {
    let state = test_state(pool.clone());
    let alice = person(&pool, "alice").await;
    let tokens = sign_in(&pool, alice, "alice").await;
    assert_eq!(
        add_skill(&state, "alice", &refresh(&tokens), &tokens.csrf_token).await,
        StatusCode::CREATED
    );
}

/// Requests at once all renew the one row.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn requests_at_once_all_renew_on_one_row(pool: PgPool) {
    let state = test_state(pool.clone());
    let alice = person(&pool, "alice").await;
    let tokens = sign_in(&pool, alice, "alice").await;
    let cookies = refresh(&tokens);
    let (a, b, c) = tokio::join!(
        navigate(&state, "/settings", &cookies),
        navigate(&state, "/settings", &cookies),
        navigate(&state, "/settings", &cookies),
    );
    for response in [a, b, c] {
        assert!(set_cookie(&set_cookies(&response), "__Host-noombat_session").is_some());
        assert!(shown_signed_in(&text(response).await, "alice"));
    }
    assert_eq!(rows(&pool, alice).await, 1);
    assert_eq!(live_rows(&pool, alice).await, 1);
}

/// A renewal whose answer never reached the browser leaves its refresh
/// cookie working.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn a_lost_renewal_answer_costs_nothing(pool: PgPool) {
    let state = test_state(pool.clone());
    let alice = person(&pool, "alice").await;
    let tokens = sign_in(&pool, alice, "alice").await;
    drop(navigate(&state, "/settings", &refresh(&tokens)).await);
    assert!(settings_shown(&state, &refresh(&tokens), "alice").await);
}

/// No renewal for static files, media, `/.well-known/`, or the routes that
/// set the session cookies themselves; the expiry stays put.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn static_files_media_well_known_and_the_sign_in_routes_renew_nothing(pool: PgPool) {
    let state = test_state(pool.clone());
    let alice = person(&pool, "alice").await;
    let tokens = sign_in(&pool, alice, "alice").await;
    sqlx::query("UPDATE sessions SET expires_at = now() + interval '1 day' WHERE id = $1")
        .bind(tokens.session_id)
        .execute(&pool)
        .await
        .expect("expiry moved close");
    let cookies = refresh(&tokens);
    for (method, uri) in [
        ("GET", "/assets/missing.js"),
        ("GET", "/media/missing.png"),
        ("GET", "/.well-known/nodeinfo"),
        ("GET", "/auth/sign-in/code"),
        ("POST", "/api/v1/auth/sign-in/code"),
        ("POST", "/api/v1/auth/login"),
        ("POST", "/api/v1/auth/register"),
        ("POST", "/api/v1/auth/refresh"),
        ("POST", "/api/v1/auth/logout"),
        ("POST", "/api/v1/auth/orcid"),
        ("POST", "/api/v1/auth/mastodon"),
        ("GET", "/api/v1/auth/orcid/callback?code=c&state=s"),
        ("GET", "/api/v1/auth/mastodon/callback?code=c&state=s"),
    ] {
        let response = send(
            &state,
            method,
            uri,
            &[("cookie", &cookies), ("sec-fetch-mode", "navigate")],
            Body::empty(),
        )
        .await;
        assert!(
            set_cookie(&set_cookies(&response), "__Host-noombat_refresh").is_none(),
            "{method} {uri} renewed"
        );
    }
    assert!(
        seconds_left(&pool, tokens.session_id).await < 86_400 + 60,
        "the expiry slid"
    );
}

/// A bearer request, even with an expired token, renews nothing; another
/// kind of `Authorization` header blocks no renewal.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn a_bearer_request_renews_nothing(pool: PgPool) {
    let state = test_state(pool.clone());
    let alice = person(&pool, "alice").await;
    let tokens = sign_in(&pool, alice, "alice").await;
    sqlx::query("UPDATE sessions SET expires_at = now() + interval '1 day' WHERE id = $1")
        .bind(tokens.session_id)
        .execute(&pool)
        .await
        .expect("expiry moved close");
    let stale = expired_access(alice, "alice", &tokens, ACCESS_TOKEN_LEEWAY_SECS as i64 + 5);
    let bearer = format!("Bearer {stale}");
    let response = send(
        &state,
        "GET",
        "/settings",
        &[("cookie", &refresh(&tokens)), ("authorization", &bearer)],
        Body::empty(),
    )
    .await;
    assert!(
        set_cookies(&response).is_empty(),
        "a bearer request renewed"
    );
    assert!(!shown_signed_in(&text(response).await, "alice"));
    assert!(seconds_left(&pool, tokens.session_id).await < 86_400 + 60);

    let response = send(
        &state,
        "GET",
        "/settings",
        &[
            ("cookie", &refresh(&tokens)),
            ("authorization", "Basic c3RhZ2luZzpnYXRl"),
        ],
        Body::empty(),
    )
    .await;
    assert!(set_cookie(&set_cookies(&response), "__Host-noombat_refresh").is_some());
    assert!(shown_signed_in(&text(response).await, "alice"));
}

/// An expired or revoked refresh token renews nothing, and the request is
/// anonymous with no cookie cleared.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn an_expired_or_revoked_refresh_token_renews_nothing(pool: PgPool) {
    let state = test_state(pool.clone());
    let alice = person(&pool, "alice").await;
    let expired = sign_in(&pool, alice, "alice").await;
    sqlx::query("UPDATE sessions SET expires_at = now() - interval '1 second' WHERE id = $1")
        .bind(expired.session_id)
        .execute(&pool)
        .await
        .expect("session expired");
    let revoked = sign_in(&pool, alice, "alice").await;
    sqlx::query("UPDATE sessions SET revoked_at = now() WHERE id = $1")
        .bind(revoked.session_id)
        .execute(&pool)
        .await
        .expect("session revoked");
    for tokens in [&expired, &revoked] {
        let response = navigate(&state, "/settings", &refresh(tokens)).await;
        assert!(set_cookies(&response).is_empty());
        assert!(!shown_signed_in(&text(response).await, "alice"));
    }
}

/// Two refresh cookies count as none.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn two_refresh_cookies_renew_nothing(pool: PgPool) {
    let state = test_state(pool.clone());
    let alice = person(&pool, "alice").await;
    let one = sign_in(&pool, alice, "alice").await;
    let two = sign_in(&pool, alice, "alice").await;
    let cookies = format!("{}; {}", refresh(&one), refresh(&two));
    let response = navigate(&state, "/settings", &cookies).await;
    assert!(set_cookies(&response).is_empty());
    assert!(!shown_signed_in(&text(response).await, "alice"));
}

/// A database error while resolving or renewing answers 503, never the
/// page as anonymous.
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
    for cookies in [access(&tokens), refresh(&tokens)] {
        let response = navigate(&state, "/settings", &cookies).await;
        assert_eq!(
            response.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "{cookies}"
        );
    }
}

// ..... Signing out .....

/// The Sign out form with its token ends the whole session: 303 to `/`,
/// both cookies cleared, and neither the refresh cookie, the replayed
/// access cookie nor the access token as a bearer reads any more.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn sign_out_ends_the_session(pool: PgPool) {
    let state = test_state(pool.clone());
    let alice = person(&pool, "alice").await;
    let tokens = sign_in(&pool, alice, "alice").await;

    let response = sign_out(
        &state,
        &both(&tokens),
        Some("same-origin"),
        &token_field(&tokens.csrf_token),
    )
    .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        response
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok()),
        Some("/")
    );
    let set = set_cookies(&response);
    for name in ["__Host-noombat_session", "__Host-noombat_refresh"] {
        assert!(
            set_cookie(&set, name).is_some_and(|c| c.contains("Max-Age=0")),
            "{name} not cleared"
        );
    }
    assert_eq!(live_rows(&pool, alice).await, 0);
    assert!(!settings_shown(&state, &refresh(&tokens), "alice").await);
    assert!(!settings_shown(&state, &access(&tokens), "alice").await);
    let bearer = format!("Bearer {}", tokens.access_token);
    let response = send(
        &state,
        "GET",
        "/settings",
        &[("authorization", &bearer)],
        Body::empty(),
    )
    .await;
    assert!(!shown_signed_in(&text(response).await, "alice"));
}

/// No refused sign-out clears anything or ends the session: another site's
/// form with a body token and no cookie, another site's empty form, a
/// sibling subdomain's post carrying the cookies and the token, and this
/// instance's own post without the token.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn sign_out_refused_clears_nothing(pool: PgPool) {
    let state = test_state(pool.clone());
    let alice = person(&pool, "alice").await;
    let tokens = sign_in(&pool, alice, "alice").await;
    let body_token = format!("refresh_token={}", tokens.refresh_token);
    let field = token_field(&tokens.csrf_token);
    for (name, cookies, site, body) in [
        (
            "cross-site with a body token",
            "",
            Some("cross-site"),
            body_token.as_str(),
        ),
        ("cross-site, empty", "", Some("cross-site"), ""),
        (
            "same-site with the cookies",
            &both(&tokens),
            Some("same-site"),
            field.as_str(),
        ),
        (
            "same-origin without the token",
            &both(&tokens),
            Some("same-origin"),
            "",
        ),
    ] {
        let response = sign_out(&state, cookies, site, body).await;
        assert!(set_cookies(&response).is_empty(), "{name} set a cookie");
        assert_eq!(live_rows(&pool, alice).await, 1, "{name} ended the session");
    }
}

/// A browser holding only the access cookie signs out of its session.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn sign_out_with_only_an_access_cookie_ends_its_session(pool: PgPool) {
    let state = test_state(pool.clone());
    let alice = person(&pool, "alice").await;
    let tokens = sign_in(&pool, alice, "alice").await;
    let response = sign_out(
        &state,
        &access(&tokens),
        Some("same-origin"),
        &token_field(&tokens.csrf_token),
    )
    .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(live_rows(&pool, alice).await, 0);
}

/// An ended session's cookies clear from this instance's own pages without
/// a token, which no page carries for it.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn sign_out_of_an_ended_session_clears_the_cookies_without_a_token(pool: PgPool) {
    let state = test_state(pool.clone());
    let alice = person(&pool, "alice").await;
    let tokens = sign_in(&pool, alice, "alice").await;
    sqlx::query("UPDATE sessions SET revoked_at = now() WHERE id = $1")
        .bind(tokens.session_id)
        .execute(&pool)
        .await
        .expect("session ended");
    let response = sign_out(&state, &both(&tokens), Some("same-origin"), "").await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let set = set_cookies(&response);
    assert!(set_cookie(&set, "__Host-noombat_refresh").is_some_and(|c| c.contains("Max-Age=0")));
}

/// An API client signs out with its refresh token in JSON, and is set no
/// cookie.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn an_api_sign_out_ends_the_session_it_names(pool: PgPool) {
    let state = test_state(pool.clone());
    let alice = person(&pool, "alice").await;
    let tokens = sign_in(&pool, alice, "alice").await;
    let body = serde_json::json!({ "refresh_token": tokens.refresh_token }).to_string();
    let response = send(
        &state,
        "POST",
        "/api/v1/auth/logout",
        &[("content-type", "application/json")],
        Body::from(body),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert!(set_cookies(&response).is_empty());
    assert_eq!(live_rows(&pool, alice).await, 0);
}

/// A renewal answer that lands after sign-out signs nobody in.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn a_renewal_answer_landing_after_sign_out_signs_nobody_in(pool: PgPool) {
    let state = test_state(pool.clone());
    let alice = person(&pool, "alice").await;
    let tokens = sign_in(&pool, alice, "alice").await;
    let renewed = navigate(&state, "/settings", &refresh(&tokens)).await;
    let late = after(&refresh(&tokens), &set_cookies(&renewed));
    sign_out(
        &state,
        &both(&tokens),
        Some("same-origin"),
        &token_field(&tokens.csrf_token),
    )
    .await;
    assert!(!settings_shown(&state, &late, "alice").await);
}

// ..... Signing in over a session .....

/// Signing in as Bob on a browser holding Alice's cookies ends Alice's
/// session, and a late answer carrying her cookies resolves no one.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn signing_in_again_ends_the_session_the_browser_held(pool: PgPool) {
    let state = test_state(pool.clone());
    let alice = person(&pool, "alice").await;
    let bob = person(&pool, "bob").await;
    let held = sign_in(&pool, alice, "alice").await;
    for cookies in [both(&held), refresh(&held)] {
        let body = serde_json::json!({ "username": "bob", "auth_key": KEY }).to_string();
        let response = send(
            &state,
            "POST",
            "/api/v1/auth/login",
            &[("cookie", &cookies), ("content-type", "application/json")],
            Body::from(body),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let browser = after(&cookies, &set_cookies(&response));
        assert_eq!(live_rows(&pool, alice).await, 0, "Alice's session stands");
        assert!(settings_shown(&state, &browser, "bob").await);
        assert!(!settings_shown(&state, &both(&held), "alice").await);
        sqlx::query("UPDATE sessions SET revoked_at = NULL WHERE id = $1")
            .bind(held.session_id)
            .execute(&pool)
            .await
            .expect("Alice's session back, for the second round");
    }
    assert!(live_rows(&pool, bob).await >= 1);
}

/// After an API refresh, the earlier access token keeps reading and writing
/// with the page's token; after logout with the newest refresh token,
/// neither works.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn an_api_refresh_keeps_earlier_tokens_of_the_session_working(pool: PgPool) {
    let state = test_state(pool.clone());
    let alice = person(&pool, "alice").await;
    let first = sign_in(&pool, alice, "alice").await;
    let second =
        noombat_identity::session::refresh_session(&pool, &session_config(), &first.refresh_token)
            .await
            .expect("refreshed");
    assert_eq!(
        add_skill(&state, "alice", &access(&first), &first.csrf_token).await,
        StatusCode::CREATED
    );
    noombat_identity::session::revoke_session(&pool, &second.refresh_token)
        .await
        .expect("logged out");
    assert!(!settings_shown(&state, &access(&first), "alice").await);
    assert!(!settings_shown(&state, &access(&second), "alice").await);
}

/// A login from a browser's fetch leaves the refresh token out of the
/// body; an API client's keeps it.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn the_login_answer_to_a_browser_carries_no_refresh_token(pool: PgPool) {
    let state = test_state(pool.clone());
    person(&pool, "alice").await;
    let body =
        || Body::from(serde_json::json!({ "username": "alice", "auth_key": KEY }).to_string());
    let browser = send(
        &state,
        "POST",
        "/api/v1/auth/login",
        &[
            ("content-type", "application/json"),
            ("sec-fetch-site", "same-origin"),
        ],
        body(),
    )
    .await;
    let set = set_cookies(&browser);
    assert!(set_cookie(&set, "__Host-noombat_refresh").is_some());
    let json: serde_json::Value = serde_json::from_str(&text(browser).await).expect("json");
    assert!(json.get("refresh_token").is_none(), "{json}");
    assert!(json.get("access_token").is_some());

    let client = send(
        &state,
        "POST",
        "/api/v1/auth/login",
        &[("content-type", "application/json")],
        body(),
    )
    .await;
    let json: serde_json::Value = serde_json::from_str(&text(client).await).expect("json");
    assert!(
        json.get("refresh_token").is_some_and(|t| t.is_string()),
        "{json}"
    );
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

// ..... Activity .....

/// A renewal on a page load records the account as active, at most once a
/// day; a background request's renewal does not.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn a_page_load_renewal_counts_as_activity_once_a_day(pool: PgPool) {
    let state = test_state(pool.clone());
    let alice = person(&pool, "alice").await;
    let tokens = sign_in(&pool, alice, "alice").await;
    let set_at = |hours: i32| {
        let pool = pool.clone();
        async move {
            sqlx::query(
                "UPDATE actors SET last_sign_in_at = now() - make_interval(hours => $2) \
                 WHERE id = $1",
            )
            .bind(alice)
            .bind(hours)
            .execute(&pool)
            .await
            .expect("last sign-in set");
        }
    };
    let hours_ago = || async {
        sqlx::query_scalar::<_, f64>(
            "SELECT EXTRACT(EPOCH FROM now() - last_sign_in_at)::float8 / 3600 \
             FROM actors WHERE id = $1",
        )
        .bind(alice)
        .fetch_one(&pool)
        .await
        .expect("last sign-in readable")
    };

    set_at(48).await;
    let background = send(
        &state,
        "GET",
        "/settings",
        &[("cookie", &refresh(&tokens)), ("sec-fetch-mode", "cors")],
        Body::empty(),
    )
    .await;
    assert!(set_cookie(&set_cookies(&background), "__Host-noombat_refresh").is_some());
    assert!(hours_ago().await > 47.0, "a background renewal counted");

    navigate(&state, "/settings", &refresh(&tokens)).await;
    assert!(
        hours_ago().await < 0.1,
        "a page load's renewal did not count"
    );

    set_at(2).await;
    navigate(&state, "/settings", &refresh(&tokens)).await;
    assert!(hours_ago().await > 1.9, "counted twice in a day");
}

// ..... The age limit .....

/// With no limit, a session signed in long ago renews.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn with_no_limit_a_session_renews_at_any_age(pool: PgPool) {
    let state = test_state(pool.clone());
    let alice = person(&pool, "alice").await;
    let tokens = sign_in(&pool, alice, "alice").await;
    signed_in_days_ago(&pool, tokens.session_id, 400).await;
    assert!(settings_shown(&state, &refresh(&tokens), "alice").await);
}

/// Past the limit a session renews nothing, though its expiry is ahead.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn a_session_past_the_limit_does_not_renew(pool: PgPool) {
    let state = test_state(pool.clone());
    let alice = person(&pool, "alice").await;
    let tokens = sign_in(&pool, alice, "alice").await;
    set_limit(&pool, 7).await;
    signed_in_days_ago(&pool, tokens.session_id, 8).await;
    let response = navigate(&state, "/settings", &refresh(&tokens)).await;
    assert!(set_cookies(&response).is_empty());
    assert!(!shown_signed_in(&text(response).await, "alice"));
}

/// Past the limit an access token reads nothing at once, with no
/// revocation having run; the API refresh refuses it too.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn an_access_token_past_the_limit_reads_nothing(pool: PgPool) {
    let state = test_state(pool.clone());
    let alice = person(&pool, "alice").await;
    let tokens = sign_in(&pool, alice, "alice").await;
    set_limit(&pool, 7).await;
    signed_in_days_ago(&pool, tokens.session_id, 8).await;
    assert!(!settings_shown(&state, &access(&tokens), "alice").await);
    assert_eq!(live_rows(&pool, alice).await, 1, "a revocation ran");
    let refreshed =
        noombat_identity::session::refresh_session(&pool, &session_config(), &tokens.refresh_token)
            .await;
    assert!(refreshed.is_err(), "the API refresh outlived the limit");
}

/// A renewal never slides the expiry past the limit, and the refresh
/// cookie lasts only until then.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn renewal_never_slides_past_the_limit(pool: PgPool) {
    let state = test_state(pool.clone());
    let alice = person(&pool, "alice").await;
    let tokens = sign_in(&pool, alice, "alice").await;
    set_limit(&pool, 7).await;
    signed_in_days_ago(&pool, tokens.session_id, 6).await;
    let response = navigate(&state, "/settings", &refresh(&tokens)).await;
    let set = set_cookies(&response);
    let cookie = set_cookie(&set, "__Host-noombat_refresh").expect("renewed");
    let max_age: i64 = cookie
        .split("; ")
        .find_map(|a| a.strip_prefix("Max-Age="))
        .and_then(|v| v.parse().ok())
        .expect("a lifetime");
    assert!((86_300..=86_400).contains(&max_age), "{max_age}");
    let left = seconds_left(&pool, tokens.session_id).await;
    assert!((86_300..=86_400).contains(&left), "{left}");
}

/// A sign-in under a one-day limit gets a one-day refresh cookie.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn a_sign_in_under_a_short_limit_gets_a_short_refresh_cookie(pool: PgPool) {
    let state = test_state(pool.clone());
    person(&pool, "alice").await;
    set_limit(&pool, 1).await;
    let body = serde_json::json!({ "username": "alice", "auth_key": KEY }).to_string();
    let response = send(
        &state,
        "POST",
        "/api/v1/auth/login",
        &[("content-type", "application/json")],
        Body::from(body),
    )
    .await;
    let set = set_cookies(&response);
    let cookie = set_cookie(&set, "__Host-noombat_refresh").expect("a refresh cookie");
    let max_age: i64 = cookie
        .split("; ")
        .find_map(|a| a.strip_prefix("Max-Age="))
        .and_then(|v| v.parse().ok())
        .expect("a lifetime");
    assert!((86_390..=86_400).contains(&max_age), "{max_age}");
}

/// An API refresh carries the sign-in time to its successor, so the limit
/// still counts from the sign-in.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn an_api_refresh_keeps_the_sign_in_time(pool: PgPool) {
    let alice = person(&pool, "alice").await;
    let tokens = sign_in(&pool, alice, "alice").await;
    signed_in_days_ago(&pool, tokens.session_id, 6).await;
    let next =
        noombat_identity::session::refresh_session(&pool, &session_config(), &tokens.refresh_token)
            .await
            .expect("refreshed");
    let (before, carried): (chrono::DateTime<chrono::Utc>, chrono::DateTime<chrono::Utc>) =
        sqlx::query_as(
            "SELECT (SELECT created_at FROM sessions WHERE id = $1), \
                    (SELECT created_at FROM sessions WHERE id = $2)",
        )
        .bind(tokens.session_id)
        .bind(next.session_id)
        .fetch_one(&pool)
        .await
        .expect("rows readable");
    assert_eq!(before, carried);
    set_limit(&pool, 5).await;
    assert!(
        noombat_identity::session::refresh_session(&pool, &session_config(), &next.refresh_token)
            .await
            .is_err()
    );
}

/// With no settings row there is no limit, not no sessions.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn with_no_settings_row_there_is_no_limit(pool: PgPool) {
    let state = test_state(pool.clone());
    let alice = person(&pool, "alice").await;
    let tokens = sign_in(&pool, alice, "alice").await;
    signed_in_days_ago(&pool, tokens.session_id, 400).await;
    sqlx::query("DELETE FROM instance_settings")
        .execute(&pool)
        .await
        .expect("settings removed");
    assert!(settings_shown(&state, &refresh(&tokens), "alice").await);
    assert!(settings_shown(&state, &access(&tokens), "alice").await);
}

/// An API refresh started while an administrator is changing the limit
/// waits for the change and then reads it: the session the new limit ends
/// is not rotated into a successor, so removing the limit later brings
/// nothing back.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn an_api_refresh_during_a_limit_change_reads_the_new_limit(pool: PgPool) {
    let alice = person(&pool, "alice").await;
    let tokens = sign_in(&pool, alice, "alice").await;
    signed_in_days_ago(&pool, tokens.session_id, 10).await;

    // The change as the settings form makes it, held open.
    let mut change = pool.begin().await.expect("a transaction");
    sqlx::query("SELECT session_max_age_days FROM instance_settings FOR UPDATE")
        .execute(&mut *change)
        .await
        .expect("the settings row held");
    let refreshing = tokio::spawn({
        let (pool, token, config) = (pool.clone(), tokens.refresh_token.clone(), session_config());
        async move { noombat_identity::session::refresh_session(&pool, &config, &token).await }
    });
    // Until the refresh queues behind the change, or has already finished.
    for _ in 0..250 {
        let queued: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity \
             WHERE datname = current_database() AND wait_event_type = 'Lock'",
        )
        .fetch_one(&pool)
        .await
        .expect("activity readable");
        if queued > 0 || refreshing.is_finished() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    sqlx::query("UPDATE instance_settings SET session_max_age_days = 7")
        .execute(&mut *change)
        .await
        .expect("limit set");
    sqlx::query(
        "UPDATE sessions SET revoked_at = now() \
         WHERE revoked_at IS NULL AND created_at + interval '7 days' <= now()",
    )
    .execute(&mut *change)
    .await
    .expect("over-age sessions revoked");
    change.commit().await.expect("the change committed");

    let refreshed = refreshing.await.expect("the refresh ran");
    assert!(
        matches!(refreshed, Err(noombat_core::error::NoombatError::Forbidden)),
        "the refresh read the limit from before the change: {refreshed:?}"
    );
    set_limit(&pool, 0).await;
    assert_eq!(live_rows(&pool, alice).await, 0, "a session came back");
}

// ..... The API's refresh from a browser holding a session .....

async fn api_refresh(state: &AppState, cookies: &str, refresh_token: &str) -> Response<Body> {
    send(
        state,
        "POST",
        "/api/v1/auth/refresh",
        &[("cookie", cookies), ("content-type", "application/json")],
        Body::from(serde_json::json!({ "refresh_token": refresh_token }).to_string()),
    )
    .await
}

/// A refresh token that is refused, unknown or already ended, ends nothing
/// the browser holds.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn a_refused_refresh_leaves_the_browsers_session_standing(pool: PgPool) {
    let state = test_state(pool.clone());
    let alice = person(&pool, "alice").await;
    let bob = person(&pool, "bob").await;
    let held = sign_in(&pool, alice, "alice").await;
    let ended = sign_in(&pool, bob, "bob").await;
    noombat_identity::session::revoke_session(&pool, &ended.refresh_token)
        .await
        .expect("Bob signed out");
    for presented in ["not-a-token", ended.refresh_token.as_str()] {
        for cookies in [both(&held), refresh(&held)] {
            let response = api_refresh(&state, &cookies, presented).await;
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
            assert_eq!(
                live_rows(&pool, alice).await,
                1,
                "a refused refresh ended the session the browser held"
            );
        }
    }
    assert!(settings_shown(&state, &both(&held), "alice").await);
}

/// A refresh holding another session's cookies ends that session once the
/// token presented is rotated; one holding its own session's cookies keeps
/// that session, and its new tokens work. Neither answer may be cached.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn a_refresh_ends_another_held_session_and_keeps_its_own(pool: PgPool) {
    let state = test_state(pool.clone());
    let alice = person(&pool, "alice").await;
    let bob = person(&pool, "bob").await;
    let held = sign_in(&pool, alice, "alice").await;
    let presented = sign_in(&pool, bob, "bob").await;
    let response = api_refresh(&state, &both(&held), &presented.refresh_token).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("private, no-store")
    );
    assert_eq!(live_rows(&pool, alice).await, 0, "Alice's session stands");
    assert_eq!(live_rows(&pool, bob).await, 1);

    let own = sign_in(&pool, alice, "alice").await;
    let response = api_refresh(&state, &both(&own), &own.refresh_token).await;
    assert_eq!(response.status(), StatusCode::OK);
    let browser = after(&both(&own), &set_cookies(&response));
    assert_eq!(
        live_rows(&pool, alice).await,
        1,
        "the refresh ended its own session"
    );
    assert!(settings_shown(&state, &browser, "alice").await);
}
