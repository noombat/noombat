// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

//! The two-factor code step every sign-in by an account with two-factor
//! finishes at: the pending sign-in's cookie, the shared code page, and
//! its endpoint; the password form's way there; and the limit on wrong
//! codes.

use axum::body::Body;
use axum::http::{Request, Response, StatusCode, header};
use noombat_api::build_router;
use noombat_api::rate_limit::FallbackRateLimiter;
use noombat_api::state::AppState;
use noombat_federation::nodeinfo::NodeInfoFeatures;
use noombat_identity::session::{
    PENDING_SIGN_IN_SECS, SessionConfig, SessionContext, SessionTokens,
};
use noombat_identity::totp::{FREE_CODES, STOP_AFTER};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

const DOMAIN: &str = "noombat.example";
const JWT_SECRET: &str = "test-secret-that-is-at-least-32-bytes-long";
const KEY: &str = "abababababababababababababababababababababababababababababababab";
const CODE_PAGE: &str = "/auth/sign-in/code";
const ENDPOINT: &str = "/api/v1/auth/sign-in/code";

// ..... Fixtures .....

fn session_config() -> SessionConfig {
    SessionConfig {
        jwt_secret: JWT_SECRET.to_owned(),
        domain: DOMAIN.to_owned(),
        access_ttl_secs: 900,
        refresh_ttl_secs: 2_592_000,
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

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("the clock reads after 1970")
        .as_secs()
}

/// The code `steps` 30-second steps from now: HMAC-SHA-1, six digits.
fn code(secret_base32: &str, steps: i64) -> String {
    let secret = totp_rs::Secret::try_from_base32(secret_base32).expect("a base32 secret");
    totp_rs::Builder::new()
        .with_algorithm(totp_rs::Algorithm::SHA1)
        .with_digits(6)
        .with_step_duration(30)
        .with_secret(secret)
        .build()
        .expect("the instance's TOTP parameters are valid")
        .generate((now() as i64 + 30 * steps) as u64)
        .to_string()
}

/// A code no step near now gives.
fn wrong(secret_base32: &str) -> String {
    let near: Vec<String> = (-2..=2).map(|s| code(secret_base32, s)).collect();
    (0..1_000_000)
        .map(|n| format!("{n:06}"))
        .find(|c| !near.contains(c))
        .expect("a wrong code")
}

/// Two-factor switched on for `actor_id` with the previous step's code, so
/// the current and the next step's codes each sign in once: its secret
/// and its recovery codes.
async fn enrolled(pool: &PgPool, actor_id: Uuid, username: &str) -> (String, Vec<String>) {
    let enrolment = noombat_identity::totp::enrol_totp(pool, actor_id, username, DOMAIN)
        .await
        .expect("enrolled");
    let codes =
        noombat_identity::totp::verify_totp(pool, actor_id, &code(&enrolment.secret_base32, -1))
            .await
            .expect("two-factor on");
    (enrolment.secret_base32, codes)
}

/// The pending sign-in cookie for `actor_id`, as a first factor leaves it.
async fn pending(pool: &PgPool, actor_id: Uuid, username: &str) -> String {
    let enrolment = noombat_identity::totp::enrolment(pool, actor_id)
        .await
        .expect("enrolment readable")
        .expect("enrolled");
    let token = noombat_identity::session::issue_pending_sign_in(
        &session_config(),
        actor_id,
        username,
        &enrolment,
    )
    .expect("pending sign-in issued");
    format!("__Host-noombat_pending={token}")
}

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

/// The code page's form, posted holding `cookies`, from `site`.
async fn post_code(
    state: &AppState,
    cookies: &str,
    code: &str,
    site: Option<&str>,
) -> Response<Body> {
    let mut headers = vec![
        ("cookie", cookies),
        ("content-type", "application/x-www-form-urlencoded"),
    ];
    if let Some(site) = site {
        headers.push(("sec-fetch-site", site));
    }
    let body = format!("code={}", code.replace(' ', "+"));
    send(state, "POST", ENDPOINT, &headers, Body::from(body)).await
}

async fn text(response: Response<Body>) -> String {
    let bytes = axum::body::to_bytes(response.into_body(), 4 * 1024 * 1024)
        .await
        .expect("body read");
    String::from_utf8_lossy(&bytes).into_owned()
}

fn set_cookies(response: &Response<Body>) -> Vec<String> {
    response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().expect("an ASCII cookie").to_owned())
        .collect()
}

fn set_cookie<'a>(set: &'a [String], name: &str) -> Option<&'a str> {
    set.iter()
        .map(String::as_str)
        .find(|c| c.starts_with(&format!("{name}=")))
}

/// Whether `response` sets `name` to a value, rather than clearing it.
fn sets(response: &Response<Body>, name: &str) -> bool {
    set_cookie(&set_cookies(response), name).is_some_and(|c| {
        !c.starts_with(&format!("{name};"))
            && !c.starts_with(&format!("{name}=;"))
            && !c.contains("Max-Age=0")
    })
}

fn clears(response: &Response<Body>, name: &str) -> bool {
    set_cookie(&set_cookies(response), name).is_some_and(|c| c.contains("Max-Age=0"))
}

fn location(response: &Response<Body>) -> Option<&str> {
    response
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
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

async fn rows(pool: &PgPool, actor_id: Uuid) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM sessions WHERE actor_id = $1")
        .bind(actor_id)
        .fetch_one(pool)
        .await
        .expect("sessions countable")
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

async fn failed_codes(pool: &PgPool, actor_id: Uuid) -> i32 {
    sqlx::query_scalar("SELECT failed_codes FROM totp_secrets WHERE actor_id = $1")
        .bind(actor_id)
        .fetch_one(pool)
        .await
        .expect("counter readable")
}

/// Move the last wrong code back past any wait.
async fn wait_out(pool: &PgPool, actor_id: Uuid) {
    sqlx::query(
        "UPDATE totp_secrets SET failed_at = now() - interval '2 hours' WHERE actor_id = $1",
    )
    .bind(actor_id)
    .execute(pool)
    .await
    .expect("wait passed");
}

/// Whether the settings page, loaded holding `cookies`, is `username`'s.
async fn settings_shown(state: &AppState, cookies: &str, username: &str) -> bool {
    let response = send(
        state,
        "GET",
        "/settings",
        &[("cookie", cookies)],
        Body::empty(),
    )
    .await;
    response.status() == StatusCode::OK && {
        let page = text(response).await;
        page.contains(r#"action="/api/v1/auth/logout""#) && page.contains(&format!("@{username}"))
    }
}

async fn login(state: &AppState, username: &str, key: &str, code: Option<&str>) -> Response<Body> {
    let mut body = serde_json::json!({ "username": username, "auth_key": key });
    if let Some(code) = code {
        body["totp_code"] = serde_json::Value::from(code);
    }
    send(
        state,
        "POST",
        "/api/v1/auth/login",
        &[("content-type", "application/json")],
        Body::from(body.to_string()),
    )
    .await
}

// ..... The code endpoint .....

/// The right code signs the browser in: 303 to `/`, both session cookies,
/// the pending sign-in cleared, nothing cached, one row, and the sign-in
/// recorded.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn the_right_code_signs_the_browser_in(pool: PgPool) {
    let state = test_state(pool.clone());
    let alice = person(&pool, "alice").await;
    let (secret, _) = enrolled(&pool, alice, "alice").await;
    let cookies = pending(&pool, alice, "alice").await;

    let response = post_code(&state, &cookies, &code(&secret, 0), Some("same-origin")).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&response), Some("/"));
    assert!(sets(&response, "__Host-noombat_session"));
    assert!(sets(&response, "__Host-noombat_refresh"));
    assert!(clears(&response, "__Host-noombat_pending"));
    assert_eq!(
        response
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("private, no-store")
    );
    assert_eq!(rows(&pool, alice).await, 1);
    let signed_in: bool = sqlx::query_scalar(
        "SELECT last_sign_in_at > now() - interval '1 minute' FROM actors WHERE id = $1",
    )
    .bind(alice)
    .fetch_one(&pool)
    .await
    .expect("actor readable");
    assert!(signed_in);
    let browser = after(&cookies, &set_cookies(&response));
    assert!(settings_shown(&state, &browser, "alice").await);
}

/// A wrong code asks again, keeping the pending sign-in; the page then
/// says so, tied to the input; the right code still works.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn a_wrong_code_asks_again(pool: PgPool) {
    let state = test_state(pool.clone());
    let alice = person(&pool, "alice").await;
    let (secret, _) = enrolled(&pool, alice, "alice").await;
    let cookies = pending(&pool, alice, "alice").await;

    let response = post_code(&state, &cookies, &wrong(&secret), Some("same-origin")).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&response), Some("/auth/sign-in/code?error=wrong"));
    assert!(
        set_cookies(&response).is_empty(),
        "the pending sign-in changed"
    );
    assert_eq!(rows(&pool, alice).await, 0);

    let page = send(
        &state,
        "GET",
        "/auth/sign-in/code?error=wrong",
        &[("cookie", &cookies)],
        Body::empty(),
    )
    .await;
    let page = text(page).await;
    assert!(page.contains(r#"id="code-error" role="alert""#), "{page}");
    assert!(page.contains(r#"aria-invalid="true" aria-describedby="code-error""#));

    let response = post_code(&state, &cookies, &code(&secret, 0), Some("same-origin")).await;
    assert_eq!(location(&response), Some("/"));
}

/// No pending cookie, or two, is refused with the start-again page.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn a_code_without_its_pending_sign_in_is_refused(pool: PgPool) {
    let state = test_state(pool.clone());
    let alice = person(&pool, "alice").await;
    let (secret, _) = enrolled(&pool, alice, "alice").await;
    let one = pending(&pool, alice, "alice").await;
    for cookies in [String::new(), format!("{one}; {one}")] {
        let response = post_code(&state, &cookies, &code(&secret, 0), Some("same-origin")).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(clears(&response, "__Host-noombat_pending"));
        assert!(!sets(&response, "__Host-noombat_session"));
    }
    assert_eq!(rows(&pool, alice).await, 0);
}

/// A code from another site, a sibling subdomain, or a request saying
/// nothing of where it came from is refused before anything is checked.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn a_code_from_elsewhere_is_refused(pool: PgPool) {
    let state = test_state(pool.clone());
    let alice = person(&pool, "alice").await;
    let (secret, _) = enrolled(&pool, alice, "alice").await;
    let cookies = pending(&pool, alice, "alice").await;
    for site in [Some("cross-site"), Some("same-site"), None] {
        let response = post_code(&state, &cookies, &code(&secret, 0), site).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{site:?}");
        assert!(!sets(&response, "__Host-noombat_session"), "{site:?}");
    }
    assert_eq!(rows(&pool, alice).await, 0);
    assert_eq!(
        failed_codes(&pool, alice).await,
        0,
        "a refused post counted"
    );
}

/// A pending sign-in is no session, as the session cookie or as a bearer;
/// an access token is no pending sign-in.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn a_pending_sign_in_is_no_session(pool: PgPool) {
    let state = test_state(pool.clone());
    let alice = person(&pool, "alice").await;
    let (secret, _) = enrolled(&pool, alice, "alice").await;
    let cookies = pending(&pool, alice, "alice").await;
    let token = cookies.trim_start_matches("__Host-noombat_pending=");
    assert!(!settings_shown(&state, &format!("__Host-noombat_session={token}"), "alice").await);
    let bearer = format!("Bearer {token}");
    let response = send(
        &state,
        "GET",
        "/settings",
        &[("authorization", &bearer)],
        Body::empty(),
    )
    .await;
    assert_ne!(response.status(), StatusCode::OK);

    let bob = person(&pool, "bob").await;
    let session = noombat_identity::session::create_session(
        &pool,
        &session_config(),
        bob,
        "bob",
        noombat_core::actor::InstanceRole::User,
        SessionContext::sign_in(),
    )
    .await
    .expect("bob signed in");
    let as_pending = format!("__Host-noombat_pending={}", session.access_token);
    let response = post_code(&state, &as_pending, &code(&secret, 0), Some("same-origin")).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let page = send(
        &state,
        "GET",
        CODE_PAGE,
        &[("cookie", &as_pending)],
        Body::empty(),
    )
    .await;
    assert_eq!(location(&page), Some("/auth/login"));
}

/// The pending cookie `cookies` holds, signed again with the instance's
/// secret after its times are moved back `secs` seconds; every other claim
/// is kept.
fn issued_earlier(cookies: &str, secs: i64) -> String {
    use base64::Engine as _;
    use hmac::{KeyInit, Mac};
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let token = cookies.trim_start_matches("__Host-noombat_pending=");
    let (head, rest) = token.split_once('.').expect("a pending sign-in is a JWT");
    let body = rest.split('.').next().expect("a JWT has claims");
    let mut claims: serde_json::Value =
        serde_json::from_slice(&b64.decode(body).expect("base64url claims")).expect("JSON claims");
    for time in ["iat", "exp"] {
        let at = claims[time].as_i64().expect("a numeric time");
        claims[time] = serde_json::Value::from(at - secs);
    }
    let signed = format!("{head}.{}", b64.encode(claims.to_string()));
    let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(JWT_SECRET.as_bytes())
        .expect("HMAC accepts a key of any length");
    mac.update(signed.as_bytes());
    let signature = b64.encode(mac.finalize().into_bytes());
    format!("__Host-noombat_pending={signed}.{signature}")
}

/// A pending sign-in past its lifetime is refused: the page sends the
/// browser to the login page, and the endpoint clears the cookie, checks
/// no code and signs nobody in.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn a_lapsed_pending_sign_in_is_refused(pool: PgPool) {
    let state = test_state(pool.clone());
    let alice = person(&pool, "alice").await;
    let (secret, _) = enrolled(&pool, alice, "alice").await;
    let cookies = pending(&pool, alice, "alice").await;
    let page = |cookies: String| {
        let state = state.clone();
        async move {
            send(
                &state,
                "GET",
                CODE_PAGE,
                &[("cookie", &cookies)],
                Body::empty(),
            )
            .await
        }
    };

    let resigned = page(issued_earlier(&cookies, 0)).await;
    assert_eq!(
        resigned.status(),
        StatusCode::OK,
        "signed again unchanged, the pending sign-in reads"
    );

    let lapsed = issued_earlier(&cookies, PENDING_SIGN_IN_SECS + 1);
    assert_eq!(location(&page(lapsed.clone()).await), Some("/auth/login"));
    let response = post_code(&state, &lapsed, &code(&secret, 0), Some("same-origin")).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(clears(&response, "__Host-noombat_pending"));
    assert!(!sets(&response, "__Host-noombat_session"));
    assert_eq!(rows(&pool, alice).await, 0);
    assert_eq!(
        failed_codes(&pool, alice).await,
        0,
        "a lapsed sign-in's code was checked"
    );
}

/// After the free codes, each wrong code makes the next try wait: 429 with
/// Retry-After and no row; another account is unaffected; once the wait
/// has passed one more try is taken; the right code resets the count.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn wrong_codes_make_the_next_try_wait(pool: PgPool) {
    let state = test_state(pool.clone());
    let alice = person(&pool, "alice").await;
    let bob = person(&pool, "bob").await;
    let (secret, _) = enrolled(&pool, alice, "alice").await;
    let (bobs, _) = enrolled(&pool, bob, "bob").await;
    let cookies = pending(&pool, alice, "alice").await;

    for _ in 0..FREE_CODES {
        let response = post_code(&state, &cookies, &wrong(&secret), Some("same-origin")).await;
        assert_eq!(location(&response), Some("/auth/sign-in/code?error=wrong"));
    }
    let response = post_code(&state, &cookies, &code(&secret, 0), Some("same-origin")).await;
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    let retry: i64 = response
        .headers()
        .get(header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok())
        .expect("a Retry-After");
    assert!((1..=60).contains(&retry), "{retry}");
    assert!(clears(&response, "__Host-noombat_pending"));
    assert_eq!(rows(&pool, alice).await, 0);

    let bobs_pending = pending(&pool, bob, "bob").await;
    let response = post_code(&state, &bobs_pending, &code(&bobs, 0), Some("same-origin")).await;
    assert_eq!(location(&response), Some("/"), "another account waited");

    wait_out(&pool, alice).await;
    let response = post_code(&state, &cookies, &code(&secret, 0), Some("same-origin")).await;
    assert_eq!(location(&response), Some("/"));
    assert_eq!(failed_codes(&pool, alice).await, 0);
}

/// After the last wrong code allowed, authenticator codes are refused with
/// the stop page; a recovery code is still the way in.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn code_entry_stops_after_twenty_wrong_codes(pool: PgPool) {
    let state = test_state(pool.clone());
    let alice = person(&pool, "alice").await;
    let (secret, recovery) = enrolled(&pool, alice, "alice").await;
    let cookies = pending(&pool, alice, "alice").await;
    sqlx::query("UPDATE totp_secrets SET failed_codes = $2 WHERE actor_id = $1")
        .bind(alice)
        .bind(STOP_AFTER - 1)
        .execute(&pool)
        .await
        .expect("counter set");
    wait_out(&pool, alice).await;
    let response = post_code(&state, &cookies, &wrong(&secret), Some("same-origin")).await;
    assert_eq!(location(&response), Some("/auth/sign-in/code?error=wrong"));
    assert_eq!(failed_codes(&pool, alice).await, STOP_AFTER);

    wait_out(&pool, alice).await;
    let response = post_code(&state, &cookies, &code(&secret, 0), Some("same-origin")).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(text(response).await.contains("recovery code"));
    assert_eq!(rows(&pool, alice).await, 0);

    let cookies = pending(&pool, alice, "alice").await;
    let response = post_code(&state, &cookies, &recovery[0], Some("same-origin")).await;
    assert_eq!(
        location(&response),
        Some("/"),
        "a recovery code was refused"
    );
    assert_eq!(failed_codes(&pool, alice).await, 0);
}

/// A recovery code signs in once.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn a_recovery_code_signs_in_once(pool: PgPool) {
    let state = test_state(pool.clone());
    let alice = person(&pool, "alice").await;
    let (_, recovery) = enrolled(&pool, alice, "alice").await;
    let response = post_code(
        &state,
        &pending(&pool, alice, "alice").await,
        &recovery[3].to_uppercase(),
        Some("same-origin"),
    )
    .await;
    assert_eq!(location(&response), Some("/"));
    let response = post_code(
        &state,
        &pending(&pool, alice, "alice").await,
        &recovery[3],
        Some("same-origin"),
    )
    .await;
    assert_eq!(location(&response), Some("/auth/sign-in/code?error=wrong"));
    assert_eq!(rows(&pool, alice).await, 1);
}

/// A code works once: a second use asks for the next one, with no second
/// row.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn a_code_works_once(pool: PgPool) {
    let state = test_state(pool.clone());
    let alice = person(&pool, "alice").await;
    let (secret, _) = enrolled(&pool, alice, "alice").await;
    let first = post_code(
        &state,
        &pending(&pool, alice, "alice").await,
        &code(&secret, 0),
        Some("same-origin"),
    )
    .await;
    assert_eq!(location(&first), Some("/"));
    let again = post_code(
        &state,
        &pending(&pool, alice, "alice").await,
        &code(&secret, 0),
        Some("same-origin"),
    )
    .await;
    assert_eq!(location(&again), Some("/auth/sign-in/code?error=used"));
    assert_eq!(rows(&pool, alice).await, 1);
}

/// A pending sign-in that has been used starts nothing, even with the next
/// step's code.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn a_used_pending_sign_in_starts_nothing(pool: PgPool) {
    let state = test_state(pool.clone());
    let alice = person(&pool, "alice").await;
    let (secret, _) = enrolled(&pool, alice, "alice").await;
    let cookies = pending(&pool, alice, "alice").await;
    let first = post_code(&state, &cookies, &code(&secret, 0), Some("same-origin")).await;
    assert_eq!(location(&first), Some("/"));
    let again = post_code(&state, &cookies, &code(&secret, 1), Some("same-origin")).await;
    assert_eq!(again.status(), StatusCode::FORBIDDEN);
    assert!(clears(&again, "__Host-noombat_pending"));
    assert_eq!(rows(&pool, alice).await, 1);
}

/// An account suspended after its pending sign-in gets nothing for the
/// right code.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn a_suspended_account_gets_nothing_at_the_code_step(pool: PgPool) {
    let state = test_state(pool.clone());
    let alice = person(&pool, "alice").await;
    let (secret, _) = enrolled(&pool, alice, "alice").await;
    let cookies = pending(&pool, alice, "alice").await;
    sqlx::query("UPDATE actors SET actor_status = 'suspended' WHERE id = $1")
        .bind(alice)
        .execute(&pool)
        .await
        .expect("suspended");
    let response = post_code(&state, &cookies, &code(&secret, 0), Some("same-origin")).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(clears(&response, "__Host-noombat_pending"));
    assert!(!sets(&response, "__Host-noombat_session"));
    assert_eq!(rows(&pool, alice).await, 0);
}

/// The code step ends the session the browser held, by either of its
/// cookies, and leaves both naming the new one.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn the_code_step_ends_the_session_the_browser_held(pool: PgPool) {
    let state = test_state(pool.clone());
    let alice = person(&pool, "alice").await;
    let bob = person(&pool, "bob").await;
    let (secret, _) = enrolled(&pool, bob, "bob").await;
    for (round, held_access) in [(0, true), (1, false)] {
        let held: SessionTokens = noombat_identity::session::create_session(
            &pool,
            &session_config(),
            alice,
            "alice",
            noombat_core::actor::InstanceRole::User,
            SessionContext::sign_in(),
        )
        .await
        .expect("alice signed in");
        let mut cookies = format!(
            "__Host-noombat_refresh={}; {}",
            held.refresh_token,
            pending(&pool, bob, "bob").await
        );
        if held_access {
            cookies = format!("__Host-noombat_session={}; {cookies}", held.access_token);
        }
        let response =
            post_code(&state, &cookies, &code(&secret, round), Some("same-origin")).await;
        assert_eq!(location(&response), Some("/"), "round {round}");
        assert_eq!(live_rows(&pool, alice).await, 0, "round {round}");
        let browser = after(&cookies, &set_cookies(&response));
        assert!(
            settings_shown(&state, &browser, "bob").await,
            "round {round}"
        );
        let only_refresh: String = browser
            .split("; ")
            .filter(|c| c.starts_with("__Host-noombat_refresh="))
            .collect();
        assert!(
            settings_shown(&state, &only_refresh, "bob").await,
            "round {round}"
        );
    }
}

/// The code page names whose sign-in it finishes, is never cached, renders
/// signed out whatever the browser holds, sends a browser without a
/// pending sign-in to the login page, and writes nothing.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn the_code_page_shows_whose_sign_in_it_finishes(pool: PgPool) {
    let state = test_state(pool.clone());
    let alice = person(&pool, "alice").await;
    let bob = person(&pool, "bob").await;
    enrolled(&pool, alice, "alice").await;
    let held = noombat_identity::session::create_session(
        &pool,
        &session_config(),
        bob,
        "bob",
        noombat_core::actor::InstanceRole::User,
        SessionContext::sign_in(),
    )
    .await
    .expect("bob signed in");
    let cookies = format!(
        "__Host-noombat_session={}; __Host-noombat_refresh={}; {}",
        held.access_token,
        held.refresh_token,
        pending(&pool, alice, "alice").await
    );
    let response = send(
        &state,
        "GET",
        CODE_PAGE,
        &[("cookie", &cookies)],
        Body::empty(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert!(set_cookies(&response).is_empty(), "the page set a cookie");
    let page = text(response).await;
    assert!(page.contains("@alice"));
    assert!(page.contains(r#"action="/api/v1/auth/sign-in/code""#));
    assert!(page.contains(r#"autocomplete="one-time-code""#));
    assert!(
        !page.contains(r#"action="/api/v1/auth/logout""#),
        "rendered signed in"
    );
    assert!(!page.contains("@bob"));

    let response = send(&state, "GET", CODE_PAGE, &[], Body::empty()).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&response), Some("/auth/login"));
    assert_eq!(rows(&pool, alice).await, 0);
    assert_eq!(failed_codes(&pool, alice).await, 0);
}

/// A code-step sign-in renews like any other.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn a_code_step_sign_in_renews_like_any_other(pool: PgPool) {
    let state = test_state(pool.clone());
    let alice = person(&pool, "alice").await;
    let (secret, _) = enrolled(&pool, alice, "alice").await;
    let response = post_code(
        &state,
        &pending(&pool, alice, "alice").await,
        &code(&secret, 0),
        Some("same-origin"),
    )
    .await;
    let refresh: String = after("", &set_cookies(&response))
        .split("; ")
        .filter(|c| c.starts_with("__Host-noombat_refresh="))
        .collect();
    assert!(settings_shown(&state, &refresh, "alice").await);
}

/// A code typed with a space is accepted.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn a_code_with_a_space_is_accepted(pool: PgPool) {
    let state = test_state(pool.clone());
    let alice = person(&pool, "alice").await;
    let (secret, _) = enrolled(&pool, alice, "alice").await;
    let current = code(&secret, 0);
    let spaced = format!("{} {}", &current[..3], &current[3..]);
    let response = post_code(
        &state,
        &pending(&pool, alice, "alice").await,
        &spaced,
        Some("same-origin"),
    )
    .await;
    assert_eq!(location(&response), Some("/"));
}

// ..... The password form .....

/// A password without its code gets 400 TOTP_REQUIRED and the pending
/// cookie, which the code page reads; no session, no row.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn a_password_without_its_code_leads_to_the_code_page(pool: PgPool) {
    let state = test_state(pool.clone());
    let alice = person(&pool, "alice").await;
    let (secret, _) = enrolled(&pool, alice, "alice").await;
    let response = login(&state, "alice", KEY, None).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(sets(&response, "__Host-noombat_pending"));
    assert!(!sets(&response, "__Host-noombat_session"));
    let browser = after("", &set_cookies(&response));
    let json: serde_json::Value = serde_json::from_str(&text(response).await).expect("json");
    assert_eq!(json["noombat:errorCode"], "TOTP_REQUIRED");
    assert_eq!(rows(&pool, alice).await, 0);

    let page = send(
        &state,
        "GET",
        CODE_PAGE,
        &[("cookie", &browser)],
        Body::empty(),
    )
    .await;
    assert_eq!(page.status(), StatusCode::OK);
    let response = post_code(&state, &browser, &code(&secret, 0), Some("same-origin")).await;
    assert_eq!(location(&response), Some("/"));
}

/// A wrong password starts no code step.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn a_wrong_password_starts_no_code_step(pool: PgPool) {
    let state = test_state(pool.clone());
    let alice = person(&pool, "alice").await;
    enrolled(&pool, alice, "alice").await;
    let response = login(&state, "alice", &"cd".repeat(32), None).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(set_cookies(&response).is_empty());
}

/// An API client sending its code with the password signs in at once; a
/// wrong one is refused and counted with the code page's.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn an_api_login_with_its_code_signs_in_at_once(pool: PgPool) {
    let state = test_state(pool.clone());
    let alice = person(&pool, "alice").await;
    let (secret, _) = enrolled(&pool, alice, "alice").await;
    let refused = login(&state, "alice", KEY, Some(&wrong(&secret))).await;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert_eq!(failed_codes(&pool, alice).await, 1);
    let response = login(&state, "alice", KEY, Some(&code(&secret, 0))).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(sets(&response, "__Host-noombat_refresh"));
    assert_eq!(rows(&pool, alice).await, 1);
    assert_eq!(failed_codes(&pool, alice).await, 0);
}

/// Codes sent with the password and on the code page count toward one
/// limit.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn login_codes_count_toward_the_same_counter(pool: PgPool) {
    let state = test_state(pool.clone());
    let alice = person(&pool, "alice").await;
    let (secret, _) = enrolled(&pool, alice, "alice").await;
    for _ in 0..FREE_CODES {
        login(&state, "alice", KEY, Some(&wrong(&secret))).await;
    }
    let response = post_code(
        &state,
        &pending(&pool, alice, "alice").await,
        &code(&secret, 0),
        Some("same-origin"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    let response = login(&state, "alice", KEY, Some(&code(&secret, 0))).await;
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(response.headers().contains_key(header::RETRY_AFTER));
}

/// When two-factor cannot be read, the password signs nobody in.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn the_enrolment_read_failing_refuses_a_password_sign_in(pool: PgPool) {
    let state = test_state(pool.clone());
    let alice = person(&pool, "alice").await;
    enrolled(&pool, alice, "alice").await;
    sqlx::query("ALTER TABLE totp_secrets RENAME TO gone")
        .execute(&pool)
        .await
        .expect("table renamed");
    let response = login(&state, "alice", KEY, None).await;
    assert!(!response.status().is_success());
    assert!(set_cookies(&response).is_empty());
    assert_eq!(rows(&pool, alice).await, 0);
}
