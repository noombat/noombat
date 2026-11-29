// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

//! Two-factor enrolment as the page at `/auth/totp` performs it.
//!
//! Loading the page enrols a fresh secret and shows it. The page's form then
//! posts the six-digit code to `/api/v1/auth/totp/verify` through htmx, which
//! encodes it as `application/x-www-form-urlencoded`, and the session rides
//! in the cookie. The handler has to accept that request as the page sends it.
//! Once enabled, the page's Disable form turns it off and is told so.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use noombat_api::build_router;
use noombat_api::cookie::COOKIE_NAME;
use noombat_api::rate_limit::FallbackRateLimiter;
use noombat_api::state::AppState;
use noombat_federation::nodeinfo::NodeInfoFeatures;
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

const DOMAIN: &str = "noombat.example";
const JWT_SECRET: &str = "test-secret-that-is-at-least-32-bytes-long";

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
        session_config: Some(noombat_identity::session::SessionConfig {
            jwt_secret: JWT_SECRET.to_owned(),
            domain: DOMAIN.to_owned(),
            access_ttl_secs: 900,
            refresh_ttl_secs: 2_592_000,
        }),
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

async fn insert_person(pool: &PgPool, username: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO actors (actor_type, ap_id, username, domain, public_key_pem, is_local) \
         VALUES ('individual', $1, $2, $3, 'KEY', TRUE) RETURNING id",
    )
    .bind(format!("https://{DOMAIN}/users/{username}"))
    .bind(username)
    .bind(DOMAIN)
    .fetch_one(pool)
    .await
    .expect("person fixture")
}

/// The `Cookie` header a signed-in browser sends with every request.
async fn session_cookie(pool: &PgPool, actor_id: Uuid, username: &str) -> String {
    let token = noombat_identity::session::create_session(
        pool,
        &noombat_identity::session::SessionConfig {
            jwt_secret: JWT_SECRET.to_owned(),
            domain: DOMAIN.to_owned(),
            access_ttl_secs: 900,
            refresh_ttl_secs: 2_592_000,
        },
        actor_id,
        username,
        noombat_core::actor::InstanceRole::User,
        noombat_identity::session::SessionContext::sign_in(),
    )
    .await
    .expect("session created")
    .access_token;
    format!("{COOKIE_NAME}={token}")
}

/// The CSRF token of the session a cookie names, masked as that session's
/// pages carry it: a write the cookie authenticates must send it.
async fn csrf_of(pool: &PgPool, cookie: &str) -> String {
    let token = cookie
        .strip_prefix("__Host-noombat_session=")
        .unwrap_or(cookie);
    let config = noombat_identity::session::SessionConfig {
        jwt_secret: JWT_SECRET.to_owned(),
        domain: DOMAIN.to_owned(),
        access_ttl_secs: 900,
        refresh_ttl_secs: 2_592_000,
    };
    let claims = noombat_identity::session::verify_access_token(token, &config)
        .expect("the session's access token verifies");
    let session = Uuid::parse_str(
        claims
            .sid
            .as_deref()
            .expect("the access token names its session"),
    )
    .expect("a session id");
    let token = noombat_identity::session::csrf_token(pool, session)
        .await
        .expect("sessions readable")
        .expect("the session has a CSRF token");
    noombat_identity::session::mask_csrf_token(&token).expect("the token masks")
}

/// The page's set-up form, as a browser posts it: its hidden token field.
async fn start_enrolment(pool: &PgPool, cookie: &str) -> axum::response::Response {
    build_router(test_state(pool.clone()))
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/totp")
                .header("cookie", cookie)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "csrf_token={}",
                    csrf_of(pool, cookie).await
                )))
                .expect("set-up request"),
        )
        .await
        .expect("the router is infallible")
}

/// The TOTP page's HTML.
async fn totp_page(pool: &PgPool, cookie: &str) -> String {
    let response = build_router(test_state(pool.clone()))
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/auth/totp")
                .header("cookie", cookie)
                .body(Body::empty())
                .expect("page request"),
        )
        .await
        .expect("the router is infallible");
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "the enrolment page must load"
    );
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("page body");
    String::from_utf8(bytes.to_vec()).expect("the page is UTF-8")
}

/// The secret a page shows for manual entry, if it shows one.
fn shown_secret(page: &str) -> Option<String> {
    page.split_once("select-all\">")
        .and_then(|(_, rest)| rest.split_once("</code>"))
        .map(|(secret, _)| secret.trim().to_owned())
        .filter(|secret| !secret.is_empty())
}

/// Start enrolment with the page's set-up form, then load the page, which
/// now shows the new secret, and return the secret it shows for manual
/// entry.
async fn open_enrolment_page(pool: &PgPool, cookie: &str) -> String {
    assert_eq!(
        start_enrolment(pool, cookie).await.status(),
        StatusCode::SEE_OTHER,
        "the set-up form must start enrolment and return to the page"
    );
    shown_secret(&totp_page(pool, cookie).await)
        .expect("the page shows the secret for manual entry")
}

/// The request the page's form sends: htmx's headers, its form encoding,
/// and the session cookie.
async fn submit_as_the_page_does(pool: &PgPool, cookie: &str, code: &str) -> StatusCode {
    build_router(test_state(pool.clone()))
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/totp/verify")
                .header("cookie", cookie)
                .header("x-csrf-token", csrf_of(pool, cookie).await)
                .header("hx-request", "true")
                .header("hx-target", "totp-enrolment")
                .header("hx-current-url", format!("https://{DOMAIN}/auth/totp"))
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "csrf_token={}&code={code}",
                    csrf_of(pool, cookie).await
                )))
                .expect("form request"),
        )
        .await
        .expect("the router is infallible")
        .status()
}

async fn submit_as_json(pool: &PgPool, cookie: &str, code: &str) -> StatusCode {
    build_router(test_state(pool.clone()))
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/totp/verify")
                .header("cookie", cookie)
                .header("x-csrf-token", csrf_of(pool, cookie).await)
                .header("content-type", "application/json")
                .body(Body::from(serde_json::json!({ "code": code }).to_string()))
                .expect("JSON request"),
        )
        .await
        .expect("the router is infallible")
        .status()
}

async fn two_factor_enabled(pool: &PgPool, actor_id: Uuid) -> bool {
    sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM totp_secrets WHERE actor_id = $1 AND verified = TRUE)",
    )
    .bind(actor_id)
    .fetch_one(pool)
    .await
    .expect("enrolment readable")
}

// ..... The code an authenticator app shows .....
//
// RFC 6238 with the parameters the instance issues: HMAC-SHA-1, 30-second
// steps, six digits.

fn code_at(secret_base32: &str, unix_time: u64) -> String {
    let secret =
        totp_rs::Secret::try_from_base32(secret_base32).expect("the page shows a base32 secret");
    totp_rs::Builder::new()
        .with_algorithm(totp_rs::Algorithm::SHA1)
        .with_digits(6)
        .with_step_duration(30)
        .with_secret(secret)
        .build()
        .expect("the instance's TOTP parameters are valid")
        .generate(unix_time)
        .to_string()
}

fn current_code(secret_base32: &str) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("the clock reads after 1970")
        .as_secs();
    code_at(secret_base32, now)
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "requires a database; run with --include-ignored"]
async fn the_enrolment_pages_form_post_enables_two_factor(pool: PgPool) {
    // ASCII "12345678901234567890" in base32, with the RFC's codes cut to six.
    for (time, expected) in [
        (59, "287082"),
        (1_111_111_109, "081804"),
        (1_234_567_890, "005924"),
    ] {
        assert_eq!(
            code_at("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", time),
            expected,
            "the test's code generator disagrees with RFC 6238 at t={time}"
        );
    }

    // The same flow sent as JSON first, so the code, the cookie and the page
    // are proved good before the page's own request is sent.
    let control = insert_person(&pool, "json_client").await;
    let control_cookie = session_cookie(&pool, control, "json_client").await;
    let control_secret = open_enrolment_page(&pool, &control_cookie).await;
    assert_eq!(
        submit_as_json(&pool, &control_cookie, &current_code(&control_secret)).await,
        StatusCode::OK,
        "a valid code sent as JSON must be accepted, or the form case proves nothing"
    );
    assert!(
        two_factor_enabled(&pool, control).await,
        "the JSON control must enable two-factor"
    );

    let member = insert_person(&pool, "member").await;
    let cookie = session_cookie(&pool, member, "member").await;
    let secret = open_enrolment_page(&pool, &cookie).await;
    let status = submit_as_the_page_does(&pool, &cookie, &current_code(&secret)).await;

    assert_ne!(
        status,
        StatusCode::UNSUPPORTED_MEDIA_TYPE,
        "the enrolment page's form post is refused"
    );
    assert!(
        status.is_success() || status.is_redirection(),
        "the enrolment form was refused for another reason: {status}"
    );
    assert!(
        two_factor_enabled(&pool, member).await,
        "the enrolment form must enable two-factor"
    );
}

/// How a request to switch two-factor off is sent.
#[derive(Clone, Copy)]
enum Sent {
    /// The settings page's plain form, with its token in a field.
    Page,
    /// An htmx request.
    Htmx,
    /// An API client's DELETE, with the code in JSON.
    Api,
}

/// Switching two-factor off with `code`, sent as `sent` says: the answer's
/// status, body and `Location`.
async fn disable(
    pool: &PgPool,
    cookie: &str,
    sent: Sent,
    code: &str,
) -> (StatusCode, String, Option<String>) {
    let token = csrf_of(pool, cookie).await;
    let request = match sent {
        Sent::Page => Request::builder()
            .method("POST")
            .uri("/api/v1/auth/totp/disable")
            .header("cookie", cookie)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(format!("csrf_token={token}&code={code}"))),
        Sent::Htmx => Request::builder()
            .method("POST")
            .uri("/api/v1/auth/totp/disable")
            .header("cookie", cookie)
            .header("x-csrf-token", token)
            .header("hx-request", "true")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(format!("code={code}"))),
        Sent::Api => Request::builder()
            .method("DELETE")
            .uri("/api/v1/auth/totp")
            .header("cookie", cookie)
            .header("x-csrf-token", token)
            .header("content-type", "application/json")
            .body(Body::from(serde_json::json!({ "code": code }).to_string())),
    };
    let response = build_router(test_state(pool.clone()))
        .oneshot(request.expect("disable request"))
        .await
        .expect("the router is infallible");
    let status = response.status();
    let location = response
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("answer body");
    (
        status,
        String::from_utf8_lossy(&bytes).into_owned(),
        location,
    )
}

/// The TOTP page at `uri`, as the signed-in browser loads it.
async fn totp_page_at(pool: &PgPool, cookie: &str, uri: &str) -> String {
    let response = build_router(test_state(pool.clone()))
        .oneshot(
            Request::builder()
                .uri(uri)
                .header("cookie", cookie)
                .body(Body::empty())
                .expect("page request"),
        )
        .await
        .expect("the router is infallible");
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("page body");
    String::from_utf8_lossy(&bytes).into_owned()
}

/// The code of the step after the current one, which a code just accepted
/// leaves usable.
fn next_code(secret_base32: &str) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("the clock reads after 1970")
        .as_secs();
    code_at(secret_base32, now + 30)
}

/// The page shown to a member with two-factor enabled.
async fn enabled_page(pool: &PgPool, cookie: &str) -> String {
    let response = build_router(test_state(pool.clone()))
        .oneshot(
            Request::builder()
                .uri("/auth/totp")
                .header("cookie", cookie)
                .body(Body::empty())
                .expect("page request"),
        )
        .await
        .expect("the router is infallible");
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("page body");
    String::from_utf8_lossy(&bytes).into_owned()
}

/// The page's Disable form, a plain form with a current code, goes back to
/// the page, which says two-factor is now disabled; an htmx request is told
/// and announces it; an API client gets 204 and no body.
#[sqlx::test(migrations = "../../migrations")]
#[ignore = "requires a database; run with --include-ignored"]
async fn the_disable_form_says_two_factor_is_disabled(pool: PgPool) {
    let member = insert_person(&pool, "member").await;
    let cookie = session_cookie(&pool, member, "member").await;

    let secret = open_enrolment_page(&pool, &cookie).await;
    assert_eq!(
        submit_as_json(&pool, &cookie, &current_code(&secret)).await,
        StatusCode::OK,
        "two-factor must be enabled first"
    );
    let page = enabled_page(&pool, &cookie).await;
    assert!(
        page.contains(r#"<div id="totp-status">"#)
            && page.contains(r#"<form method="post" action="/api/v1/auth/totp/disable""#)
            && page.contains(r#"name="code""#),
        "the page no longer renders the Disable form this test replays: {page}"
    );

    let (status, _, location) = disable(&pool, &cookie, Sent::Page, &next_code(&secret)).await;
    assert_eq!(
        (status, location.as_deref()),
        (StatusCode::SEE_OTHER, Some("/auth/totp?disable=off"))
    );
    assert!(
        !two_factor_enabled(&pool, member).await,
        "the form must disable two-factor"
    );
    let page = totp_page_at(&pool, &cookie, "/auth/totp?disable=off").await;
    assert!(
        page.contains("Two-factor authentication is disabled."),
        "the page must say that two-factor is disabled"
    );

    let secret = open_enrolment_page(&pool, &cookie).await;
    assert_eq!(
        submit_as_json(&pool, &cookie, &current_code(&secret)).await,
        StatusCode::OK,
        "two-factor must be enabled again"
    );
    let (status, body, _) = disable(&pool, &cookie, Sent::Htmx, &next_code(&secret)).await;
    assert_eq!(
        (
            status,
            body.contains("<p class=\"mb-4\">Two-factor authentication is disabled.</p>"),
            body.contains(concat!(
                r#"<span id="a11y-status" hx-swap-oob="innerHTML">"#,
                "Two-factor authentication is disabled.</span>",
            )),
        ),
        (StatusCode::OK, true, true),
        "an htmx request must be told and announce that two-factor is disabled: {body}"
    );
    assert!(!two_factor_enabled(&pool, member).await);

    let secret = open_enrolment_page(&pool, &cookie).await;
    assert_eq!(
        submit_as_json(&pool, &cookie, &current_code(&secret)).await,
        StatusCode::OK,
        "two-factor must be enabled a third time"
    );
    let (status, body, _) = disable(&pool, &cookie, Sent::Api, &next_code(&secret)).await;
    assert_eq!(
        (status, body),
        (StatusCode::NO_CONTENT, String::new()),
        "an API client must get 204 and no body"
    );
    assert!(
        !two_factor_enabled(&pool, member).await,
        "the API must disable two-factor"
    );
}

/// Loading the TOTP page writes nothing: before set-up it offers the
/// set-up form, and once a secret exists it shows that same secret on
/// every load rather than replacing it.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn loading_the_totp_page_writes_nothing(pool: PgPool) {
    let alice = insert_person(&pool, "alice").await;
    let cookie = session_cookie(&pool, alice, "alice").await;
    let secrets = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM totp_secrets")
            .fetch_one(&pool)
            .await
            .expect("secrets countable")
    };

    let before = totp_page(&pool, &cookie).await;
    totp_page(&pool, &cookie).await;
    assert_eq!(secrets().await, 0, "loading the page made a secret");
    assert!(
        before.contains(r#"action="/auth/totp""#) && shown_secret(&before).is_none(),
        "before set-up the page must offer the set-up form and no secret: {before}"
    );

    let first = open_enrolment_page(&pool, &cookie).await;
    let again = shown_secret(&totp_page(&pool, &cookie).await);
    assert_eq!(
        (secrets().await, again),
        (1, Some(first)),
        "a second load must show the same secret, not replace it"
    );
}

/// Set-up never replaces a verified secret: posted again once two-factor
/// is on, as a second tab still showing the set-up form would, it leaves
/// the secret and its verification as they are.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn set_up_never_replaces_a_verified_secret(pool: PgPool) {
    let alice = insert_person(&pool, "alice").await;
    let cookie = session_cookie(&pool, alice, "alice").await;
    let secret = open_enrolment_page(&pool, &cookie).await;
    assert_eq!(
        submit_as_the_page_does(&pool, &cookie, &current_code(&secret)).await,
        StatusCode::OK,
        "two-factor could not be enabled"
    );
    let stored = || async {
        sqlx::query_as::<_, (String, bool)>(
            "SELECT secret, verified FROM totp_secrets WHERE actor_id = $1",
        )
        .bind(alice)
        .fetch_one(&pool)
        .await
        .expect("secret readable")
    };
    let before = stored().await;

    start_enrolment(&pool, &cookie).await;

    assert_eq!(
        stored().await,
        before,
        "a second set-up replaced the verified secret"
    );
    assert!(before.1, "the secret was not verified to begin with");
}

// ..... What switching two-factor on and off asks for .....

/// Two-factor switched on for `actor_id` with the current code, sent as
/// JSON: the secret, and the recovery codes the answer shows once.
async fn switched_on(pool: &PgPool, cookie: &str) -> (String, Vec<String>) {
    let secret = open_enrolment_page(pool, cookie).await;
    let response = build_router(test_state(pool.clone()))
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/totp/verify")
                .header("cookie", cookie)
                .header("x-csrf-token", csrf_of(pool, cookie).await)
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "code": current_code(&secret) }).to_string(),
                ))
                .expect("JSON request"),
        )
        .await
        .expect("the router is infallible");
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("answer body");
    let json: serde_json::Value = serde_json::from_slice(&bytes).expect("a JSON answer");
    let codes = json["recovery_codes"]
        .as_array()
        .expect("recovery codes")
        .iter()
        .map(|c| c.as_str().expect("a code").to_owned())
        .collect();
    (secret, codes)
}

/// Switching two-factor on spends its code: the same code signs nobody in
/// afterwards. The answer shows ten recovery codes, once; the page's form
/// gets them as a list.
#[sqlx::test(migrations = "../../migrations")]
#[ignore = "requires a database; run with --include-ignored"]
async fn enrolment_spends_its_code_and_shows_the_recovery_codes(pool: PgPool) {
    let member = insert_person(&pool, "member").await;
    let cookie = session_cookie(&pool, member, "member").await;
    let secret = open_enrolment_page(&pool, &cookie).await;
    let code = current_code(&secret);
    let response = build_router(test_state(pool.clone()))
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/totp/verify")
                .header("cookie", &cookie)
                .header("x-csrf-token", csrf_of(&pool, &cookie).await)
                .header("hx-request", "true")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(format!("code={code}")))
                .expect("form request"),
        )
        .await
        .expect("the router is infallible");
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("answer body");
    let body = String::from_utf8_lossy(&bytes);
    assert_eq!(body.matches("<li>").count(), 10, "{body}");

    let outcome = noombat_identity::totp::verify_sign_in_code(&pool, member, &code, None)
        .await
        .expect("the code checks");
    assert!(
        matches!(outcome, noombat_identity::totp::CodeOutcome::Used { .. }),
        "{outcome:?}"
    );
}

/// An enabled secret is not verified again.
#[sqlx::test(migrations = "../../migrations")]
#[ignore = "requires a database; run with --include-ignored"]
async fn verifying_an_enabled_secret_is_refused(pool: PgPool) {
    let member = insert_person(&pool, "member").await;
    let cookie = session_cookie(&pool, member, "member").await;
    let (secret, _) = switched_on(&pool, &cookie).await;
    assert_eq!(
        submit_as_json(&pool, &cookie, &next_code(&secret)).await,
        StatusCode::BAD_REQUEST
    );
}

/// The session alone cannot switch two-factor off: without a code, or with
/// a wrong one, the secret stays, whether from the page or the API.
#[sqlx::test(migrations = "../../migrations")]
#[ignore = "requires a database; run with --include-ignored"]
async fn disabling_needs_a_code(pool: PgPool) {
    let member = insert_person(&pool, "member").await;
    let cookie = session_cookie(&pool, member, "member").await;
    let (secret, _) = switched_on(&pool, &cookie).await;
    let wrong = (0..1_000_000)
        .map(|n| format!("{n:06}"))
        .find(|c| (-2..=2).all(|s| *c != code_at(&secret, (now_secs() as i64 + 30 * s) as u64)))
        .expect("a wrong code");

    let (status, _, location) = disable(&pool, &cookie, Sent::Page, &wrong).await;
    assert_eq!(
        (status, location.as_deref()),
        (StatusCode::SEE_OTHER, Some("/auth/totp?disable=wrong"))
    );
    let page = totp_page_at(&pool, &cookie, "/auth/totp?disable=wrong").await;
    assert!(
        page.contains(r#"id="totp-disable-alert" role="alert""#)
            && page.contains(r#"aria-invalid="true" aria-describedby="totp-disable-alert""#),
        "the page does not say why"
    );
    assert!(two_factor_enabled(&pool, member).await);
    let (status, body, _) = disable(&pool, &cookie, Sent::Htmx, &wrong).await;
    assert_eq!(status, StatusCode::OK, "an htmx request gets its message");
    assert!(body.contains(r#"role="status""#), "{body}");
    let (status, _, _) = disable(&pool, &cookie, Sent::Api, &wrong).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // The fourth code in a row not accepted already waits.
    let (status, _, _) = disable(&pool, &cookie, Sent::Api, "").await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert!(
        two_factor_enabled(&pool, member).await,
        "disabled without a code"
    );
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("the clock reads after 1970")
        .as_secs()
}

/// An account with a password sends its auth key to switch two-factor on.
#[sqlx::test(migrations = "../../migrations")]
#[ignore = "requires a database; run with --include-ignored"]
async fn enrolment_needs_the_password_of_an_account_with_one(pool: PgPool) {
    let member = insert_person(&pool, "member").await;
    let key = "ab".repeat(32);
    sqlx::query("UPDATE actors SET auth_key_hash = $1 WHERE id = $2")
        .bind(noombat_identity::registration::hash_auth_key(&key).expect("key hashed"))
        .bind(member)
        .execute(&pool)
        .await
        .expect("password fixture");
    let cookie = session_cookie(&pool, member, "member").await;
    let secret = open_enrolment_page(&pool, &cookie).await;
    let verify = |body: serde_json::Value| {
        let pool = pool.clone();
        let cookie = cookie.clone();
        async move {
            build_router(test_state(pool.clone()))
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/v1/auth/totp/verify")
                        .header("cookie", &cookie)
                        .header("x-csrf-token", csrf_of(&pool, &cookie).await)
                        .header("content-type", "application/json")
                        .body(Body::from(body.to_string()))
                        .expect("JSON request"),
                )
                .await
                .expect("the router is infallible")
                .status()
        }
    };
    let code = current_code(&secret);
    assert_eq!(
        verify(serde_json::json!({ "code": code })).await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        verify(serde_json::json!({ "code": code, "auth_key": "cd".repeat(32) })).await,
        StatusCode::FORBIDDEN
    );
    // The right password with a wrong code is told apart from a wrong
    // password, which the page's script keys on.
    let wrong = (0..1_000_000)
        .map(|n| format!("{n:06}"))
        .find(|c| (-2..=2).all(|s| *c != code_at(&secret, (now_secs() as i64 + 30 * s) as u64)))
        .expect("a wrong code");
    assert_eq!(
        verify(serde_json::json!({ "code": wrong, "auth_key": key })).await,
        StatusCode::BAD_REQUEST
    );
    assert!(!two_factor_enabled(&pool, member).await);
    assert_eq!(
        verify(serde_json::json!({ "code": code, "auth_key": key })).await,
        StatusCode::OK
    );
    assert!(two_factor_enabled(&pool, member).await);
    let page = enabled_page(&pool, &cookie).await;
    assert!(page.contains(r#"action="/api/v1/auth/logout""#));
}

/// New recovery codes need a current code, and replace the old ones.
#[sqlx::test(migrations = "../../migrations")]
#[ignore = "requires a database; run with --include-ignored"]
async fn new_recovery_codes_need_a_code_and_replace_the_old(pool: PgPool) {
    let member = insert_person(&pool, "member").await;
    let cookie = session_cookie(&pool, member, "member").await;
    let (secret, old) = switched_on(&pool, &cookie).await;
    let renew = |code: String| {
        let pool = pool.clone();
        let cookie = cookie.clone();
        async move {
            let response = build_router(test_state(pool.clone()))
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/v1/auth/totp/recovery-codes")
                        .header("cookie", &cookie)
                        .header("x-csrf-token", csrf_of(&pool, &cookie).await)
                        .header("content-type", "application/json")
                        .body(Body::from(serde_json::json!({ "code": code }).to_string()))
                        .expect("JSON request"),
                )
                .await
                .expect("the router is infallible");
            let status = response.status();
            let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .expect("answer body");
            (status, String::from_utf8_lossy(&bytes).into_owned())
        }
    };
    let (status, _) = renew("000000".to_owned()).await;
    assert_ne!(status, StatusCode::OK, "renewed without a right code");
    let (status, body) = renew(next_code(&secret)).await;
    assert_eq!(status, StatusCode::OK);
    let json: serde_json::Value = serde_json::from_str(&body).expect("a JSON answer");
    assert_eq!(json["recovery_codes"].as_array().map(Vec::len), Some(10));
    let outcome = noombat_identity::totp::verify_sign_in_code(&pool, member, &old[0], None)
        .await
        .expect("the code checks");
    assert!(
        matches!(outcome, noombat_identity::totp::CodeOutcome::Wrong { .. }),
        "an old recovery code still works: {outcome:?}"
    );
}

/// A member who lost only the authenticator signs in with a recovery code,
/// and from the settings page can then make new codes and switch
/// two-factor off with recovery codes too: both inputs take one, and both
/// forms post, so a code never sits in a URL. A wrong code sent back from
/// the new codes form is told beside that form.
#[sqlx::test(migrations = "../../migrations")]
#[ignore = "requires a database; run with --include-ignored"]
async fn a_recovery_code_renews_the_codes_and_switches_two_factor_off(pool: PgPool) {
    let member = insert_person(&pool, "member").await;
    let cookie = session_cookie(&pool, member, "member").await;
    let (_, codes) = switched_on(&pool, &cookie).await;

    let page = enabled_page(&pool, &cookie).await;
    let recovery_pattern = "|[0-9A-Za-z]{4}(-?[0-9A-Za-z]{4}){3}\"";
    for id in ["totp-disable-code", "totp-recovery-code"] {
        let input = page
            .split("<input")
            .find(|tag| tag.contains(&format!(r#"id="{id}""#)))
            .unwrap_or_else(|| panic!("no {id} input"));
        assert!(
            input.contains(recovery_pattern) && input.contains(r#"maxlength="19""#),
            "{id} refuses a recovery code: {input}"
        );
    }
    assert!(
        page.contains(r#"method="post" action="/api/v1/auth/totp/recovery-codes""#),
        "the new codes form falls back to a GET"
    );

    let renew = |code: &str| {
        let pool = pool.clone();
        let cookie = cookie.clone();
        let code = code.to_owned();
        async move {
            let token = csrf_of(&pool, &cookie).await;
            build_router(test_state(pool.clone()))
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/v1/auth/totp/recovery-codes")
                        .header("cookie", &cookie)
                        .header("content-type", "application/x-www-form-urlencoded")
                        .body(Body::from(format!("csrf_token={token}&code={code}")))
                        .expect("form request"),
                )
                .await
                .expect("the router is infallible")
        }
    };
    let refused = renew("wrong-code-here-x").await;
    assert_eq!(refused.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        refused
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok()),
        Some("/auth/totp?renew=wrong")
    );
    let told = totp_page_at(&pool, &cookie, "/auth/totp?renew=wrong").await;
    assert!(
        told.contains(r#"id="totp-renew-alert" role="alert""#)
            && told.contains(r#"aria-describedby="totp-renew-alert""#),
        "the page does not say why"
    );

    let renewed = renew(&codes[0]).await;
    assert_eq!(renewed.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(renewed.into_body(), 1 << 20)
        .await
        .expect("answer body");
    let body = String::from_utf8_lossy(&bytes);
    assert_eq!(body.matches("<li>").count(), 10, "{body}");
    let fresh: Vec<String> = body
        .split("<li>")
        .skip(1)
        .map(|item| item.split("</li>").next().unwrap_or_default().to_owned())
        .collect();

    let (status, _, _) = disable(&pool, &cookie, Sent::Api, &fresh[0]).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(!two_factor_enabled(&pool, member).await);
}
