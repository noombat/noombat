// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

//! The assembled router without a database: its response security
//! headers, the registration policy and form, and the per-address rate
//! limit at the server's defaults.
//!
//! The unit tests in `middleware` cover the header *values*: that the
//! policy denies by default, that `connect-src` names a host rather
//! than a scheme, and that the strings are valid header values. They
//! cannot cover the part that most easily regresses, which is where
//! the layer sits in the stack.
//!
//! `Router::layer` applies only to routes added before it. Moving the
//! call, or adding a route after it, silently drops the headers from
//! whatever it no longer wraps, and every value assertion still passes.
//!
//! These tests need no database. `/`, `/auth/login` and `/auth/register`
//! are template renders that touch no state, the authentication
//! middleware queries only once a viewer resolves (no request here
//! carries a token), and the rate limiter falls back to its in-process
//! governor when `redis` is `None`. The pool is therefore constructed
//! lazily and never connects. The one test that gives the limiter Redis
//! runs only under `--include-ignored`, and only when `REDIS_URL` names a
//! server.

mod common;

use std::net::{Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use common::{has_input, input_tags};
use noombat_api::build_router;
use noombat_api::rate_limit::{DEFAULT_RATE_LIMIT, DEFAULT_RATE_WINDOW_SECS, FallbackRateLimiter};
use noombat_api::state::AppState;
use noombat_federation::nodeinfo::NodeInfoFeatures;
use sqlx::PgPool;
use tower::ServiceExt;

#[path = "common/media.rs"]
mod media;
use media::MediaRoot;

// ..... Fixtures .....

/// The instance domain used for production-shaped assertions.
const DOMAIN: &str = "noombat.example";

/// Listening port, as a local deployment's browser-facing origin.
const PUBLIC_PORT: u16 = 8443;

/// Build an `AppState` with every optional subsystem disabled.
fn test_state(domain: &str) -> (AppState, MediaRoot) {
    let media = MediaRoot::new("noombat-test-media");
    let state = AppState {
        // Lazy: no connection is opened unless a query runs, and none
        // does on the routes exercised here.
        pool: PgPool::connect_lazy("postgres://noombat:noombat@localhost/noombat")
            .expect("lazy pool construction cannot fail for a well-formed URL"),
        domain: domain.to_owned(),
        public_port: PUBLIC_PORT,
        public_origin: None,
        http_client: reqwest::Client::new(),
        open_registrations: true,
        search: None,
        nodeinfo_features: NodeInfoFeatures::default(),
        redis: None,
        session_config: None,
        orcid_config: None,
        mailer: None,
        chatmail_domain: None,
        chatmail_admin_url: None,
        chatmail_admin_client: None,
        contact_email: format!("admin@{domain}"),
        trending_cache: None,
        analytics: None,
        // High ceilings: only the rate-limit tests, with their own state,
        // probe the limiter.
        fallback_rate_limiter: FallbackRateLimiter::new(),
        rate_limit: 100_000,
        rate_limit_window_secs: 60,
        fed_rate_limit: 100_000,
        fed_rate_limit_window_secs: 60,
        cv_download_limit: 100_000,
        cv_download_window_secs: 60,
        cv_template_dir: concat!(env!("CARGO_MANIFEST_DIR"), "/../../templates").into(),
        deletion_grace_days: 30,
        allow_unsigned_fetch: false,
        // A per-test directory: these tests never serve media, and a
        // shared path would let one test's objects outlive it.
        media: media.store(),
    };
    (state, media)
}

/// Issue a GET against the assembled router and return the response.
async fn get(domain: &str, path: &str) -> axum::response::Response {
    let (state, _media) = test_state(domain);
    get_with(state, path).await
}

/// Issue a GET against a router built from a caller-supplied state.
///
/// The seam `get` does not have: the registration tests need a state
/// with `open_registrations` turned off.
async fn get_with(state: AppState, path: &str) -> axum::response::Response {
    let router = build_router(state);
    let request = Request::builder()
        .uri(path)
        .body(Body::empty())
        .expect("request construction");
    // No `accept-encoding`: the stack carries a `CompressionLayer`, and a
    // body read here must not have to un-gzip first.
    router
        .oneshot(request)
        .await
        .expect("the router is infallible")
}

/// Read a response body to a string, for the assertions that read copy.
async fn body_string(response: axum::response::Response) -> String {
    let bytes = axum::body::to_bytes(response.into_body(), 256 * 1024)
        .await
        .expect("the body is small and fully buffered");
    String::from_utf8(bytes.to_vec()).expect("templates render UTF-8")
}

/// The content type Askama's web integration sets on a rendered page.
const HTML_CONTENT_TYPE: &str = "text/html; charset=utf-8";

/// Assert an HTML page declares the right content type.
///
/// Deliberately not part of [`assert_header_set`], which also runs
/// against static assets, redirects and unmatched paths, none of which
/// are HTML.
///
/// This is the one response header no code in this repository sets:
/// `askama_web` chooses it, so a templating upgrade can change it
/// without anything here failing to compile. Nothing else in the suite
/// would notice.
fn assert_html_content_type(response: &axum::response::Response, path: &str) {
    let actual = response
        .headers()
        .get("content-type")
        .unwrap_or_else(|| panic!("{path}: content-type is absent"))
        .to_str()
        .unwrap_or_else(|_| panic!("{path}: content-type is not valid UTF-8"));
    assert_eq!(actual, HTML_CONTENT_TYPE, "{path}: content-type");
}

/// Headers required on every response, with their exact values.
const EXACT_HEADERS: &[(&str, &str)] = &[
    ("x-content-type-options", "nosniff"),
    ("x-frame-options", "DENY"),
    ("referrer-policy", "strict-origin-when-cross-origin"),
];

/// Assert the full header set on a response.
fn assert_header_set(response: &axum::response::Response, path: &str) {
    let headers = response.headers();

    for (name, expected) in EXACT_HEADERS {
        let actual = headers
            .get(*name)
            .unwrap_or_else(|| panic!("{path}: {name} is absent"))
            .to_str()
            .unwrap_or_else(|_| panic!("{path}: {name} is not valid UTF-8"));
        assert_eq!(actual, *expected, "{path}: {name}");
    }

    assert!(
        headers.contains_key("content-security-policy"),
        "{path}: Content-Security-Policy is absent"
    );

    // `img-src` specifically, because it is the directive this suite used
    // to leave unguarded while asserting every other one. Featured images
    // render an author-supplied absolute URL into `<img src>`, unvalidated
    // on both write paths (`routes::actors` passes `featured_image_url`
    // through; `federation::inbox::extract_image_url` takes a remote
    // actor's `image` verbatim). Only this directive stops that becoming
    // a per-reader IP disclosure to an arbitrary host, so whoever makes
    // featured images work must not be able to relax it quietly.
    let csp = headers
        .get("content-security-policy")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    assert!(
        csp.contains("img-src 'self' data:"),
        "{path}: CSP does not restrict img-src to 'self' data: -- got {csp}"
    );
    assert!(
        headers.contains_key("permissions-policy"),
        "{path}: Permissions-Policy is absent"
    );

    // HSTS is deliberately left to the TLS terminator; browsers honour
    // it only over TLS. Emitting it here would be inert at best and
    // misleading at worst.
    assert!(
        !headers.contains_key("strict-transport-security"),
        "{path}: HSTS belongs at the TLS terminator, not the application"
    );
}

// ..... Test cases .....

#[tokio::test]
async fn root_page_carries_the_header_set() {
    let response = get(DOMAIN, "/").await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_header_set(&response, "/");
    assert_html_content_type(&response, "/");
}

#[tokio::test]
async fn login_page_carries_the_header_set() {
    let response = get(DOMAIN, "/auth/login").await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_header_set(&response, "/auth/login");
    assert_html_content_type(&response, "/auth/login");
}

#[tokio::test]
async fn static_assets_carry_the_header_set() {
    // Served by the nested `/assets` service, not by a route handler. A
    // layer moved inside the router would leave precisely this response
    // bare while every other assertion in this file still passed.
    //
    // A name no build has: every file's name carries a hash, so the
    // answer is the nested service's 404, which is the answer under test.
    let response = get(DOMAIN, "/assets/no-such-file.js").await;
    assert_header_set(&response, "/assets/no-such-file.js");
    // Only the assets service says `no-store` to a visitor: the router's
    // own 404 says nothing about caching.
    assert_eq!(
        response
            .headers()
            .get(axum::http::header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
}

// ..... Coverage of the remaining response paths .....

#[tokio::test]
async fn unmatched_paths_carry_the_header_set() {
    // A 404 is produced by the router's fallback rather than by any
    // handler, so it exercises a third code path.
    let response = get(DOMAIN, "/no-such-path").await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_header_set(&response, "/no-such-path");
}

#[tokio::test]
async fn redirects_carry_the_header_set() {
    // Authenticated pages redirect when no viewer resolves. The
    // response never reaches a template, so it is a distinct path
    // again.
    let response = get(DOMAIN, "/chat").await;
    assert!(
        response.status().is_redirection(),
        "/chat: expected a redirect without a session, got {}",
        response.status()
    );
    assert_header_set(&response, "/chat");
}

// ..... Policy content on a live response .....

#[tokio::test]
async fn policy_pins_the_websocket_host_for_the_configured_domain() {
    let response = get(DOMAIN, "/auth/login").await;
    let csp = response
        .headers()
        .get("content-security-policy")
        .expect("CSP is absent")
        .to_str()
        .expect("CSP is not valid UTF-8");

    assert!(
        csp.contains(&format!("connect-src 'self' wss://{DOMAIN}")),
        "CSP does not pin the WebSocket host: {csp}"
    );
    assert!(!csp.contains("unsafe-inline"), "CSP permits inline: {csp}");
    assert!(!csp.contains("unsafe-eval"), "CSP permits eval: {csp}");
}

#[tokio::test]
async fn policy_uses_plain_websockets_for_a_local_domain() {
    // A development instance is served over HTTP, where the browser
    // refuses a `wss://` connection. The served page derives its
    // WebSocket URL from the same function, so the two cannot drift.
    let response = get("localhost", "/auth/login").await;
    let csp = response
        .headers()
        .get("content-security-policy")
        .expect("CSP is absent")
        .to_str()
        .expect("CSP is not valid UTF-8");

    // The port comes from the listener, not from `domain`, which is the
    // federation authority and carries none.
    assert!(
        csp.contains(&format!("connect-src 'self' ws://localhost:{PUBLIC_PORT}")),
        "CSP does not name the local WebSocket origin: {csp}"
    );
}

#[tokio::test]
async fn policy_is_emitted_exactly_once() {
    // Browsers enforce multiple policies as an intersection, so a
    // duplicate is safe but signals that the proxy and the application
    // have both begun emitting one. A single authoritative emitter is
    // the decision this guards.
    let response = get(DOMAIN, "/auth/login").await;
    let count = response
        .headers()
        .get_all("content-security-policy")
        .iter()
        .count();

    assert_eq!(count, 1, "expected exactly one Content-Security-Policy");
}

// ..... Registration policy .....
//
// These live here because this is the harness that assembles the real
// router without a database, which is what makes the login page and the
// register route reachable from a test at all.

/// A state whose operator has closed registration.
fn closed_state(domain: &str) -> (AppState, MediaRoot) {
    let (state, media) = test_state(domain);
    let state = AppState {
        open_registrations: false,
        ..state
    };
    (state, media)
}

#[tokio::test]
async fn a_closed_instance_says_so_on_the_login_page() {
    let (state, _media) = closed_state("example.test");
    let body = body_string(get_with(state, "/auth/login").await).await;
    assert!(
        body.contains("Registration is closed. You can still sign in below"),
        "a closed instance must say so where it offers the OAuth controls"
    );
}

#[tokio::test]
async fn a_closed_instance_still_offers_the_oauth_sign_in_controls() {
    // The regression guard that matters most here, and the reason the
    // template gates copy rather than controls. An account created
    // through Mastodon that never ran `set_password` has no other way
    // in, so hiding the form would lock out existing users rather than
    // turn away new ones. The refusal is server-side, in
    // `oauth_util::sign_in_or_register`, and is pinned by that module's
    // own tests.
    let (state, _media) = closed_state("example.test");
    let body = body_string(get_with(state, "/auth/login").await).await;
    assert!(
        body.contains("/api/v1/auth/mastodon"),
        "closing registration must not remove the sign-in path for accounts that already exist"
    );
}

#[tokio::test]
async fn an_open_instance_does_not_say_registration_is_closed() {
    let body = body_string(get("example.test", "/auth/login").await).await;
    assert!(
        !body.contains("Registration is closed. You can still sign in below"),
        "the closed-registration copy must be conditional, not permanent"
    );
}

#[tokio::test]
async fn a_closed_instance_refuses_password_registration() {
    // A well-formed body, so that a 422 from the `Json` extractor cannot
    // be mistaken for the guard. The `open_registrations` check runs
    // before the mailer check, so `mailer: None` does not turn this into
    // a 503.
    let (state, _media) = closed_state("example.test");
    let router = build_router(state);
    let request = Request::builder()
        .method("POST")
        .uri("/api/v1/auth/register")
        .header("content-type", "application/json")
        .body(Body::from(
            r#"{"username":"alice","auth_key":"a-well-formed-key"}"#,
        ))
        .expect("request construction");
    let response = router
        .oneshot(request)
        .await
        .expect("the router is infallible");
    assert_eq!(
        response.status(),
        StatusCode::FORBIDDEN,
        "closed registration must refuse the password door too"
    );
}

/// The part of `html` from the form with this id to its `</form>`.
///
/// A string scan, like those in `common`: it holds while `</form>` appears
/// in the form only as a tag.
fn form_with_id<'a>(html: &'a str, form_id: &str) -> &'a str {
    let start = html
        .find(&format!("id=\"{form_id}\""))
        .unwrap_or_else(|| panic!("the page has no form with id {form_id}"));
    let form = &html[start..];
    &form[..form.find("</form>").expect("the form is closed")]
}

// Known defect: the registration form asks for no email address; remove `should_panic` once fixed.
#[tokio::test]
#[should_panic(expected = "known defect: the registration form has no required email input")]
async fn the_registration_form_asks_for_the_email_address_registration_requires() {
    // The template's input only: the body the form's script posts, and what
    // it does with a 202, are for a browser test to check.
    //
    // `test_state` is open and has no mailer (`mailer: None`), so the page
    // renders the form, not the closed notice. A fix that shows the OAuth
    // notice in place of the form when no mailer is set needs a mailer here.
    let response = get(DOMAIN, "/auth/register").await;
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "/auth/register did not render"
    );
    let body = body_string(response).await;
    let inputs = input_tags(form_with_id(&body, "register-form"));

    // Neither check asks for a `name`: the form's script reads each field
    // by id, and the password inputs carry none. A scan that cannot see
    // them would report the defect falsely.
    let password = ["type=\"password\"", "required"];
    assert!(
        has_input(&inputs, &password),
        "the scan of the register form does not see its required password input"
    );
    let email = ["type=\"email\"", "required"];
    assert!(
        has_input(&inputs, &email),
        "known defect: the registration form has no required email input"
    );
}

// ..... Rate limiting at the default limits .....
//
// Here because this harness assembles the real router. With `redis: None`
// the limiter is the in-process governor fallback, the only one an
// instance without Redis has; the last test gives it Redis.

/// A state with the server's default per-address limit.
fn default_limits_state() -> (AppState, MediaRoot) {
    let (state, media) = test_state(DOMAIN);
    let state = AppState {
        rate_limit: DEFAULT_RATE_LIMIT.into(),
        rate_limit_window_secs: DEFAULT_RATE_WINDOW_SECS,
        ..state
    };
    (state, media)
}

/// How often the fallback restores one spent request. Governor smooths
/// rather than resetting a fixed window: one request comes back every
/// window / limit, half a second at the defaults.
fn restore_interval() -> Duration {
    Duration::from_secs(DEFAULT_RATE_WINDOW_SECS.unsigned_abs()) / DEFAULT_RATE_LIMIT
}

/// The client of the fallback tests. Each builds its own router, so no two
/// share a budget.
fn fallback_client() -> SocketAddr {
    SocketAddr::from(([203, 0, 113, 7], 50_000))
}

/// The status of a GET of the login page from `client`.
///
/// The limiter keys on the connecting address, which the server records
/// for each connection and `oneshot` leaves out, so the request carries it.
async fn login_page_status(router: &Router, client: SocketAddr) -> StatusCode {
    let request = Request::builder()
        .uri("/auth/login")
        .extension(ConnectInfo(client))
        .body(Body::empty())
        .expect("request construction");
    router
        .clone()
        .oneshot(request)
        .await
        .expect("the router is infallible")
        .status()
}

/// Send requests from `client` until one is refused, and return how many
/// were admitted before it.
///
/// The fallback admits the default budget at once and then one request
/// per restore interval, so a slow burst earns extra requests. The count
/// is bounded by the time elapsed rather than expected exactly, and the
/// bound is checked after every admitted request, so a limiter that admits
/// too many fails as soon as it does.
async fn admitted_until_refused(router: &Router, client: SocketAddr) -> u32 {
    let started = Instant::now();
    let mut admitted: u32 = 0;
    loop {
        let status = login_page_status(router, client).await;
        if status == StatusCode::TOO_MANY_REQUESTS {
            return admitted;
        }
        assert_eq!(
            status,
            StatusCode::OK,
            "request {} was neither admitted nor refused",
            admitted + 1
        );
        admitted += 1;
        let elapsed = started.elapsed();
        // A burst over the budget takes well under a second; this ends a
        // limiter that never refuses.
        assert!(
            elapsed < Duration::from_secs(30),
            "{admitted} requests were admitted in {elapsed:?} and none was refused"
        );
        // One request over what the elapsed time earns, for the difference
        // between this clock and governor's.
        let earned = elapsed.as_nanos() / restore_interval().as_nanos();
        assert!(
            u128::from(admitted) <= u128::from(DEFAULT_RATE_LIMIT) + earned + 1,
            "{admitted} requests were admitted in {elapsed:?}, more than the default budget \
             of {DEFAULT_RATE_LIMIT} and one per {:?} since",
            restore_interval()
        );
    }
}

/// Spend the default budget from `client`, asserting each request is
/// admitted, and return the status of one request more.
async fn status_past_the_default_budget(router: &Router, client: SocketAddr) -> StatusCode {
    for n in 1..=DEFAULT_RATE_LIMIT {
        assert_eq!(
            login_page_status(router, client).await,
            StatusCode::OK,
            "request {n} of the default budget of {DEFAULT_RATE_LIMIT} was not admitted"
        );
    }
    login_page_status(router, client).await
}

#[tokio::test]
async fn the_request_past_the_default_budget_gets_429() {
    let (state, _media) = default_limits_state();
    let router = build_router(state);
    let admitted = admitted_until_refused(&router, fallback_client()).await;
    assert!(
        admitted >= DEFAULT_RATE_LIMIT,
        "only {admitted} requests of the default budget of {DEFAULT_RATE_LIMIT} were admitted"
    );
}

#[tokio::test]
async fn a_client_past_the_default_budget_is_admitted_again_once_a_request_is_restored() {
    // Smoothing is the fallback's intended contract: it restores one spent
    // request every restore interval, where Redis restores the whole budget
    // when the window ends. So this asserts more than that the next window
    // admits the client again, and holds for the fallback only.
    let (state, _media) = default_limits_state();
    let router = build_router(state);
    admitted_until_refused(&router, fallback_client()).await;

    // A refused client is owed a request within one interval; twice that
    // leaves a margin.
    let wait = restore_interval() * 2;
    tokio::time::sleep(wait).await;
    assert_eq!(
        login_page_status(&router, fallback_client()).await,
        StatusCode::OK,
        "a client was still refused {wait:?} after its first refusal"
    );
}

/// A connection to the Redis server `REDIS_URL` names, if this run has one.
async fn redis_connection() -> Option<redis::aio::ConnectionManager> {
    let url = std::env::var("REDIS_URL").ok()?;
    let client = redis::Client::open(url).expect("REDIS_URL is a Redis URL");
    let connection = redis::aio::ConnectionManager::new(client)
        .await
        .expect("the Redis server REDIS_URL names accepts a connection");
    Some(connection)
}

#[ignore = "requires Redis; run with --include-ignored"]
#[tokio::test]
async fn with_redis_the_request_past_the_default_budget_gets_429() {
    let Some(mut connection) = redis_connection().await else {
        eprintln!(
            "SKIPPED with_redis_the_request_past_the_default_budget_gets_429: REDIS_URL unset. \
             The integration CI job is where this runs."
        );
        return;
    };
    let (state, _media) = default_limits_state();
    let router = build_router(AppState {
        redis: Some(connection.clone()),
        ..state
    });
    // An address no earlier run used: Redis keeps a client's count until its
    // window ends, across runs.
    let client = SocketAddr::from((Ipv6Addr::from(uuid::Uuid::new_v4().as_u128()), 50_000));

    // Redis counts a fixed window from a client's first request, so within
    // it the budget is exact.
    assert_eq!(
        status_past_the_default_budget(&router, client).await,
        StatusCode::TOO_MANY_REQUESTS,
        "request {} was not refused",
        DEFAULT_RATE_LIMIT + 1
    );

    // Counted in Redis, not by the fallback a failed command falls back to,
    // which can refuse the same request.
    let counted = redis::cmd("GET")
        .arg(format!("rl:{}", client.ip()))
        .query_async::<Option<u32>>(&mut connection)
        .await
        .expect("Redis answers GET");
    assert_eq!(
        counted,
        Some(DEFAULT_RATE_LIMIT + 1),
        "the count Redis holds for this client under rl:<address>"
    );
}
