// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

//! Who may use the moderation and administration routes, and whether the
//! admin pages' own requests reach them.
//!
//! Driven through the assembled router with real sessions, because a role
//! rule with unit tests of its own still passes when a route forgets to
//! call it. Each refused request is sent with a body the handler would
//! accept, so the role check is the only thing refusing it, and each is
//! followed by a look at the rows it would have changed.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use noombat_api::build_router;
use noombat_api::rate_limit::FallbackRateLimiter;
use noombat_api::state::AppState;
use noombat_core::actor::InstanceRole;
use noombat_federation::nodeinfo::NodeInfoFeatures;
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

const DOMAIN: &str = "noombat.example";
const JWT_SECRET: &str = "test-secret-that-is-at-least-32-bytes-long";
const FORM: &str = "application/x-www-form-urlencoded";
const JSON: &str = "application/json";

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

async fn insert_person(pool: &PgPool, username: &str, role: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO actors (actor_type, ap_id, username, domain, public_key_pem, is_local, \
                             instance_role) \
         VALUES ('individual', $1, $2, $3, 'KEY', TRUE, $4) RETURNING id",
    )
    .bind(format!("https://{DOMAIN}/users/{username}"))
    .bind(username)
    .bind(DOMAIN)
    .bind(role)
    .fetch_one(pool)
    .await
    .expect("person fixture")
}

async fn token_for(pool: &PgPool, actor_id: Uuid, username: &str, role: InstanceRole) -> String {
    noombat_identity::session::create_session(
        pool,
        &noombat_identity::session::SessionConfig {
            jwt_secret: JWT_SECRET.to_owned(),
            domain: DOMAIN.to_owned(),
            access_ttl_secs: 900,
            refresh_ttl_secs: 2_592_000,
        },
        actor_id,
        username,
        role,
        noombat_identity::session::SessionContext::sign_in(),
    )
    .await
    .expect("session created")
    .access_token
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

/// A refusal shows a role check only if the caller was signed in: an
/// anonymous caller is refused too. A page any member may open answers 200
/// to a session and sends anyone else to sign in.
async fn assert_signed_in(pool: &PgPool, bearer: &str, who: &str) {
    let response = build_router(test_state(pool.clone()))
        .oneshot(
            Request::builder()
                .uri("/settings/account")
                .header("authorization", format!("Bearer {bearer}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("the router is infallible");
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "{who}'s session did not resolve, so a refusal would prove nothing"
    );
}

/// A plain member and a moderator, each with a session: the two callers
/// an admin-only route must refuse.
async fn member_and_moderator(pool: &PgPool) -> [(&'static str, String); 2] {
    let member = insert_person(pool, "member", "user").await;
    let moderator = insert_person(pool, "mod", "moderator").await;
    let callers = [
        (
            "a plain member",
            token_for(pool, member, "member", InstanceRole::User).await,
        ),
        (
            "a moderator",
            token_for(pool, moderator, "mod", InstanceRole::Moderator).await,
        ),
    ];
    for (who, token) in &callers {
        assert_signed_in(pool, token, who).await;
    }
    callers
}

/// One request as an API client sends it. `body` is a content type and
/// the body in it.
async fn send(
    pool: &PgPool,
    method: &str,
    uri: &str,
    bearer: &str,
    body: Option<(&str, &str)>,
) -> StatusCode {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {bearer}"));
    if let Some((content_type, _)) = body {
        builder = builder.header("content-type", content_type);
    }
    let request = builder
        .body(body.map_or_else(Body::empty, |(_, b)| Body::from(b.to_owned())))
        .expect("request");

    build_router(test_state(pool.clone()))
        .oneshot(request)
        .await
        .expect("the router is infallible")
        .status()
}

async fn actor_status(pool: &PgPool, actor_id: Uuid) -> String {
    sqlx::query_scalar("SELECT actor_status FROM actors WHERE id = $1")
        .bind(actor_id)
        .fetch_one(pool)
        .await
        .expect("status readable")
}

// ..... Moderator routes refuse a plain member .....

#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn a_plain_member_cannot_suspend_an_account(pool: PgPool) {
    let member = insert_person(&pool, "member", "user").await;
    let target = insert_person(&pool, "target", "user").await;
    let token = token_for(&pool, member, "member", InstanceRole::User).await;
    assert_signed_in(&pool, &token, "a plain member").await;

    let status = send(
        &pool,
        "POST",
        &format!("/api/v1/admin/actors/{target}/suspend"),
        &token,
        Some((JSON, r#"{"reason":"spam"}"#)),
    )
    .await;

    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a plain member suspended an account"
    );
    assert_eq!(
        actor_status(&pool, target).await,
        "active",
        "a refused suspension still suspended the account"
    );
}

#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn a_plain_member_cannot_unsuspend_an_account(pool: PgPool) {
    let member = insert_person(&pool, "member", "user").await;
    let target = insert_person(&pool, "target", "user").await;
    sqlx::query("UPDATE actors SET actor_status = 'suspended' WHERE id = $1")
        .bind(target)
        .execute(&pool)
        .await
        .expect("suspension fixture");
    let token = token_for(&pool, member, "member", InstanceRole::User).await;
    assert_signed_in(&pool, &token, "a plain member").await;

    let status = send(
        &pool,
        "POST",
        &format!("/api/v1/admin/actors/{target}/unsuspend"),
        &token,
        None,
    )
    .await;

    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a plain member lifted a suspension"
    );
    assert_eq!(
        actor_status(&pool, target).await,
        "suspended",
        "a refused unsuspension still reactivated the account"
    );
}

#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn a_plain_member_cannot_add_or_remove_a_domain_restriction(pool: PgPool) {
    let member = insert_person(&pool, "member", "user").await;
    let token = token_for(&pool, member, "member", InstanceRole::User).await;
    let existing: Uuid = sqlx::query_scalar(
        "INSERT INTO domain_restrictions (domain, restriction) \
         VALUES ('blocked.example', 'block') RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .expect("restriction fixture");
    assert_signed_in(&pool, &token, "a plain member").await;

    let added = send(
        &pool,
        "POST",
        "/api/v1/admin/domains",
        &token,
        Some((FORM, "domain=peer.example&restriction=block")),
    )
    .await;
    assert_eq!(
        added,
        StatusCode::FORBIDDEN,
        "a plain member restricted a domain"
    );

    let removed = send(
        &pool,
        "DELETE",
        &format!("/api/v1/admin/domains/{existing}"),
        &token,
        None,
    )
    .await;
    assert_eq!(
        removed,
        StatusCode::FORBIDDEN,
        "a plain member lifted a domain restriction"
    );

    let domains: Vec<String> =
        sqlx::query_scalar("SELECT domain FROM domain_restrictions ORDER BY domain")
            .fetch_all(&pool)
            .await
            .expect("restrictions readable");
    assert_eq!(
        domains,
        vec!["blocked.example".to_owned()],
        "a refused request still changed the domain restrictions"
    );
}

// ..... Admin routes refuse a plain member and a moderator .....

#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn neither_a_member_nor_a_moderator_can_change_a_role(pool: PgPool) {
    insert_person(&pool, "target", "user").await;

    for (who, token) in member_and_moderator(&pool).await {
        let status = send(
            &pool,
            "POST",
            "/api/v1/admin/users/target/role",
            &token,
            Some((FORM, "role=admin")),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "{who} changed an instance role"
        );
    }

    let role: String =
        sqlx::query_scalar("SELECT instance_role FROM actors WHERE username = 'target'")
            .fetch_one(&pool)
            .await
            .expect("role readable");
    assert_eq!(role, "user", "a refused role change still changed the role");
}

#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn neither_a_member_nor_a_moderator_can_change_instance_settings(pool: PgPool) {
    for (who, token) in member_and_moderator(&pool).await {
        let status = send(
            &pool,
            "PATCH",
            "/api/v1/admin/settings",
            &token,
            Some((FORM, "registration_mode=closed")),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "{who} changed the instance settings"
        );
    }

    let mode: String = sqlx::query_scalar("SELECT registration_mode FROM instance_settings")
        .fetch_one(&pool)
        .await
        .expect("settings readable");
    assert_eq!(
        mode, "open",
        "a refused settings change still changed the registration mode"
    );
}

#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn neither_a_member_nor_a_moderator_can_manage_relays(pool: PgPool) {
    let relay: Uuid = sqlx::query_scalar(
        "INSERT INTO relay_subscriptions (inbox_url, status) \
         VALUES ('https://relay.example/inbox', 'accepted') RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .expect("relay fixture");

    for (who, token) in member_and_moderator(&pool).await {
        let listed = send(&pool, "GET", "/api/v1/admin/relays", &token, None).await;
        assert_eq!(
            listed,
            StatusCode::FORBIDDEN,
            "{who} listed the relay subscriptions"
        );

        let subscribed = send(
            &pool,
            "POST",
            "/api/v1/admin/relays",
            &token,
            Some((JSON, r#"{"inbox_url":"https://other-relay.example/inbox"}"#)),
        )
        .await;
        assert_eq!(
            subscribed,
            StatusCode::FORBIDDEN,
            "{who} subscribed the instance to a relay"
        );

        let unsubscribed = send(
            &pool,
            "DELETE",
            &format!("/api/v1/admin/relays/{relay}"),
            &token,
            None,
        )
        .await;
        assert_eq!(
            unsubscribed,
            StatusCode::FORBIDDEN,
            "{who} unsubscribed the instance from a relay"
        );
    }

    let relays: Vec<String> =
        sqlx::query_scalar("SELECT inbox_url FROM relay_subscriptions ORDER BY inbox_url")
            .fetch_all(&pool)
            .await
            .expect("relays readable");
    assert_eq!(
        relays,
        vec!["https://relay.example/inbox".to_owned()],
        "a refused request still changed the relay subscriptions"
    );
}

#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn neither_a_member_nor_a_moderator_can_manage_announcements(pool: PgPool) {
    let existing: Uuid = sqlx::query_scalar(
        "INSERT INTO announcements (content) VALUES ('Maintenance tonight') RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .expect("announcement fixture");

    for (who, token) in member_and_moderator(&pool).await {
        let created = send(
            &pool,
            "POST",
            "/api/v1/admin/announcements",
            &token,
            Some((FORM, "content=Free+pizza")),
        )
        .await;
        assert_eq!(
            created,
            StatusCode::FORBIDDEN,
            "{who} published an announcement"
        );

        let deleted = send(
            &pool,
            "DELETE",
            &format!("/api/v1/admin/announcements/{existing}"),
            &token,
            None,
        )
        .await;
        assert_eq!(
            deleted,
            StatusCode::FORBIDDEN,
            "{who} deleted an announcement"
        );
    }

    let contents: Vec<String> =
        sqlx::query_scalar("SELECT content FROM announcements ORDER BY content")
            .fetch_all(&pool)
            .await
            .expect("announcements readable");
    assert_eq!(
        contents,
        vec!["Maintenance tonight".to_owned()],
        "a refused request still changed the announcements"
    );
}

// The pages refuse with a redirect rather than a 403, so a refusal is a 307.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn the_admin_pages_turn_away_anyone_below_their_role(pool: PgPool) {
    let [(_, member), (_, moderator)] = member_and_moderator(&pool).await;
    let cases = [
        ("/admin/moderation", &member, "a plain member"),
        ("/admin/users", &member, "a plain member"),
        ("/admin/domains", &member, "a plain member"),
        ("/admin/settings", &member, "a plain member"),
        ("/admin/federation", &member, "a plain member"),
        ("/admin/settings", &moderator, "a moderator"),
        ("/admin/federation", &moderator, "a moderator"),
    ];

    for (path, token, who) in cases {
        let response = build_router(test_state(pool.clone()))
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(path)
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("the router is infallible");
        assert_eq!(
            response.status(),
            StatusCode::TEMPORARY_REDIRECT,
            "{who} was served {path}"
        );
        assert_eq!(
            response.headers()["location"],
            "/",
            "{who} was sent to sign in at {path}, so the session did not resolve"
        );
    }
}

// ..... The users page's own request .....

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "requires a database; run with --include-ignored"]
async fn the_users_pages_suspend_button_suspends_the_account(pool: PgPool) {
    let moderator = insert_person(&pool, "mod", "moderator").await;
    let target = insert_person(&pool, "target", "user").await;
    let token = token_for(&pool, moderator, "mod", InstanceRole::Moderator).await;
    let cookie = format!("__Host-noombat_session={token}");
    let action = format!("/api/v1/admin/actors/{target}/suspend");

    // The request below replays this page's form, so first check the page
    // still renders that form: its action, its one field, and no htmx
    // extension that would change how the fields are encoded.
    let page = build_router(test_state(pool.clone()))
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/admin/users")
                .header("cookie", cookie.as_str())
                .body(Body::empty())
                .expect("page request"),
        )
        .await
        .expect("the router is infallible");
    assert_eq!(
        page.status(),
        StatusCode::OK,
        "the users page must serve a moderator"
    );
    let page = axum::body::to_bytes(page.into_body(), 4 * 1024 * 1024)
        .await
        .expect("page body read");
    let page = String::from_utf8_lossy(&page);
    assert!(
        page.contains(format!(r#"hx-post="{action}""#).as_str())
            && page.contains(r#"<input type="hidden" name="reason" value="">"#)
            && !page.contains("hx-ext"),
        "the users page no longer renders the form this test replays: {page}"
    );

    // What htmx sends for that form: url-encoded fields, since the form
    // declares no multipart encoding, and the session cookie the browser
    // holds.
    let response = build_router(test_state(pool.clone()))
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(action.as_str())
                .header("content-type", FORM)
                .header("hx-request", "true")
                .header("hx-current-url", format!("https://{DOMAIN}/admin/users"))
                .header("origin", format!("https://{DOMAIN}"))
                .header("cookie", cookie.as_str())
                .header("x-csrf-token", csrf_of(&pool, &cookie).await)
                .body(Body::from("reason="))
                .expect("suspend request"),
        )
        .await
        .expect("the router is infallible");
    let status = response.status();

    assert_ne!(
        status,
        StatusCode::UNSUPPORTED_MEDIA_TYPE,
        "the users page's Suspend form is refused"
    );
    assert!(
        status.is_success() || status.is_redirection(),
        "the Suspend form was refused for another reason: {status}"
    );
    assert_eq!(
        actor_status(&pool, target).await,
        "suspended",
        "the Suspend form was answered with success and the account is still active"
    );
}

/// A page as a moderator's browser loads it.
async fn page_as(pool: &PgPool, cookie: &str, uri: &str) -> String {
    let page = build_router(test_state(pool.clone()))
        .oneshot(
            Request::builder()
                .uri(uri)
                .header("cookie", cookie)
                .body(Body::empty())
                .expect("page request"),
        )
        .await
        .expect("the router is infallible");
    assert_eq!(
        page.status(),
        StatusCode::OK,
        "{uri} must serve a moderator"
    );
    let page = axum::body::to_bytes(page.into_body(), 4 * 1024 * 1024)
        .await
        .expect("page body read");
    String::from_utf8_lossy(&page).into_owned()
}

/// What htmx sends for a page's form: its fields url-encoded, the session
/// cookie, and the headers a same-origin browser request carries.
async fn submit_form(
    pool: &PgPool,
    cookie: &str,
    page: &str,
    action: &str,
    fields: &str,
) -> StatusCode {
    form_answer(pool, cookie, page, action, fields).await.0
}

/// [`submit_form`], with the body of the answer the page swaps in.
async fn form_answer(
    pool: &PgPool,
    cookie: &str,
    page: &str,
    action: &str,
    fields: &str,
) -> (StatusCode, String) {
    let mut builder = Request::builder()
        .method("POST")
        .uri(action)
        .header("hx-request", "true")
        .header("hx-current-url", format!("https://{DOMAIN}{page}"))
        .header("origin", format!("https://{DOMAIN}"))
        .header("cookie", cookie)
        .header("x-csrf-token", csrf_of(pool, cookie).await);
    if !fields.is_empty() {
        builder = builder.header("content-type", FORM);
    }
    let response = build_router(test_state(pool.clone()))
        .oneshot(
            builder
                .body(Body::from(fields.to_owned()))
                .expect("form request"),
        )
        .await
        .expect("the router is infallible");
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("answer body read");
    (status, String::from_utf8_lossy(&body).into_owned())
}

async fn report_status(pool: &PgPool, report: Uuid) -> String {
    sqlx::query_scalar("SELECT status FROM reports WHERE id = $1")
        .bind(report)
        .fetch_one(pool)
        .await
        .expect("report readable")
}

#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn the_users_pages_unsuspend_button_lifts_the_suspension(pool: PgPool) {
    let moderator = insert_person(&pool, "mod", "moderator").await;
    let target = insert_person(&pool, "target", "user").await;
    sqlx::query("UPDATE actors SET actor_status = 'suspended' WHERE id = $1")
        .bind(target)
        .execute(&pool)
        .await
        .expect("suspension fixture");
    let cookie = format!(
        "__Host-noombat_session={}",
        token_for(&pool, moderator, "mod", InstanceRole::Moderator).await
    );
    let action = format!("/api/v1/admin/actors/{target}/unsuspend");
    assert!(
        page_as(&pool, &cookie, "/admin/users")
            .await
            .contains(format!(r#"hx-post="{action}""#).as_str()),
        "the users page no longer renders the Unsuspend form this test replays"
    );

    // The form has no fields, so htmx sends an empty body.
    let status = submit_form(&pool, &cookie, "/admin/users", &action, "").await;

    assert!(
        status.is_success(),
        "the Unsuspend form was refused: {status}"
    );
    assert_eq!(actor_status(&pool, target).await, "active");
}

#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn the_moderation_pages_dismiss_closes_a_post_report(pool: PgPool) {
    let moderator = insert_person(&pool, "mod", "moderator").await;
    let reporter = insert_person(&pool, "reporter", "user").await;
    let target = insert_person(&pool, "target", "user").await;
    let report: Uuid = sqlx::query_scalar(
        "INSERT INTO reports (reporter_id, target_actor_id, reason) \
         VALUES ($1, $2, 'spam') RETURNING id",
    )
    .bind(reporter)
    .bind(target)
    .fetch_one(&pool)
    .await
    .expect("report fixture");
    let cookie = format!(
        "__Host-noombat_session={}",
        token_for(&pool, moderator, "mod", InstanceRole::Moderator).await
    );
    let action = format!("/api/v1/admin/reports/{report}/resolve");
    assert!(
        page_as(&pool, &cookie, "/admin/moderation")
            .await
            .contains(format!(r#"hx-post="{action}""#).as_str()),
        "the moderation page no longer renders the Dismiss form this test replays"
    );

    let status = submit_form(
        &pool,
        &cookie,
        "/admin/moderation",
        &action,
        "action=dismiss",
    )
    .await;

    assert!(
        status.is_success(),
        "the Dismiss form was refused: {status}"
    );
    assert_eq!(report_status(&pool, report).await, "dismissed");
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "requires a database; run with --include-ignored"]
async fn the_moderation_pages_dismiss_closes_a_chat_report(pool: PgPool) {
    let moderator = insert_person(&pool, "mod", "moderator").await;
    let reporter = insert_person(&pool, "reporter", "user").await;
    let report: Uuid = sqlx::query_scalar(
        "INSERT INTO reports (reporter_id, target_chat_addr, reason) \
         VALUES ($1, 'sender@chat.example', 'spam') RETURNING id",
    )
    .bind(reporter)
    .fetch_one(&pool)
    .await
    .expect("report fixture");
    let cookie = format!(
        "__Host-noombat_session={}",
        token_for(&pool, moderator, "mod", InstanceRole::Moderator).await
    );
    let action = format!("/api/v1/admin/chat-reports/{report}/resolve");
    assert!(
        page_as(&pool, &cookie, "/admin/moderation")
            .await
            .contains(format!(r#"hx-post="{action}""#).as_str()),
        "the moderation page no longer renders the Dismiss form this test replays"
    );

    let (status, answer) = form_answer(
        &pool,
        &cookie,
        "/admin/moderation",
        &action,
        "action=dismiss",
    )
    .await;

    assert_ne!(
        status,
        StatusCode::UNSUPPORTED_MEDIA_TYPE,
        "the moderation page's chat-report Dismiss form is refused"
    );
    assert!(
        status.is_success(),
        "the Dismiss form was refused: {status}"
    );
    assert_eq!(report_status(&pool, report).await, "dismissed");
    // The page swaps the answer over the report, taking it off the queue.
    assert_eq!(answer, "", "the Dismiss answer would stay on the page");
}

/// An API client resolving a chat report is answered with the JSON
/// document.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn a_chat_report_dismissed_by_an_api_client_is_answered_in_json(pool: PgPool) {
    let moderator = insert_person(&pool, "mod", "moderator").await;
    let reporter = insert_person(&pool, "reporter", "user").await;
    let report: Uuid = sqlx::query_scalar(
        "INSERT INTO reports (reporter_id, target_chat_addr, reason) \
         VALUES ($1, 'sender@chat.example', 'spam') RETURNING id",
    )
    .bind(reporter)
    .fetch_one(&pool)
    .await
    .expect("report fixture");
    let token = token_for(&pool, moderator, "mod", InstanceRole::Moderator).await;

    let response = build_router(test_state(pool.clone()))
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/admin/chat-reports/{report}/resolve"))
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", JSON)
                .body(Body::from(r#"{"action":"dismiss"}"#))
                .expect("resolve request"),
        )
        .await
        .expect("the router is infallible");
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("answer body read");

    assert_eq!(status, StatusCode::OK, "the JSON dismissal failed");
    let answer: serde_json::Value =
        serde_json::from_slice(&body).expect("an API client is answered in JSON");
    assert_eq!(answer["status"], "dismissed");
    assert_eq!(report_status(&pool, report).await, "dismissed");
}

// ..... The domains and settings pages' add forms .....

/// The domains page's add form is answered with the list the page shows,
/// which htmx puts in place of the old one: the table in place of the
/// empty message, every restriction in the page's order, a reason escaped,
/// and a domain restricted again listed once, with its new restriction and
/// 200 rather than 201.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn the_domains_pages_add_form_is_answered_with_the_list_the_page_shows(pool: PgPool) {
    let moderator = insert_person(&pool, "mod", "moderator").await;
    let cookie = format!(
        "__Host-noombat_session={}",
        token_for(&pool, moderator, "mod", InstanceRole::Moderator).await
    );
    let page = "/admin/domains";
    let action = "/api/v1/admin/domains";
    let html = page_as(&pool, &cookie, page).await;
    assert!(
        html.contains(format!(r#"hx-post="{action}""#).as_str())
            && html.contains(r##"hx-swap="innerHTML" hx-target="#domain-list""##)
            && html.contains(r#"<div id="domain-list">"#)
            && ["domain", "restriction", "reason"]
                .iter()
                .all(|field| html.contains(format!(r#"name="{field}""#).as_str())),
        "the domains page no longer renders the form this test replays"
    );

    let (status, list) = form_answer(
        &pool,
        &cookie,
        page,
        action,
        "domain=zed.example&restriction=silence&reason=",
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "the first add failed: {list}");
    assert!(
        list.contains("<table") && list.contains("zed.example"),
        "the first answer must be the table, in place of the empty message: {list}"
    );

    let (status, list) = form_answer(
        &pool,
        &cookie,
        page,
        action,
        "domain=abc.example&restriction=block&reason=Spam%20%3Cscript%3E",
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "the second add failed: {list}");
    assert!(
        matches!(
            (list.find("abc.example"), list.find("zed.example")),
            (Some(abc), Some(zed)) if abc < zed
        ),
        "the answer must list every restriction in the page's order: {list}"
    );
    assert!(
        list.contains("Spam") && !list.contains("<script>"),
        "the reason must be escaped: {list}"
    );

    let (status, list) = form_answer(
        &pool,
        &cookie,
        page,
        action,
        "domain=abc.example&restriction=silence&reason=",
    )
    .await;
    let row = list
        .split("abc.example")
        .nth(1)
        .and_then(|rest| rest.split("</tr>").next())
        .unwrap_or_default();
    assert_eq!(
        (
            status,
            list.matches("abc.example").count(),
            row.contains(">silence<"),
            row.contains("Spam")
        ),
        (StatusCode::OK, 1, true, false),
        "a domain restricted again must be listed once, with its new restriction and reason: {list}"
    );
    assert!(
        page_as(&pool, &cookie, page).await.contains(list.trim()),
        "the answer is not the list the page shows: {list}"
    );
}

/// The settings page's announcement form is answered with the new
/// announcement as the page lists it, escaped, which htmx puts at the top
/// of the list.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn the_settings_pages_announcement_form_is_answered_with_the_item_the_page_lists(
    pool: PgPool,
) {
    let admin = insert_person(&pool, "admin", "admin").await;
    let cookie = format!(
        "__Host-noombat_session={}",
        token_for(&pool, admin, "admin", InstanceRole::Admin).await
    );
    let page = "/admin/settings";
    let action = "/api/v1/admin/announcements";
    let html = page_as(&pool, &cookie, page).await;
    assert!(
        html.contains(
            format!(r##"hx-post="{action}" hx-swap="afterbegin" hx-target="#announcement-list""##)
                .as_str()
        ) && html.contains(r#"name="content""#),
        "the settings page no longer renders the form this test replays"
    );

    let (status, item) = form_answer(
        &pool,
        &cookie,
        page,
        action,
        "content=Maintenance%20%3Ctonight%3E",
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "the announcement form failed: {item}"
    );
    let id: Uuid = sqlx::query_scalar("SELECT id FROM announcements")
        .fetch_one(&pool)
        .await
        .expect("one announcement");
    let item = item.trim();
    assert!(
        item.starts_with("<div")
            && item.contains("Maintenance")
            && !item.contains("<tonight>")
            && item.contains(format!(r#"hx-delete="{action}/{id}""#).as_str()),
        "the answer is not the announcement's item, escaped: {item}"
    );
    assert!(
        page_as(&pool, &cookie, page).await.contains(item),
        "the answer is not the item the page lists: {item}"
    );
}

// ..... The session age limit .....

fn session_config() -> noombat_identity::session::SessionConfig {
    noombat_identity::session::SessionConfig {
        jwt_secret: JWT_SECRET.to_owned(),
        domain: DOMAIN.to_owned(),
        access_ttl_secs: 900,
        refresh_ttl_secs: 2_592_000,
    }
}

/// A session for `actor_id`, signed in `days` ago and not yet expired.
async fn session_from(
    pool: &PgPool,
    actor_id: Uuid,
    username: &str,
    days: i32,
) -> noombat_identity::session::SessionTokens {
    let tokens = noombat_identity::session::create_session(
        pool,
        &session_config(),
        actor_id,
        username,
        InstanceRole::User,
        noombat_identity::session::SessionContext::sign_in(),
    )
    .await
    .expect("session created");
    sqlx::query(
        "UPDATE sessions SET created_at = now() - make_interval(days => $2), \
                             expires_at = now() + interval '1 day' WHERE id = $1",
    )
    .bind(tokens.session_id)
    .bind(days)
    .execute(pool)
    .await
    .expect("session backdated");
    tokens
}

/// Whether the access token reads as its member.
async fn reads(pool: &PgPool, bearer: &str) -> bool {
    build_router(test_state(pool.clone()))
        .oneshot(
            Request::builder()
                .uri("/settings/account")
                .header("authorization", format!("Bearer {bearer}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("the router is infallible")
        .status()
        == StatusCode::OK
}

/// Whether a page load holding only the refresh cookie renews.
async fn renews(pool: &PgPool, refresh_token: &str) -> bool {
    build_router(test_state(pool.clone()))
        .oneshot(
            Request::builder()
                .uri("/settings/account")
                .header("cookie", format!("__Host-noombat_refresh={refresh_token}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("the router is infallible")
        .headers()
        .get_all("set-cookie")
        .iter()
        .any(|v| v.as_bytes().starts_with(b"__Host-noombat_refresh="))
}

async fn revoked(pool: &PgPool, session_id: Uuid) -> bool {
    sqlx::query_scalar("SELECT revoked_at IS NOT NULL FROM sessions WHERE id = $1")
        .bind(session_id)
        .fetch_one(pool)
        .await
        .expect("session readable")
}

async fn stored_limit(pool: &PgPool) -> i32 {
    sqlx::query_scalar("SELECT session_max_age_days FROM instance_settings")
        .fetch_one(pool)
        .await
        .expect("limit readable")
}

/// The limit's own form, as an API client sends it.
async fn set_limit(pool: &PgPool, admin: &str, fields: &str) -> StatusCode {
    send(
        pool,
        "PATCH",
        "/api/v1/admin/settings",
        admin,
        Some((FORM, fields)),
    )
    .await
}

/// Imposing a limit ends every older session at once, its access token,
/// refresh cookie and row; younger ones read on; removing the limit later
/// brings none back.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn imposing_a_session_limit_ends_older_sessions_for_good(pool: PgPool) {
    let admin_id = insert_person(&pool, "admin", "admin").await;
    let admin = token_for(&pool, admin_id, "admin", InstanceRole::Admin).await;
    let member = insert_person(&pool, "member", "user").await;
    let old = session_from(&pool, member, "member", 8).await;
    let young = session_from(&pool, member, "member", 1).await;

    assert_eq!(
        set_limit(
            &pool,
            &admin,
            "session_max_age_days=7&session_max_age_days_shown=0"
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(stored_limit(&pool).await, 7);
    assert!(
        !reads(&pool, &old.access_token).await,
        "the old token reads"
    );
    assert!(
        !renews(&pool, &old.refresh_token).await,
        "the old cookie renews"
    );
    assert!(revoked(&pool, old.session_id).await, "the old row stands");
    assert!(
        reads(&pool, &young.access_token).await,
        "the young token stopped"
    );
    assert!(renews(&pool, &young.refresh_token).await);
    let capped: bool = sqlx::query_scalar(
        "SELECT expires_at <= created_at + interval '7 days' FROM sessions WHERE id = $1",
    )
    .bind(young.session_id)
    .fetch_one(&pool)
    .await
    .expect("session readable");
    assert!(capped, "a renewal slid past the limit");

    assert_eq!(
        set_limit(
            &pool,
            &admin,
            "session_max_age_days=0&session_max_age_days_shown=7"
        )
        .await,
        StatusCode::OK
    );
    assert!(
        !reads(&pool, &old.access_token).await,
        "removing the limit revived a session"
    );
    assert!(!renews(&pool, &old.refresh_token).await);
}

/// Moves a session's sign-in back to `days` ago, leaving its row unrevoked.
async fn signed_in_days_ago(pool: &PgPool, session_id: Uuid, days: i32) {
    sqlx::query("UPDATE sessions SET created_at = now() - make_interval(days => $2) WHERE id = $1")
        .bind(session_id)
        .bind(days)
        .execute(pool)
        .await
        .expect("session backdated");
}

/// A session that crossed the limit after it was set, ended by the checks
/// but never revoked, is revoked when the limit is raised or removed, so
/// neither change brings it back.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn a_session_the_limit_ended_stays_ended_when_it_is_raised_or_removed(pool: PgPool) {
    let admin_id = insert_person(&pool, "admin", "admin").await;
    let admin = token_for(&pool, admin_id, "admin", InstanceRole::Admin).await;
    let member = insert_person(&pool, "member", "user").await;
    let first = session_from(&pool, member, "member", 1).await;
    let second = session_from(&pool, member, "member", 1).await;
    assert_eq!(
        set_limit(
            &pool,
            &admin,
            "session_max_age_days=7&session_max_age_days_shown=0"
        )
        .await,
        StatusCode::OK
    );

    signed_in_days_ago(&pool, first.session_id, 8).await;
    assert!(
        !reads(&pool, &first.access_token).await,
        "an over-age token reads"
    );
    assert!(
        !revoked(&pool, first.session_id).await,
        "the checks revoked the row"
    );
    assert_eq!(
        set_limit(
            &pool,
            &admin,
            "session_max_age_days=30&session_max_age_days_shown=7"
        )
        .await,
        StatusCode::OK
    );
    assert!(
        revoked(&pool, first.session_id).await,
        "raising the limit left a session it had ended unrevoked"
    );
    assert!(
        !reads(&pool, &first.access_token).await,
        "raising the limit revived a session"
    );
    assert!(!renews(&pool, &first.refresh_token).await);
    assert!(
        !revoked(&pool, second.session_id).await,
        "a session within both limits was revoked"
    );

    signed_in_days_ago(&pool, second.session_id, 31).await;
    assert_eq!(
        set_limit(
            &pool,
            &admin,
            "session_max_age_days=0&session_max_age_days_shown=30"
        )
        .await,
        StatusCode::OK
    );
    assert!(
        revoked(&pool, second.session_id).await,
        "removing the limit left a session it had ended unrevoked"
    );
    assert!(
        !reads(&pool, &second.access_token).await,
        "removing the limit revived a session"
    );
    assert!(!renews(&pool, &second.refresh_token).await);
}

/// A page showing a limit since changed changes nothing.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn a_stale_page_cannot_change_the_limit(pool: PgPool) {
    let admin_id = insert_person(&pool, "admin", "admin").await;
    let admin = token_for(&pool, admin_id, "admin", InstanceRole::Admin).await;
    let member = insert_person(&pool, "member", "user").await;
    let old = session_from(&pool, member, "member", 8).await;
    assert_eq!(
        set_limit(
            &pool,
            &admin,
            "session_max_age_days=7&session_max_age_days_shown=5"
        )
        .await,
        StatusCode::CONFLICT
    );
    assert_eq!(stored_limit(&pool).await, 0);
    assert!(!revoked(&pool, old.session_id).await);
}

/// The page shows the limit in its own form; out-of-range values and a
/// missing shown value are refused naming the field; 0 turns it off; and
/// the main form never touches it.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn the_settings_page_shows_and_sets_the_session_limit(pool: PgPool) {
    let admin_id = insert_person(&pool, "admin", "admin").await;
    let admin = token_for(&pool, admin_id, "admin", InstanceRole::Admin).await;
    for fields in [
        "session_max_age_days=-1&session_max_age_days_shown=0",
        "session_max_age_days=3651&session_max_age_days_shown=0",
        "session_max_age_days=7",
    ] {
        assert_eq!(
            set_limit(&pool, &admin, fields).await,
            StatusCode::BAD_REQUEST,
            "{fields}"
        );
    }
    assert_eq!(stored_limit(&pool).await, 0);
    assert_eq!(
        set_limit(
            &pool,
            &admin,
            "session_max_age_days=30&session_max_age_days_shown=0"
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(
        set_limit(
            &pool,
            &admin,
            "registration_mode=open&index_remote_posts=false"
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(
        stored_limit(&pool).await,
        30,
        "the main form changed the limit"
    );

    let cookie = format!("__Host-noombat_session={admin}");
    let page = page_as(&pool, &cookie, "/admin/settings").await;
    let tags = page.split("<input").collect::<Vec<_>>();
    assert!(
        tags.iter()
            .any(|t| t.contains(r#"name="session_max_age_days""#) && t.contains(r#"value="30""#)),
        "the page does not show the limit"
    );
    assert!(
        tags.iter()
            .any(|t| t.contains(r#"name="session_max_age_days_shown""#)
                && t.contains(r#"value="30""#))
    );
    assert!(page.contains(r#"aria-describedby="session-max-age-note""#));

    assert_eq!(
        set_limit(
            &pool,
            &admin,
            "session_max_age_days=0&session_max_age_days_shown=30"
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(stored_limit(&pool).await, 0);
}

/// A settings page whose settings cannot be read refuses rather than show
/// defaults a save would post back.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn the_settings_page_refuses_when_its_settings_cannot_be_read(pool: PgPool) {
    let admin_id = insert_person(&pool, "admin", "admin").await;
    let admin = token_for(&pool, admin_id, "admin", InstanceRole::Admin).await;
    sqlx::query("ALTER TABLE instance_settings RENAME COLUMN organization_period_cap_unit TO gone")
        .execute(&pool)
        .await
        .expect("column renamed");
    let response = build_router(test_state(pool.clone()))
        .oneshot(
            Request::builder()
                .uri("/admin/settings")
                .header("cookie", format!("__Host-noombat_session={admin}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("the router is infallible");
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let page = axum::body::to_bytes(response.into_body(), 4 * 1024 * 1024)
        .await
        .expect("body read");
    let page = String::from_utf8_lossy(&page);
    assert!(
        page.contains("<html") && page.contains("cannot be read just now"),
        "the refusal is not a page saying why: {page}"
    );
    assert!(
        !page.contains("session_max_age_days"),
        "an unread settings form was rendered"
    );
}

/// With no settings row, setting the limit changes and ends nothing.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn a_missing_settings_row_changes_nothing(pool: PgPool) {
    let admin_id = insert_person(&pool, "admin", "admin").await;
    let admin = token_for(&pool, admin_id, "admin", InstanceRole::Admin).await;
    let member = insert_person(&pool, "member", "user").await;
    let old = session_from(&pool, member, "member", 8).await;
    sqlx::query("DELETE FROM instance_settings")
        .execute(&pool)
        .await
        .expect("row removed");
    let status = set_limit(
        &pool,
        &admin,
        "session_max_age_days=7&session_max_age_days_shown=0",
    )
    .await;
    assert!(!status.is_success(), "{status}");
    assert!(!revoked(&pool, old.session_id).await);
    assert_eq!(
        set_limit(&pool, &admin, "registration_mode=open").await,
        StatusCode::SERVICE_UNAVAILABLE,
        "an update touching no row answered ok"
    );
}

// ..... Removing a member's second factor .....

/// Two-factor switched on for `actor_id`, after its session was taken: the
/// secret.
async fn two_factor(pool: &PgPool, actor_id: Uuid, username: &str) -> String {
    let enrolment = noombat_identity::totp::enrol_totp(pool, actor_id, username, DOMAIN)
        .await
        .expect("enrolled");
    sqlx::query("UPDATE totp_secrets SET verified = TRUE WHERE actor_id = $1")
        .bind(actor_id)
        .execute(pool)
        .await
        .expect("TOTP confirmed");
    enrolment.secret_base32
}

fn current_code(secret_base32: &str) -> String {
    let secret = totp_rs::Secret::try_from_base32(secret_base32).expect("a base32 secret");
    totp_rs::Builder::new()
        .with_algorithm(totp_rs::Algorithm::SHA1)
        .with_digits(6)
        .with_step_duration(30)
        .with_secret(secret)
        .build()
        .expect("the instance's TOTP parameters are valid")
        .generate_current()
        .to_string()
}

async fn has_two_factor(pool: &PgPool, actor_id: Uuid) -> bool {
    noombat_identity::totp::enrolment(pool, actor_id)
        .await
        .expect("enrolment readable")
        .is_some()
}

/// A removal as an API client sends it, in JSON.
async fn remove(pool: &PgPool, bearer: &str, username: &str, code: &str) -> StatusCode {
    send(
        pool,
        "POST",
        &format!("/api/v1/admin/users/{username}/totp/remove"),
        bearer,
        Some((JSON, &format!(r#"{{"code":"{code}"}}"#))),
    )
    .await
}

/// An administrator, with a code of their own, removes a member's second
/// factor: the member's next sign-in asks for no code.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn an_admin_removes_a_members_second_factor(pool: PgPool) {
    let admin_id = insert_person(&pool, "admin", "admin").await;
    let admin = token_for(&pool, admin_id, "admin", InstanceRole::Admin).await;
    let admins = two_factor(&pool, admin_id, "admin").await;
    let member = insert_person(&pool, "member", "user").await;
    two_factor(&pool, member, "member").await;
    let signs_in_without_a_code = || async {
        noombat_identity::session::create_session(
            &pool,
            &session_config(),
            member,
            "member",
            InstanceRole::User,
            noombat_identity::session::SessionContext::sign_in(),
        )
        .await
        .is_ok()
    };
    assert!(!signs_in_without_a_code().await);
    assert_eq!(
        remove(&pool, &admin, "member", &current_code(&admins)).await,
        StatusCode::NO_CONTENT
    );
    assert!(!has_two_factor(&pool, member).await);
    assert!(
        signs_in_without_a_code().await,
        "the member's next sign-in still needs a code"
    );
    assert!(has_two_factor(&pool, admin_id).await);
}

/// The administrator needs a second factor of their own, and its current
/// code.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn the_admin_needs_a_code_of_their_own(pool: PgPool) {
    let admin_id = insert_person(&pool, "admin", "admin").await;
    let admin = token_for(&pool, admin_id, "admin", InstanceRole::Admin).await;
    let member = insert_person(&pool, "member", "user").await;
    let members = two_factor(&pool, member, "member").await;
    let response = build_router(test_state(pool.clone()))
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/users/member/totp/remove")
                .header("authorization", format!("Bearer {admin}"))
                .header("content-type", JSON)
                .body(Body::from(format!(
                    r#"{{"code":"{}"}}"#,
                    current_code(&members)
                )))
                .expect("request"),
        )
        .await
        .expect("the router is infallible");
    assert_eq!(
        response.status(),
        StatusCode::FORBIDDEN,
        "an admin without two-factor removed one"
    );
    let body = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("answer body");
    assert!(
        String::from_utf8_lossy(&body).contains("set up two-factor on your own account first"),
        "the refusal does not say what the admin lacks"
    );
    let admins = two_factor(&pool, admin_id, "admin").await;
    let wrong = if current_code(&admins) == "000000" {
        "111111"
    } else {
        "000000"
    };
    assert_eq!(
        remove(&pool, &admin, "member", wrong).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        remove(&pool, &admin, "member", &current_code(&members)).await,
        StatusCode::FORBIDDEN,
        "the member's own code stood in for the admin's"
    );
    assert!(has_two_factor(&pool, member).await);
}

/// An administrator cannot remove their own second factor here.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn an_admin_cannot_remove_their_own(pool: PgPool) {
    let admin_id = insert_person(&pool, "admin", "admin").await;
    let admin = token_for(&pool, admin_id, "admin", InstanceRole::Admin).await;
    let admins = two_factor(&pool, admin_id, "admin").await;
    assert_eq!(
        remove(&pool, &admin, "admin", &current_code(&admins)).await,
        StatusCode::BAD_REQUEST
    );
    assert!(has_two_factor(&pool, admin_id).await);
}

/// Members and moderators are refused the route, and a moderator's users
/// page shows neither who has two-factor nor the form; an admin's shows
/// both.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn only_an_admin_sees_and_removes_second_factors(pool: PgPool) {
    let callers = member_and_moderator(&pool).await;
    let target = insert_person(&pool, "target", "user").await;
    let secret = two_factor(&pool, target, "target").await;
    for (who, token) in &callers {
        assert_eq!(
            remove(&pool, token, "target", &current_code(&secret)).await,
            StatusCode::FORBIDDEN,
            "{who}"
        );
    }
    assert!(has_two_factor(&pool, target).await);

    let moderator = &callers[1].1;
    let page = page_as(
        &pool,
        &format!("__Host-noombat_session={moderator}"),
        "/admin/users",
    )
    .await;
    assert!(!page.contains("/totp/remove"), "a moderator sees the form");
    assert!(
        !page.contains("Two-factor on"),
        "a moderator sees the status"
    );

    let admin_id = insert_person(&pool, "admin", "admin").await;
    let admin = token_for(&pool, admin_id, "admin", InstanceRole::Admin).await;
    let page = page_as(
        &pool,
        &format!("__Host-noombat_session={admin}"),
        "/admin/users",
    )
    .await;
    assert!(page.contains("/api/v1/admin/users/target/totp/remove"));
    assert!(page.contains("Two-factor on"));
}

/// A removal refused for a member with no second factor changes nothing,
/// and is refused before the administrator's code is checked: the same
/// code then removes another member's.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn a_member_without_a_second_factor_is_refused_before_the_code_is_spent(pool: PgPool) {
    let admin_id = insert_person(&pool, "admin", "admin").await;
    let admin = token_for(&pool, admin_id, "admin", InstanceRole::Admin).await;
    let admins = two_factor(&pool, admin_id, "admin").await;
    let pending = insert_person(&pool, "pending", "user").await;
    noombat_identity::totp::enrol_totp(&pool, pending, "pending", DOMAIN)
        .await
        .expect("enrolment started, never confirmed");
    let member = insert_person(&pool, "member", "user").await;
    two_factor(&pool, member, "member").await;

    let code = current_code(&admins);
    assert_eq!(
        remove(&pool, &admin, "pending", &code).await,
        StatusCode::CONFLICT
    );
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM totp_secrets WHERE actor_id = $1")
        .bind(pending)
        .fetch_one(&pool)
        .await
        .expect("secrets readable");
    assert_eq!(left, 1, "the unconfirmed enrolment was deleted");
    assert_eq!(
        remove(&pool, &admin, "member", &code).await,
        StatusCode::NO_CONTENT,
        "the refusal spent the administrator's code"
    );
    assert!(!has_two_factor(&pool, member).await);
}

/// The CSRF token a page's plain form carries, as the browser posts it.
fn form_token(page: &str) -> String {
    let (_, rest) = page
        .split_once(r#"name="csrf_token" value=""#)
        .expect("the page has a form carrying the CSRF token");
    rest.split('"').next().unwrap_or_default().to_owned()
}

/// A page's plain form posted as a browser posts it, from `page`, with the
/// token the page carries, then the page the answer sends the browser to:
/// the answer's status, where it sends the browser, and that page.
async fn post_from_page(
    pool: &PgPool,
    cookie: &str,
    page: &str,
    action: &str,
    fields: &str,
) -> (StatusCode, String, String) {
    let token = form_token(&page_as(pool, cookie, page).await);
    let response = build_router(test_state(pool.clone()))
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(action)
                .header("cookie", cookie)
                .header("origin", format!("https://{DOMAIN}"))
                .header("sec-fetch-site", "same-origin")
                .header("content-type", FORM)
                .body(Body::from(format!("csrf_token={token}&{fields}")))
                .expect("form request"),
        )
        .await
        .expect("the router is infallible");
    let status = response.status();
    let location = response
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    let landed = if location.starts_with('/') {
        page_as(pool, cookie, &location).await
    } else {
        String::new()
    };
    (status, location, landed)
}

/// The users page tells the administrator how a removal went, without the
/// page's script: each answer sends the browser back to the page, which
/// says it.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn the_users_page_says_how_a_removal_went(pool: PgPool) {
    let admin_id = insert_person(&pool, "admin", "admin").await;
    let admin = token_for(&pool, admin_id, "admin", InstanceRole::Admin).await;
    let cookie = format!("__Host-noombat_session={admin}");
    let admins = two_factor(&pool, admin_id, "admin").await;
    let member = insert_person(&pool, "member", "user").await;
    two_factor(&pool, member, "member").await;
    insert_person(&pool, "plain", "user").await;
    let page = "/admin/users";
    let remove_from_page = |username: &'static str, code: String| {
        let (pool, cookie) = (pool.clone(), cookie.clone());
        async move {
            post_from_page(
                &pool,
                &cookie,
                page,
                &format!("/api/v1/admin/users/{username}/totp/remove"),
                &format!("code={code}"),
            )
            .await
        }
    };
    let wrong = || {
        if current_code(&admins) == "000000" {
            "111111".to_owned()
        } else {
            "000000".to_owned()
        }
    };

    let shown = page_as(&pool, &cookie, page).await;
    assert!(
        shown.contains(r#"<form method="post" action="/api/v1/admin/users/member/totp/remove""#),
        "the removal is not a plain form"
    );
    assert!(!shown.contains("hx-post=\"/api/v1/admin/users/member/totp/remove"));

    for (username, code, why, said) in [
        ("member", wrong(), "wrong", "That code was not accepted"),
        (
            "admin",
            current_code(&admins),
            "own",
            "from your own settings",
        ),
        (
            "plain",
            current_code(&admins),
            "none",
            "no two-factor sign-in to remove",
        ),
    ] {
        let (status, location, landed) = remove_from_page(username, code).await;
        assert_eq!(status, StatusCode::SEE_OTHER, "{why}");
        assert_eq!(location, format!("/admin/users?removal={why}"));
        assert!(landed.contains(said), "{why}: the page does not say it");
        assert!(landed.contains(r#"role="alert""#), "{why}");
    }
    assert!(has_two_factor(&pool, member).await);
    assert!(has_two_factor(&pool, admin_id).await);

    for (failed, why, said) in [
        (3, "wait", "Try again later"),
        (20, "stopped", "Code entry stopped"),
    ] {
        sqlx::query(
            "UPDATE totp_secrets SET failed_codes = $2, failed_at = now() WHERE actor_id = $1",
        )
        .bind(admin_id)
        .bind(failed)
        .execute(&pool)
        .await
        .expect("wrong codes counted");
        let (status, location, landed) = remove_from_page("member", current_code(&admins)).await;
        assert_eq!(status, StatusCode::SEE_OTHER, "{why}");
        assert_eq!(location, format!("/admin/users?removal={why}"));
        assert!(landed.contains(said), "{why}: the page does not say it");
    }
    sqlx::query("UPDATE totp_secrets SET failed_codes = 0, failed_at = NULL WHERE actor_id = $1")
        .bind(admin_id)
        .execute(&pool)
        .await
        .expect("count reset");
    assert!(has_two_factor(&pool, member).await);

    let (status, location, landed) = remove_from_page("member", current_code(&admins)).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(location, "/admin/users?removal=removed");
    assert!(
        landed.contains("Two-factor sign-in removed") && landed.contains(r#"role="status""#),
        "the page does not say the removal was done"
    );
    assert!(
        !landed.contains("/api/v1/admin/users/member/totp/remove"),
        "the page still offers the member's removal"
    );
    assert!(!has_two_factor(&pool, member).await);

    let second_id = insert_person(&pool, "second", "admin").await;
    let second = token_for(&pool, second_id, "second", InstanceRole::Admin).await;
    two_factor(&pool, member, "member").await;
    let (status, location, landed) = post_from_page(
        &pool,
        &format!("__Host-noombat_session={second}"),
        page,
        "/api/v1/admin/users/member/totp/remove",
        "code=123456",
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(location, "/admin/users?removal=need_own");
    assert!(landed.contains("Set up two-factor on your own account first"));
    assert!(has_two_factor(&pool, member).await);
}

/// The settings page tells the administrator how a save of the limit
/// went, without the page's script: each answer sends the browser back to
/// the page, which says it and shows the limit now stored.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn the_limit_form_says_how_a_save_went(pool: PgPool) {
    let admin_id = insert_person(&pool, "admin", "admin").await;
    let admin = token_for(&pool, admin_id, "admin", InstanceRole::Admin).await;
    let cookie = format!("__Host-noombat_session={admin}");
    let page = "/admin/settings";
    let action = "/api/v1/admin/settings/session-limit";
    let shows = |landed: &str, days: &str| {
        landed.split("<input").any(|tag| {
            tag.contains(r#"name="session_max_age_days""#)
                && tag.contains(&format!(r#"value="{days}""#))
        })
    };

    let shown = page_as(&pool, &cookie, page).await;
    assert!(
        shown.contains(&format!(r#"<form method="post" action="{action}""#)),
        "the limit form is not a plain form"
    );

    let (status, location, landed) = post_from_page(
        &pool,
        &cookie,
        page,
        action,
        "session_max_age_days=30&session_max_age_days_shown=0",
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(location, "/admin/settings?limit=saved");
    assert!(landed.contains("The session age limit is saved"));
    assert!(
        shows(&landed, "30"),
        "the page does not show the saved limit"
    );
    assert_eq!(stored_limit(&pool).await, 30);

    for (fields, why, said) in [
        (
            "session_max_age_days=7&session_max_age_days_shown=0",
            "changed",
            "so yours was not saved",
        ),
        (
            "session_max_age_days=-1&session_max_age_days_shown=30",
            "invalid",
            "from 0 to 3650",
        ),
        (
            "session_max_age_days=3651&session_max_age_days_shown=30",
            "invalid",
            "from 0 to 3650",
        ),
        (
            "session_max_age_days=&session_max_age_days_shown=30",
            "invalid",
            "from 0 to 3650",
        ),
    ] {
        let (status, location, landed) = post_from_page(&pool, &cookie, page, action, fields).await;
        assert_eq!(status, StatusCode::SEE_OTHER, "{fields}");
        assert_eq!(location, format!("/admin/settings?limit={why}"));
        assert!(
            landed.contains(said) && landed.contains(r#"id="session-limit-alert" role="alert""#),
            "{fields}: the page does not say it"
        );
        assert!(shows(&landed, "30"), "{fields}");
        assert_eq!(stored_limit(&pool).await, 30, "{fields}");
    }
}
