// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

//! Sessions and public posts of accounts that may not sign in, through the
//! assembled router.
//!
//! Sign-in admits active and silenced accounts only. A token issued before
//! a suspension, or held by an account still awaiting admission, must stop
//! acting for it: its writes are refused and its refresh token buys no new
//! session. A silenced account keeps both, since silencing withholds reach
//! and not access.
//!
//! A suspension must also take the account's posts out of what anyone can
//! read, among them the public timeline, each post's own address, the outbox
//! and the trending hashtags.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use noombat_api::build_router;
use noombat_api::rate_limit::FallbackRateLimiter;
use noombat_api::state::AppState;
use noombat_core::actor::InstanceRole;
use noombat_federation::nodeinfo::NodeInfoFeatures;
use noombat_identity::session::{SessionConfig, SessionContext, SessionTokens};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

const DOMAIN: &str = "noombat.example";
const JWT_SECRET: &str = "test-secret-that-is-at-least-32-bytes-long";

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
        media: noombat_api::media::MediaStore::local(std::env::temp_dir())
            .expect("a local media store over the temp dir"),
        deletion_grace_days: 30,
        allow_unsigned_fetch: false,
    }
}

async fn insert_person(pool: &PgPool, username: &str, role: &str, status: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO actors (actor_type, ap_id, username, domain, public_key_pem, is_local, \
                             instance_role, actor_status) \
         VALUES ('individual', $1, $2, $3, 'KEY', TRUE, $4, $5) RETURNING id",
    )
    .bind(format!("https://{DOMAIN}/users/{username}"))
    .bind(username)
    .bind(DOMAIN)
    .bind(role)
    .bind(status)
    .fetch_one(pool)
    .await
    .expect("person fixture")
}

/// A remote account already cached, so following it needs no fetch.
async fn insert_remote(pool: &PgPool, username: &str) -> String {
    let ap_id = format!("https://remote.example/users/{username}");
    sqlx::query(
        "INSERT INTO actors (actor_type, ap_id, username, domain, public_key_pem, is_local, \
                             inbox_url) \
         VALUES ('individual', $1, $2, 'remote.example', 'KEY', FALSE, $3)",
    )
    .bind(&ap_id)
    .bind(username)
    .bind(format!("{ap_id}/inbox"))
    .execute(pool)
    .await
    .expect("remote fixture");
    ap_id
}

async fn sign_in(
    pool: &PgPool,
    actor_id: Uuid,
    username: &str,
    role: InstanceRole,
) -> SessionTokens {
    noombat_identity::session::create_session(
        pool,
        &session_config(),
        actor_id,
        username,
        role,
        SessionContext::sign_in(),
    )
    .await
    .expect("session created")
}

async fn post_json(pool: &PgPool, uri: &str, bearer: Option<&str>, body: Value) -> Response {
    let mut builder = Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/json");
    if let Some(token) = bearer {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    build_router(test_state(pool.clone()))
        .oneshot(builder.body(Body::from(body.to_string())).expect("request"))
        .await
        .expect("the router is infallible")
}

async fn publish(pool: &PgPool, username: &str, access_token: &str) -> StatusCode {
    post_json(
        pool,
        &format!("/users/{username}/outbox"),
        Some(access_token),
        json!({ "content": "still here" }),
    )
    .await
    .status()
}

async fn follow(pool: &PgPool, username: &str, access_token: &str, target: &str) -> StatusCode {
    post_json(
        pool,
        &format!("/users/{username}/following"),
        Some(access_token),
        json!({ "target_ap_id": target }),
    )
    .await
    .status()
}

/// The status of `POST /api/v1/auth/refresh`, and the rotated refresh token
/// when it succeeds.
async fn refresh(pool: &PgPool, refresh_token: &str) -> (StatusCode, Option<String>) {
    let response = post_json(
        pool,
        "/api/v1/auth/refresh",
        None,
        json!({ "refresh_token": refresh_token }),
    )
    .await;
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .expect("refresh body");
    let rotated = serde_json::from_slice::<Value>(&bytes)
        .ok()
        .and_then(|body| body["refresh_token"].as_str().map(str::to_owned));
    (status, rotated)
}

async fn posts_by(pool: &PgPool, actor_id: Uuid) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM posts WHERE actor_id = $1")
        .bind(actor_id)
        .fetch_one(pool)
        .await
        .expect("posts countable")
}

async fn follows_row(pool: &PgPool, follower: Uuid, target_ap_id: &str) -> bool {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM follows f JOIN actors a ON a.id = f.following_id \
                        WHERE f.follower_id = $1 AND a.ap_id = $2)",
    )
    .bind(follower)
    .bind(target_ap_id)
    .fetch_one(pool)
    .await
    .expect("follows readable")
}

/// Suspend `target` through the moderation route, as a moderator signed in
/// for the purpose.
async fn suspend(pool: &PgPool, target: Uuid) {
    let moderator = insert_person(pool, "moderator", "moderator", "active").await;
    let token = sign_in(pool, moderator, "moderator", InstanceRole::Moderator)
        .await
        .access_token;

    let response = post_json(
        pool,
        &format!("/api/v1/admin/actors/{target}/suspend"),
        Some(&token),
        json!({ "reason": "test" }),
    )
    .await;
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "the moderation route must suspend the account"
    );

    let status: String = sqlx::query_scalar("SELECT actor_status FROM actors WHERE id = $1")
        .bind(target)
        .fetch_one(pool)
        .await
        .expect("status readable");
    assert_eq!(
        status, "suspended",
        "the suspension must reach the database"
    );
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "requires a database; run with --include-ignored"]
async fn a_suspended_accounts_access_token_may_not_publish_or_follow(pool: PgPool) {
    let member = insert_person(&pool, "member", "user", "active").await;
    let before = insert_remote(&pool, "before").await;
    let after = insert_remote(&pool, "after").await;
    let tokens = sign_in(&pool, member, "member", InstanceRole::User).await;

    assert_eq!(
        publish(&pool, "member", &tokens.access_token).await,
        StatusCode::CREATED,
        "the token must publish before the suspension, or the refusal below proves nothing"
    );
    assert_eq!(
        follow(&pool, "member", &tokens.access_token, &before).await,
        StatusCode::ACCEPTED,
        "the token must follow before the suspension, or the refusal below proves nothing"
    );

    suspend(&pool, member).await;

    let writes = (
        publish(&pool, "member", &tokens.access_token).await,
        follow(&pool, "member", &tokens.access_token, &after).await,
    );
    assert!(
        !writes.0.is_success() && !writes.1.is_success(),
        "a suspended account's access token still writes"
    );
    assert_eq!(
        writes,
        (StatusCode::FORBIDDEN, StatusCode::FORBIDDEN),
        "a suspended account's writes are refused as forbidden"
    );
    assert_eq!(
        posts_by(&pool, member).await,
        1,
        "a refused publish must not reach the database"
    );
    assert!(
        !follows_row(&pool, member, &after).await,
        "a refused follow must not reach the database"
    );
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "requires a database; run with --include-ignored"]
async fn a_suspended_accounts_refresh_token_is_refused(pool: PgPool) {
    let member = insert_person(&pool, "member", "user", "active").await;
    let tokens = sign_in(&pool, member, "member", InstanceRole::User).await;

    let (status, rotated) = refresh(&pool, &tokens.refresh_token).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the refresh token must work before the suspension, or the refusal below proves nothing"
    );
    let rotated = rotated.expect("a refresh returns the next refresh token");

    suspend(&pool, member).await;

    let (status, _) = refresh(&pool, &rotated).await;
    assert!(
        !status.is_success(),
        "a suspended account's refresh token mints a session"
    );
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a suspended account's refresh is refused as forbidden"
    );
}

/// No route issues a pending account a session today; a token one got
/// anyway, through an OAuth sign-up creating pending accounts say, must
/// still be refused.
#[sqlx::test(migrations = "../../migrations")]
#[ignore = "requires a database; run with --include-ignored"]
async fn a_pending_accounts_access_token_may_not_publish_or_follow(pool: PgPool) {
    // The twin is admitted and otherwise identical, so only the status
    // differs between its requests and the pending account's.
    let admitted = insert_person(&pool, "admitted", "user", "active").await;
    let waiting = insert_person(&pool, "waiting", "user", "pending").await;
    let target = insert_remote(&pool, "target").await;
    let admitted_token = sign_in(&pool, admitted, "admitted", InstanceRole::User)
        .await
        .access_token;
    let waiting_token = sign_in(&pool, waiting, "waiting", InstanceRole::User)
        .await
        .access_token;

    assert_eq!(
        (
            publish(&pool, "admitted", &admitted_token).await,
            follow(&pool, "admitted", &admitted_token, &target).await,
        ),
        (StatusCode::CREATED, StatusCode::ACCEPTED),
        "the admitted twin must write, or the refusal below proves nothing"
    );

    let writes = (
        publish(&pool, "waiting", &waiting_token).await,
        follow(&pool, "waiting", &waiting_token, &target).await,
    );
    assert!(
        !writes.0.is_success() && !writes.1.is_success(),
        "a pending account's access token writes"
    );
    assert_eq!(
        writes,
        (StatusCode::FORBIDDEN, StatusCode::FORBIDDEN),
        "a pending account's writes are refused as forbidden"
    );
    assert_eq!(
        posts_by(&pool, waiting).await,
        0,
        "a refused publish must not reach the database"
    );
    assert!(
        !follows_row(&pool, waiting, &target).await,
        "a refused follow must not reach the database"
    );
}

/// The same for refreshing, which login's rule governs too.
#[sqlx::test(migrations = "../../migrations")]
#[ignore = "requires a database; run with --include-ignored"]
async fn a_pending_accounts_refresh_token_is_refused(pool: PgPool) {
    let admitted = insert_person(&pool, "admitted", "user", "active").await;
    let waiting = insert_person(&pool, "waiting", "user", "pending").await;
    let admitted_tokens = sign_in(&pool, admitted, "admitted", InstanceRole::User).await;
    let waiting_tokens = sign_in(&pool, waiting, "waiting", InstanceRole::User).await;

    assert_eq!(
        refresh(&pool, &admitted_tokens.refresh_token).await.0,
        StatusCode::OK,
        "the admitted twin must refresh, or the refusal below proves nothing"
    );

    let (status, _) = refresh(&pool, &waiting_tokens.refresh_token).await;
    assert!(
        !status.is_success(),
        "a pending account's refresh token mints a session"
    );
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a pending account's refresh is refused as forbidden"
    );
}

/// A suspension revokes every session the account holds, so none comes
/// back when it is lifted.
#[sqlx::test(migrations = "../../migrations")]
#[ignore = "requires a database; run with --include-ignored"]
async fn a_suspension_revokes_every_session_for_good(pool: PgPool) {
    let member = insert_person(&pool, "member", "user", "active").await;
    let first = sign_in(&pool, member, "member", InstanceRole::User).await;
    let second = sign_in(&pool, member, "member", InstanceRole::User).await;

    suspend(&pool, member).await;

    let open: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sessions WHERE actor_id = $1 AND revoked_at IS NULL",
    )
    .bind(member)
    .fetch_one(&pool)
    .await
    .expect("sessions countable");
    assert_eq!(open, 0, "every session revoked");
    sqlx::query("UPDATE actors SET actor_status = 'active' WHERE id = $1")
        .bind(member)
        .execute(&pool)
        .await
        .expect("lifted");
    for tokens in [first, second] {
        assert_eq!(
            refresh(&pool, &tokens.refresh_token).await.0,
            StatusCode::FORBIDDEN,
            "a session from before the suspension came back"
        );
    }
}

/// Refreshing checks the account's status itself, so a session the
/// suspension did not revoke, an account suspended some other way say,
/// buys nothing either.
#[sqlx::test(migrations = "../../migrations")]
#[ignore = "requires a database; run with --include-ignored"]
async fn a_refresh_checks_the_accounts_status_itself(pool: PgPool) {
    let member = insert_person(&pool, "member", "user", "active").await;
    let tokens = sign_in(&pool, member, "member", InstanceRole::User).await;
    sqlx::query("UPDATE actors SET actor_status = 'suspended' WHERE id = $1")
        .bind(member)
        .execute(&pool)
        .await
        .expect("suspended, sessions left open");
    assert_eq!(
        refresh(&pool, &tokens.refresh_token).await.0,
        StatusCode::FORBIDDEN
    );
}

/// Reads and logging out go on: the chat page still tells a suspended
/// member why, and they can end the session they hold.
#[sqlx::test(migrations = "../../migrations")]
#[ignore = "requires a database; run with --include-ignored"]
async fn a_suspended_account_still_reads_and_logs_out(pool: PgPool) {
    let member = insert_person(&pool, "member", "user", "active").await;
    let tokens = sign_in(&pool, member, "member", InstanceRole::User).await;
    suspend(&pool, member).await;

    let page = build_router(test_state(pool.clone()))
        .oneshot(
            Request::builder()
                .uri("/chat")
                .header("authorization", format!("Bearer {}", tokens.access_token))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("the router is infallible");
    assert_eq!(page.status(), StatusCode::OK);
    let body = axum::body::to_bytes(page.into_body(), 1024 * 1024)
        .await
        .expect("page body");
    assert!(
        String::from_utf8_lossy(&body).contains("Your account is suspended"),
        "the chat page says why"
    );

    let logout = post_json(
        &pool,
        "/api/v1/auth/logout",
        Some(&tokens.access_token),
        json!({ "refresh_token": tokens.refresh_token }),
    )
    .await;
    assert_eq!(logout.status(), StatusCode::NO_CONTENT);
}

/// Send `method` to `uri` with `bearer`, a form body when there is one.
async fn send(pool: &PgPool, method: &str, uri: &str, bearer: &str, form: &str) -> StatusCode {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {bearer}"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(form.to_owned()))
        .expect("request");
    build_router(test_state(pool.clone()))
        .oneshot(request)
        .await
        .expect("the router is infallible")
        .status()
}

/// Every unsafe method is a write, not only POST; and the administration
/// surfaces, and starting to link another way in, are refused to read too.
#[sqlx::test(migrations = "../../migrations")]
#[ignore = "requires a database; run with --include-ignored"]
async fn a_suspended_token_neither_deletes_nor_administers_nor_links(pool: PgPool) {
    let member = insert_person(&pool, "member", "moderator", "active").await;
    let tokens = sign_in(&pool, member, "member", InstanceRole::Moderator).await;
    suspend(&pool, member).await;
    let bearer = tokens.access_token.as_str();
    assert_eq!(
        send(&pool, "DELETE", "/api/v1/auth/totp", bearer, "").await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send(&pool, "GET", "/api/v1/admin/reports", bearer, "").await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send(&pool, "POST", "/api/v1/auth/orcid/link", bearer, "").await,
        StatusCode::FORBIDDEN
    );
}

/// What acts by its own credentials or on no account goes on: a browser
/// still holding a suspended account's token signs in, registers and
/// refreshes as another account, and sets its theme.
#[sqlx::test(migrations = "../../migrations")]
#[ignore = "requires a database; run with --include-ignored"]
async fn a_suspended_token_does_not_stop_another_account_or_the_theme(pool: PgPool) {
    let member = insert_person(&pool, "member", "user", "active").await;
    let tokens = sign_in(&pool, member, "member", InstanceRole::User).await;
    let other = insert_person(&pool, "other", "user", "active").await;
    let key = "cd".repeat(32);
    sqlx::query("UPDATE actors SET auth_key_hash = $1 WHERE id = $2")
        .bind(noombat_identity::registration::hash_auth_key(&key).expect("hash"))
        .bind(other)
        .execute(&pool)
        .await
        .expect("a password");
    suspend(&pool, member).await;
    let bearer = Some(tokens.access_token.as_str());

    let login = post_json(
        &pool,
        "/api/v1/auth/login",
        bearer,
        json!({ "username": "other", "auth_key": key }),
    )
    .await;
    assert_eq!(login.status(), StatusCode::OK);
    let body = axum::body::to_bytes(login.into_body(), 64 * 1024)
        .await
        .expect("login body");
    let refresh_token = serde_json::from_slice::<Value>(&body).expect("JSON")["refresh_token"]
        .as_str()
        .expect("a refresh token")
        .to_owned();
    let refreshed = post_json(
        &pool,
        "/api/v1/auth/refresh",
        bearer,
        json!({ "refresh_token": refresh_token }),
    )
    .await;
    assert_eq!(refreshed.status(), StatusCode::OK);
    let registered = post_json(
        &pool,
        "/api/v1/auth/register",
        bearer,
        json!({ "username": "newcomer", "auth_key": "ef".repeat(32) }),
    )
    .await;
    assert_ne!(registered.status(), StatusCode::FORBIDDEN, "registering");
    let theme = send(
        &pool,
        "POST",
        "/settings/theme",
        &tokens.access_token,
        "theme=dark",
    )
    .await;
    assert_ne!(theme, StatusCode::FORBIDDEN, "the theme");
}

/// A session made while its account was being suspended is revoked as
/// soon as it is made, so the suspension's own revocation cannot miss it.
#[sqlx::test(migrations = "../../migrations")]
#[ignore = "requires a database; run with --include-ignored"]
async fn a_session_made_during_a_suspension_is_not_kept(pool: PgPool) {
    let member = insert_person(&pool, "member", "user", "suspended").await;
    let tokens = sign_in(&pool, member, "member", InstanceRole::User).await;
    let kept = noombat_identity::session::keep_only_if_admitted(&pool, member, tokens).await;
    assert!(kept.is_err());
    let open: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sessions WHERE actor_id = $1 AND revoked_at IS NULL",
    )
    .bind(member)
    .fetch_one(&pool)
    .await
    .expect("sessions countable");
    assert_eq!(open, 0);
}

/// Silencing withholds reach, not access: whatever refuses suspended and
/// pending sessions must still admit this one.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn a_silenced_accounts_session_still_publishes_and_refreshes(pool: PgPool) {
    let member = insert_person(&pool, "quiet", "user", "silenced").await;
    let target = insert_remote(&pool, "target").await;
    let tokens = sign_in(&pool, member, "quiet", InstanceRole::User).await;

    assert_eq!(
        publish(&pool, "quiet", &tokens.access_token).await,
        StatusCode::CREATED,
        "a silenced account must still publish"
    );
    assert_eq!(
        follow(&pool, "quiet", &tokens.access_token, &target).await,
        StatusCode::ACCEPTED,
        "a silenced account must still follow"
    );
    assert_eq!(
        refresh(&pool, &tokens.refresh_token).await.0,
        StatusCode::OK,
        "a silenced account must still refresh its session"
    );
}

const NOTE: &str = "notes from the estuary survey";
const OTHER_NOTE: &str = "a reading group on Thursday";
const AP_JSON: &str = "application/activity+json";

/// A public note tagged `tag`, its document stored as the outbox stores it:
/// inside the `Create` activity that published it.
async fn insert_post(pool: &PgPool, author: Uuid, username: &str, text: &str, tag: &str) -> Uuid {
    let id = Uuid::new_v4();
    let ap_id = format!("https://{DOMAIN}/users/{username}/posts/{id}");
    let content_html = format!("<p>{text}</p>");
    let activity = json!({
        "id": format!("{ap_id}/activity"),
        "type": "Create",
        "object": { "id": ap_id, "type": "Note", "content": content_html },
    });
    sqlx::query(
        "INSERT INTO posts (id, actor_id, ap_id, content_html, visibility, ap_object) \
         VALUES ($1, $2, $3, $4, 'public', $5)",
    )
    .bind(id)
    .bind(author)
    .bind(&ap_id)
    .bind(&content_html)
    .bind(&activity)
    .execute(pool)
    .await
    .expect("post fixture");
    noombat_identity::hashtags::link_post_hashtags(pool, id, &[tag.to_owned()])
        .await
        .expect("hashtag linked");
    id
}

/// The status and body served at `uri` to a reader with no session asking
/// for `accept`.
async fn read_anonymously(pool: &PgPool, uri: &str, accept: &str) -> (StatusCode, String) {
    let response = build_router(test_state(pool.clone()))
        .oneshot(
            Request::builder()
                .uri(uri)
                .header("accept", accept)
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("the router is infallible");
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("response body");
    (status, String::from_utf8_lossy(&body).into_owned())
}

/// Whether `response` serves the post written as `text`.
fn shows(response: &(StatusCode, String), text: &str) -> bool {
    response.0.is_success() && response.1.contains(text)
}

/// Whether `tag` trends locally. Computed directly, as the trending worker
/// does: the route only serves the worker's cache.
async fn trends(pool: &PgPool, tag: &str) -> bool {
    noombat_api::trending::compute_trending(pool, 24, 20, noombat_api::trending::Scope::Local)
        .await
        .expect("trending computed")
        .iter()
        .any(|hashtag| hashtag.name == tag)
}

// Known defect: the public timeline checks no author's status, and its render
// step hides only silenced authors; remove `should_panic` once fixed.
#[sqlx::test(migrations = "../../migrations")]
#[ignore = "requires a database; run with --include-ignored"]
#[should_panic(expected = "known defect: a suspended account's post stays on the public timeline")]
async fn a_suspended_accounts_posts_leave_the_public_timeline(pool: PgPool) {
    let member = insert_person(&pool, "member", "user", "active").await;
    let bystander = insert_person(&pool, "bystander", "user", "active").await;
    insert_post(&pool, member, "member", NOTE, "fieldwork").await;
    insert_post(&pool, bystander, "bystander", OTHER_NOTE, "seminars").await;
    let timeline = read_anonymously(&pool, "/feed?page=1", "text/html").await;
    assert!(
        shows(&timeline, NOTE),
        "the post must be on the public timeline before the suspension, or its absence proves \
         nothing"
    );

    suspend(&pool, member).await;

    let timeline = read_anonymously(&pool, "/feed?page=1", "text/html").await;
    assert!(
        shows(&timeline, OTHER_NOTE),
        "the public timeline must still serve other members' posts"
    );
    assert!(
        !shows(&timeline, NOTE),
        "known defect: a suspended account's post stays on the public timeline"
    );
}

// Known defect: a post's address serves it, to browsers and to peers alike,
// whatever its author's status; remove `should_panic` once fixed.
#[sqlx::test(migrations = "../../migrations")]
#[ignore = "requires a database; run with --include-ignored"]
#[should_panic(
    expected = "known defect: a suspended account's post is still served at its own address"
)]
async fn a_suspended_accounts_post_is_not_served_at_its_address(pool: PgPool) {
    let member = insert_person(&pool, "member", "user", "active").await;
    let post = insert_post(&pool, member, "member", NOTE, "fieldwork").await;
    let address = format!("/users/member/posts/{post}");
    let page = read_anonymously(&pool, &address, "text/html").await;
    let object = read_anonymously(&pool, &address, AP_JSON).await;
    assert!(
        shows(&page, NOTE) && shows(&object, NOTE),
        "the post must be served to browsers and to peers before the suspension, or its absence \
         proves nothing"
    );

    suspend(&pool, member).await;

    let page = read_anonymously(&pool, &address, "text/html").await;
    let object = read_anonymously(&pool, &address, AP_JSON).await;
    assert!(
        !shows(&page, NOTE) && !shows(&object, NOTE),
        "known defect: a suspended account's post is still served at its own address"
    );
}

// Known defect: the outbox lists an account's public posts whatever its status;
// remove `should_panic` once fixed.
#[sqlx::test(migrations = "../../migrations")]
#[ignore = "requires a database; run with --include-ignored"]
#[should_panic(expected = "known defect: a suspended account's outbox still lists its post")]
async fn a_suspended_accounts_outbox_lists_none_of_its_posts(pool: PgPool) {
    let member = insert_person(&pool, "member", "user", "active").await;
    insert_post(&pool, member, "member", NOTE, "fieldwork").await;
    let outbox = read_anonymously(&pool, "/users/member/outbox", AP_JSON).await;
    assert!(
        shows(&outbox, NOTE),
        "the outbox must list the post before the suspension, or its absence proves nothing"
    );

    suspend(&pool, member).await;

    let outbox = read_anonymously(&pool, "/users/member/outbox", AP_JSON).await;
    assert!(
        !shows(&outbox, NOTE),
        "known defect: a suspended account's outbox still lists its post"
    );
}

// Known defect: trending counts a suspended author's posts; remove `should_panic`
// once fixed.
#[sqlx::test(migrations = "../../migrations")]
#[ignore = "requires a database; run with --include-ignored"]
#[should_panic(
    expected = "known defect: a suspended account's post still counts toward a trending hashtag"
)]
async fn a_suspended_accounts_posts_do_not_count_toward_trending(pool: PgPool) {
    let member = insert_person(&pool, "member", "user", "active").await;
    let bystander = insert_person(&pool, "bystander", "user", "active").await;
    insert_post(&pool, member, "member", NOTE, "fieldwork").await;
    insert_post(&pool, bystander, "bystander", OTHER_NOTE, "seminars").await;
    assert!(
        trends(&pool, "fieldwork").await,
        "the hashtag must trend before the suspension, or its absence proves nothing"
    );

    suspend(&pool, member).await;

    assert!(
        trends(&pool, "seminars").await,
        "trending must still count other members' posts"
    );
    assert!(
        !trends(&pool, "fieldwork").await,
        "known defect: a suspended account's post still counts toward a trending hashtag"
    );
}
