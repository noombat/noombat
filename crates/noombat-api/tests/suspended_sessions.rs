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
//! read: the public timeline, the feeds of those following the account or
//! its hashtags, each post's own address, the outbox, search and the
//! trending hashtags. Lifting the suspension brings them back. Each of
//! these tests lifts it after its known-defect check and reads again, so a
//! fix that hides the posts by changing them or their follows, rather than
//! by reading the author's status, fails it until the change is undone,
//! and a plain test checks that lifting it leaves the account's posts,
//! follows and hashtags exactly as they were.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use meilisearch_sdk::client::Client;
use meilisearch_sdk::tasks::Task;
use noombat_api::build_router;
use noombat_api::rate_limit::FallbackRateLimiter;
use noombat_api::search_sync::{IndexedPost, POSTS_FILTERABLE_ATTRIBUTES, post_document};
use noombat_api::state::AppState;
use noombat_core::actor::InstanceRole;
use noombat_core::error::NoombatError;
use noombat_core::extension::SearchBackend;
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
    post_json_to(test_state(pool.clone()), uri, bearer, body).await
}

/// The same, through the router of `state`.
async fn post_json_to(state: AppState, uri: &str, bearer: Option<&str>, body: Value) -> Response {
    let mut builder = Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/json");
    if let Some(token) = bearer {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    build_router(state)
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
    moderate(test_state(pool.clone()), target, "suspend", "suspended").await;
}

/// Put `target` back to awaiting admission, as no route does: the state a
/// token taken before must not act from.
async fn set_pending(pool: &PgPool, target: Uuid) {
    sqlx::query("UPDATE actors SET actor_status = 'pending' WHERE id = $1")
        .bind(target)
        .execute(pool)
        .await
        .expect("pending again");
}

/// Lift the suspension of `target` the same way.
async fn unsuspend(pool: &PgPool, target: Uuid) {
    moderate(test_state(pool.clone()), target, "unsuspend", "active").await;
}

/// Send `action` for `target` to the moderation route of `state`, as a
/// moderator signed in for the purpose, and check the status it leaves.
/// Each action has its own moderator, so one test can take both.
async fn moderate(state: AppState, target: Uuid, action: &str, status: &str) {
    let pool = state.pool.clone();
    let name = format!("{action}_moderator");
    let moderator = insert_person(&pool, &name, "moderator", "active").await;
    let token = sign_in(&pool, moderator, &name, InstanceRole::Moderator)
        .await
        .access_token;

    let response = post_json_to(
        state,
        &format!("/api/v1/admin/actors/{target}/{action}"),
        Some(&token),
        json!({ "reason": "test" }),
    )
    .await;
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "the moderation route must {action} the account"
    );

    let stored: String = sqlx::query_scalar("SELECT actor_status FROM actors WHERE id = $1")
        .bind(target)
        .fetch_one(&pool)
        .await
        .expect("status readable");
    assert_eq!(stored, status, "the new status must reach the database");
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

/// No route issues a pending account a session; a token taken while the
/// account was admitted, and held once it is pending again, must still be
/// refused.
#[sqlx::test(migrations = "../../migrations")]
#[ignore = "requires a database; run with --include-ignored"]
async fn a_pending_accounts_access_token_may_not_publish_or_follow(pool: PgPool) {
    // The twin is admitted and otherwise identical, so only the status
    // differs between its requests and the pending account's.
    let admitted = insert_person(&pool, "admitted", "user", "active").await;
    let waiting = insert_person(&pool, "waiting", "user", "active").await;
    let target = insert_remote(&pool, "target").await;
    let admitted_token = sign_in(&pool, admitted, "admitted", InstanceRole::User)
        .await
        .access_token;
    let waiting_token = sign_in(&pool, waiting, "waiting", InstanceRole::User)
        .await
        .access_token;
    set_pending(&pool, waiting).await;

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
    let waiting = insert_person(&pool, "waiting", "user", "active").await;
    let admitted_tokens = sign_in(&pool, admitted, "admitted", InstanceRole::User).await;
    let waiting_tokens = sign_in(&pool, waiting, "waiting", InstanceRole::User).await;
    set_pending(&pool, waiting).await;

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

/// A suspended account is refused a session, and nothing is stored: its
/// status is read inside the transaction that would write the row.
#[sqlx::test(migrations = "../../migrations")]
#[ignore = "requires a database; run with --include-ignored"]
async fn a_session_made_during_a_suspension_is_not_kept(pool: PgPool) {
    let member = insert_person(&pool, "member", "user", "suspended").await;
    let made = noombat_identity::session::create_session(
        &pool,
        &session_config(),
        member,
        "member",
        InstanceRole::User,
        SessionContext::sign_in(),
    )
    .await;
    assert!(matches!(made, Err(NoombatError::Forbidden)));
    let open: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sessions WHERE actor_id = $1 AND revoked_at IS NULL",
    )
    .bind(member)
    .fetch_one(&pool)
    .await
    .expect("sessions countable");
    assert_eq!(open, 0, "a refused session must leave no row");
}

/// A page load renewing from the refresh cookie of `tokens`: whether it
/// renewed.
async fn renews(pool: &PgPool, tokens: &SessionTokens) -> bool {
    let response = build_router(test_state(pool.clone()))
        .oneshot(
            Request::builder()
                .uri("/settings")
                .header(
                    "cookie",
                    format!("__Host-noombat_refresh={}", tokens.refresh_token),
                )
                .header("sec-fetch-mode", "navigate")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("the router is infallible");
    response
        .headers()
        .get_all("set-cookie")
        .iter()
        .any(|v| v.as_bytes().starts_with(b"__Host-noombat_refresh="))
}

async fn open_sessions(pool: &PgPool, member: Uuid) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE actor_id = $1 AND revoked_at IS NULL")
        .bind(member)
        .fetch_one(pool)
        .await
        .expect("sessions countable")
}

/// A suspended account's refresh cookie renews nothing, and still nothing
/// once the suspension is lifted; neither does a pending account's.
#[sqlx::test(migrations = "../../migrations")]
#[ignore = "requires a database; run with --include-ignored"]
async fn a_suspended_or_pending_accounts_refresh_cookie_renews_nothing(pool: PgPool) {
    let member = insert_person(&pool, "member", "user", "active").await;
    let waiting = insert_person(&pool, "waiting", "user", "active").await;
    let tokens = sign_in(&pool, member, "member", InstanceRole::User).await;
    let waiting_tokens = sign_in(&pool, waiting, "waiting", InstanceRole::User).await;
    assert!(
        renews(&pool, &tokens).await,
        "the active account must renew first"
    );

    suspend(&pool, member).await;
    assert!(!renews(&pool, &tokens).await, "a suspended account renewed");
    unsuspend(&pool, member).await;
    assert!(
        !renews(&pool, &tokens).await,
        "lifting the suspension revived a session"
    );

    set_pending(&pool, waiting).await;
    assert!(
        !renews(&pool, &waiting_tokens).await,
        "a pending account renewed"
    );
}

/// A sign-in waiting on the actor row while a suspension holds it is
/// refused once the suspension commits, and stores nothing.
#[sqlx::test(migrations = "../../migrations")]
#[ignore = "requires a database; run with --include-ignored"]
async fn a_sign_in_waiting_on_a_suspension_is_refused(pool: PgPool) {
    let member = insert_person(&pool, "member", "user", "active").await;
    let mut held = pool.begin().await.expect("a transaction");
    sqlx::query("SELECT 1 FROM actors WHERE id = $1 FOR UPDATE")
        .bind(member)
        .execute(&mut *held)
        .await
        .expect("row locked");
    let signing_in = tokio::spawn({
        let pool = pool.clone();
        async move {
            noombat_identity::session::create_session(
                &pool,
                &session_config(),
                member,
                "member",
                InstanceRole::User,
                SessionContext::sign_in(),
            )
            .await
        }
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !signing_in.is_finished(),
        "the sign-in did not wait on the row"
    );
    sqlx::query("UPDATE actors SET actor_status = 'suspended' WHERE id = $1")
        .bind(member)
        .execute(&mut *held)
        .await
        .expect("suspended");
    held.commit().await.expect("committed");
    let made = signing_in.await.expect("the sign-in finished");
    assert!(matches!(made, Err(NoombatError::Forbidden)));
    assert_eq!(open_sessions(&pool, member).await, 0);
}

/// A suspension that waits on a sign-in holding the actor row still ends
/// the session that sign-in commits meanwhile.
#[sqlx::test(migrations = "../../migrations")]
#[ignore = "requires a database; run with --include-ignored"]
async fn a_suspension_misses_no_session_made_while_it_waits(pool: PgPool) {
    let member = insert_person(&pool, "member", "user", "active").await;
    let state = test_state(pool.clone());
    // The moderator signs in before the row is held.
    let moderator = insert_person(&pool, "suspend_moderator", "moderator", "active").await;
    let token = sign_in(
        &pool,
        moderator,
        "suspend_moderator",
        InstanceRole::Moderator,
    )
    .await
    .access_token;

    let mut issuing = pool.begin().await.expect("a transaction");
    sqlx::query("SELECT 1 FROM actors WHERE id = $1 FOR SHARE")
        .bind(member)
        .execute(&mut *issuing)
        .await
        .expect("row held");
    let suspending = tokio::spawn(async move {
        post_json_to(
            state,
            &format!("/api/v1/admin/actors/{member}/suspend"),
            Some(&token),
            json!({ "reason": "test" }),
        )
        .await
        .status()
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !suspending.is_finished(),
        "the suspension did not wait on the row"
    );
    sqlx::query(
        "INSERT INTO sessions (actor_id, refresh_token, expires_at, csrf_token) \
         VALUES ($1, 'digest-of-a-new-session', now() + interval '1 day', 'csrf')",
    )
    .bind(member)
    .execute(&mut *issuing)
    .await
    .expect("session written");
    issuing.commit().await.expect("committed");
    assert_eq!(
        suspending.await.expect("suspension finished"),
        StatusCode::OK
    );
    assert_eq!(
        open_sessions(&pool, member).await,
        0,
        "the session made while the suspension waited is still live"
    );
}

/// A suspended member signs out through the navigation bar's form, though
/// their ended session's pages carry no token.
#[sqlx::test(migrations = "../../migrations")]
#[ignore = "requires a database; run with --include-ignored"]
async fn a_suspended_member_signs_out_through_the_form(pool: PgPool) {
    let member = insert_person(&pool, "member", "user", "active").await;
    let tokens = sign_in(&pool, member, "member", InstanceRole::User).await;
    suspend(&pool, member).await;
    let cookies = format!(
        "__Host-noombat_session={}; __Host-noombat_refresh={}",
        tokens.access_token, tokens.refresh_token
    );
    let page = build_router(test_state(pool.clone()))
        .oneshot(
            Request::builder()
                .uri("/chat")
                .header("cookie", &cookies)
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("the router is infallible");
    let body = axum::body::to_bytes(page.into_body(), 1024 * 1024)
        .await
        .expect("page body");
    let body = String::from_utf8_lossy(&body);
    assert!(
        body.contains(r#"action="/api/v1/auth/logout""#),
        "no Sign out control"
    );

    let response = build_router(test_state(pool.clone()))
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/logout")
                .header("cookie", &cookies)
                .header("sec-fetch-site", "same-origin")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("the router is infallible");
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let cleared = response
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter(|v| v.to_str().is_ok_and(|v| v.contains("Max-Age=0")))
        .count();
    assert_eq!(cleared, 2, "both cookies must be cleared");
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
const STRANGER_NOTE: &str = "minutes of the harbour committee";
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
    read_from(test_state(pool.clone()), uri, accept).await
}

/// The same, through the router of `state`.
async fn read_from(state: AppState, uri: &str, accept: &str) -> (StatusCode, String) {
    let response = build_router(state)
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

/// The `totalItems` of the collection served as `response`, if it is one.
fn total_items(response: &(StatusCode, String)) -> Option<i64> {
    serde_json::from_str::<Value>(&response.1)
        .ok()
        .and_then(|collection| collection["totalItems"].as_i64())
}

/// An accepted follow of `followed` by `follower`.
async fn insert_follow(pool: &PgPool, follower: Uuid, followed: Uuid) {
    sqlx::query("INSERT INTO follows (follower_id, following_id, accepted) VALUES ($1, $2, TRUE)")
        .bind(follower)
        .bind(followed)
        .execute(pool)
        .await
        .expect("follow fixture");
}

/// Meilisearch behind the trait the application searches through. Each
/// write waits until the server has applied it.
struct Meilisearch {
    client: Client,
}

fn search_error(error: meilisearch_sdk::errors::Error) -> NoombatError {
    NoombatError::Internal(format!("meilisearch: {error}"))
}

/// A finished Meilisearch task, as the trait reports an error.
fn applied(outcome: Result<Task, meilisearch_sdk::errors::Error>) -> Result<(), NoombatError> {
    match outcome {
        Ok(Task::Succeeded { .. }) => Ok(()),
        other => Err(NoombatError::Internal(format!(
            "meilisearch task: {other:?}"
        ))),
    }
}

#[async_trait::async_trait]
impl SearchBackend for Meilisearch {
    async fn upsert(&self, index: &str, _id: &str, document: Value) -> Result<(), NoombatError> {
        let task = self
            .client
            .index(index)
            .add_or_replace(&[document], Some("id"))
            .await
            .map_err(search_error)?;
        applied(task.wait_for_completion(&self.client, None, None).await)
    }

    async fn delete(&self, index: &str, id: &str) -> Result<(), NoombatError> {
        let task = self
            .client
            .index(index)
            .delete_document(id)
            .await
            .map_err(search_error)?;
        applied(task.wait_for_completion(&self.client, None, None).await)
    }

    async fn search(
        &self,
        index: &str,
        query: &str,
        filters: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> Result<Vec<Value>, NoombatError> {
        let index = self.client.index(index);
        let mut search = index.search();
        search.with_query(query);
        search.with_limit(limit);
        search.with_offset(offset);
        if let Some(filter) = filters {
            search.with_filter(filter);
        }
        let results = search.execute::<Value>().await.map_err(search_error)?;
        Ok(results.hits.into_iter().map(|hit| hit.result).collect())
    }
}

/// The Meilisearch at `MEILI_URL`, as the application's search backend.
async fn meilisearch() -> Arc<dyn SearchBackend> {
    let url = std::env::var("MEILI_URL")
        .expect("this test needs a Meilisearch at MEILI_URL, as the integration job provides");
    let client = Client::new(url, std::env::var("MEILI_KEY").ok()).expect("a Meilisearch client");
    // An index already there fails this task, harmlessly.
    let _ = client
        .create_index("posts", Some("id"))
        .await
        .expect("Meilisearch takes the request for the posts index")
        .wait_for_completion(&client, None, None)
        .await;
    // The server's filterable attributes, which a new Meilisearch lacks: the
    // search route filters on `is_local` and `search_finds` on `actor_id`.
    let outcome = client
        .index("posts")
        .set_filterable_attributes(POSTS_FILTERABLE_ATTRIBUTES)
        .await
        .expect("Meilisearch takes the posts index's settings")
        .wait_for_completion(&client, None, None)
        .await;
    assert!(
        matches!(outcome, Ok(Task::Succeeded { .. })),
        "the posts index must be set up: {outcome:?}"
    );
    Arc::new(Meilisearch { client })
}

/// Index the note `post` that `insert_post` stored, as publishing does.
async fn index_note(
    search: &Arc<dyn SearchBackend>,
    author: Uuid,
    username: &str,
    post: Uuid,
    text: &str,
) {
    let ap_id = format!("https://{DOMAIN}/users/{username}/posts/{post}");
    let (id, document) = post_document(&IndexedPost {
        id: post,
        ap_id: &ap_id,
        actor_id: &author.to_string(),
        content_html: &format!("<p>{text}</p>"),
        visibility: "public",
        post_type: "note",
        title: None,
        is_local: true,
    });
    search
        .upsert("posts", &id, document)
        .await
        .expect("post indexed");
}

/// Withdraw `member`'s profile once lifting the suspension has indexed it,
/// which it does in a task of its own.
async fn withdraw_profile(search: &Arc<dyn SearchBackend>, member: Uuid) {
    let url = std::env::var("MEILI_URL").expect("MEILI_URL is set");
    let client = Client::new(url, std::env::var("MEILI_KEY").ok()).expect("a Meilisearch client");
    let id = member.to_string();
    for _ in 0..50 {
        if client
            .index("profiles")
            .get_document::<Value>(&id)
            .await
            .is_ok()
        {
            let _ = search.delete("profiles", &id).await;
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Whether `GET /search` finds `post` among the posts by `author` holding
/// a word of `NOTE`. The filter on the author keeps out documents earlier
/// runs left in the index. Asked again until the answer is `expected` or
/// five seconds pass, since the index can change in a task that outlives
/// the request that caused it.
async fn search_finds(state: &AppState, author: Uuid, post: Uuid, expected: bool) -> bool {
    let filter = urlencoding::encode(&format!("actor_id = \"{author}\"")).into_owned();
    let uri = format!("/search?index=posts&q=estuary&filter={filter}");
    let mut found = !expected;
    for _ in 0..50 {
        let (status, body) = read_from(state.clone(), &uri, "application/json").await;
        assert_eq!(status, StatusCode::OK, "search must answer: {body}");
        let results: Value = serde_json::from_str(&body).expect("search answers JSON");
        found = results["hits"]
            .as_array()
            .expect("search answers a list of hits")
            .iter()
            .any(|hit| hit["id"] == post.to_string());
        if found == expected {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    found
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

    unsuspend(&pool, member).await;

    let timeline = read_anonymously(&pool, "/feed?page=1", "text/html").await;
    assert!(
        shows(&timeline, NOTE),
        "an unsuspended account's post must be back on the public timeline"
    );
}

// Known defect: the home feed takes the posts of followed accounts whatever
// their status; remove `should_panic` once fixed.
#[sqlx::test(migrations = "../../migrations")]
#[ignore = "requires a database; run with --include-ignored"]
#[should_panic(expected = "known defect: a suspended account's post stays in its followers' feeds")]
async fn a_suspended_accounts_posts_leave_its_followers_feeds(pool: PgPool) {
    let member = insert_person(&pool, "member", "user", "active").await;
    let bystander = insert_person(&pool, "bystander", "user", "active").await;
    let follower = insert_person(&pool, "follower", "user", "active").await;
    insert_post(&pool, member, "member", NOTE, "fieldwork").await;
    insert_post(&pool, bystander, "bystander", OTHER_NOTE, "seminars").await;
    // Following the bystander as well keeps the feed from falling back to
    // the public timeline once the member's post leaves it.
    insert_follow(&pool, follower, member).await;
    insert_follow(&pool, follower, bystander).await;
    let stranger = insert_person(&pool, "stranger", "user", "active").await;
    insert_post(&pool, stranger, "stranger", STRANGER_NOTE, "sailing").await;
    // The feed reads no session, which itself discloses whom a member
    // follows: a signed-in member's home page asks for this same address.
    // Once the feed takes its reader from the session, so must these reads,
    // here and in the hashtag test below.
    let address = "/feed?page=1&user=follower";
    let feed = read_anonymously(&pool, address, "text/html").await;
    assert!(
        shows(&feed, NOTE),
        "the post must be in the follower's feed before the suspension, or its absence proves \
         nothing"
    );
    assert!(
        !shows(&feed, STRANGER_NOTE),
        "an account the follower does not follow is in the feed, so this read is the public \
         timeline and proves nothing about the follower's feed"
    );

    suspend(&pool, member).await;

    let feed = read_anonymously(&pool, address, "text/html").await;
    assert!(
        shows(&feed, OTHER_NOTE),
        "the feed must still serve the posts of other followed accounts"
    );
    assert!(
        !shows(&feed, NOTE),
        "known defect: a suspended account's post stays in its followers' feeds"
    );

    unsuspend(&pool, member).await;

    let feed = read_anonymously(&pool, address, "text/html").await;
    assert!(
        shows(&feed, NOTE),
        "an unsuspended account's post must be back in its followers' feeds"
    );
}

// Known defect: the home feed takes the posts under followed hashtags whatever
// their author's status; remove `should_panic` once fixed.
#[sqlx::test(migrations = "../../migrations")]
#[ignore = "requires a database; run with --include-ignored"]
#[should_panic(
    expected = "known defect: a suspended account's post stays in its hashtag's followers' feeds"
)]
async fn a_suspended_accounts_posts_leave_the_feeds_of_its_hashtags_followers(pool: PgPool) {
    let member = insert_person(&pool, "member", "user", "active").await;
    let bystander = insert_person(&pool, "bystander", "user", "active").await;
    let reader = insert_person(&pool, "reader", "user", "active").await;
    insert_post(&pool, member, "member", NOTE, "fieldwork").await;
    insert_post(&pool, bystander, "bystander", OTHER_NOTE, "seminars").await;
    // The reader follows no account, so only the hashtags bring the posts
    // in, and the second keeps the feed from falling back to the public
    // timeline once the member's post leaves it.
    for tag in ["fieldwork", "seminars"] {
        noombat_identity::hashtags::follow_hashtag(&pool, reader, tag)
            .await
            .expect("hashtag followed");
    }
    let stranger = insert_person(&pool, "stranger", "user", "active").await;
    insert_post(&pool, stranger, "stranger", STRANGER_NOTE, "sailing").await;
    let address = "/feed?page=1&user=reader";
    let feed = read_anonymously(&pool, address, "text/html").await;
    assert!(
        shows(&feed, NOTE),
        "the post must be in the hashtag's followers' feeds before the suspension, or its absence \
         proves nothing"
    );
    assert!(
        !shows(&feed, STRANGER_NOTE),
        "a post under a hashtag the reader does not follow is in the feed, so this read is the \
         public timeline and proves nothing about the reader's feed"
    );

    suspend(&pool, member).await;

    let feed = read_anonymously(&pool, address, "text/html").await;
    assert!(
        shows(&feed, OTHER_NOTE),
        "the feed must still serve other members' posts under followed hashtags"
    );
    assert!(
        !shows(&feed, NOTE),
        "known defect: a suspended account's post stays in its hashtag's followers' feeds"
    );

    unsuspend(&pool, member).await;

    let feed = read_anonymously(&pool, address, "text/html").await;
    assert!(
        shows(&feed, NOTE),
        "an unsuspended account's post must be back in its hashtag's followers' feeds"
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

    unsuspend(&pool, member).await;

    let page = read_anonymously(&pool, &address, "text/html").await;
    let object = read_anonymously(&pool, &address, AP_JSON).await;
    assert!(
        shows(&page, NOTE) && shows(&object, NOTE),
        "an unsuspended account's post must be served at its address again, to browsers and to \
         peers"
    );
}

// Known defect: the outbox lists and counts an account's public posts whatever
// its status; remove `should_panic` once fixed.
#[sqlx::test(migrations = "../../migrations")]
#[ignore = "requires a database; run with --include-ignored"]
#[should_panic(
    expected = "known defect: a suspended account's outbox still lists or counts its post"
)]
async fn a_suspended_accounts_outbox_lists_none_of_its_posts(pool: PgPool) {
    let member = insert_person(&pool, "member", "user", "active").await;
    insert_post(&pool, member, "member", NOTE, "fieldwork").await;
    let outbox = read_anonymously(&pool, "/users/member/outbox", AP_JSON).await;
    assert!(
        shows(&outbox, NOTE) && total_items(&outbox) == Some(1),
        "the outbox must list and count the post before the suspension, or its absence proves \
         nothing"
    );

    suspend(&pool, member).await;

    // An outbox still served must count nothing too: a count of one tells
    // peers the post is there.
    let outbox = read_anonymously(&pool, "/users/member/outbox", AP_JSON).await;
    assert!(
        !shows(&outbox, NOTE) && (!outbox.0.is_success() || total_items(&outbox) == Some(0)),
        "known defect: a suspended account's outbox still lists or counts its post"
    );

    unsuspend(&pool, member).await;

    let outbox = read_anonymously(&pool, "/users/member/outbox", AP_JSON).await;
    assert!(
        shows(&outbox, NOTE) && total_items(&outbox) == Some(1),
        "an unsuspended account's outbox must list and count its post again"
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

    unsuspend(&pool, member).await;

    assert!(
        trends(&pool, "fieldwork").await,
        "an unsuspended account's post must count toward trending again"
    );
}

// Known defect: suspension takes only the profile out of search, and search
// reads no author's status; remove `should_panic` once fixed.
#[sqlx::test(migrations = "../../migrations")]
#[ignore = "requires a database and Meilisearch; run with --include-ignored"]
#[should_panic(expected = "known defect: a suspended account's post is still found by search")]
async fn a_suspended_accounts_posts_leave_search_until_it_is_unsuspended(pool: PgPool) {
    let search = meilisearch().await;
    let state = AppState {
        search: Some(search.clone()),
        ..test_state(pool.clone())
    };
    let member = insert_person(&pool, "member", "user", "active").await;
    let bystander = insert_person(&pool, "bystander", "user", "active").await;
    let post = insert_post(&pool, member, "member", NOTE, "fieldwork").await;
    let other = insert_post(&pool, bystander, "bystander", NOTE, "seminars").await;

    // The index is the server's own, which a local server may share, so the
    // checks run apart and what they indexed is withdrawn whatever they find.
    let unsuspended = Arc::new(AtomicBool::new(false));
    let checks = tokio::spawn({
        let (search, unsuspended) = (search.clone(), unsuspended.clone());
        async move {
            index_note(&search, member, "member", post, NOTE).await;
            index_note(&search, bystander, "bystander", other, NOTE).await;
            assert!(
                search_finds(&state, member, post, true).await,
                "search must find the post before the suspension, or its absence proves nothing"
            );

            moderate(state.clone(), member, "suspend", "suspended").await;

            assert!(
                search_finds(&state, bystander, other, true).await,
                "search must still find other members' posts"
            );
            assert!(
                !search_finds(&state, member, post, false).await,
                "known defect: a suspended account's post is still found by search"
            );

            moderate(state.clone(), member, "unsuspend", "active").await;
            unsuspended.store(true, Ordering::SeqCst);

            // A fix that withdraws the posts at suspension must index them again
            // when the suspension is lifted.
            assert!(
                search_finds(&state, member, post, true).await,
                "an unsuspended account's post must be found by search again"
            );
        }
    })
    .await;
    for id in [post, other] {
        let _ = search.delete("posts", &id.to_string()).await;
    }
    if unsuspended.load(Ordering::SeqCst) {
        withdraw_profile(&search, member).await;
    }
    if let Err(failure) = checks {
        std::panic::resume_unwind(failure.into_panic());
    }
}

/// The account's posts, its follows either way and its posts' hashtags,
/// one line each, sorted: what a suspension and its lifting must leave as
/// they were.
async fn account_rows(pool: &PgPool, member: Uuid) -> Vec<String> {
    let mut rows: Vec<String> = sqlx::query_scalar(
        "SELECT 'post ' || id || ' ' || visibility || ' ' || content_html FROM posts \
         WHERE actor_id = $1 \
         UNION ALL \
         SELECT 'follow ' || follower_id || ' ' || following_id || ' ' || accepted FROM follows \
         WHERE follower_id = $1 OR following_id = $1 \
         UNION ALL \
         SELECT 'tag ' || ph.post_id || ' ' || ph.hashtag_id FROM post_hashtags ph \
         JOIN posts p ON p.id = ph.post_id WHERE p.actor_id = $1",
    )
    .bind(member)
    .fetch_all(pool)
    .await
    .expect("the account's rows");
    rows.sort();
    rows
}

// Lifting a suspension gives back what it took, so a fix that hides the
// posts by changing data must restore each row as it was, a followers-only
// post and a follow still pending included, not reset them all to public
// and accepted.
#[sqlx::test(migrations = "../../migrations")]
#[ignore = "requires a database; run with --include-ignored"]
async fn lifting_a_suspension_leaves_the_accounts_posts_and_follows_as_they_were(pool: PgPool) {
    let member = insert_person(&pool, "member", "user", "active").await;
    let follower = insert_person(&pool, "follower", "user", "active").await;
    let requester = insert_person(&pool, "requester", "user", "active").await;
    let followed = insert_person(&pool, "followed", "user", "active").await;
    insert_post(&pool, member, "member", NOTE, "fieldwork").await;
    let draft = insert_post(&pool, member, "member", OTHER_NOTE, "seminars").await;
    sqlx::query("UPDATE posts SET visibility = 'followers' WHERE id = $1")
        .bind(draft)
        .execute(&pool)
        .await
        .expect("post made followers-only");
    insert_follow(&pool, follower, member).await;
    insert_follow(&pool, member, followed).await;
    sqlx::query("INSERT INTO follows (follower_id, following_id, accepted) VALUES ($1, $2, FALSE)")
        .bind(requester)
        .bind(member)
        .execute(&pool)
        .await
        .expect("pending follow");
    let before = account_rows(&pool, member).await;
    assert_eq!(
        before.len(),
        7,
        "two posts, three follows and two hashtag links: {before:#?}"
    );

    suspend(&pool, member).await;
    unsuspend(&pool, member).await;

    assert_eq!(
        account_rows(&pool, member).await,
        before,
        "lifting a suspension must leave the account's posts, follows and hashtags as they were"
    );
}
