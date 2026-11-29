// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

//! Blocking a domain as a moderator does, for the test binaries that
//! declare this module.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use noombat_api::build_router;
use noombat_api::state::AppState;
use noombat_core::actor::InstanceRole;
use noombat_identity::session::SessionContext;
use tower::ServiceExt;

/// Blocks `domain`, url-encoded, through the route the domains page's form
/// posts to, with the fields it posts, signed in as a moderator made on the
/// first call and reused on every later one. Returns the answer's status.
/// `state` must sign sessions.
pub async fn block_through_the_form(state: AppState, domain: &str) -> StatusCode {
    // On a later call the update changes only the timestamp a trigger sets;
    // it makes RETURNING name the moderator already there.
    let moderator: uuid::Uuid = sqlx::query_scalar(
        "INSERT INTO actors (actor_type, ap_id, username, domain, public_key_pem, is_local, \
                             instance_role) \
         VALUES ('individual', $1, 'mod', $2, 'KEY', TRUE, 'moderator') \
         ON CONFLICT (ap_id) DO UPDATE SET instance_role = EXCLUDED.instance_role \
         RETURNING id",
    )
    .bind(format!("https://{}/users/mod", state.domain))
    .bind(&state.domain)
    .fetch_one(&state.pool)
    .await
    .expect("moderator fixture");
    let sessions = state
        .session_config
        .as_ref()
        .expect("a state that signs sessions");
    let token = noombat_identity::session::create_session(
        &state.pool,
        sessions,
        moderator,
        "mod",
        InstanceRole::Moderator,
        SessionContext::sign_in(),
    )
    .await
    .expect("moderator session")
    .access_token;

    let request = Request::builder()
        .method("POST")
        .uri("/api/v1/admin/domains")
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "domain={domain}&restriction=block&reason="
        )))
        .expect("domains form request");
    build_router(state)
        .oneshot(request)
        .await
        .expect("the router is infallible")
        .status()
}
