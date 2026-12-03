// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes
//! WebSocket endpoint for the chat relay.
//!
//! Upgrades an HTTP connection to a WebSocket and bridges
//! [`noombat_chat::relay::ClientMessage`] / [`ServerMessage`] between
//! the browser and the Chatmail IMAP/SMTP server.
//!
//! All IMAP/SMTP operations are delegated to [`noombat_chat::session`];
//! this module handles only the Axum WebSocket lifecycle, authentication,
//! and message dispatch.

use axum::Router;
use axum::extract::ws::{Message, WebSocket};
use axum::extract::{State, WebSocketUpgrade};
use axum::response::Response;
use axum::routing::get;
use noombat_chat::relay::{ClientMessage, ErrorCode, IdleTimer, RelayConfig, ServerMessage};
use noombat_chat::session;
use noombat_core::error::NoombatError;
use tracing::{info, warn};

use crate::error::ApiError;
use crate::middleware::Viewer;
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new().route("/api/v1/chat/ws", get(ws_upgrade))
}

/// Axum handler: upgrade the HTTP request to a WebSocket.
async fn ws_upgrade(
    State(state): State<AppState>,
    ws: WebSocketUpgrade,
    viewer: Option<axum::Extension<Viewer>>,
) -> Result<Response, ApiError> {
    let viewer = viewer.ok_or(ApiError(NoombatError::Forbidden))?;
    let actor_id = viewer.actor_id;
    let session_id = viewer.session_id;

    let chatmail_domain = state
        .chatmail_domain
        .as_deref()
        .ok_or(ApiError(NoombatError::ServiceUnavailable(
            "chat not configured".into(),
        )))?
        .to_owned();

    // Fetch the actor's Chatmail address and moderation status.
    let (chatmail_addr, actor_status): (Option<String>, String) =
        sqlx::query_as("SELECT chatmail_addr, actor_status FROM actors WHERE id = $1")
            .bind(actor_id)
            .fetch_one(&state.pool)
            .await
            .map_err(|e| ApiError(NoombatError::Internal(format!("actor lookup failed: {e}"))))?;

    // An allowlist, not a denylist. Stated as `== "suspended"` this admitted
    // every status added later, which the pending admission state made real.
    if !matches!(actor_status.as_str(), "active" | "silenced") {
        return Err(ApiError(NoombatError::Forbidden));
    }

    let chatmail_addr = chatmail_addr.ok_or(ApiError(NoombatError::BadRequest(
        "chat not provisioned for this account".into(),
    )))?;

    let pool = state.pool.clone();
    let relay_config = RelayConfig::from_domain(&chatmail_domain);

    let opened = Opened {
        actor_id,
        session_id,
        chatmail_addr,
    };
    Ok(ws.on_upgrade(move |socket| handle_ws(socket, pool, opened, relay_config)))
}

/// Who opened the socket, with which web session.
struct Opened {
    actor_id: uuid::Uuid,
    session_id: uuid::Uuid,
    chatmail_addr: String,
}

/// The reply that closes the socket before a member's message, unless the
/// web session `session_id` still stands: `session_ended` once it has
/// ended, and `internal`, after which the page connects again, when it
/// cannot be read, since an outage is not a sign-out.
pub(crate) async fn session_gate(
    pool: &sqlx::PgPool,
    session_id: uuid::Uuid,
) -> Option<ServerMessage> {
    match noombat_identity::session::standing(pool, session_id).await {
        Ok(Some(standing)) if standing.stands => None,
        Ok(_) => Some(ServerMessage::Error {
            code: ErrorCode::SessionEnded,
            message: "session ended".into(),
        }),
        Err(e) => {
            warn!(session = %session_id, error = %e, "session not read at the chat gate");
            Some(ServerMessage::Error {
                code: ErrorCode::Internal,
                message: "the session could not be read; connecting again".into(),
            })
        }
    }
}

/// Main WebSocket loop.
async fn handle_ws(
    mut socket: WebSocket,
    pool: sqlx::PgPool,
    opened: Opened,
    relay_config: RelayConfig,
) {
    let Opened {
        actor_id,
        session_id,
        chatmail_addr,
    } = opened;
    info!(actor = %actor_id, addr = %chatmail_addr, "chat WebSocket connected");

    // ..... Phase 1: await Auth message .....

    let password =
        match tokio::time::timeout(std::time::Duration::from_secs(30), await_auth(&mut socket))
            .await
        {
            Ok(Some(pw)) => pw,
            Ok(None) => {
                info!(actor = %actor_id, "WebSocket closed before auth");
                return;
            }
            Err(_) => {
                let _ = send_json(
                    &mut socket,
                    &ServerMessage::Error {
                        code: ErrorCode::AuthTimeout,
                        message: "auth timeout".into(),
                    },
                )
                .await;
                info!(actor = %actor_id, "WebSocket auth timed out");
                return;
            }
        };

    // ..... Phase 2: establish IMAP session .....

    let tls_connector = session::build_tls_connector();

    let (imap_session, uid_validity) =
        match session::connect_imap(&tls_connector, &relay_config, &chatmail_addr, &password).await
        {
            Ok(s) => s,
            Err(e) => {
                warn!(actor = %actor_id, error = %e, "IMAP session not opened");
                let _ = send_json(&mut socket, &connect_error(&e)).await;
                return;
            }
        };

    let mut imap_session = Some(imap_session);
    let _ = send_json(&mut socket, &ServerMessage::Ready { uid_validity }).await;
    info!(actor = %actor_id, "IMAP session established");

    // ..... Phase 3: relay loop with idle timeout .....
    //
    // Once the page has fetched, the IMAP session waits in IDLE between its
    // messages, and each new message is pushed as it arrives. Neither a push
    // nor the page's acknowledgement of one is the member's doing: the idle
    // timeout still ends a session nobody uses.

    let mut idle_timer = IdleTimer::new(relay_config.idle_timeout_secs);
    // The newest message the page holds, once it has asked for any.
    let mut held: Option<u32> = None;
    // Set once the IMAP session is lost: the message in hand is handled,
    // then the page connects again.
    let mut imap_lost = false;

    loop {
        if imap_lost {
            break;
        }
        let remaining = idle_timer.remaining();
        // The page's next message, or `None` once the member's time is up.
        let next = async {
            tokio::select! {
                recv = socket.recv() => Some(recv),
                _ = tokio::time::sleep(remaining) => None,
            }
        };

        let next = match (imap_session.take(), held) {
            (Some(mut s), Some(newest)) => {
                match session::idle_until(s, next, session::PATIENCE).await {
                    Ok((idled, woken)) => {
                        s = idled;
                        if woken.mail {
                            match session::fetch_messages(&mut s, newest).await {
                                Ok(arrived) => {
                                    held = Some(arrived.newest);
                                    if !send_all(&mut socket, &arrived.messages).await {
                                        break;
                                    }
                                }
                                Err(e) => {
                                    warn!(addr = %chatmail_addr, error = %e, "IMAP fetch failed");
                                    let _ = send_json(&mut socket, &fetch_failed(&e)).await;
                                    imap_lost = true;
                                }
                            }
                        }
                        imap_session = Some(s);
                        match woken.other {
                            Some(next) => next,
                            None => continue,
                        }
                    }
                    Err((e, other)) => {
                        // The session's state is unknown.
                        warn!(addr = %chatmail_addr, error = %e, "IMAP IDLE failed");
                        let _ = send_json(&mut socket, &fetch_failed(&e)).await;
                        imap_lost = true;
                        match other {
                            Some(next) => next,
                            None => continue,
                        }
                    }
                }
            }
            (s, _) => {
                imap_session = s;
                next.await
            }
        };

        let Some(recv) = next else {
            info!(actor = %actor_id, "idle timeout reached; closing WebSocket");
            let _ = send_json(
                &mut socket,
                &ServerMessage::Error {
                    code: ErrorCode::IdleTimeout,
                    message: "session timed out due to inactivity".into(),
                },
            )
            .await;
            break;
        };
        let msg = match recv {
            Some(Ok(msg)) => msg,
            Some(Err(e)) => {
                warn!(actor = %actor_id, error = %e, "WebSocket recv error");
                break;
            }
            None => break,
        };

        let text = match msg {
            Message::Text(t) => t,
            Message::Close(_) => break,
            Message::Ping(p) => {
                let _ = socket.send(Message::Pong(p)).await;
                continue;
            }
            _ => continue,
        };

        let client_msg: ClientMessage = match serde_json::from_str(&text) {
            Ok(m) => m,
            Err(e) => {
                let _ = send_json(
                    &mut socket,
                    &ServerMessage::Error {
                        code: ErrorCode::InvalidMessage,
                        message: format!("invalid message: {e}"),
                    },
                )
                .await;
                continue;
            }
        };
        if is_members_doing(&client_msg) {
            // The member acts only while the web session stands: a socket
            // opened before sign-out, a suspension or the age limit closes
            // at their next message.
            if let Some(closing) = session_gate(&pool, session_id).await {
                let _ = send_json(&mut socket, &closing).await;
                break;
            }
            idle_timer.touch();
        }

        match client_msg {
            ClientMessage::Auth { .. } => {
                let _ = send_json(
                    &mut socket,
                    &ServerMessage::Error {
                        code: ErrorCode::AlreadyAuthenticated,
                        message: "already authenticated".into(),
                    },
                )
                .await;
            }

            ClientMessage::Send(outgoing) => {
                if noombat_chat::relay::is_sender_blocked(&pool, actor_id, &outgoing.to).await {
                    let _ = send_json(
                        &mut socket,
                        &ServerMessage::Error {
                            code: ErrorCode::Blocked,
                            message: "recipient has blocked this address".into(),
                        },
                    )
                    .await;
                    continue;
                }

                match session::send_message(&relay_config, &chatmail_addr, &password, &outgoing)
                    .await
                {
                    Ok(()) => {
                        let sent = ServerMessage::Sent { to: outgoing.to };
                        let _ = send_json(&mut socket, &sent).await;
                    }
                    Err(e) => {
                        let to = &outgoing.to;
                        warn!(from = %chatmail_addr, to = %to, error = %e, "SMTP send failed");
                        let _ = send_json(
                            &mut socket,
                            &ServerMessage::Error {
                                code: ErrorCode::SendFailed,
                                message: format!("send failed: {e}"),
                            },
                        )
                        .await;
                    }
                }
            }

            ClientMessage::Fetch { since_uid } => {
                if let Some(ref mut s) = imap_session {
                    match session::fetch_messages(s, since_uid).await {
                        Ok(fetched) => {
                            held = Some(fetched.newest);
                            if !send_all(&mut socket, &fetched.messages).await {
                                break;
                            }
                        }
                        Err(e) => {
                            // Pushing starts only after a fetch: the page
                            // connects again and asks again.
                            warn!(addr = %chatmail_addr, error = %e, "IMAP fetch failed");
                            let _ = send_json(&mut socket, &fetch_failed(&e)).await;
                            imap_lost = true;
                        }
                    }
                }
            }

            ClientMessage::Ack { uid } => {
                if let Some(ref mut s) = imap_session {
                    let _ = s.uid_store(format!("{uid}"), "+FLAGS (\\Seen)").await;
                }
            }
        }
    }

    // ..... Cleanup .....

    if let Some(mut s) = imap_session.take() {
        let _ = s.logout().await;
    }
    drop(password);
    info!(actor = %actor_id, "chat WebSocket disconnected");
}

/// Whether a message from the page is the member's doing, which keeps the
/// session from timing out: the page acknowledges each message on its own.
fn is_members_doing(message: &ClientMessage) -> bool {
    !matches!(message, ClientMessage::Ack { .. })
}

/// Send each of `messages`; false once the socket is gone.
async fn send_all(socket: &mut WebSocket, messages: &[ServerMessage]) -> bool {
    for message in messages {
        if send_json(socket, message).await.is_err() {
            return false;
        }
    }
    true
}

fn fetch_failed(error: &str) -> ServerMessage {
    ServerMessage::Error {
        code: ErrorCode::FetchFailed,
        message: format!("fetch failed: {error}"),
    }
}

/// Wait for the first message, which must be an `Auth`.
async fn await_auth(socket: &mut WebSocket) -> Option<String> {
    loop {
        let msg = match socket.recv().await {
            Some(Ok(msg)) => msg,
            _ => return None,
        };

        let text = match msg {
            Message::Text(t) => t,
            Message::Close(_) => return None,
            Message::Ping(p) => {
                let _ = socket.send(Message::Pong(p)).await;
                continue;
            }
            _ => continue,
        };

        let client_msg: ClientMessage = match serde_json::from_str(&text) {
            Ok(m) => m,
            Err(_) => {
                let _ = send_json(
                    socket,
                    &ServerMessage::Error {
                        code: ErrorCode::AuthRequired,
                        message: "first message must be auth".into(),
                    },
                )
                .await;
                return None;
            }
        };

        match client_msg {
            ClientMessage::Auth { password } => return Some(password),
            _ => {
                let _ = send_json(
                    socket,
                    &ServerMessage::Error {
                        code: ErrorCode::AuthRequired,
                        message: "first message must be auth".into(),
                    },
                )
                .await;
                return None;
            }
        }
    }
}

/// Serialise a [`ServerMessage`] and send it over the WebSocket.
async fn send_json(socket: &mut WebSocket, msg: &ServerMessage) -> Result<(), axum::Error> {
    let text = serde_json::to_string(msg).unwrap_or_else(|_| {
        r#"{"type":"error","code":"internal","message":"serialisation failed"}"#.into()
    });
    socket.send(Message::Text(text.into())).await
}

/// What the page is told when no session with the relay could be opened:
/// a refused password apart from a relay that could not be reached.
fn connect_error(error: &session::ConnectError) -> ServerMessage {
    let (code, message) = match error {
        session::ConnectError::Refused(_) => (ErrorCode::LoginFailed, "IMAP authentication failed"),
        session::ConnectError::Unreachable(_) => (
            ErrorCode::ConnectFailed,
            "the chat relay could not be reached",
        ),
    };
    ServerMessage::Error {
        code,
        message: message.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The code the gate closes on, if it closes.
    async fn gate(pool: &sqlx::PgPool, session_id: uuid::Uuid) -> Option<ErrorCode> {
        session_gate(pool, session_id)
            .await
            .map(|closing| match closing {
                ServerMessage::Error { code, .. } => code,
                other => panic!("the gate closes with an error, not {other:?}"),
            })
    }

    /// The socket's gate: a session that stands passes; a revoked one and
    /// one past the age limit close as ended; one that cannot be read
    /// closes on a code the page connects again after.
    #[ignore = "requires a database; run with --include-ignored"]
    #[sqlx::test(migrations = "../../migrations")]
    async fn the_socket_acts_only_while_its_session_stands(pool: sqlx::PgPool) {
        let actor: uuid::Uuid = sqlx::query_scalar(
            "INSERT INTO actors (actor_type, ap_id, username, domain, public_key_pem, is_local) \
             VALUES ('individual', 'https://noombat.example/users/a', 'a', 'noombat.example', \
                     'KEY', TRUE) RETURNING id",
        )
        .fetch_one(&pool)
        .await
        .expect("actor fixture");
        let config = noombat_identity::session::SessionConfig {
            jwt_secret: "test-secret-that-is-at-least-32-bytes-long".to_owned(),
            domain: "noombat.example".to_owned(),
            access_ttl_secs: 900,
            refresh_ttl_secs: 2_592_000,
        };
        let session = || async {
            noombat_identity::session::create_session(
                &pool,
                &config,
                actor,
                "a",
                noombat_core::actor::InstanceRole::User,
                noombat_identity::session::SessionContext::sign_in(),
            )
            .await
            .expect("session created")
            .session_id
        };
        let live = session().await;
        assert_eq!(gate(&pool, live).await, None);

        let revoked = session().await;
        noombat_identity::session::revoke_session_by_id(&pool, revoked)
            .await
            .expect("revoked");
        assert_eq!(gate(&pool, revoked).await, Some(ErrorCode::SessionEnded));

        sqlx::query("UPDATE sessions SET created_at = now() - interval '8 days' WHERE id = $1")
            .bind(live)
            .execute(&pool)
            .await
            .expect("backdated");
        assert_eq!(gate(&pool, live).await, None, "no limit is set");
        sqlx::query("UPDATE instance_settings SET session_max_age_days = 7")
            .execute(&pool)
            .await
            .expect("limit set");
        assert_eq!(
            gate(&pool, live).await,
            Some(ErrorCode::SessionEnded),
            "past the limit"
        );

        sqlx::query("UPDATE instance_settings SET session_max_age_days = 0")
            .execute(&pool)
            .await
            .expect("limit removed");
        sqlx::query("ALTER TABLE sessions RENAME TO gone")
            .execute(&pool)
            .await
            .expect("table renamed");
        assert_eq!(
            gate(&pool, live).await,
            Some(ErrorCode::Internal),
            "an unread session is not an ended one"
        );
    }

    #[test]
    fn an_acknowledgement_is_not_the_members_doing() {
        assert!(!is_members_doing(&ClientMessage::Ack { uid: 3 }));
        assert!(is_members_doing(&ClientMessage::Fetch { since_uid: 0 }));
        assert!(is_members_doing(&ClientMessage::Send(
            noombat_chat::relay::Outgoing {
                to: "b@chat.example".into(),
                body_b64: String::new(),
                outer_date: None,
                message_id: None,
            }
        )));
    }

    #[test]
    fn a_send_reads_with_or_without_its_newer_fields() {
        let read = |json: &str| match serde_json::from_str::<ClientMessage>(json) {
            Ok(ClientMessage::Send(outgoing)) => outgoing.outer_date,
            other => panic!("not a send: {other:?}"),
        };
        // As pages loaded before the field existed send it.
        assert_eq!(
            read(r#"{"type":"send","to":"b@c.example","body_b64":""}"#),
            None
        );
        assert_eq!(
            read(r#"{"type":"send","to":"b@c.example","body_b64":"","outer_date":1800000000}"#),
            Some(1_800_000_000)
        );
        let id = |json: &str| match serde_json::from_str::<ClientMessage>(json) {
            Ok(ClientMessage::Send(outgoing)) => outgoing.message_id,
            other => panic!("not a send: {other:?}"),
        };
        assert_eq!(
            id(r#"{"type":"send","to":"b@c.example","body_b64":""}"#),
            None
        );
        assert_eq!(
            id(r#"{"type":"send","to":"b@c.example","body_b64":"","message_id":"m@localhost"}"#),
            Some("m@localhost".to_owned())
        );
        // As pages loaded before the outer Autocrypt header was dropped
        // send it: still a send, the field ignored.
        assert_eq!(
            read(
                r#"{"type":"send","to":"b@c.example","body_b64":"","autocrypt_header_b64":"YQ==","outer_date":1800000000}"#
            ),
            Some(1_800_000_000)
        );
    }

    #[test]
    fn a_refused_password_is_told_from_an_unreachable_relay() {
        let refused = connect_error(&session::ConnectError::Refused("no".into()));
        let unreachable = connect_error(&session::ConnectError::Unreachable("down".into()));
        assert!(matches!(
            refused,
            ServerMessage::Error {
                code: ErrorCode::LoginFailed,
                ..
            }
        ));
        assert!(matches!(
            unreachable,
            ServerMessage::Error {
                code: ErrorCode::ConnectFailed,
                ..
            }
        ));
    }

    /// The client translates on `code`, so its spelling is the protocol.
    #[test]
    fn an_error_carries_its_code_in_snake_case() {
        let error = ServerMessage::Error {
            code: ErrorCode::LoginFailed,
            message: "IMAP authentication failed".into(),
        };
        assert_eq!(
            serde_json::to_value(&error).expect("serialised"),
            serde_json::json!({
                "type": "error",
                "code": "login_failed",
                "message": "IMAP authentication failed",
            })
        );
    }

    /// Every code, spelt as the page reads it. A code added without a line
    /// here fails to compile at the `match`.
    #[test]
    fn every_error_code_is_spelt_as_the_page_reads_it() {
        use ErrorCode::*;
        for (code, wire) in [
            (AuthTimeout, "auth_timeout"),
            (AuthRequired, "auth_required"),
            (AlreadyAuthenticated, "already_authenticated"),
            (LoginFailed, "login_failed"),
            (ConnectFailed, "connect_failed"),
            (IdleTimeout, "idle_timeout"),
            (InvalidMessage, "invalid_message"),
            (Blocked, "blocked"),
            (SendFailed, "send_failed"),
            (FetchFailed, "fetch_failed"),
            (Internal, "internal"),
            (SessionEnded, "session_ended"),
        ] {
            match code {
                AuthTimeout | AuthRequired | AlreadyAuthenticated | LoginFailed | ConnectFailed
                | IdleTimeout | InvalidMessage | Blocked | SendFailed | FetchFailed | Internal
                | SessionEnded => {}
            }
            assert_eq!(serde_json::to_value(code).expect("serialised"), wire);
        }
    }
}
