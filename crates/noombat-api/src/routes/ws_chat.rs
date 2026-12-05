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
use noombat_chat::relay::{
    ClientMessage, ErrorCode, IdleTimer, Outgoing, RelayConfig, ServerMessage,
};
use noombat_chat::session::{self, Batch, BatchLimits, ImapSession, Inbox, MailStream, SendError};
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

/// The reply that closes the socket before it acts for the page or sends
/// it new mail, unless the web session `session_id` still stands:
/// `session_ended` once it has ended, and `internal`, after which the page
/// connects again, when it cannot be read, since an outage is not a
/// sign-out. It names `refused`, the send it stops, if it stops one.
pub(crate) async fn session_gate(
    pool: &sqlx::PgPool,
    session_id: uuid::Uuid,
    refused: Option<uuid::Uuid>,
) -> Option<ServerMessage> {
    let (code, message) = match noombat_identity::session::standing(pool, session_id).await {
        Ok(Some(standing)) if standing.stands => return None,
        Ok(_) => (ErrorCode::SessionEnded, "session ended"),
        Err(e) => {
            warn!(session = %session_id, error = %e, "session not read at the chat gate");
            (
                ErrorCode::Internal,
                "the session could not be read; connecting again",
            )
        }
    };
    Some(match refused {
        Some(client_id) => ServerMessage::send_error(client_id, code, message),
        None => ServerMessage::error(code, message),
    })
}

/// The page's end of the relay: its WebSocket, or a test's stand-in.
trait Page: Send {
    fn recv(&mut self) -> impl Future<Output = Option<Result<Message, axum::Error>>> + Send;
    fn send(&mut self, message: Message) -> impl Future<Output = Result<(), axum::Error>> + Send;
}

impl Page for WebSocket {
    async fn recv(&mut self) -> Option<Result<Message, axum::Error>> {
        WebSocket::recv(self).await
    }

    async fn send(&mut self, message: Message) -> Result<(), axum::Error> {
        WebSocket::send(self, message).await
    }
}

/// Takes the socket through its three phases.
async fn handle_ws(
    mut socket: WebSocket,
    pool: sqlx::PgPool,
    opened: Opened,
    relay_config: RelayConfig,
) {
    let Opened {
        actor_id,
        chatmail_addr,
        ..
    } = &opened;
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
                let timeout = ServerMessage::error(ErrorCode::AuthTimeout, "auth timeout");
                let _ = send_json(&mut socket, &timeout).await;
                info!(actor = %actor_id, "WebSocket auth timed out");
                return;
            }
        };

    // ..... Phase 2: establish IMAP session .....

    let tls_connector = session::build_tls_connector();

    let (imap_session, inbox) = match session::connect_imap(
        &tls_connector,
        &relay_config,
        chatmail_addr,
        &password,
    )
    .await
    {
        Ok(s) => s,
        Err(e) => {
            warn!(actor = %actor_id, error = %e, "IMAP session not opened");
            let _ = send_json(&mut socket, &connect_error(&e)).await;
            return;
        }
    };

    let _ = send_json(&mut socket, &ready(inbox)).await;
    info!(actor = %actor_id, "IMAP session established");

    // ..... Phase 3: relay loop with idle timeout .....

    relay(
        &mut socket,
        imap_session,
        &pool,
        &opened,
        &relay_config,
        &password,
    )
    .await;

    // ..... Cleanup .....

    drop(password);
    info!(actor = %actor_id, "chat WebSocket disconnected");
}

/// From where new mail is sent as it arrives.
#[derive(Clone, Copy)]
struct Sending {
    /// The newest UID the page has been told of.
    through_uid: u32,
    /// The limits the page asked for.
    limits: BatchLimits,
    /// Whether mail that arrived during the last batch waits to be sent.
    arrived: bool,
}

impl Sending {
    /// After `batch`, fetched under `limits`: from its end, or not at all
    /// while it leaves the page more to ask for.
    fn after(batch: &Batch, limits: BatchLimits) -> Option<Self> {
        (!batch.more).then_some(Self {
            through_uid: batch.through_uid,
            limits,
            arrived: batch.arrived,
        })
    }
}

/// Answer the page's messages until it leaves, its web session ends or it
/// is idle too long.
///
/// Once a batch the page asked for leaves nothing more to ask for, the IMAP
/// session waits in IDLE between its messages, and new mail is sent as it
/// arrives, in batches too: one that leaves more ends the sending until the
/// page has asked for the rest. Neither new mail nor the page's
/// acknowledgement of it is the member's doing: the idle timeout still ends
/// a session nobody uses.
async fn relay<P: Page, S: MailStream>(
    socket: &mut P,
    imap_session: ImapSession<S>,
    pool: &sqlx::PgPool,
    opened: &Opened,
    relay_config: &RelayConfig,
    password: &str,
) {
    let Opened {
        actor_id,
        session_id,
        chatmail_addr,
    } = opened;
    let mut imap_session = Some(imap_session);
    let mut idle_timer = IdleTimer::new(relay_config.idle_timeout_secs);
    // While new mail is sent as it arrives.
    let mut sending: Option<Sending> = None;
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

        let next = match (imap_session.take(), sending) {
            (Some(s), Some(from)) => {
                match session::idle_until(s, from.arrived, next, session::PATIENCE).await {
                    Ok((mut s, woken)) => {
                        let arrived = if woken.mail {
                            Some(session::fetch_batch(&mut s, from.through_uid, from.limits).await)
                        } else {
                            None
                        };
                        imap_session = Some(s);
                        match arrived {
                            Some(Ok(batch)) => {
                                // A tab left open after signing out asks
                                // for nothing: this alone stops its mail.
                                if let Some(closing) = session_gate(pool, *session_id, None).await {
                                    let _ = send_json(socket, &closing).await;
                                    break;
                                }
                                sending = Sending::after(&batch, from.limits);
                                if !send_batch(socket, batch).await {
                                    break;
                                }
                            }
                            Some(Err(e)) => {
                                warn!(addr = %chatmail_addr, error = %e, "IMAP fetch failed");
                                let _ = send_json(socket, &fetch_failed(&e)).await;
                                imap_lost = true;
                            }
                            None => {}
                        }
                        match woken.other {
                            Some(next) => next,
                            None => continue,
                        }
                    }
                    Err((e, other)) => {
                        // The session's state is unknown.
                        warn!(addr = %chatmail_addr, error = %e, "IMAP IDLE failed");
                        let _ = send_json(socket, &fetch_failed(&e)).await;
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
            let timeout = ServerMessage::error(
                ErrorCode::IdleTimeout,
                "session timed out due to inactivity",
            );
            let _ = send_json(socket, &timeout).await;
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
                let invalid = ServerMessage::error(
                    ErrorCode::InvalidMessage,
                    format!("invalid message: {e}"),
                );
                let _ = send_json(socket, &invalid).await;
                continue;
            }
        };
        // The page acts only while the web session stands: a socket opened
        // before sign-out, a suspension or the age limit closes at its next
        // message.
        let client_id = match &client_msg {
            ClientMessage::Send(outgoing) => Some(outgoing.client_id),
            _ => None,
        };
        if let Some(closing) = session_gate(pool, *session_id, client_id).await {
            let _ = send_json(socket, &closing).await;
            break;
        }
        if is_members_doing(&client_msg) {
            idle_timer.touch();
        }

        match client_msg {
            ClientMessage::Auth { .. } => {
                let again =
                    ServerMessage::error(ErrorCode::AlreadyAuthenticated, "already authenticated");
                let _ = send_json(socket, &again).await;
            }

            ClientMessage::Send(outgoing) => {
                let to = &outgoing.to;
                let answer = if noombat_chat::relay::is_sender_blocked(pool, *actor_id, to).await {
                    ServerMessage::send_error(
                        outgoing.client_id,
                        ErrorCode::Blocked,
                        "recipient has blocked this address",
                    )
                } else {
                    let outcome =
                        session::send_message(relay_config, chatmail_addr, password, &outgoing)
                            .await;
                    if let Err(e) = &outcome {
                        warn!(from = %chatmail_addr, to = %to, error = %e, "SMTP send failed");
                    }
                    send_answer(&outgoing, outcome)
                };
                let _ = send_json(socket, &answer).await;
            }

            ClientMessage::Fetch {
                since_uid,
                max_count,
                max_bytes,
            } => {
                if let Some(ref mut s) = imap_session {
                    let limits = BatchLimits::asked(max_count, max_bytes);
                    match session::fetch_batch(s, since_uid, limits).await {
                        Ok(batch) => {
                            sending = Sending::after(&batch, limits);
                            if !send_batch(socket, batch).await {
                                break;
                            }
                        }
                        Err(e) => {
                            // The page connects again and asks again.
                            warn!(addr = %chatmail_addr, error = %e, "IMAP fetch failed");
                            let _ = send_json(socket, &fetch_failed(&e)).await;
                            imap_lost = true;
                        }
                    }
                }
            }

            ClientMessage::Ack { uids } => {
                if let Some(ref mut s) = imap_session {
                    match session::mark_seen(s, &uids).await {
                        Ok(()) => {
                            let _ = send_json(socket, &ServerMessage::Acked { uids }).await;
                        }
                        // The page acknowledges them again once it has
                        // connected again.
                        Err(e) => {
                            warn!(addr = %chatmail_addr, error = %e, "messages not marked seen")
                        }
                    }
                }
            }
        }
    }

    if let Some(mut s) = imap_session.take() {
        let _ = s.logout().await;
    }
}

/// Whether a message from the page is the member's doing, which keeps the
/// session from timing out: the page acknowledges what it shows by itself.
fn is_members_doing(message: &ClientMessage) -> bool {
    !matches!(message, ClientMessage::Ack { .. })
}

/// Send the messages of `batch`, then its end; false once the socket is
/// gone.
async fn send_batch(socket: &mut impl Page, batch: Batch) -> bool {
    let end = ServerMessage::BatchEnd {
        through_uid: batch.through_uid,
        more: batch.more,
    };
    for message in batch.messages.iter().chain([&end]) {
        if send_json(socket, message).await.is_err() {
            return false;
        }
    }
    true
}

/// What the page is told of a message it sent, given what came of it.
fn send_answer(outgoing: &Outgoing, outcome: Result<(), SendError>) -> ServerMessage {
    let client_id = outgoing.client_id;
    let Err(e) = outcome else {
        return ServerMessage::Sent { client_id };
    };
    let code = match e {
        SendError::NotSent(_) => ErrorCode::SendFailed,
        SendError::Unanswered(_) => ErrorCode::SendUnconfirmed,
    };
    ServerMessage::send_error(client_id, code, format!("send failed: {e}"))
}

fn fetch_failed(error: &str) -> ServerMessage {
    ServerMessage::error(ErrorCode::FetchFailed, format!("fetch failed: {error}"))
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

        if let Ok(ClientMessage::Auth { password }) = serde_json::from_str(&text) {
            return Some(password);
        }
        let first = ServerMessage::error(ErrorCode::AuthRequired, "first message must be auth");
        let _ = send_json(socket, &first).await;
        return None;
    }
}

/// Serialise a [`ServerMessage`] and send it over the WebSocket.
async fn send_json(socket: &mut impl Page, msg: &ServerMessage) -> Result<(), axum::Error> {
    let text = serde_json::to_string(msg).unwrap_or_else(|_| {
        r#"{"type":"error","code":"internal","message":"serialisation failed"}"#.into()
    });
    socket.send(Message::Text(text.into())).await
}

/// What the page is told of its mailbox once the session is open.
fn ready(inbox: Inbox) -> ServerMessage {
    ServerMessage::Ready {
        uid_validity: inbox.uid_validity,
        uid_next: inbox.uid_next,
    }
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
    ServerMessage::error(code, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    use axum::extract::ws::Utf8Bytes;
    use noombat_chat::scripted::{self, Heard, Held, Step};
    use serde_json::{Value, json};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tokio::sync::{Notify, mpsc};
    use uuid::Uuid;

    const CLIENT_ID: &str = "5d0c8a0e-6f43-4b8e-9a51-2f7e3c1b9d60";

    /// The code the gate closes on, if it closes.
    async fn gate(pool: &sqlx::PgPool, session_id: Uuid) -> Option<ErrorCode> {
        session_gate(pool, session_id, None)
            .await
            .map(|closing| match closing {
                ServerMessage::Error { code, .. } => code,
                other => panic!("the gate closes with an error, not {other:?}"),
            })
    }

    /// A member, and `sign_in` for a web session of theirs.
    async fn member(pool: &sqlx::PgPool) -> Uuid {
        sqlx::query_scalar(
            "INSERT INTO actors (actor_type, ap_id, username, domain, public_key_pem, is_local) \
             VALUES ('individual', 'https://noombat.example/users/a', 'a', 'noombat.example', \
                     'KEY', TRUE) RETURNING id",
        )
        .fetch_one(pool)
        .await
        .expect("actor fixture")
    }

    async fn sign_in(pool: &sqlx::PgPool, actor: Uuid) -> Uuid {
        let config = noombat_identity::session::SessionConfig {
            jwt_secret: "test-secret-that-is-at-least-32-bytes-long".to_owned(),
            domain: "noombat.example".to_owned(),
            access_ttl_secs: 900,
            refresh_ttl_secs: 2_592_000,
        };
        noombat_identity::session::create_session(
            pool,
            &config,
            actor,
            "a",
            noombat_core::actor::InstanceRole::User,
            noombat_identity::session::SessionContext::sign_in(),
        )
        .await
        .expect("session created")
        .session_id
    }

    async fn sign_out(pool: &sqlx::PgPool, session_id: Uuid) {
        noombat_identity::session::revoke_session_by_id(pool, session_id)
            .await
            .expect("revoked");
    }

    /// The socket's gate: a session that stands passes; a revoked one and
    /// one past the age limit close as ended; one that cannot be read
    /// closes on a code the page connects again after.
    #[ignore = "requires a database; run with --include-ignored"]
    #[sqlx::test(migrations = "../../migrations")]
    async fn the_socket_acts_only_while_its_session_stands(pool: sqlx::PgPool) {
        let actor = member(&pool).await;
        let live = sign_in(&pool, actor).await;
        assert_eq!(gate(&pool, live).await, None);

        let revoked = sign_in(&pool, actor).await;
        sign_out(&pool, revoked).await;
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

    // ..... The relay loop, between a page and a scripted mailbox .....

    /// A page's socket, as the relay holds it.
    struct Socket {
        from_page: mpsc::UnboundedReceiver<Message>,
        to_page: mpsc::UnboundedSender<Message>,
    }

    impl Page for Socket {
        async fn recv(&mut self) -> Option<Result<Message, axum::Error>> {
            self.from_page.recv().await.map(Ok)
        }

        async fn send(&mut self, message: Message) -> Result<(), axum::Error> {
            self.to_page.send(message).map_err(axum::Error::new)
        }
    }

    /// What a mailbox holds, which a test may add to.
    type Mailbox = Arc<Mutex<Vec<Held>>>;

    /// A member's open chat page, past `ready`.
    struct Tab {
        pool: sqlx::PgPool,
        session_id: Uuid,
        says: mpsc::UnboundedSender<Message>,
        hears: mpsc::UnboundedReceiver<Message>,
        mailbox: Mailbox,
        /// What the IMAP server was sent.
        imap: Heard,
    }

    impl Tab {
        /// With a mailbox that holds `uids`, whose server answers as
        /// `script` says, or as a mailbox does where that says nothing.
        async fn open(
            pool: &sqlx::PgPool,
            uids: impl IntoIterator<Item = u32>,
            script: impl Fn(&str, &str) -> Option<Vec<Step>> + Send + 'static,
        ) -> Self {
            let actor_id = member(pool).await;
            let session_id = sign_in(pool, actor_id).await;
            let held = uids.into_iter().map(|uid| Held::new(uid, 100));
            let mailbox = Mailbox::new(Mutex::new(held.collect()));
            let held = Arc::clone(&mailbox);
            let (stream, imap) = scripted::serve(move |tag, command| {
                script(tag, command).unwrap_or_else(|| match command {
                    "IDLE" => vec![Step::Say("+ idling\r\n".into())],
                    _ => scripted::mailbox(&held.lock().expect("the mailbox"), tag, command),
                })
            });
            let (imap_session, _) = session::open_inbox(stream, "a@chat.example", "pw")
                .await
                .expect("an IMAP session");

            let (says, from_page) = mpsc::unbounded_channel();
            let (to_page, hears) = mpsc::unbounded_channel();
            let mut socket = Socket { from_page, to_page };
            let opened = Opened {
                actor_id,
                session_id,
                chatmail_addr: "a@chat.example".into(),
            };
            let config = RelayConfig::from_domain("relay.invalid");
            let relay_pool = pool.clone();
            tokio::spawn(async move {
                relay(
                    &mut socket,
                    imap_session,
                    &relay_pool,
                    &opened,
                    &config,
                    "pw",
                )
                .await;
            });
            Self {
                pool: pool.clone(),
                session_id,
                says,
                hears,
                mailbox,
                imap,
            }
        }

        /// With a mailbox that holds `uids`, whose server reports new mail
        /// in its first IDLE once the test says so.
        async fn open_and_idle(
            pool: &sqlx::PgPool,
            uids: impl IntoIterator<Item = u32>,
        ) -> (Self, Arc<Notify>) {
            let arrives = Arc::new(Notify::new());
            let told = Arc::clone(&arrives);
            let first = std::sync::atomic::AtomicBool::new(true);
            let tab = Self::open(pool, uids, move |_, command| {
                let first_idle =
                    command == "IDLE" && first.swap(false, std::sync::atomic::Ordering::Relaxed);
                first_idle.then(|| {
                    vec![
                        Step::Say("+ idling\r\n".into()),
                        Step::Await(Arc::clone(&told)),
                        Step::Say("* 99 EXISTS\r\n".into()),
                    ]
                })
            })
            .await;
            (tab, arrives)
        }

        fn deliver(&self, uids: impl IntoIterator<Item = u32>) {
            let mut mailbox = self.mailbox.lock().expect("the mailbox");
            mailbox.extend(uids.into_iter().map(|uid| Held::new(uid, 100)));
        }

        fn say(&self, frame: Value) {
            let text = Utf8Bytes::from(frame.to_string());
            self.says.send(Message::Text(text)).expect("the relay runs");
        }

        /// The relay's next frame, or `None` once it has closed the socket.
        async fn hear(&mut self) -> Option<Value> {
            let heard = tokio::time::timeout(Duration::from_secs(20), self.hears.recv())
                .await
                .expect("the relay says something or closes");
            heard.map(|message| match message {
                Message::Text(text) => serde_json::from_str(&text).expect("JSON"),
                other => panic!("not text: {other:?}"),
            })
        }

        /// The UIDs of the relay's next batch, then how it ends.
        async fn batch(&mut self) -> (Vec<u64>, Value) {
            let mut uids = Vec::new();
            loop {
                let frame = self.hear().await.expect("the socket is open");
                match frame["type"].as_str() {
                    Some("message") => uids.push(frame["uid"].as_u64().expect("a UID")),
                    Some("batch_end") => {
                        return (uids, json!([frame["through_uid"], frame["more"]]));
                    }
                    _ => panic!("not of a batch: {frame}"),
                }
            }
        }

        /// The relay's last words: the code it closes the socket on.
        async fn closed_on(&mut self) -> Value {
            let closing = self.hear().await.expect("a closing error");
            assert_eq!(closing["type"], "error", "{closing}");
            assert_eq!(self.hear().await, None, "the socket is closed");
            closing
        }

        /// Wait until the IMAP server has been sent a command that starts
        /// with `start`.
        async fn imap_hears(&self, start: &str) {
            for _ in 0..2_000 {
                if self.imap.contains(start) {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            panic!("no {start}: {:?}", self.imap.commands());
        }

        async fn sign_out(&self) {
            sign_out(&self.pool, self.session_id).await;
        }
    }

    /// A `send` of nothing a relay would take, to b@chat.example.
    fn unsendable() -> Value {
        json!({
            "type": "send",
            "client_id": CLIENT_ID,
            "to": "b@chat.example",
            "body_b64": "cGxhaW4gdGV4dA==",
            "outer_date": 1_800_000_000,
            "message_id": "9f0a6d1c-2b3e-4c5d-8e7f-0a1b2c3d4e5f@localhost",
        })
    }

    #[ignore = "requires a database; run with --include-ignored"]
    #[sqlx::test(migrations = "../../migrations")]
    async fn new_mail_is_sent_as_it_arrives_once_a_batch_leaves_none(pool: sqlx::PgPool) {
        let (mut tab, arrives) = Tab::open_and_idle(&pool, [3, 5]).await;
        tab.say(json!({"type": "fetch", "since_uid": 3}));
        assert_eq!(tab.batch().await, (vec![5], json!([5, false])));

        tab.deliver([8]);
        arrives.notify_one();
        assert_eq!(tab.batch().await, (vec![8], json!([8, false])));
    }

    /// Nothing idles, so nothing is sent unasked, while the page has not
    /// asked for the rest: what a batch leaves, asked for or not.
    #[ignore = "requires a database; run with --include-ignored"]
    #[sqlx::test(migrations = "../../migrations")]
    async fn new_mail_waits_while_a_batch_leaves_more_to_ask_for(pool: sqlx::PgPool) {
        let (mut tab, arrives) = Tab::open_and_idle(&pool, 1..=5).await;
        let ask = |since| json!({"type": "fetch", "since_uid": since, "max_count": 2});
        tab.say(ask(0));
        assert_eq!(tab.batch().await, (vec![1, 2], json!([2, true])));
        tab.say(ask(2));
        assert_eq!(tab.batch().await, (vec![3, 4], json!([4, true])));
        assert!(!tab.imap.contains("IDLE"));
        tab.say(ask(4));
        assert_eq!(tab.batch().await, (vec![5], json!([5, false])));
        tab.imap_hears("IDLE").await;

        // As many as the page asked for come unasked, and the rest waits.
        tab.deliver(6..=8);
        arrives.notify_one();
        assert_eq!(tab.batch().await, (vec![6, 7], json!([7, true])));
        tab.say(json!({"type": "ack", "uids": [6, 7]}));
        assert_eq!(
            tab.hear().await.expect("an answer"),
            json!({"type": "acked", "uids": [6, 7]})
        );
        let idles = tab.imap.commands().iter().filter(|c| *c == "IDLE").count();
        assert_eq!(idles, 1, "it idled before the page asked for the rest");
        tab.say(ask(7));
        assert_eq!(tab.batch().await, (vec![8], json!([8, false])));
    }

    /// The server reports mail once: what arrives while a batch is fetched,
    /// one asked for or one sent as it arrived, is sent after it, not once
    /// more arrives.
    #[ignore = "requires a database; run with --include-ignored"]
    #[sqlx::test(migrations = "../../migrations")]
    async fn new_mail_that_arrives_during_a_batch_is_sent_after_it(pool: sqlx::PgPool) {
        let mut tab = Tab::open(&pool, [5], |tag, command| {
            let held = [5, 8, 12].map(|uid| Held::new(uid, 100));
            // Each of the first two brings the report of the next, which is
            // listed from then on.
            let (arrives, held) = match command {
                "UID FETCH 5 (UID INTERNALDATE BODY.PEEK[])" => (true, &held[..1]),
                "UID FETCH 6:* (UID RFC822.SIZE)" => (false, &held[..2]),
                "UID FETCH 8 (UID INTERNALDATE BODY.PEEK[])" => (true, &held[..2]),
                "UID FETCH 9:* (UID RFC822.SIZE)"
                | "UID FETCH 12 (UID INTERNALDATE BODY.PEEK[])" => (false, &held[..]),
                _ => return None,
            };
            let mut steps = scripted::mailbox(held, tag, command);
            if arrives {
                steps.insert(0, Step::Say("* 9 EXISTS\r\n".into()));
            }
            Some(steps)
        })
        .await;
        tab.say(json!({"type": "fetch", "since_uid": 0}));
        for uid in [5, 8, 12] {
            assert_eq!(tab.batch().await, (vec![uid], json!([uid, false])));
        }
        tab.imap_hears("IDLE").await;
    }

    /// A page that asks for more than a batch holds, or names no limit,
    /// gets as much as one holds.
    #[ignore = "requires a database; run with --include-ignored"]
    #[sqlx::test(migrations = "../../migrations")]
    async fn a_fetch_gets_no_more_than_a_batch_holds(pool: sqlx::PgPool) {
        let mut tab = Tab::open(&pool, 1..=60, |_, _| None).await;
        for frame in [
            json!({"type": "fetch", "since_uid": 0}),
            json!({"type": "fetch", "since_uid": 0, "max_count": 0, "max_bytes": 0}),
            json!({"type": "fetch", "since_uid": 0, "max_count": 1000, "max_bytes": 1u64 << 40}),
        ] {
            tab.say(frame);
            let (uids, end) = tab.batch().await;
            assert_eq!((uids.len(), end), (50, json!([50, true])));
        }
        // Each is of 100 bytes.
        tab.say(json!({"type": "fetch", "since_uid": 0, "max_bytes": 399}));
        assert_eq!(tab.batch().await, (vec![1, 2, 3], json!([3, true])));
    }

    /// A tab left open after signing out asks for nothing. The mail that
    /// arrives then is not sent to it.
    #[ignore = "requires a database; run with --include-ignored"]
    #[sqlx::test(migrations = "../../migrations")]
    async fn mail_that_arrives_after_signing_out_is_not_sent(pool: sqlx::PgPool) {
        let (mut tab, arrives) = Tab::open_and_idle(&pool, [5]).await;
        tab.say(json!({"type": "fetch", "since_uid": 0}));
        assert_eq!(tab.batch().await, (vec![5], json!([5, false])));
        tab.imap_hears("IDLE").await;

        tab.sign_out().await;
        tab.deliver([8]);
        arrives.notify_one();
        assert_eq!(tab.closed_on().await["code"], "session_ended");
    }

    #[ignore = "requires a database; run with --include-ignored"]
    #[sqlx::test(migrations = "../../migrations")]
    async fn messages_acknowledged_are_marked_seen_and_named_back(pool: sqlx::PgPool) {
        let mut tab = Tab::open(&pool, [], |_, _| None).await;
        tab.say(json!({"type": "ack", "uids": [9, 4, 5]}));
        assert_eq!(
            tab.hear().await.expect("an answer"),
            json!({"type": "acked", "uids": [9, 4, 5]})
        );
        assert!(tab.imap.contains("UID STORE 4:5,9 +FLAGS.SILENT (\\Seen)"));
    }

    /// A refused one is answered with nothing, and the socket goes on.
    #[ignore = "requires a database; run with --include-ignored"]
    #[sqlx::test(migrations = "../../migrations")]
    async fn an_ack_the_mailbox_refuses_is_not_confirmed(pool: sqlx::PgPool) {
        let mut tab = Tab::open(&pool, [5], |tag, command| {
            command
                .starts_with("UID STORE")
                .then(|| vec![Step::Say(format!("{tag} NO not today\r\n"))])
        })
        .await;
        tab.say(json!({"type": "ack", "uids": [5]}));
        tab.say(json!({"type": "fetch", "since_uid": 0}));
        assert_eq!(tab.batch().await, (vec![5], json!([5, false])));
        assert!(tab.imap.contains("UID STORE"));
    }

    #[ignore = "requires a database; run with --include-ignored"]
    #[sqlx::test(migrations = "../../migrations")]
    async fn an_ack_after_signing_out_stores_nothing(pool: sqlx::PgPool) {
        let mut tab = Tab::open(&pool, [5], |_, _| None).await;
        tab.say(json!({"type": "fetch", "since_uid": 0}));
        assert_eq!(tab.batch().await, (vec![5], json!([5, false])));

        tab.sign_out().await;
        tab.say(json!({"type": "ack", "uids": [5]}));
        assert_eq!(tab.closed_on().await["code"], "session_ended");
        tab.imap_hears("LOGOUT").await;
        assert!(!tab.imap.contains("UID STORE"));
    }

    /// Each refusal of a send names it, so the page knows which one.
    #[ignore = "requires a database; run with --include-ignored"]
    #[sqlx::test(migrations = "../../migrations")]
    async fn a_refused_send_is_named_by_its_client_id(pool: sqlx::PgPool) {
        let mut tab = Tab::open(&pool, [], |_, _| None).await;
        let refused = |answer: Option<Value>| {
            let answer = answer.expect("an answer");
            assert_eq!(answer["type"], "error", "{answer}");
            assert_eq!(answer["client_id"], CLIENT_ID, "{answer}");
            format!("{}: {}", answer["code"], answer["message"])
        };

        tab.say(unsendable());
        assert_eq!(
            refused(tab.hear().await),
            format!(
                "\"send_failed\": \"send failed: {}\"",
                session::NOT_ENCRYPTED
            )
        );
        let mut badly_named = unsendable();
        // An OpenPGP message, made with GnuPG for a throwaway key.
        badly_named["body_b64"] = json!(concat!(
            "jA0ECQMKI4VJJnHskHr/0kgBbtNTv/pJtCeda2gQ4XL2Fk5nmaMT6qQx+QZDzL8L",
            "1pWIv2IsmD/bOt9aCnHMqm9B7dlr0XdABMIo65FzlAsoHA9kLMHdFIc="
        ));
        badly_named["message_id"] = json!("a-name@localhost");
        tab.say(badly_named);
        assert_eq!(
            refused(tab.hear().await),
            format!(
                "\"send_failed\": \"send failed: {}\"",
                session::BAD_MESSAGE_ID
            )
        );

        let (actor,): (Uuid,) = sqlx::query_as("SELECT actor_id FROM sessions WHERE id = $1")
            .bind(tab.session_id)
            .fetch_one(&pool)
            .await
            .expect("the member");
        noombat_chat::relay::block_sender(&pool, actor, "b@chat.example")
            .await
            .expect("blocked");
        tab.say(unsendable());
        assert!(refused(tab.hear().await).starts_with("\"blocked\""));

        tab.sign_out().await;
        tab.say(unsendable());
        let closing = tab.closed_on().await;
        assert!(refused(Some(closing)).starts_with("\"session_ended\""));
    }

    /// A frame that does not read is refused, and the socket goes on.
    #[ignore = "requires a database; run with --include-ignored"]
    #[sqlx::test(migrations = "../../migrations")]
    async fn a_frame_of_another_form_is_an_invalid_message(pool: sqlx::PgPool) {
        let mut tab = Tab::open(&pool, [5], |_, _| None).await;
        let mut unnamed = unsendable();
        unnamed
            .as_object_mut()
            .expect("an object")
            .remove("client_id");
        for frame in [
            json!({"type": "ack", "uid": 5}),
            json!({"type": "ack", "uids": "1:*"}),
            unnamed,
        ] {
            tab.say(frame.clone());
            let answer = tab.hear().await.expect("an answer");
            assert_eq!(answer["code"], "invalid_message", "{frame}: {answer}");
            assert_eq!(answer.get("client_id"), None);
        }
        tab.say(json!({"type": "fetch", "since_uid": 0}));
        assert_eq!(tab.batch().await, (vec![5], json!([5, false])));
        assert!(!tab.imap.contains("UID STORE"));
    }

    /// What a refused fetch left out is not passed over: the page is told,
    /// and the socket closes, so that it connects and asks again.
    #[ignore = "requires a database; run with --include-ignored"]
    #[sqlx::test(migrations = "../../migrations")]
    async fn a_fetch_the_mailbox_refuses_ends_no_batch(pool: sqlx::PgPool) {
        let mut tab = Tab::open(&pool, [5, 6], |tag, command| {
            command
                .contains("BODY.PEEK")
                .then(|| vec![Step::Say(format!("{tag} NO not today\r\n"))])
        })
        .await;
        tab.say(json!({"type": "fetch", "since_uid": 0}));
        assert_eq!(tab.closed_on().await["code"], "fetch_failed");
    }

    /// The same of mail that has just arrived, which the page did not ask
    /// for: a refused fetch of it is told, and the socket closes.
    #[ignore = "requires a database; run with --include-ignored"]
    #[sqlx::test(migrations = "../../migrations")]
    async fn new_mail_the_mailbox_refuses_ends_no_batch(pool: sqlx::PgPool) {
        let mut tab = Tab::open(&pool, [5], |tag, command| {
            let held = [5, 8].map(|uid| Held::new(uid, 100));
            match command {
                // The first batch brings the report of the next message.
                "UID FETCH 5 (UID INTERNALDATE BODY.PEEK[])" => {
                    let mut steps = scripted::mailbox(&held[..1], tag, command);
                    steps.insert(0, Step::Say("* 2 EXISTS\r\n".into()));
                    Some(steps)
                }
                "UID FETCH 6:* (UID RFC822.SIZE)" => Some(scripted::mailbox(&held, tag, command)),
                "UID FETCH 8 (UID INTERNALDATE BODY.PEEK[])" => {
                    Some(vec![Step::Say(format!("{tag} NO not today\r\n"))])
                }
                _ => None,
            }
        })
        .await;
        tab.say(json!({"type": "fetch", "since_uid": 0}));
        assert_eq!(tab.batch().await, (vec![5], json!([5, false])));
        assert_eq!(tab.closed_on().await["code"], "fetch_failed");
    }

    #[test]
    fn a_send_is_answered_under_its_client_id() {
        let Ok(ClientMessage::Send(outgoing)) = serde_json::from_value(unsendable()) else {
            panic!("not a send");
        };
        let answer = |outcome| serde_json::to_value(send_answer(&outgoing, outcome));
        assert_eq!(
            answer(Ok(())).expect("serialised"),
            json!({"type": "sent", "client_id": CLIENT_ID})
        );
        assert_eq!(
            answer(Err(SendError::NotSent("no".into()))).expect("serialised"),
            json!({
                "type": "error",
                "code": "send_failed",
                "message": "send failed: no",
                "client_id": CLIENT_ID,
            })
        );
        assert_eq!(
            answer(Err(SendError::Unanswered("gone".into()))).expect("serialised"),
            json!({
                "type": "error",
                "code": "send_unconfirmed",
                "message": "send failed: gone",
                "client_id": CLIENT_ID,
            })
        );
    }

    // ..... The frames .....

    fn read(frame: Value) -> Result<ClientMessage, String> {
        serde_json::from_str(&frame.to_string()).map_err(|e| e.to_string())
    }

    #[test]
    fn an_acknowledgement_is_not_the_members_doing() {
        let doing = |frame| is_members_doing(&read(frame).expect("a frame"));
        assert!(!doing(json!({"type": "ack", "uids": [3]})));
        assert!(doing(json!({"type": "fetch", "since_uid": 0})));
        assert!(doing(unsendable()));
    }

    #[test]
    fn a_send_reads_with_all_its_fields_and_not_without_one() {
        assert!(matches!(read(unsendable()), Ok(ClientMessage::Send(_))));
        for field in ["client_id", "to", "body_b64", "outer_date", "message_id"] {
            let mut frame = unsendable();
            frame.as_object_mut().expect("an object").remove(field);
            let refused = read(frame).expect_err(field);
            assert!(refused.contains(field), "{field}: {refused}");
        }
    }

    #[test]
    fn a_client_id_that_is_no_uuid_is_refused() {
        for bad in [
            json!(""),
            json!("<b>a name</b>"),
            json!(format!("{CLIENT_ID}0")),
            json!(&CLIENT_ID[1..]),
            json!(7),
            json!(null),
        ] {
            let mut frame = unsendable();
            frame["client_id"] = bad.clone();
            assert!(read(frame).is_err(), "{bad}");
        }
    }

    #[test]
    fn an_ack_names_positive_uids_up_to_the_limit() {
        const MOST: usize = 1_000;
        let uids = |uids: Value| match read(json!({"type": "ack", "uids": uids})) {
            Ok(ClientMessage::Ack { uids }) => Ok(uids.len()),
            Ok(other) => panic!("not an ack: {other:?}"),
            Err(e) => Err(e),
        };
        let first = |count: usize| json!((1..=count).collect::<Vec<_>>());
        assert_eq!(uids(first(1)), Ok(1));
        assert_eq!(uids(first(MOST)), Ok(MOST));
        for bad in [
            first(MOST + 1),
            json!([]),
            json!([3, 0]),
            json!([-1]),
            json!([1u64 << 32]),
            json!([1.5]),
            json!(["1:*"]),
            json!("1:*"),
            json!(3),
        ] {
            assert!(uids(bad.clone()).is_err(), "{bad} was read");
        }
    }

    #[test]
    fn the_relays_frames_are_spelt_as_the_page_reads_them() {
        let ready = ready(Inbox {
            uid_validity: Some(17),
            uid_next: Some(9),
        });
        assert_eq!(
            serde_json::to_value(&ready).expect("serialised"),
            json!({"type": "ready", "uid_validity": 17, "uid_next": 9})
        );
        let end = ServerMessage::BatchEnd {
            through_uid: 8,
            more: true,
        };
        assert_eq!(
            serde_json::to_value(&end).expect("serialised"),
            json!({"type": "batch_end", "through_uid": 8, "more": true})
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
        let error = ServerMessage::error(ErrorCode::LoginFailed, "IMAP authentication failed");
        assert_eq!(
            serde_json::to_value(&error).expect("serialised"),
            json!({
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
            (SendUnconfirmed, "send_unconfirmed"),
            (FetchFailed, "fetch_failed"),
            (Internal, "internal"),
            (SessionEnded, "session_ended"),
        ] {
            match code {
                AuthTimeout | AuthRequired | AlreadyAuthenticated | LoginFailed | ConnectFailed
                | IdleTimeout | InvalidMessage | Blocked | SendFailed | SendUnconfirmed
                | FetchFailed | Internal | SessionEnded => {}
            }
            assert_eq!(serde_json::to_value(code).expect("serialised"), wire);
        }
    }
}
