// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes
//! Authentication API routes.
//!
//! Provides endpoints for local registration, login, session
//! management, TOTP 2FA, OAuth (Mastodon, ORCID), and password
//! set/change (OAuth account upgrade).
//!
//! Every sign-in (registration, the password form, the two-factor code
//! step and an OAuth callback's sign-in) first ends the session the
//! browser's cookies name, then sets both session cookies, so a browser
//! holds one session at a time. The API refresh sets them too, but ends
//! the session the cookies name only when it is not the one refreshed, and
//! only once the token presented has been rotated. An account with
//! two-factor signs in only through the code step: the first factor leaves
//! a pending sign-in in its own cookie, and the shared code page finishes
//! it.

use axum::Json;
use axum::Router;
use axum::extract::{Query, State};
use axum::http::header::{CACHE_CONTROL, RETRY_AFTER, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{delete, get, post};
use noombat_ap::error_body::ApError;
use noombat_core::error::NoombatError;
use noombat_identity::session::{SessionConfig, Standing};
use noombat_identity::totp::{CodeOutcome, PendingBinding};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::csrf::CsrfToken;
use crate::error::ApiError;
use crate::i18n::{I18n, negotiate_locale};
use crate::middleware::Viewer;
use crate::notify::{Notice, notify_member};
use crate::routes::body::JsonOrForm;
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/auth/register", post(register))
        .route("/api/v1/auth/login", post(login))
        .route("/api/v1/auth/refresh", post(refresh))
        .route("/api/v1/auth/logout", post(logout))
        .route("/auth/sign-in/code", get(sign_in_code_page))
        .route("/api/v1/auth/sign-in/code", post(sign_in_code))
        .route("/api/v1/auth/totp/enrol", post(totp_enrol))
        .route("/api/v1/auth/totp/verify", post(totp_verify))
        .route("/api/v1/auth/totp", delete(totp_disable))
        .route("/api/v1/auth/totp/disable", post(totp_disable))
        .route(
            "/api/v1/auth/totp/recovery-codes",
            post(totp_recovery_codes),
        )
        .route("/api/v1/auth/mastodon", post(mastodon_init))
        .route("/api/v1/auth/mastodon/link", post(mastodon_link_init))
        .route("/api/v1/auth/mastodon/callback", get(mastodon_callback))
        .route("/api/v1/auth/orcid", post(orcid_init))
        .route("/api/v1/auth/orcid/link", post(orcid_link_init))
        .route("/api/v1/auth/orcid/callback", get(orcid_callback))
        .route("/api/v1/auth/password", post(set_password))
        .route("/api/v1/me/email", post(request_email_verification))
        .route("/auth/verify-email", get(verify_email))
        .route("/api/v1/me/provision_chat", post(provision_chat))
        .route(
            "/api/v1/me/chat_peer_state",
            get(get_chat_peer_state).put(put_chat_peer_state),
        )
        .route(
            "/api/v1/me/chat_history_key",
            get(get_chat_history_key).put(put_chat_history_key),
        )
        .route(
            "/api/v1/me/chatmail_cred",
            get(get_chatmail_cred).put(put_chatmail_cred),
        )
}

// ..... Email verification .....

/// The signed-in actor, or a refusal.
fn require_actor(viewer: &Option<axum::Extension<Viewer>>) -> Result<uuid::Uuid, ApiError> {
    viewer
        .as_ref()
        .map(|p| p.actor_id)
        .ok_or(ApiError(NoombatError::Forbidden))
}

/// The session configuration, or 503.
fn session_config(state: &AppState) -> Result<&SessionConfig, ApiError> {
    state.session_config.as_ref().ok_or_else(|| {
        ApiError(NoombatError::ServiceUnavailable(
            "sessions not configured".into(),
        ))
    })
}

/// The session a browser's cookies name.
enum HeldSession<'a> {
    /// The access cookie's, when its token verifies.
    Id(uuid::Uuid),
    /// Otherwise the refresh cookie's.
    Refresh(&'a str),
}

/// The session the request's cookies name: the access cookie's if its
/// token verifies, else the refresh cookie's. Bearer headers are ignored.
fn held_session<'a>(state: &AppState, headers: &'a HeaderMap) -> Option<HeldSession<'a>> {
    let config = state.session_config.as_ref()?;
    let sid = crate::cookie::single(headers, crate::cookie::COOKIE_NAME)
        .and_then(|token| noombat_identity::session::verify_access_token(token, config).ok())
        .and_then(|claims| claims.sid)
        .and_then(|sid| uuid::Uuid::parse_str(&sid).ok());
    match sid {
        Some(sid) => Some(HeldSession::Id(sid)),
        None => crate::cookie::refresh_token(headers).map(HeldSession::Refresh),
    }
}

/// End the session the browser's cookies name, if any: every sign-in does
/// this before it issues one, so the browser never holds two.
async fn end_held_session(state: &AppState, headers: &HeaderMap) -> Result<(), ApiError> {
    match held_session(state, headers) {
        Some(HeldSession::Id(sid)) => {
            noombat_identity::session::revoke_session_by_id(&state.pool, sid).await?;
        }
        Some(HeldSession::Refresh(token)) => {
            noombat_identity::session::revoke_session(&state.pool, token).await?;
        }
        None => {}
    }
    Ok(())
}

/// The session the browser's cookies name, standing or not.
async fn held_standing(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<Option<Standing>, ApiError> {
    Ok(match held_session(state, headers) {
        Some(HeldSession::Id(sid)) => noombat_identity::session::standing(&state.pool, sid).await?,
        Some(HeldSession::Refresh(token)) => {
            noombat_identity::session::standing_by_token(&state.pool, token).await?
        }
        None => None,
    })
}

/// The account whose session the browser's cookies name, while it stands.
async fn browser_session_actor(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<Option<uuid::Uuid>, ApiError> {
    Ok(held_standing(state, headers)
        .await?
        .filter(|held| held.stands)
        .map(|held| held.actor_id))
}

/// Whether a browser's fetch sent the request: its answer must not carry
/// the refresh token, which only the HttpOnly cookie holds.
fn from_browser(headers: &HeaderMap) -> bool {
    headers.contains_key("sec-fetch-site")
}

/// Check a two-factor code for `actor_id`, telling the member when wrong
/// codes start the waits and when they stop code entry.
pub(crate) async fn check_sign_in_code(
    state: &AppState,
    actor_id: uuid::Uuid,
    code: &str,
    binding: Option<PendingBinding>,
) -> Result<CodeOutcome, ApiError> {
    let outcome =
        noombat_identity::totp::verify_sign_in_code(&state.pool, actor_id, code, binding).await?;
    if let Some(notice) = notice_for(&outcome) {
        notify_member(state, actor_id, notice).await;
    }
    Ok(outcome)
}

/// The notice a counted try calls for: the one that starts the waits, and
/// the one that stops code entry, whether the code was wrong or used.
fn notice_for(outcome: &CodeOutcome) -> Option<Notice<'static>> {
    let (CodeOutcome::Wrong { failed } | CodeOutcome::Used { failed }) = outcome else {
        return None;
    };
    match *failed {
        noombat_identity::totp::FREE_CODES => Some(Notice::WrongCodes),
        noombat_identity::totp::STOP_AFTER => Some(Notice::CodesStopped),
        _ => None,
    }
}

/// What an API client is told for a code not accepted.
pub(crate) fn code_refused(outcome: &CodeOutcome) -> Response {
    match outcome {
        CodeOutcome::Wait { retry_after_secs } => {
            let mut response = ApiError(NoombatError::QuotaExceeded(format!(
                "too many wrong codes; try again in {retry_after_secs} seconds"
            )))
            .into_response();
            response
                .headers_mut()
                .insert(RETRY_AFTER, HeaderValue::from(*retry_after_secs));
            response
        }
        CodeOutcome::Stopped => (
            StatusCode::FORBIDDEN,
            Json(ApError::bad_request(
                "code entry stopped after too many wrong codes; use a recovery code, \
                 or ask this instance's administrators",
            )),
        )
            .into_response(),
        _ => ApiError(NoombatError::Forbidden).into_response(),
    }
}

/// Check the password again, for a step that adds or removes a way in, on
/// an account that has one.
async fn password_step_up(
    state: &AppState,
    actor_id: uuid::Uuid,
    auth_key: Option<&str>,
) -> Result<(), ApiError> {
    let has_password: bool = sqlx::query_scalar(
        "SELECT auth_key_hash IS NOT NULL FROM actors WHERE id = $1 AND is_local",
    )
    .bind(actor_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or(ApiError(NoombatError::Forbidden))?;
    if !has_password {
        return Ok(());
    }
    let auth_key = auth_key.filter(|key| !key.is_empty()).ok_or_else(|| {
        ApiError(NoombatError::BadRequest(
            "auth_key required: enter your password (this needs the page's script)".into(),
        ))
    })?;
    noombat_identity::login::verify_auth_key(&state.pool, actor_id, auth_key).await?;
    Ok(())
}

#[derive(Deserialize)]
struct EmailRequest {
    email: String,
}

/// Send a challenge, and say nothing about the address in the reply.
///
/// The mail goes out before the caller is answered, so a success here means
/// the message left rather than that a row was written. Where no relay is
/// configured this refuses: reporting success and dropping the message
/// leaves somebody waiting for mail that was never sent, which they cannot
/// tell from a slow inbox.
async fn send_challenge(
    state: &AppState,
    actor_id: uuid::Uuid,
    email: &str,
) -> Result<(), ApiError> {
    let mailer = state.mailer.as_ref().ok_or_else(|| {
        ApiError(NoombatError::ServiceUnavailable(
            "this instance cannot send mail, so an address cannot be verified".into(),
        ))
    })?;

    let challenge =
        noombat_identity::email::request_verification(&state.pool, actor_id, email).await?;

    let link = format!(
        "https://{}/auth/verify-email?token={}",
        state.domain, challenge.token
    );
    let body = format!(
        "Confirm this address so your account can be recovered if you forget your password.\n\n\
         {link}\n\n\
         The link stops working in 24 hours. If you did not ask for this, ignore it: \
         nothing changes until the link is opened.\n"
    );

    mailer
        .send(&challenge.email, "Confirm your e-mail address", &body)
        .await?;

    Ok(())
}

/// `POST /api/v1/me/email`
///
/// Start proving control of an address, for the signed-in account.
async fn request_email_verification(
    State(state): State<AppState>,
    viewer: Option<axum::Extension<Viewer>>,
    Json(req): Json<EmailRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let actor_id = require_actor(&viewer)?;
    send_challenge(&state, actor_id, &req.email).await?;
    Ok(StatusCode::ACCEPTED)
}

#[derive(Deserialize)]
struct VerifyEmailQuery {
    token: String,
}

/// `GET /auth/verify-email?token=...`
///
/// The target of the link in the message, so it is a GET and carries its
/// credential in the query. Unauthenticated by design: somebody confirming
/// an address is often doing it in whichever browser opened their mail,
/// which is not the one holding their session.
async fn verify_email(
    State(state): State<AppState>,
    Query(query): Query<VerifyEmailQuery>,
) -> Result<Response, ApiError> {
    noombat_identity::email::verify(&state.pool, &query.token).await?;
    Ok(Redirect::temporary("/settings/account").into_response())
}

// ..... Local registration .....

async fn register(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<noombat_identity::registration::RegisterRequest>,
) -> Result<Response, ApiError> {
    if !state.open_registrations {
        return Err(ApiError(NoombatError::Forbidden));
    }

    // Refused before the account is made, not after. This path mints a
    // password and the server can reset nothing, so an instance that cannot
    // send the challenge cannot offer password sign-up at all: creating the
    // account anyway would produce exactly the unrecoverable account the
    // address exists to prevent. The OAuth paths are unaffected, because
    // they mint no password and are recoverable through the provider.
    if state.mailer.is_none() {
        return Err(ApiError(NoombatError::ServiceUnavailable(
            "this instance cannot send mail, so it cannot offer password sign-up; \
             sign in with ORCID or Mastodon instead"
                .into(),
        )));
    }

    let result = noombat_identity::registration::register(&state.pool, &state.domain, &req).await?;

    // The address was validated during registration, so this fails only if
    // the relay is unreachable. It is awaited rather than spawned: the
    // person is about to be told their account exists, and they need to
    // know in the same breath whether to go and look for the message.
    if let Some(email) = req.email.as_deref() {
        send_challenge(&state, result.actor_id, email).await?;
    }

    // An account awaiting admission gets no session. `login` already
    // refuses a pending account, so minting a token here would be the
    // one way past the approval an administrator has not given yet.
    if result.awaiting_approval {
        return Ok((
            StatusCode::ACCEPTED,
            Json(serde_json::json!({
                "username": result.username,
                "status": "pending",
                "detail": "this instance admits new accounts by approval; \
                           you will be able to sign in once an administrator admits yours",
            })),
        )
            .into_response());
    }

    let session_config = session_config(&state)?;
    end_held_session(&state, &headers).await?;
    let tokens = noombat_identity::session::create_session(
        &state.pool,
        session_config,
        result.actor_id,
        &result.username,
        noombat_core::actor::InstanceRole::User,
        noombat_identity::session::SessionContext::sign_in(),
    )
    .await?;

    let mut body = serde_json::to_value(&tokens)
        .map_err(|e| ApiError(NoombatError::Internal(format!("session not encoded: {e}"))))?;
    if from_browser(&headers)
        && let Some(fields) = body.as_object_mut()
    {
        fields.remove("refresh_token");
    }
    let mut response = (StatusCode::CREATED, Json(body)).into_response();
    crate::cookie::set_issued_cookies(&mut response, &tokens);
    Ok(response)
}

// ..... Local login .....

/// `POST /api/v1/auth/login`. An account with two-factor that sends no
/// `totp_code` gets 400 `TOTP_REQUIRED` and the pending sign-in's cookie,
/// for the code page to finish; a code sent here counts toward the same
/// wrong-code limit.
async fn login(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<noombat_identity::login::LoginRequest>,
) -> Result<Response, ApiError> {
    use noombat_identity::login::PasswordChecked;
    use noombat_identity::session::SessionContext;

    let session_config = session_config(&state)?;
    let (account, context) =
        match noombat_identity::login::verify_credentials(&state.pool, &req).await? {
            PasswordChecked::SignIn(account) => (account, SessionContext::sign_in()),
            PasswordChecked::CodeDue(account, enrolment) => {
                let Some(code) = req.totp_code.as_deref() else {
                    let pending = noombat_identity::session::issue_pending_sign_in(
                        session_config,
                        account.actor_id,
                        &account.username,
                        &enrolment,
                    )?;
                    let mut response =
                        (StatusCode::BAD_REQUEST, Json(ApError::totp_required())).into_response();
                    response
                        .headers_mut()
                        .append(SET_COOKIE, crate::cookie::set_pending_cookie(&pending));
                    return Ok(response);
                };
                match check_sign_in_code(&state, account.actor_id, code, None).await? {
                    CodeOutcome::Accepted(met) => {
                        (account, SessionContext::sign_in().with_second_factor(met))
                    }
                    refused => return Ok(code_refused(&refused)),
                }
            }
        };
    let actor_id = account.actor_id;

    end_held_session(&state, &headers).await?;
    let tokens = noombat_identity::session::create_session(
        &state.pool,
        session_config,
        actor_id,
        &account.username,
        account.role,
        context,
    )
    .await?;

    // Fetch the encrypted credential blob, and the setup it belongs to,
    // which a write of it must name.
    let (blob, chat_setup): (Option<Vec<u8>>, i64) =
        sqlx::query_as("SELECT chatmail_cred, chat_setup_generation FROM actors WHERE id = $1")
            .bind(actor_id)
            .fetch_one(&state.pool)
            .await?;

    // Build a response that includes both the session tokens and the
    // base64-encoded blob (null if chat has not been provisioned).
    use base64::Engine as _;
    let blob_b64 = blob.map(|b| base64::engine::general_purpose::STANDARD.encode(b));

    let mut body = serde_json::json!({
        "access_token": tokens.access_token,
        "expires_in": tokens.expires_in,
        "chatmail_cred": blob_b64,
        "chat_setup": chat_setup,
    });
    if !from_browser(&headers) {
        body["refresh_token"] = serde_json::Value::from(tokens.refresh_token.as_str());
    }

    let mut response = Json(body).into_response();
    crate::cookie::set_issued_cookies(&mut response, &tokens);
    Ok(response)
}

// ..... Session refresh .....

#[derive(Deserialize)]
struct RefreshRequest {
    refresh_token: String,
}

/// `POST /api/v1/auth/refresh`: single use. A browser holding another
/// session's cookies has that session ended once the token presented has
/// been rotated; a refused token changes nothing.
async fn refresh(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<RefreshRequest>,
) -> Result<Response, ApiError> {
    let session_config = session_config(&state)?;

    // Read before the rotation, which spends the token presented.
    let held_elsewhere = match held_standing(&state, &headers).await? {
        Some(held) => {
            let presented =
                noombat_identity::session::standing_by_token(&state.pool, &req.refresh_token)
                    .await?;
            !presented.is_some_and(|presented| {
                presented.actor_id == held.actor_id && presented.csrf_token == held.csrf_token
            })
        }
        None => false,
    };
    let tokens =
        noombat_identity::session::refresh_session(&state.pool, session_config, &req.refresh_token)
            .await?;
    // Another lineage's row: revoking it leaves the successor just made.
    if held_elsewhere {
        end_held_session(&state, &headers).await?;
    }

    let mut response = Json(&tokens).into_response();
    crate::cookie::set_issued_cookies(&mut response, &tokens);
    Ok(response)
}

// ..... Logout .....

#[derive(Deserialize)]
struct LogoutRequest {
    refresh_token: Option<String>,
    csrf_token: Option<String>,
}

/// `POST /api/v1/auth/logout`: end a whole session.
///
/// A JSON body carrying `refresh_token` ends that session and sets no
/// cookie; JSON cannot come from another site, since there is no CORS
/// layer. Anything else, a form above all whatever it carries, ends the
/// session the browser's cookies name: from this instance's own pages
/// only, and while it stands, with the page's token. A request whose
/// cookies name no session changes nothing, so another site's post, which
/// carries no cookie, clears nothing; no refusal sets a cookie.
async fn logout(
    State(state): State<AppState>,
    headers: HeaderMap,
    JsonOrForm {
        value: req,
        from_form,
    }: JsonOrForm<LogoutRequest>,
) -> Result<Response, ApiError> {
    if !from_form && let Some(token) = req.refresh_token.as_deref() {
        noombat_identity::session::revoke_session(&state.pool, token).await?;
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    let done = || {
        if from_form {
            Redirect::to("/").into_response()
        } else {
            StatusCode::NO_CONTENT.into_response()
        }
    };
    let Some(held) = held_standing(&state, &headers).await? else {
        return Ok(done());
    };
    if !crate::csrf::shown_from_own_pages(&state, &headers) {
        return Ok(crate::csrf::refused_elsewhere(&headers));
    }
    if held.stands {
        let sent = req.csrf_token.as_deref().or_else(|| {
            headers
                .get(crate::csrf::HEADER)
                .and_then(|v| v.to_str().ok())
        });
        if !crate::csrf::token_matches(sent, &held.csrf_token) {
            return Ok(crate::csrf::refused_token(&headers));
        }
    }
    end_held_session(&state, &headers).await?;
    let mut response = done();
    crate::cookie::clear_session_cookies(&mut response);
    Ok(response)
}

// ..... The two-factor code step .....

/// The shared code page every sign-in by an account with two-factor
/// finishes at.
#[derive(askama::Template, askama_web::WebTemplate)]
#[template(path = "sign_in_code.html")]
struct SignInCodePage {
    i18n: I18n,
    theme: crate::theme::Theme,
    contrast: crate::theme::Contrast,
    csrf: CsrfToken,
    /// Whose sign-in the code finishes.
    prompt: String,
    /// The alert's translation key, after a code that was not accepted.
    error: Option<&'static str>,
}

#[derive(Deserialize)]
struct SignInCodeQuery {
    error: Option<String>,
}

/// The pending sign-in the browser's one pending cookie holds, if valid.
fn pending(
    state: &AppState,
    headers: &HeaderMap,
) -> Option<noombat_identity::session::PendingSignIn> {
    let config = state.session_config.as_ref()?;
    let token = crate::cookie::pending_sign_in(headers)?;
    noombat_identity::session::verify_pending_sign_in(token, config).ok()
}

/// `GET /auth/sign-in/code`: the code page for the browser's pending
/// sign-in, rendered signed out whatever else the browser holds; without
/// one, the login page. Writes nothing.
async fn sign_in_code_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    i18n: I18n,
    Query(query): Query<SignInCodeQuery>,
) -> Response {
    let Some(pending) = pending(&state, &headers) else {
        return Redirect::to("/auth/login").into_response();
    };
    let error = match query.error.as_deref() {
        Some("wrong") => Some("auth_code_wrong"),
        Some("used") => Some("auth_code_used"),
        _ => None,
    };
    let page = SignInCodePage {
        theme: crate::theme::from_headers(&headers),
        contrast: crate::theme::contrast_from_headers(&headers),
        csrf: CsrfToken::absent(),
        prompt: i18n.tf("auth_code_prompt", &[("username", &pending.username)]),
        error,
        i18n,
    };
    let mut response = page.into_response();
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

#[derive(Deserialize)]
struct CodeForm {
    code: String,
}

/// A refusal at the code step, the pending sign-in cleared: the browser
/// starts again from the login page.
fn start_again(headers: &HeaderMap, status: StatusCode, message: String) -> Response {
    let mut response = crate::csrf::refused_page_saying(
        headers,
        status,
        "auth_code_refused_title",
        message,
        ("/auth/login", "auth_code_start_again"),
    );
    response
        .headers_mut()
        .append(SET_COOKIE, crate::cookie::clear_pending_cookie());
    response
}

/// `POST /api/v1/auth/sign-in/code`: finish the browser's pending sign-in
/// with its code. From this instance's own pages only; a code not accepted
/// asks again, too many wait or stop, and the right one ends the session
/// the browser held and signs it in.
async fn sign_in_code(
    State(state): State<AppState>,
    headers: HeaderMap,
    i18n: I18n,
    axum::Form(form): axum::Form<CodeForm>,
) -> Result<Response, ApiError> {
    if !crate::csrf::shown_from_own_pages(&state, &headers) {
        return Ok(crate::csrf::refused_elsewhere(&headers));
    }
    let session_config = session_config(&state)?;
    let Some(pending) = pending(&state, &headers) else {
        return Ok(start_again(
            &headers,
            StatusCode::FORBIDDEN,
            i18n.t("auth_code_pending_gone"),
        ));
    };
    let met = match check_sign_in_code(&state, pending.actor_id, &form.code, Some(pending.binding))
        .await?
    {
        CodeOutcome::Accepted(met) => met,
        CodeOutcome::Wrong { .. } => {
            return Ok(Redirect::to("/auth/sign-in/code?error=wrong").into_response());
        }
        CodeOutcome::Used { .. } => {
            return Ok(Redirect::to("/auth/sign-in/code?error=used").into_response());
        }
        CodeOutcome::Wait { retry_after_secs } => {
            let minutes = (retry_after_secs + 59) / 60;
            let mut response = start_again(
                &headers,
                StatusCode::TOO_MANY_REQUESTS,
                i18n.tf("auth_code_wait", &[("minutes", &minutes.to_string())]),
            );
            response
                .headers_mut()
                .insert(RETRY_AFTER, HeaderValue::from(retry_after_secs));
            return Ok(response);
        }
        CodeOutcome::Stopped => {
            return Ok(start_again(
                &headers,
                StatusCode::FORBIDDEN,
                i18n.t("auth_code_stopped"),
            ));
        }
        CodeOutcome::Stale => {
            return Ok(start_again(
                &headers,
                StatusCode::FORBIDDEN,
                i18n.t("auth_code_pending_gone"),
            ));
        }
    };

    let actor = noombat_identity::repo::find_by_id(&state.pool, pending.actor_id).await?;
    end_held_session(&state, &headers).await?;
    let tokens = match noombat_identity::session::create_session(
        &state.pool,
        session_config,
        pending.actor_id,
        &pending.username,
        actor.instance_role,
        noombat_identity::session::SessionContext::sign_in().with_second_factor(met),
    )
    .await
    {
        Ok(tokens) => tokens,
        Err(NoombatError::Forbidden) => {
            return Ok(start_again(
                &headers,
                StatusCode::FORBIDDEN,
                i18n.t("auth_code_account_refused"),
            ));
        }
        Err(e) => return Err(ApiError(e)),
    };
    let mut response = Redirect::to("/").into_response();
    crate::cookie::set_issued_cookies(&mut response, &tokens);
    response
        .headers_mut()
        .append(SET_COOKIE, crate::cookie::clear_pending_cookie());
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("private, no-store"));
    Ok(response)
}

// ..... TOTP 2FA .....

async fn totp_enrol(
    State(state): State<AppState>,
    viewer: Option<axum::Extension<Viewer>>,
) -> Result<impl IntoResponse, ApiError> {
    let viewer = viewer.ok_or(ApiError(NoombatError::Forbidden))?;
    let actor_id = viewer.actor_id;
    let username = viewer.username.as_str();

    let enrolment =
        noombat_identity::totp::enrol_totp(&state.pool, actor_id, username, &state.domain).await?;

    Ok(Json(enrolment))
}

#[derive(Deserialize)]
struct TotpVerifyRequest {
    code: String,
    /// The password's auth key, which an account with a password sends to
    /// add a second factor.
    auth_key: Option<String>,
}

/// `POST /api/v1/auth/totp/verify`: switch two-factor on with a first
/// code, answering the ten recovery codes, shown this once.
async fn totp_verify(
    State(state): State<AppState>,
    viewer: Option<axum::Extension<Viewer>>,
    headers: HeaderMap,
    i18n: I18n,
    // The enrolment page posts this as a form.
    JsonOrForm {
        value: req,
        from_form,
    }: JsonOrForm<TotpVerifyRequest>,
) -> Result<Response, ApiError> {
    let viewer = viewer.ok_or(ApiError(NoombatError::Forbidden))?;
    let actor_id = viewer.actor_id;

    password_step_up(&state, actor_id, req.auth_key.as_deref()).await?;
    let codes = noombat_identity::totp::verify_totp(&state.pool, actor_id, &req.code).await?;
    notify_member(&state, actor_id, Notice::TwoFactorOn).await;

    if from_form || headers.contains_key("hx-request") {
        let html = format!(
            concat!(
                r#"<div class="bg-bg-success-subtle border border-border-success "#,
                r#"text-text-success rounded px-4 py-3 text-sm mb-4" role="status">{on}</div>"#,
                "{codes}",
            ),
            on = escape_html(&i18n.t("auth_totp_now_enabled")),
            codes = recovery_codes_html(&i18n, &codes),
        );
        return Ok(private(
            (StatusCode::OK, axum::response::Html(html)).into_response(),
        ));
    }
    Ok(private(
        Json(serde_json::json!({ "recovery_codes": codes })).into_response(),
    ))
}

/// The recovery codes as the settings page shows them, this once.
fn recovery_codes_html(i18n: &I18n, codes: &[String]) -> String {
    let items: String = codes
        .iter()
        .map(|code| format!("<li>{}</li>", escape_html(code)))
        .collect();
    format!(
        concat!(
            r#"<h2 class="text-lg font-semibold mb-2">{heading}</h2>"#,
            r#"<p class="text-sm mb-2">{note}</p>"#,
            r#"<ul class="font-mono text-sm mb-4 select-all">{items}</ul>"#,
        ),
        heading = escape_html(&i18n.t("auth_recovery_heading")),
        note = escape_html(&i18n.t("auth_recovery_note")),
        items = items,
    )
}

/// An answer no cache may keep.
fn private(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("private, no-store"));
    response
}

/// Text escaped for an HTML fragment built here rather than by a template.
fn escape_html(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// A step-up code not accepted, told as its asker reads it: the settings
/// page's plain form goes back to the page, which says why beside the form
/// `field` names; htmx swaps a 200 only, so its request gets the message
/// as one; an API client gets the error document.
fn step_up_refused(
    headers: &HeaderMap,
    i18n: &I18n,
    from_form: bool,
    field: &str,
    outcome: &CodeOutcome,
) -> Response {
    let why = match outcome {
        CodeOutcome::Wait { .. } => "wait",
        CodeOutcome::Stopped => "stopped",
        _ => "wrong",
    };
    if headers.contains_key("hx-request") {
        let key = match why {
            "wait" => "auth_step_up_wait",
            "stopped" => "auth_code_stopped",
            _ => "auth_step_up_wrong",
        };
        let html = format!(
            r#"<div role="status" class="text-sm text-text-danger mb-2">{}</div>"#,
            escape_html(&i18n.t(key))
        );
        return (StatusCode::OK, axum::response::Html(html)).into_response();
    }
    if from_form {
        return Redirect::to(&format!("/auth/totp?{field}={why}")).into_response();
    }
    code_refused(outcome)
}

#[derive(Deserialize)]
struct StepUpCode {
    code: String,
}

/// `POST /api/v1/auth/totp/disable` (the page's form) and
/// `DELETE /api/v1/auth/totp` (JSON, for API clients): switch two-factor
/// off, with a current code. A code never travels in a URL.
async fn totp_disable(
    State(state): State<AppState>,
    viewer: Option<axum::Extension<Viewer>>,
    i18n: crate::i18n::I18n,
    headers: axum::http::HeaderMap,
    JsonOrForm {
        value: req,
        from_form,
    }: JsonOrForm<StepUpCode>,
) -> Result<Response, ApiError> {
    let viewer = viewer.ok_or(ApiError(NoombatError::Forbidden))?;
    let actor_id = viewer.actor_id;

    match check_sign_in_code(&state, actor_id, &req.code, None).await? {
        CodeOutcome::Accepted(_) => {}
        refused => {
            return Ok(step_up_refused(
                &headers, &i18n, from_form, "disable", &refused,
            ));
        }
    }
    noombat_identity::totp::disable_totp(&state.pool, actor_id).await?;
    notify_member(&state, actor_id, Notice::TwoFactorOff).await;

    // A request sent by htmx is told what changed in a fragment that also
    // fills a page's live region; the settings page's own form, a plain
    // one, goes back to the page.
    if headers.contains_key("hx-request") {
        let said = escape_html(&i18n.t("auth_totp_disabled"));
        let html = format!(
            concat!(
                r#"<p class="mb-4">{said}</p>"#,
                r#"<span id="a11y-status" hx-swap-oob="innerHTML">{said}</span>"#,
            ),
            said = said,
        );
        return Ok((StatusCode::OK, axum::response::Html(html)).into_response());
    }
    if from_form {
        return Ok(Redirect::to("/auth/totp?disable=off").into_response());
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// `POST /api/v1/auth/totp/recovery-codes`: replace the recovery codes,
/// with a current code, answering the new ones, shown this once.
async fn totp_recovery_codes(
    State(state): State<AppState>,
    viewer: Option<axum::Extension<Viewer>>,
    i18n: crate::i18n::I18n,
    headers: axum::http::HeaderMap,
    JsonOrForm {
        value: req,
        from_form,
    }: JsonOrForm<StepUpCode>,
) -> Result<Response, ApiError> {
    let viewer = viewer.ok_or(ApiError(NoombatError::Forbidden))?;
    let actor_id = viewer.actor_id;

    let met = match check_sign_in_code(&state, actor_id, &req.code, None).await? {
        CodeOutcome::Accepted(met) => met,
        refused => {
            return Ok(step_up_refused(
                &headers, &i18n, from_form, "renew", &refused,
            ));
        }
    };
    let codes = noombat_identity::totp::regenerate_recovery_codes(&state.pool, &met).await?;
    notify_member(&state, actor_id, Notice::RecoveryCodesRenewed).await;
    if from_form || headers.contains_key("hx-request") {
        let html = recovery_codes_html(&i18n, &codes);
        return Ok(private(
            (StatusCode::OK, axum::response::Html(html)).into_response(),
        ));
    }
    Ok(private(
        Json(serde_json::json!({ "recovery_codes": codes })).into_response(),
    ))
}

// ..... OAuth flows .....

/// The page a start answers with, moving on to the provider at `url`.
#[derive(askama::Template, askama_web::WebTemplate)]
#[template(path = "oauth_continue.html")]
struct ContinuePage {
    i18n: I18n,
    theme: crate::theme::Theme,
    contrast: crate::theme::Contrast,
    csrf: CsrfToken,
    url: String,
    host: String,
}

/// Start an OAuth flow at `url`, with the cookie tying the flow to this
/// browser. A page that moves on to the provider rather than a redirect:
/// the start is a form's POST, and `form-action 'self'`, which Chromium
/// applies to a redirect too, would refuse one to another site.
fn start_flow(headers: &HeaderMap, url: &str, state_token: &str) -> Response {
    let host = url
        .parse::<axum::http::Uri>()
        .ok()
        .and_then(|uri| uri.host().map(str::to_owned))
        .unwrap_or_default();
    let page = ContinuePage {
        i18n: I18n {
            locale: negotiate_locale(headers),
        },
        theme: crate::theme::from_headers(headers),
        contrast: crate::theme::contrast_from_headers(headers),
        csrf: CsrfToken::absent(),
        url: url.to_owned(),
        host,
    };
    let mut response = page.into_response();
    response.headers_mut().append(
        axum::http::header::SET_COOKIE,
        crate::cookie::set_oauth_cookie(state_token),
    );
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    response
}

/// The account a link flow was started by, if `state` is a live link
/// flow's: it finishes only in a browser whose session still stands for
/// that account.
async fn link_flow_account(
    state: &AppState,
    provider: &str,
    flow: &str,
) -> Result<Option<uuid::Uuid>, ApiError> {
    Ok(sqlx::query_scalar::<_, Option<uuid::Uuid>>(
        "SELECT link_actor_id FROM oauth_states \
         WHERE state = $1 AND provider = $2 AND expires_at > now()",
    )
    .bind(flow)
    .bind(provider)
    .fetch_optional(&state.pool)
    .await?
    .flatten())
}

/// The page refusing a link finished after the session that started it
/// ended (sign-out, a suspension or the age limit).
fn link_session_ended(headers: &HeaderMap) -> Response {
    crate::csrf::refused_page(
        headers,
        "oauth_link_refused_title",
        "oauth_link_session_ended",
        ("/auth/login", "oauth_refused_sign_in"),
    )
}

/// The browser's session's account, or the refusal of a link flow whose
/// session no longer stands.
async fn callback_browser(
    state: &AppState,
    headers: &HeaderMap,
    provider: &str,
    flow: &str,
) -> Result<Result<Option<uuid::Uuid>, Response>, ApiError> {
    let browser_actor = browser_session_actor(state, headers).await?;
    if let Some(link) = link_flow_account(state, provider, flow).await?
        && browser_actor != Some(link)
    {
        return Ok(Err(link_session_ended(headers)));
    }
    Ok(Ok(browser_actor))
}

/// How a callback ends, once its flow is spent. A link signs nobody in:
/// the member is told, and returns to their account's settings. A sign-in
/// of an account with two-factor stores nothing yet: the browser gets the
/// pending sign-in's cookie and goes to the code page. Any other sign-in
/// ends the session the browser held and sets both cookies.
async fn finish_oauth(
    state: &AppState,
    headers: &HeaderMap,
    provider: &'static str,
    actor_id: uuid::Uuid,
    username: &str,
    linked: bool,
) -> Result<Response, ApiError> {
    if linked {
        notify_member(state, actor_id, Notice::Linked(provider)).await;
        let mut response = Redirect::temporary("/settings/account").into_response();
        response
            .headers_mut()
            .append(SET_COOKIE, crate::cookie::clear_oauth_cookie());
        return Ok(response);
    }

    let session_config = session_config(state)?;
    noombat_identity::login::may_sign_in(&state.pool, actor_id).await?;
    if let Some(enrolment) = noombat_identity::totp::enrolment(&state.pool, actor_id).await? {
        let pending = noombat_identity::session::issue_pending_sign_in(
            session_config,
            actor_id,
            username,
            &enrolment,
        )?;
        let mut response = Redirect::temporary("/auth/sign-in/code").into_response();
        let headers = response.headers_mut();
        headers.append(SET_COOKIE, crate::cookie::set_pending_cookie(&pending));
        headers.append(SET_COOKIE, crate::cookie::clear_oauth_cookie());
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        return Ok(response);
    }

    let actor = noombat_identity::repo::find_by_id(&state.pool, actor_id).await?;
    end_held_session(state, headers).await?;
    let tokens = noombat_identity::session::create_session(
        &state.pool,
        session_config,
        actor_id,
        username,
        actor.instance_role,
        noombat_identity::session::SessionContext::sign_in(),
    )
    .await?;
    let mut response = Redirect::temporary("/").into_response();
    crate::cookie::set_issued_cookies(&mut response, &tokens);
    response
        .headers_mut()
        .append(SET_COOKIE, crate::cookie::clear_oauth_cookie());
    Ok(response)
}

#[derive(Deserialize)]
struct LinkStepUp {
    /// The password's auth key, which an account with a password and no
    /// second factor sends to add a way in.
    auth_key: Option<String>,
}

/// The proof a link start needs: the password, for an account that has
/// one and no second factor. A two-factor account's linked identity meets
/// the code step at every sign-in, and an account with no password has
/// nothing more to ask.
async fn link_step_up(
    state: &AppState,
    actor_id: uuid::Uuid,
    auth_key: Option<&str>,
) -> Result<(), ApiError> {
    if noombat_identity::totp::enrolment(&state.pool, actor_id)
        .await?
        .is_some()
    {
        return Ok(());
    }
    password_step_up(state, actor_id, auth_key).await
}

/// [`link_step_up`], its refusal told as the asker reads it: the settings
/// page's plain form goes back to the page, which says why; an API client
/// gets the error document. `Some` answer when refused.
async fn link_refused(
    state: &AppState,
    actor_id: uuid::Uuid,
    auth_key: Option<&str>,
    from_form: bool,
) -> Result<Option<Response>, ApiError> {
    let why = match link_step_up(state, actor_id, auth_key).await {
        Ok(()) => return Ok(None),
        Err(ApiError(NoombatError::Forbidden)) if from_form => "wrong",
        Err(ApiError(NoombatError::BadRequest(_))) if from_form => "missing",
        Err(e) => return Err(e),
    };
    Ok(Some(
        Redirect::to(&format!("/settings/account?link={why}")).into_response(),
    ))
}

/// The page refusing a callback that arrives anywhere but in the browser
/// that started its flow, whose cookie holds `state`; none in that browser.
/// Checked before the state is spent, so a callback from elsewhere leaves
/// the flow to its own browser.
fn from_another_browser(headers: &HeaderMap, state: &str) -> Option<Response> {
    let same = crate::cookie::oauth_state(headers)
        .is_some_and(|held| bool::from(held.as_bytes().ct_eq(state.as_bytes())));
    (!same).then(|| {
        crate::csrf::refused_page(
            headers,
            "oauth_refused_title",
            "oauth_refused",
            ("/auth/login", "oauth_refused_sign_in"),
        )
    })
}

// ..... Mastodon OAuth .....

#[derive(Deserialize)]
struct MastodonInitQuery {
    handle: String,
}

#[derive(Deserialize)]
struct MastodonLinkRequest {
    handle: String,
    auth_key: Option<String>,
}

/// `POST /api/v1/auth/mastodon`
///
/// Start a sign-in, from this instance's own pages only, signed in or not:
/// a sign-in another site could start would let it, running its own
/// Mastodon server as the provider, sign the visitor in as itself.
async fn mastodon_init(
    State(state): State<AppState>,
    headers: HeaderMap,
    JsonOrForm { value: query, .. }: JsonOrForm<MastodonInitQuery>,
) -> Result<Response, ApiError> {
    if !crate::csrf::shown_from_own_pages(&state, &headers) {
        return Ok(crate::csrf::refused_elsewhere(&headers));
    }
    let (url, state_token) = noombat_identity::oauth_mastodon::build_authorise_url(
        &state.pool,
        &state.http_client,
        &query.handle,
        &state.domain,
        None,
    )
    .await?;

    Ok(start_flow(&headers, &url, &state_token))
}

/// `POST /api/v1/auth/mastodon/link`
///
/// Start the same flow as signing in, but bound to the account already
/// signed in, so the callback links rather than creating. The account is
/// taken from the session here and recorded with the state: nothing in the
/// redirect that comes back is trusted to say whose account this is.
///
/// A POST, so the forged-write checks guard it: a GET any page could link
/// to would bind a Mastodon account the linking page chose, its own
/// server's, to whoever followed the link.
async fn mastodon_link_init(
    State(state): State<AppState>,
    headers: HeaderMap,
    viewer: Option<axum::Extension<Viewer>>,
    JsonOrForm {
        value: query,
        from_form,
    }: JsonOrForm<MastodonLinkRequest>,
) -> Result<Response, ApiError> {
    let actor_id = require_actor(&viewer)?;
    // A link adds a way in, which only an account that may sign in gains.
    noombat_identity::login::may_sign_in(&state.pool, actor_id).await?;
    if let Some(refused) =
        link_refused(&state, actor_id, query.auth_key.as_deref(), from_form).await?
    {
        return Ok(refused);
    }

    let (url, state_token) = noombat_identity::oauth_mastodon::build_authorise_url(
        &state.pool,
        &state.http_client,
        &query.handle,
        &state.domain,
        Some(actor_id),
    )
    .await?;

    Ok(start_flow(&headers, &url, &state_token))
}

#[derive(Deserialize)]
struct OAuthCallbackQuery {
    code: String,
    state: String,
}

async fn mastodon_callback(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<OAuthCallbackQuery>,
) -> Result<Response, ApiError> {
    if let Some(page) = from_another_browser(&headers, &query.state) {
        return Ok(page);
    }
    let browser_actor = match callback_browser(&state, &headers, "mastodon", &query.state).await? {
        Ok(actor) => actor,
        Err(page) => return Ok(page),
    };
    let result = noombat_identity::oauth_mastodon::handle_callback(
        &state.pool,
        &state.http_client,
        &state.domain,
        &query.code,
        &query.state,
        state.open_registrations,
        browser_actor,
    )
    .await?;

    finish_oauth(
        &state,
        &headers,
        "Mastodon",
        result.actor_id,
        &result.username,
        result.linked,
    )
    .await
}

// ..... ORCID OAuth .....

/// `POST /api/v1/auth/orcid`
///
/// Start a sign-in, from this instance's own pages only, as for Mastodon:
/// one another site starts would sign the visitor in, or up, with their iD
/// without their asking.
async fn orcid_init(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    if !crate::csrf::shown_from_own_pages(&state, &headers) {
        return Ok(crate::csrf::refused_elsewhere(&headers));
    }
    let orcid_config = state.orcid_config.as_ref().ok_or_else(|| {
        ApiError(NoombatError::ServiceUnavailable(
            "ORCID not configured".into(),
        ))
    })?;

    let (url, state_token) = noombat_identity::oauth_orcid::build_authorise_url(
        &state.pool,
        orcid_config,
        &state.domain,
        None,
    )
    .await?;

    Ok(start_flow(&headers, &url, &state_token))
}

/// `POST /api/v1/auth/orcid/link`
///
/// As `orcid_init`, but bound to the signed-in account so the callback
/// links rather than creating; a POST for the reason the Mastodon link is.
async fn orcid_link_init(
    State(state): State<AppState>,
    headers: HeaderMap,
    viewer: Option<axum::Extension<Viewer>>,
    JsonOrForm {
        value: req,
        from_form,
    }: JsonOrForm<LinkStepUp>,
) -> Result<Response, ApiError> {
    let actor_id = require_actor(&viewer)?;
    // A link adds a way in, which only an account that may sign in gains.
    noombat_identity::login::may_sign_in(&state.pool, actor_id).await?;
    if let Some(refused) =
        link_refused(&state, actor_id, req.auth_key.as_deref(), from_form).await?
    {
        return Ok(refused);
    }
    let orcid_config = state.orcid_config.as_ref().ok_or_else(|| {
        ApiError(NoombatError::ServiceUnavailable(
            "ORCID not configured".into(),
        ))
    })?;

    let (url, state_token) = noombat_identity::oauth_orcid::build_authorise_url(
        &state.pool,
        orcid_config,
        &state.domain,
        Some(actor_id),
    )
    .await?;

    Ok(start_flow(&headers, &url, &state_token))
}

async fn orcid_callback(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<OAuthCallbackQuery>,
) -> Result<Response, ApiError> {
    if let Some(page) = from_another_browser(&headers, &query.state) {
        return Ok(page);
    }
    let orcid_config = state.orcid_config.as_ref().ok_or_else(|| {
        ApiError(NoombatError::ServiceUnavailable(
            "ORCID not configured".into(),
        ))
    })?;

    let browser_actor = match callback_browser(&state, &headers, "orcid", &query.state).await? {
        Ok(actor) => actor,
        Err(page) => return Ok(page),
    };
    let result = noombat_identity::oauth_orcid::handle_callback(
        &state.pool,
        &state.http_client,
        orcid_config,
        &state.domain,
        &query.code,
        &query.state,
        state.open_registrations,
        browser_actor,
    )
    .await?;
    // Linking an iD to an account adds it to the document; a sign-in
    // changes nothing, and its push sends nothing.
    noombat_federation::update::push_actor_document(&state.pool, result.actor_id, &state.domain)
        .await;

    // Optionally import publications in the background, which the
    // document lists once they are public.
    if result.is_new {
        let pool = state.pool.clone();
        let client = state.http_client.clone();
        let orcid = result.orcid.clone();
        let actor_id = result.actor_id;
        let pub_api = orcid_config.pub_api_uri.clone();
        let mailto = state.contact_email.clone();
        let domain = state.domain.clone();
        tokio::spawn(async move {
            if let Err(e) = noombat_identity::orcid_import::import_orcid_scholarly_articles(
                &pool, &client, actor_id, &orcid, &pub_api, &mailto,
            )
            .await
            {
                tracing::warn!(orcid = %orcid, error = %e, "background ORCID import failed");
            }
            noombat_federation::update::push_actor_document(&pool, actor_id, &domain).await;
        });
    }

    finish_oauth(
        &state,
        &headers,
        "ORCID",
        result.actor_id,
        &result.username,
        result.linked,
    )
    .await
}

// ..... Password set/change (OAuth account upgrade) .....

#[derive(Deserialize)]
struct SetPasswordRequest {
    /// The new authentication key (hex-encoded, 32 bytes).
    auth_key: String,
    /// The old authentication key (required when changing, not when
    /// setting for the first time).
    old_auth_key: Option<String>,
    /// The re-encrypted credential blob (required when changing
    /// password if chat has been provisioned). The browser decrypts
    /// the blob with the old key and re-encrypts with the new key
    /// before sending this field.
    chatmail_cred: Option<String>,
    /// The chat setup those credentials belong to, required with them: a
    /// newer setup's would otherwise be replaced by an older one's.
    chat_setup: Option<i64>,
    /// The revision the credentials were read at, required with them.
    chatmail_cred_revision: Option<i64>,
    /// The peer state, re-encrypted likewise, required when one is held,
    /// with the revision it was read at.
    chat_peer_state: Option<String>,
    chat_peer_state_revision: Option<i64>,
    /// The history key, re-encrypted likewise, required when one is held,
    /// with the revision it was read at.
    chat_history_key: Option<String>,
    chat_history_key_revision: Option<i64>,
}

/// A re-encrypted sealed column a password change carries: its bytes, if
/// sent, at most `max`, and the revision it was read at, required with them.
fn resealed(
    name: &str,
    b64: Option<&str>,
    revision: Option<i64>,
    max: usize,
) -> Result<(Option<Vec<u8>>, Option<i64>), ApiError> {
    use base64::Engine as _;
    let Some(b64) = b64 else {
        return Ok((None, None));
    };
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .map_err(|e| {
            ApiError(NoombatError::BadRequest(format!(
                "invalid {name} base64: {e}"
            )))
        })?;
    within(&bytes, max)?;
    let revision = revision.ok_or_else(|| {
        ApiError(NoombatError::PreconditionRequired(format!(
            "{name}_revision must name the revision read"
        )))
    })?;
    Ok((Some(bytes), Some(revision)))
}

async fn set_password(
    State(state): State<AppState>,
    viewer: Option<axum::Extension<Viewer>>,
    Json(req): Json<SetPasswordRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let viewer = viewer.ok_or(ApiError(NoombatError::Forbidden))?;
    let actor_id = viewer.actor_id;

    // Verify the actor exists.
    let has_password = sqlx::query_scalar::<_, Option<bool>>(
        "SELECT auth_key_hash IS NOT NULL FROM actors WHERE id = $1 AND is_local = TRUE",
    )
    .bind(actor_id)
    .fetch_optional(&state.pool)
    .await?
    .flatten()
    .ok_or(ApiError(NoombatError::Forbidden))?;

    if !has_password {
        // Setting a first password, which is an OAuth account adding the
        // second way in. It needs a proved address first: the server keeps
        // only a hash of the auth key and can reset nothing, so enabling
        // password login without one manufactures an account that a
        // forgotten password destroys. Changing an existing password is
        // exempt, because that account was already made recoverable when
        // the password was first set.
        if !noombat_identity::email::has_verified_email(&state.pool, actor_id).await? {
            return Err(ApiError(NoombatError::BadRequest(
                "verify an e-mail address before setting a password".into(),
            )));
        }
    }

    if has_password {
        // Changing: require the old auth key.
        let old_key = req.old_auth_key.as_deref().ok_or_else(|| {
            ApiError(NoombatError::BadRequest(
                "old_auth_key required when changing password".into(),
            ))
        })?;

        noombat_identity::login::verify_auth_key(&state.pool, actor_id, old_key).await?;
    }

    // Hash and store the new key.
    let auth_key = req.auth_key.clone();
    let hash = tokio::task::spawn_blocking(move || {
        noombat_identity::registration::hash_auth_key(&auth_key)
    })
    .await
    .map_err(|e| ApiError(NoombatError::Internal(format!("hash task failed: {e}"))))?
    .map_err(ApiError)?;

    let (blob_bytes, cred_revision) = resealed(
        "chatmail_cred",
        req.chatmail_cred.as_deref(),
        req.chatmail_cred_revision,
        MAX_CREDENTIALS_BYTES,
    )?;
    let chat_setup = match (&blob_bytes, req.chat_setup) {
        (Some(_), None) => {
            return Err(ApiError(NoombatError::BadRequest(
                "chat_setup must name the setup the credentials belong to".into(),
            )));
        }
        (_, setup) => setup,
    };
    let (peers, peers_revision) = resealed(
        "chat_peer_state",
        req.chat_peer_state.as_deref(),
        req.chat_peer_state_revision,
        MAX_PEER_STATE_BYTES,
    )?;
    let (history_key, history_key_revision) = resealed(
        "chat_history_key",
        req.chat_history_key.as_deref(),
        req.chat_history_key_revision,
        MAX_HISTORY_KEY_BYTES,
    )?;

    // One statement, the key and every re-encrypted sealed column together,
    // and nothing when the credentials belong to a setup a newer one
    // replaced, while a setup is under way (it would store credentials
    // under the old password), when a column is held and none is sent (it
    // would stay under the old password), or when another write has moved
    // a column sent past the revision it was read at. Every column written
    // moves its revision on. While chat is set up (the account has a chat
    // address) or any column is held, sent now or kept, the setup number
    // moves on too, returned in the header: every write of a sealed column
    // names it, so a tab unlocked under the old password has its writes
    // refused, an empty peer state's or history key's included, and so has
    // a tab that set chat up and has not yet stored the credentials.
    let written: Option<i64> = sqlx::query_scalar(
        "UPDATE actors SET auth_key_hash = $1, \
             chatmail_cred = COALESCE($2, chatmail_cred), \
             chat_setup_generation = chat_setup_generation \
                 + CASE WHEN chatmail_addr IS NULL \
                             AND COALESCE($2, chatmail_cred, $5, chat_peer_state, \
                                          $7, chat_history_key) IS NULL \
                   THEN 0 ELSE 1 END, \
             chatmail_cred_revision = chatmail_cred_revision \
                 + CASE WHEN $2::bytea IS NULL THEN 0 ELSE 1 END, \
             chat_peer_state = COALESCE($5, chat_peer_state), \
             chat_peer_state_revision = chat_peer_state_revision \
                 + CASE WHEN $5::bytea IS NULL THEN 0 ELSE 1 END, \
             chat_history_key = COALESCE($7, chat_history_key), \
             chat_history_key_revision = chat_history_key_revision \
                 + CASE WHEN $7::bytea IS NULL THEN 0 ELSE 1 END \
         WHERE id = $3 \
           AND ($2::bytea IS NULL OR chat_setup_generation = $4) \
           AND ($2::bytea IS NULL OR chatmail_cred_revision = $9) \
           AND ($2::bytea IS NOT NULL OR chatmail_cred IS NULL) \
           AND ($5::bytea IS NULL OR chat_peer_state_revision = $6) \
           AND ($5::bytea IS NOT NULL OR chat_peer_state IS NULL) \
           AND ($7::bytea IS NULL OR chat_history_key_revision = $8) \
           AND ($7::bytea IS NOT NULL OR chat_history_key IS NULL) \
           AND (chat_setup_until IS NULL OR chat_setup_until < now()) \
         RETURNING chat_setup_generation",
    )
    .bind(&hash)
    .bind(&blob_bytes)
    .bind(actor_id)
    .bind(chat_setup)
    .bind(&peers)
    .bind(peers_revision)
    .bind(&history_key)
    .bind(history_key_revision)
    .bind(cred_revision)
    .fetch_optional(&state.pool)
    .await?;
    let Some(generation) = written else {
        let held: (bool, i64, i64, bool, i64, bool, i64) = sqlx::query_as(
            "SELECT chatmail_cred IS NOT NULL, chatmail_cred_revision, chat_setup_generation, \
                    chat_peer_state IS NOT NULL, chat_peer_state_revision, \
                    chat_history_key IS NOT NULL, chat_history_key_revision \
             FROM actors WHERE id = $1",
        )
        .bind(actor_id)
        .fetch_one(&state.pool)
        .await?;
        let (cred_held, cred_now, setup_now, peers_held, peers_now, key_held, key_now) = held;
        let missing = [
            (blob_bytes.is_none() && cred_held, "chatmail_cred"),
            (peers.is_none() && peers_held, "chat_peer_state"),
            (history_key.is_none() && key_held, "chat_history_key"),
        ]
        .into_iter()
        .find_map(|(missing, name)| missing.then_some(name));
        // A newer setup moves the credentials' revision too, so it is named
        // as what refused them rather than the revision.
        let replaced = blob_bytes.is_some() && chat_setup != Some(setup_now);
        let stale = cred_revision.is_some_and(|read| read != cred_now)
            || peers_revision.is_some_and(|read| read != peers_now)
            || history_key_revision.is_some_and(|read| read != key_now);
        return Err(ApiError(if let Some(name) = missing {
            NoombatError::BadRequest(format!(
                "{name} required: it must be re-encrypted under the new password"
            ))
        } else if stale && !replaced {
            NoombatError::Stale("written meanwhile in another tab or on another device".into())
        } else {
            NoombatError::Conflict(
                "chat is being set up, or was set up again, in another tab or on another device"
                    .into(),
            )
        }));
    };

    let mut response = StatusCode::NO_CONTENT.into_response();
    response.headers_mut().insert(
        crate::routes::chat::CHAT_SETUP,
        axum::http::HeaderValue::from(generation),
    );
    Ok(response)
}

// ..... Chatmail provisioning .....

#[derive(Deserialize, Default)]
struct ProvisionChatRequest {
    auth_key: Option<String>,
}

#[derive(Serialize)]
struct ProvisionChatResponse {
    chatmail_addr: String,
    chatmail_password: String,
    /// The setup's number, which storing the credentials and publishing
    /// the key must name.
    chat_setup: i64,
    /// The revision of the credentials the setup cleared, which storing
    /// the new ones must name.
    chatmail_cred_revision: i64,
}

/// `POST /api/v1/me/provision_chat`: create the member's Chatmail account and
/// answer its address, password and setup number (`chat_setup`). The body
/// carries the password's auth key, `{"auth_key": ...}`, so neither a stolen
/// session nor a mistyped password can set chat up; an account without a
/// password sets one first, since chat's credentials are kept under it. The
/// browser makes the key pair, encrypts the credentials under a key derived
/// from the password and stores them at `PUT /api/v1/me/chatmail_cred`, naming
/// the setup and `chatmail_cred_revision`; only the newest setup's credentials
/// and key are accepted.
///
/// 409 if chat is set up and usable or a setup is under way; 429 within a
/// minute of a setup that reached the relay; 403 if the password does not
/// prove the member or they may not chat; 503 if Chatmail is not configured.
async fn provision_chat(
    State(state): State<AppState>,
    viewer: Option<axum::Extension<Viewer>>,
    body: axum::body::Bytes,
) -> Result<Json<ProvisionChatResponse>, ApiError> {
    let viewer = viewer.ok_or(ApiError(NoombatError::Forbidden))?;
    let req: ProvisionChatRequest = if body.is_empty() {
        ProvisionChatRequest::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|e| ApiError(NoombatError::BadRequest(format!("invalid request: {e}"))))?
    };
    // Only a member who may chat, proving it with their password: the
    // check refuses any account that may not sign in, and one with no
    // password.
    let may_chat: bool = sqlx::query_scalar(
        "SELECT actor_status IN ('active', 'silenced') FROM actors WHERE id = $1",
    )
    .bind(viewer.actor_id)
    .fetch_one(&state.pool)
    .await?;
    if !may_chat {
        return Err(ApiError(NoombatError::Forbidden));
    }
    let auth_key = req
        .auth_key
        .ok_or_else(|| ApiError(NoombatError::BadRequest("auth_key required".into())))?;
    noombat_identity::login::verify_auth_key(&state.pool, viewer.actor_id, &auth_key).await?;
    let actor_id = viewer.actor_id;
    let username = viewer.username.as_str();

    // A member with an address sets chat up again only when it is unusable:
    // their credential blob never arrived, or a suspension rotated the
    // Chatmail password it holds. The mailbox is kept and given a new
    // password; the old key, whose private half went with the old setup,
    // is no longer published.
    //
    // Without the sidecar there is no way to create an account: the relay
    // only verifies logins. Refusing keeps an unconfigured deployment from
    // quietly falling back to a login-only path.
    let admin = state.chatmail_admin_client.clone();
    let chatmail_domain = state.chatmail_domain.clone();
    let username = username.to_owned();
    let setup = set_up_chat(&state.pool, &state.domain, actor_id, |address| async move {
        let admin = admin.ok_or_else(|| {
            NoombatError::ServiceUnavailable(
                "chatmail admin sidecar not configured on this instance".into(),
            )
        })?;
        if let Some(address) = address {
            let rotated = admin.rotate_password(&address).await?;
            return Ok((address, rotated.password));
        }
        let chatmail_domain = chatmail_domain.ok_or_else(|| {
            NoombatError::ServiceUnavailable("chatmail not configured on this instance".into())
        })?;
        let provisioned = noombat_chat::provision::provision_chatmail_account(
            &admin,
            &chatmail_domain,
            &username,
        )
        .await?;
        Ok((provisioned.address, provisioned.password))
    })
    .await?;

    Ok(Json(ProvisionChatResponse {
        chatmail_addr: setup.address,
        chatmail_password: setup.password,
        chat_setup: setup.generation,
        chatmail_cred_revision: setup.revision,
    }))
}

/// Set chat up for `actor_id` through `relay`, as
/// [`noombat_chat::keys::set_up`] does, then push their actor document
/// whatever the outcome: a setup that failed after its claim had already
/// forgotten the key the member published.
pub async fn set_up_chat<F, Fut>(
    pool: &sqlx::PgPool,
    domain: &str,
    actor_id: uuid::Uuid,
    relay: F,
) -> noombat_core::error::Result<noombat_chat::keys::Setup>
where
    F: FnOnce(Option<String>) -> Fut,
    Fut: std::future::Future<Output = noombat_core::error::Result<(String, String)>>,
{
    let setup =
        noombat_chat::keys::set_up(pool, actor_id, noombat_chat::keys::RELAY_TIMEOUT, relay).await;
    noombat_federation::update::push_actor_document(pool, actor_id, domain).await;
    setup
}

// ..... Chatmail credential blob .....

/// `GET /api/v1/me/chatmail_cred`
///
/// Returns the encrypted credential blob as raw bytes
/// (`application/octet-stream`), with the number of the setup it belongs
/// to in the `Noombat-Chat-Setup` header and its revision in
/// `Noombat-Chat-Revision`. Returns 404 if no blob exists.
async fn get_chatmail_cred(
    State(state): State<AppState>,
    viewer: Option<axum::Extension<Viewer>>,
) -> Result<Response, ApiError> {
    let viewer = viewer.ok_or(ApiError(NoombatError::Forbidden))?;
    let actor_id = viewer.actor_id;

    let (sealed, generation) = noombat_chat::keys::credentials(&state.pool, actor_id).await?;
    if sealed.bytes.is_none() {
        return Err(ApiError(NoombatError::ActorNotFound(
            "chatmail_cred not set".into(),
        )));
    }
    Ok(sealed_response(sealed, generation))
}

/// A sealed column as served: its bytes, or 404 when there are none, with
/// its revision and the setup number now current either way, which a write
/// of it must name.
fn sealed_response(sealed: noombat_chat::keys::Sealed, generation: i64) -> Response {
    let mut response = match sealed.bytes {
        Some(bytes) => {
            let mut response = bytes.into_response();
            response.headers_mut().insert(
                axum::http::header::CONTENT_TYPE,
                axum::http::HeaderValue::from_static("application/octet-stream"),
            );
            response
        }
        None => StatusCode::NOT_FOUND.into_response(),
    };
    response.headers_mut().insert(
        crate::routes::chat::CHAT_REVISION,
        axum::http::HeaderValue::from(sealed.revision),
    );
    response.headers_mut().insert(
        crate::routes::chat::CHAT_SETUP,
        axum::http::HeaderValue::from(generation),
    );
    response
}

/// A write of a sealed column answered: 204, with the revision now stored.
fn revision_written(revision: i64) -> Response {
    let mut response = StatusCode::NO_CONTENT.into_response();
    response.headers_mut().insert(
        crate::routes::chat::CHAT_REVISION,
        axum::http::HeaderValue::from(revision),
    );
    response
}

/// The most bytes each sealed column holds, as the schema's checks allow.
const MAX_CREDENTIALS_BYTES: usize = 65_536;
const MAX_PEER_STATE_BYTES: usize = 1_048_576;
const MAX_HISTORY_KEY_BYTES: usize = 4_096;

/// Refuses a body over `max` bytes, the most a sealed column may hold.
fn within(body: &[u8], max: usize) -> Result<(), ApiError> {
    if body.len() > max {
        return Err(ApiError(NoombatError::BadRequest(format!(
            "blob exceeds maximum size of {max} bytes"
        ))));
    }
    Ok(())
}

/// `PUT /api/v1/me/chatmail_cred`
///
/// Stores the encrypted credential blob (raw bytes from the request
/// body). Maximum size: 64 KiB. The `Noombat-Chat-Setup` header names the
/// setup it belongs to, and `Noombat-Chat-Revision` the revision read:
/// 428 without the revision, 409 once a newer setup has replaced that
/// setup, 412 once another write has moved the revision on, and 204 with
/// the new revision.
///
/// **Note on envelope encryption:** This column is *not* envelope-
/// encrypted at the server layer because the blob is already
/// encrypted client-side with the user's password-derived blob key
/// before transmission. The server stores opaque ciphertext.
async fn put_chatmail_cred(
    State(state): State<AppState>,
    viewer: Option<axum::Extension<Viewer>>,
    headers: axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> Result<Response, ApiError> {
    let viewer = viewer.ok_or(ApiError(NoombatError::Forbidden))?;
    let revision = crate::routes::chat::chat_revision(&headers)?;
    within(&body, MAX_CREDENTIALS_BYTES)?;
    // A tab holding an older setup's credentials must not replace the
    // newest's, whose relay password they do not hold.
    let generation = crate::routes::chat::chat_setup(&headers)?;
    let written = noombat_chat::keys::store_credentials(
        &state.pool,
        viewer.actor_id,
        generation,
        revision,
        &body,
    )
    .await?;
    Ok(revision_written(written))
}

/// `GET /api/v1/me/chat_peer_state`
///
/// The member's sealed peer state, as raw bytes, with its revision in
/// `Noombat-Chat-Revision` and the setup number now current in
/// `Noombat-Chat-Setup`; 404, with both, when none is stored.
async fn get_chat_peer_state(
    State(state): State<AppState>,
    viewer: Option<axum::Extension<Viewer>>,
) -> Result<Response, ApiError> {
    let viewer = viewer.ok_or(ApiError(NoombatError::Forbidden))?;
    let (sealed, generation) = noombat_chat::keys::peer_state(&state.pool, viewer.actor_id).await?;
    Ok(sealed_response(sealed, generation))
}

/// `PUT /api/v1/me/chat_peer_state`
///
/// Stores the sealed peer state, at most 1 MiB, for the setup the
/// `Noombat-Chat-Setup` header names, over the revision the
/// `Noombat-Chat-Revision` header names: 428 without the revision, 409 once
/// a newer setup or a password change has moved the setup number on, 412
/// once another write has moved the revision on, and 204 with the new
/// revision.
async fn put_chat_peer_state(
    State(state): State<AppState>,
    viewer: Option<axum::Extension<Viewer>>,
    headers: axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> Result<Response, ApiError> {
    let viewer = viewer.ok_or(ApiError(NoombatError::Forbidden))?;
    let revision = crate::routes::chat::chat_revision(&headers)?;
    within(&body, MAX_PEER_STATE_BYTES)?;
    let generation = crate::routes::chat::chat_setup(&headers)?;
    let written = noombat_chat::keys::store_peer_state(
        &state.pool,
        viewer.actor_id,
        generation,
        revision,
        &body,
    )
    .await?;
    Ok(revision_written(written))
}

/// `GET /api/v1/me/chat_history_key`
///
/// The member's sealed history key, as raw bytes, with its revision in
/// `Noombat-Chat-Revision` and the setup number now current in
/// `Noombat-Chat-Setup`; 404, with both, when none is stored.
async fn get_chat_history_key(
    State(state): State<AppState>,
    viewer: Option<axum::Extension<Viewer>>,
) -> Result<Response, ApiError> {
    let viewer = viewer.ok_or(ApiError(NoombatError::Forbidden))?;
    let (sealed, generation) =
        noombat_chat::keys::history_key(&state.pool, viewer.actor_id).await?;
    Ok(sealed_response(sealed, generation))
}

/// `PUT /api/v1/me/chat_history_key`
///
/// Stores the sealed history key, at most 4 KiB, for the setup the
/// `Noombat-Chat-Setup` header names, only while none is stored and the
/// revision is the one the `Noombat-Chat-Revision` header names: 428
/// without the revision, 409 once a newer setup or a password change has
/// moved the setup number on, 412 when a key is stored or the revision has
/// moved on, and 204 with the new revision.
async fn put_chat_history_key(
    State(state): State<AppState>,
    viewer: Option<axum::Extension<Viewer>>,
    headers: axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> Result<Response, ApiError> {
    let viewer = viewer.ok_or(ApiError(NoombatError::Forbidden))?;
    let revision = crate::routes::chat::chat_revision(&headers)?;
    within(&body, MAX_HISTORY_KEY_BYTES)?;
    let generation = crate::routes::chat::chat_setup(&headers)?;
    let written = noombat_chat::keys::create_history_key(
        &state.pool,
        viewer.actor_id,
        generation,
        revision,
        &body,
    )
    .await?;
    Ok(revision_written(written))
}

#[cfg(test)]
mod tests {
    use super::*;
    use noombat_identity::totp::{FREE_CODES, STOP_AFTER};

    /// The notices go out at the try that reaches each bound, a replayed
    /// code as well as a wrong one, and at no other.
    #[test]
    fn the_notices_follow_the_count_whatever_counted_the_try() {
        let counted_by: [fn(i32) -> CodeOutcome; 2] = [
            |failed| CodeOutcome::Wrong { failed },
            |failed| CodeOutcome::Used { failed },
        ];
        for counted in counted_by {
            assert_eq!(notice_for(&counted(FREE_CODES)), Some(Notice::WrongCodes));
            assert_eq!(notice_for(&counted(STOP_AFTER)), Some(Notice::CodesStopped));
            for failed in [1, FREE_CODES - 1, FREE_CODES + 1, STOP_AFTER + 1] {
                assert_eq!(notice_for(&counted(failed)), None, "after {failed}");
            }
        }
        for uncounted in [
            CodeOutcome::Wait {
                retry_after_secs: 60,
            },
            CodeOutcome::Stopped,
            CodeOutcome::Stale,
        ] {
            assert_eq!(notice_for(&uncounted), None);
        }
    }
}
