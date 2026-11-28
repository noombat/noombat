// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes
//! Sessions: the access token, the refresh token, and the pending sign-in.
//!
//! A sign-in makes one `sessions` row. Its access token is a short-lived
//! JWT (HS256) naming the row (`sid`); its refresh token is an opaque
//! random string of which the row keeps only the hex SHA-256. A browser
//! renews from its refresh token ([`renew_session`]): the row's expiry
//! slides forward and a new access token names the same row, so nothing
//! is spent and a lost answer costs nothing. The API's refresh
//! ([`refresh_session`]) is single use: it revokes the row and inserts a
//! successor.
//!
//! The rows of one sign-in are its lineage: they share `actor_id` and
//! `csrf_token`, which a rotation copies. A sign-in stands while a row of
//! its lineage is unrevoked, unexpired and within the age limit, and
//! signing out revokes the whole lineage.
//!
//! The age limit is the instance's `session_max_age_days`, counted from
//! the sign-in (`created_at`, which a rotation also copies): past it a
//! session ends however recently it was used. Every check that a session
//! stands applies it, reading the setting each time, so lowering the limit
//! ends older sessions at once, and no write of `expires_at` reaches past
//! it.
//!
//! Every issuing transaction admits the account before it writes a row: a
//! sign-in takes the actor row's lock through its `UPDATE`, a rotation
//! through `FOR SHARE`. A suspension sets the status and then revokes in
//! one transaction, so it either waits for an issuance and then revokes
//! its row, or the issuance sees the new status and stores nothing.
//!
//! An account with two-factor gets no session without the proof that a
//! code was accepted for it ([`SecondFactorMet`]), whatever path asks.
//! Until then a first factor met is a pending sign-in: a code is owed, and
//! nothing is granted. It lives only in the browser's cookie, as a
//! short-lived signed token whose audience keeps it from verifying as an
//! access token, and the reverse. It is bound to the secret and to its
//! last accepted step, so a code accepted for the account voids every
//! older pending sign-in.

use chrono::{DateTime, TimeDelta, Utc};
use jsonwebtoken::{DecodingKey, EncodingKey, Header, Validation, decode, encode};
use noombat_core::actor::{ActorStatus, InstanceRole};
use noombat_core::error::{NoombatError, Result};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::totp::{Enrolment, PendingBinding};

/// How long past its `exp` an access token still verifies, allowing for
/// clocks that disagree.
pub const ACCESS_TOKEN_LEEWAY_SECS: u64 = 60;

/// How long a pending sign-in waits for its code.
pub const PENDING_SIGN_IN_SECS: i64 = 300;

/// The instance's session age limit as an interval, NULL when it is off or
/// the settings row is missing. A scalar subquery, never a join: a missing
/// row must mean no limit, not no sessions.
macro_rules! age_limit {
    () => {
        "(SELECT make_interval(days => i.session_max_age_days) FROM instance_settings i \
          WHERE i.session_max_age_days > 0 LIMIT 1)"
    };
}

/// Whether the session row `$alias` is within the age limit.
macro_rules! age_rule {
    ($alias:literal) => {
        concat!(
            "COALESCE(",
            $alias,
            ".created_at + ",
            age_limit!(),
            " > now(), TRUE)"
        )
    };
}

/// Whether some row of `$alias`'s lineage still stands.
macro_rules! lineage_stands {
    ($alias:literal) => {
        concat!(
            "EXISTS (SELECT 1 FROM sessions l WHERE l.actor_id = ",
            $alias,
            ".actor_id AND l.csrf_token = ",
            $alias,
            ".csrf_token AND l.revoked_at IS NULL AND l.expires_at > now() AND ",
            age_rule!("l"),
            ")"
        )
    };
}

/// The accounts that may hold a session.
macro_rules! admitted {
    ($alias:literal) => {
        concat!(
            $alias,
            ".is_local AND ",
            $alias,
            ".actor_status IN ('active', 'silenced')"
        )
    };
}

/// Whole seconds from now to a row's `expires_at`, floored at 0: the
/// refresh cookie's lifetime.
macro_rules! seconds_left {
    ($alias:literal) => {
        concat!(
            "GREATEST(0, floor(EXTRACT(EPOCH FROM ",
            $alias,
            ".expires_at - now())))::bigint"
        )
    };
}

/// Claims encoded in the JWT access token.
#[derive(Debug, Serialize, Deserialize)]
pub struct AccessClaims {
    /// Subject: the actor's UUID.
    pub sub: String,
    /// Actor username.
    pub username: String,
    /// Instance role at token-issuance time.
    pub role: String,
    /// Audience: the instance domain that issued this token.
    ///
    /// Binds the token to a specific instance, preventing cross-
    /// instance token reuse when two instances share the same
    /// `jwt_secret` (misconfiguration defence).
    pub aud: String,
    /// Issued-at (Unix timestamp).
    pub iat: i64,
    /// Expiration (Unix timestamp).
    pub exp: i64,
    /// The `sessions` row this token was issued with. The token reads only
    /// while that row's lineage stands; a token without one resolves no
    /// one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
}

/// The result of a successful authentication: an access/refresh token
/// pair plus the authenticated actor's identity.
#[derive(Debug, Serialize)]
pub struct SessionTokens {
    pub access_token: String,
    pub refresh_token: String,
    pub expires_in: i64,
    pub actor_id: Uuid,
    pub username: String,
    /// The session's CSRF token, which pages carry masked; never sent in
    /// the sign-in answer.
    #[serde(skip)]
    pub csrf_token: String,
    /// The row the access token names.
    #[serde(skip)]
    pub session_id: Uuid,
    /// Whole seconds until the row expires: the refresh cookie's lifetime,
    /// which the age limit can make shorter than the refresh TTL.
    #[serde(skip)]
    pub refresh_expires_in: i64,
}

/// Configuration for session token lifetimes.
#[derive(Debug, Clone)]
pub struct SessionConfig {
    /// JWT signing secret (HS256). Must be at least 32 bytes.
    pub jwt_secret: String,
    /// Instance domain, used as the `aud` (audience) claim.
    pub domain: String,
    /// Access-token lifetime in seconds (default: 900 = 15 min).
    pub access_ttl_secs: i64,
    /// Refresh-token lifetime in seconds (default: 2_592_000 = 30 days).
    pub refresh_ttl_secs: i64,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            jwt_secret: String::new(),
            domain: "localhost".to_owned(),
            access_ttl_secs: 900,
            refresh_ttl_secs: 2_592_000,
        }
    }
}

/// Why a session is being issued.
///
/// This exists so that `last_sign_in_at`, and therefore the NodeInfo
/// active-user figures, cannot drift back into meaning something else.
/// Every caller of [`create_session`] has to say which of these it is.
/// A renewal is neither: it issues no row, and only a renewal on a page
/// load is recorded, at most once a day ([`renew_session`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionOrigin {
    /// The actor presented credentials and they were accepted. This is a
    /// sign-in in the sense NodeInfo means, and it is recorded.
    SignIn,
    /// An existing session's refresh token was rotated. Nothing is
    /// recorded: a refresh proves a client still holds a valid token, not
    /// that a person is there.
    Refresh,
}

/// The proof that a two-factor code was accepted for an account: the only
/// way an account with two-factor gets a session. Made only by
/// [`crate::totp::verify_sign_in_code`].
#[derive(Debug)]
pub struct SecondFactorMet {
    actor_id: Uuid,
}

impl SecondFactorMet {
    pub(crate) fn new(actor_id: Uuid) -> Self {
        Self { actor_id }
    }

    /// The account the code was accepted for.
    pub fn actor_id(&self) -> Uuid {
        self.actor_id
    }
}

/// What is known about the session being issued. Outside this crate it is
/// only ever a sign-in: the rotation, which needs no code, is made by
/// [`refresh_session`] alone, from a session that already stands.
#[derive(Debug)]
pub struct SessionContext<'a> {
    /// The client's `User-Agent`, when the caller has one to record.
    user_agent: Option<&'a str>,
    /// The client's address, when the caller has one to record.
    ip_addr: Option<&'a str>,
    /// Whether this is a fresh sign-in or a rotation of an existing one.
    origin: SessionOrigin,
    /// The CSRF token a rotation carries over; a sign-in makes a new one.
    csrf_token: Option<&'a str>,
    /// The sign-in time a rotation carries over; a sign-in is now.
    signed_in_at: Option<DateTime<Utc>>,
    /// The code accepted for this sign-in, which an account with
    /// two-factor cannot sign in without.
    second_factor: Option<SecondFactorMet>,
}

impl<'a> SessionContext<'a> {
    /// A fresh sign-in, with no client details recorded.
    ///
    /// Every caller currently passes `None` for both `user_agent` and
    /// `ip_addr`, so the `sessions` columns behind them are always NULL.
    /// They are kept because the schema has them and a session-management
    /// view would need them, not because anything populates them today.
    pub fn sign_in() -> Self {
        Self {
            user_agent: None,
            ip_addr: None,
            origin: SessionOrigin::SignIn,
            csrf_token: None,
            signed_in_at: None,
            second_factor: None,
        }
    }

    /// A refresh-token rotation, with no client details recorded, keeping
    /// the rotated session's CSRF token and sign-in time.
    fn refresh(csrf_token: &'a str, signed_in_at: DateTime<Utc>) -> Self {
        Self {
            user_agent: None,
            ip_addr: None,
            origin: SessionOrigin::Refresh,
            csrf_token: Some(csrf_token),
            signed_in_at: Some(signed_in_at),
            second_factor: None,
        }
    }

    /// This sign-in with the code accepted for it.
    pub fn with_second_factor(mut self, met: SecondFactorMet) -> Self {
        self.second_factor = Some(met);
        self
    }
}

/// Issue a new access/refresh token pair for the given actor, in one
/// transaction that admits the account before it writes the row.
/// `Forbidden`, with nothing stored, for an account that may not sign in,
/// and for a sign-in to an account with two-factor that carries no proof
/// of a code accepted for it.
pub async fn create_session(
    pool: &PgPool,
    config: &SessionConfig,
    actor_id: Uuid,
    username: &str,
    role: InstanceRole,
    context: SessionContext<'_>,
) -> Result<SessionTokens> {
    let mut tx = pool.begin().await?;
    admit(&mut tx, actor_id, &context).await?;
    let tokens = insert(&mut tx, config, actor_id, username, role, &context).await?;
    tx.commit().await?;
    Ok(tokens)
}

/// `Forbidden` unless the account may hold the session `context`
/// describes, holding the actor row's lock until the transaction ends. It
/// comes before any write to `sessions`, so the lock order is always
/// actors, then sessions, as the suspension's.
async fn admit(
    conn: &mut PgConnection,
    actor_id: Uuid,
    context: &SessionContext<'_>,
) -> Result<()> {
    let admitted = match context.origin {
        // The UPDATE takes the row lock: two sign-ins that each held
        // FOR SHARE and then updated the row would deadlock.
        SessionOrigin::SignIn => sqlx::query_scalar::<_, Uuid>(concat!(
            "UPDATE actors a SET last_sign_in_at = now() WHERE a.id = $1 AND ",
            admitted!("a"),
            " AND ($2::uuid = a.id OR NOT EXISTS \
               (SELECT 1 FROM totp_secrets t WHERE t.actor_id = a.id AND t.verified)) \
             RETURNING a.id"
        ))
        .bind(actor_id)
        .bind(
            context
                .second_factor
                .as_ref()
                .map(SecondFactorMet::actor_id),
        )
        .fetch_optional(&mut *conn)
        .await?
        .is_some(),
        SessionOrigin::Refresh => sqlx::query_scalar::<_, Uuid>(concat!(
            "SELECT a.id FROM actors a WHERE a.id = $1 AND ",
            admitted!("a"),
            " FOR SHARE"
        ))
        .bind(actor_id)
        .fetch_optional(&mut *conn)
        .await?
        .is_some(),
    };
    if admitted {
        Ok(())
    } else {
        Err(NoombatError::Forbidden)
    }
}

/// Write a new row for an admitted account, on `conn`.
async fn insert(
    conn: &mut PgConnection,
    config: &SessionConfig,
    actor_id: Uuid,
    username: &str,
    role: InstanceRole,
    context: &SessionContext<'_>,
) -> Result<SessionTokens> {
    let now = Utc::now();
    // The row's id is made here so the access token can name it.
    let session_id = Uuid::new_v4();
    let access_token = mint_access_token(config, actor_id, username, role, session_id, now)?;
    let refresh_token = random_token();
    let csrf_token = context.csrf_token.map_or_else(random_token, str::to_owned);

    let refresh_expires_in: i64 = sqlx::query_scalar(concat!(
        "INSERT INTO sessions AS s \
             (id, actor_id, refresh_token, user_agent, ip_addr, csrf_token, \
              created_at, expires_at) \
         SELECT $1, $2, $3, $4, $5, $6, c.at, \
                LEAST(now() + make_interval(secs => $8::double precision), c.at + ",
        age_limit!(),
        ") FROM (SELECT COALESCE($7::timestamptz, now()) AS at) c \
         RETURNING ",
        seconds_left!("s")
    ))
    .bind(session_id)
    .bind(actor_id)
    .bind(crate::email::hash_token(&refresh_token))
    .bind(context.user_agent)
    .bind(context.ip_addr)
    .bind(&csrf_token)
    .bind(context.signed_in_at)
    .bind(config.refresh_ttl_secs)
    .fetch_one(&mut *conn)
    .await?;

    Ok(SessionTokens {
        access_token,
        refresh_token,
        expires_in: config.access_ttl_secs,
        actor_id,
        username: username.to_owned(),
        csrf_token,
        session_id,
        refresh_expires_in,
    })
}

/// An access token for `session_id`, lasting `access_ttl_secs` from `now`.
fn mint_access_token(
    config: &SessionConfig,
    actor_id: Uuid,
    username: &str,
    role: InstanceRole,
    session_id: Uuid,
    now: DateTime<Utc>,
) -> Result<String> {
    let role = match role {
        InstanceRole::User => "user",
        InstanceRole::Moderator => "moderator",
        InstanceRole::Admin => "admin",
    };
    encode_access_token(
        &AccessClaims {
            sub: actor_id.to_string(),
            username: username.to_owned(),
            role: role.to_owned(),
            aud: config.domain.clone(),
            iat: now.timestamp(),
            exp: (now + TimeDelta::seconds(config.access_ttl_secs)).timestamp(),
            sid: Some(session_id.to_string()),
        },
        config,
    )
}

/// A session renewed from its refresh token: the same row, slid forward,
/// with a new access token naming it.
#[derive(Debug)]
pub struct Renewal {
    pub access_token: String,
    /// The access token's lifetime in seconds.
    pub expires_in: i64,
    pub session_id: Uuid,
    pub actor_id: Uuid,
    pub username: String,
    pub instance_role: InstanceRole,
    pub actor_status: ActorStatus,
    /// Unchanged by a renewal, so pages open before it keep working.
    pub csrf_token: String,
    /// Whole seconds until the slid expiry: the refresh cookie's lifetime.
    pub refresh_expires_in: i64,
}

/// Renew the session `refresh_token` names, if it still stands for an
/// account that may sign in: one statement slides its `expires_at` to the
/// refresh TTL from now, never past the age limit, and an access token is
/// minted for the same row. Nothing is spent, so concurrent renewals and
/// lost answers cost nothing. `None` when the token names no such session.
///
/// `page_load` says the request is a top-level navigation: such a renewal
/// records the account as active (`last_sign_in_at`) at most once a day,
/// in a statement of its own after the renewal, so no lock is held across
/// the two tables in the order a suspension does not take them.
pub async fn renew_session(
    pool: &PgPool,
    config: &SessionConfig,
    refresh_token: &str,
    page_load: bool,
) -> Result<Option<Renewal>> {
    type Row = (Uuid, Uuid, String, InstanceRole, ActorStatus, String, i64);
    let row: Option<Row> = sqlx::query_as(concat!(
        "UPDATE sessions s \
         SET expires_at = LEAST(now() + make_interval(secs => $2::double precision), \
                                s.created_at + ",
        age_limit!(),
        ") FROM actors a \
         WHERE s.refresh_token = $1 AND s.revoked_at IS NULL AND s.expires_at > now() AND ",
        age_rule!("s"),
        " AND a.id = s.actor_id AND ",
        admitted!("a"),
        " RETURNING s.id, s.actor_id, a.username, a.instance_role, a.actor_status, s.csrf_token, ",
        seconds_left!("s")
    ))
    .bind(crate::email::hash_token(refresh_token))
    .bind(config.refresh_ttl_secs)
    .fetch_optional(pool)
    .await?;
    let Some((session_id, actor_id, username, instance_role, actor_status, csrf_token, left)) = row
    else {
        return Ok(None);
    };

    // Best effort: the renewal is committed, so a failure here costs the
    // day's record, never the page, and a row another transaction holds is
    // skipped rather than waited for.
    if page_load
        && let Err(e) = sqlx::query(
            "UPDATE actors SET last_sign_in_at = now() WHERE id = \
               (SELECT id FROM actors WHERE id = $1 \
                  AND (last_sign_in_at IS NULL OR last_sign_in_at < now() - interval '1 day') \
                FOR UPDATE SKIP LOCKED)",
        )
        .bind(actor_id)
        .execute(pool)
        .await
    {
        tracing::warn!(actor = %actor_id, error = %e, "activity not recorded at renewal");
    }

    let access_token = mint_access_token(
        config,
        actor_id,
        &username,
        instance_role,
        session_id,
        Utc::now(),
    )?;
    Ok(Some(Renewal {
        access_token,
        expires_in: config.access_ttl_secs,
        session_id,
        actor_id,
        username,
        instance_role,
        actor_status,
        csrf_token,
        refresh_expires_in: left,
    }))
}

/// The role and status of the account an access token names, if the token
/// still reads: its session's lineage stands, or the account may not sign
/// in (a suspension revokes every row, and the suspended member's pages
/// still say why until the token lapses). An erased account reads nothing.
/// `None` for a session that is not the account's.
pub async fn resolve_access(
    pool: &PgPool,
    actor_id: Uuid,
    session_id: Uuid,
) -> Result<Option<(InstanceRole, ActorStatus)>> {
    Ok(sqlx::query_as(concat!(
        "SELECT a.instance_role, a.actor_status FROM actors a \
         JOIN sessions s ON s.id = $2 AND s.actor_id = a.id \
         WHERE a.id = $1 AND a.is_local \
           AND ((a.actor_status NOT IN ('active', 'silenced') AND a.erased_at IS NULL) OR ",
        lineage_stands!("s"),
        ")"
    ))
    .bind(actor_id)
    .bind(session_id)
    .fetch_optional(pool)
    .await?)
}

/// The CSRF token of the session an access token names, while its lineage
/// stands: an API refresh keeps the token, so a page opened before one
/// keeps working, and sign-out ends it for every row at once.
pub async fn csrf_token(pool: &PgPool, session_id: Uuid) -> Result<Option<String>> {
    Ok(sqlx::query_scalar(concat!(
        "SELECT s.csrf_token FROM sessions s WHERE s.id = $1 AND ",
        lineage_stands!("s")
    ))
    .bind(session_id)
    .fetch_optional(pool)
    .await?)
}

/// A session found for sign-out, standing or not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Standing {
    pub actor_id: Uuid,
    pub csrf_token: String,
    /// Whether its lineage still stands; an ended session's pages carry no
    /// token to check.
    pub stands: bool,
}

/// The session row `session_id` names, whether it still stands or not.
pub async fn standing(pool: &PgPool, session_id: Uuid) -> Result<Option<Standing>> {
    let row: Option<(Uuid, String, bool)> = sqlx::query_as(concat!(
        "SELECT s.actor_id, s.csrf_token, ",
        lineage_stands!("s"),
        " FROM sessions s WHERE s.id = $1"
    ))
    .bind(session_id)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|(actor_id, csrf_token, stands)| Standing {
        actor_id,
        csrf_token,
        stands,
    }))
}

/// The session row `refresh_token` names, whether it still stands or not.
pub async fn standing_by_token(pool: &PgPool, refresh_token: &str) -> Result<Option<Standing>> {
    let row: Option<(Uuid, String, bool)> = sqlx::query_as(concat!(
        "SELECT s.actor_id, s.csrf_token, ",
        lineage_stands!("s"),
        " FROM sessions s WHERE s.refresh_token = $1"
    ))
    .bind(crate::email::hash_token(refresh_token))
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|(actor_id, csrf_token, stands)| Standing {
        actor_id,
        csrf_token,
        stands,
    }))
}

/// Sign `claims` as this instance signs its access tokens: the reverse of
/// [`verify_access_token`].
pub fn encode_access_token(claims: &AccessClaims, config: &SessionConfig) -> Result<String> {
    let key = EncodingKey::from_secret(config.jwt_secret.as_bytes())
        .map_err(|e| NoombatError::Internal(format!("JWT signing key unusable: {e}")))?;
    encode(&Header::default(), claims, &key)
        .map_err(|e| NoombatError::Internal(format!("JWT encoding failed: {e}")))
}

/// Decode and validate an access token, returning the claims.
///
/// Validates the `aud` claim against the configured instance domain,
/// rejecting tokens issued for a different instance, and a pending
/// sign-in, whose audience is its own.
pub fn verify_access_token(token: &str, config: &SessionConfig) -> Result<AccessClaims> {
    let mut validation = Validation::default();
    validation.set_required_spec_claims(&["sub", "exp", "iat", "aud"]);
    validation.set_audience(&[&config.domain]);
    validation.leeway = ACCESS_TOKEN_LEEWAY_SECS;

    // An empty secret is no key: nothing verifies against it.
    let key = DecodingKey::from_secret(config.jwt_secret.as_bytes())
        .map_err(|_| NoombatError::Forbidden)?;
    let data =
        decode::<AccessClaims>(token, &key, &validation).map_err(|_| NoombatError::Forbidden)?;

    Ok(data.claims)
}

/// Rotate a session through the API: a new access/refresh token pair, and
/// the old refresh token revoked, once. One transaction finds the row,
/// takes its lineage's lock, admits the account, revokes the row and
/// inserts a successor with the same CSRF token and sign-in time; a second
/// use of the token finds it revoked and mints nothing.
pub async fn refresh_session(
    pool: &PgPool,
    config: &SessionConfig,
    old_refresh_token: &str,
) -> Result<SessionTokens> {
    let mut tx = pool.begin().await?;
    // The successor carries the old sign-in time, so a limit set meanwhile
    // must not miss it: this waits for a change of the limit in progress,
    // which takes the settings row FOR UPDATE, and holds that change off
    // until the successor is committed for it to see.
    sqlx::query("SELECT 1 FROM instance_settings FOR KEY SHARE")
        .execute(&mut *tx)
        .await?;
    let row =
        sqlx::query_as::<_, (Uuid, Uuid, String, InstanceRole, String, DateTime<Utc>)>(concat!(
            "SELECT s.id, s.actor_id, a.username, a.instance_role, s.csrf_token, s.created_at \
             FROM sessions s JOIN actors a ON a.id = s.actor_id \
             WHERE s.refresh_token = $1 AND s.revoked_at IS NULL AND s.expires_at > now() AND ",
            age_rule!("s"),
            " AND ",
            admitted!("a")
        ))
        .bind(crate::email::hash_token(old_refresh_token))
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(NoombatError::Forbidden)?;
    let (session_id, actor_id, username, role, csrf_token, signed_in_at) = row;

    lock_lineage(&mut tx, actor_id, &csrf_token).await?;

    let context = SessionContext::refresh(&csrf_token, signed_in_at);
    admit(&mut tx, actor_id, &context).await?;
    let revoked =
        sqlx::query("UPDATE sessions SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL")
            .bind(session_id)
            .execute(&mut *tx)
            .await?;
    if revoked.rows_affected() == 0 {
        return Err(NoombatError::Forbidden);
    }
    let tokens = insert(&mut tx, config, actor_id, &username, role, &context).await?;
    tx.commit().await?;
    Ok(tokens)
}

/// Serialise every change to one lineage until the transaction ends: a
/// statement after this one sees a successor a rotation has committed.
async fn lock_lineage(conn: &mut PgConnection, actor_id: Uuid, csrf_token: &str) -> Result<()> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1::text || ':' || $2, 0))")
        .bind(actor_id)
        .bind(csrf_token)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// End the session `refresh_token` names (logout): every live row of its
/// lineage, the API's earlier rotations included.
pub async fn revoke_session(pool: &PgPool, refresh_token: &str) -> Result<()> {
    let lineage: Option<(Uuid, String)> =
        sqlx::query_as("SELECT actor_id, csrf_token FROM sessions WHERE refresh_token = $1")
            .bind(crate::email::hash_token(refresh_token))
            .fetch_optional(pool)
            .await?;
    revoke_lineage(pool, lineage).await
}

/// End the session `session_id` names, as [`revoke_session`] does.
pub async fn revoke_session_by_id(pool: &PgPool, session_id: Uuid) -> Result<()> {
    let lineage: Option<(Uuid, String)> =
        sqlx::query_as("SELECT actor_id, csrf_token FROM sessions WHERE id = $1")
            .bind(session_id)
            .fetch_optional(pool)
            .await?;
    revoke_lineage(pool, lineage).await
}

/// Take the lineage's lock in one statement and revoke its live rows in the
/// next, whose snapshot then includes any successor committed meanwhile.
async fn revoke_lineage(pool: &PgPool, lineage: Option<(Uuid, String)>) -> Result<()> {
    let Some((actor_id, csrf_token)) = lineage else {
        return Ok(());
    };
    let mut tx = pool.begin().await?;
    lock_lineage(&mut tx, actor_id, &csrf_token).await?;
    sqlx::query(
        "UPDATE sessions SET revoked_at = now() \
         WHERE actor_id = $1 AND csrf_token = $2 AND revoked_at IS NULL",
    )
    .bind(actor_id)
    .bind(&csrf_token)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// The claims of a pending sign-in.
#[derive(Debug, Serialize, Deserialize)]
struct PendingClaims {
    sub: String,
    username: String,
    /// `<domain>#sign-in-code`, which no access token carries.
    aud: String,
    iat: i64,
    exp: i64,
    /// The verified secret's id when the sign-in was made.
    sec: String,
    /// That secret's last accepted step then.
    lus: Option<i64>,
}

/// A first factor met, waiting for its two-factor code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingSignIn {
    pub actor_id: Uuid,
    pub username: String,
    /// What the code is checked against: a code accepted for the account
    /// since, or a secret replaced, makes it stale.
    pub binding: PendingBinding,
}

/// The audience of a pending sign-in on this instance.
fn pending_audience(config: &SessionConfig) -> String {
    format!("{}#sign-in-code", config.domain)
}

/// A signed pending sign-in for `actor_id`, bound to `enrolment`, lasting
/// [`PENDING_SIGN_IN_SECS`].
pub fn issue_pending_sign_in(
    config: &SessionConfig,
    actor_id: Uuid,
    username: &str,
    enrolment: &Enrolment,
) -> Result<String> {
    let now = Utc::now();
    let claims = PendingClaims {
        sub: actor_id.to_string(),
        username: username.to_owned(),
        aud: pending_audience(config),
        iat: now.timestamp(),
        exp: (now + TimeDelta::seconds(PENDING_SIGN_IN_SECS)).timestamp(),
        sec: enrolment.secret_id.to_string(),
        lus: enrolment.last_used_step,
    };
    let key = EncodingKey::from_secret(config.jwt_secret.as_bytes())
        .map_err(|e| NoombatError::Internal(format!("JWT signing key unusable: {e}")))?;
    encode(&Header::default(), &claims, &key)
        .map_err(|e| NoombatError::Internal(format!("JWT encoding failed: {e}")))
}

/// The pending sign-in `token` holds, if it was signed here with the
/// pending audience and has not lapsed, with no leeway. `Forbidden`
/// otherwise, an access token included.
pub fn verify_pending_sign_in(token: &str, config: &SessionConfig) -> Result<PendingSignIn> {
    let mut validation = Validation::default();
    validation.set_required_spec_claims(&["sub", "exp", "iat", "aud"]);
    validation.set_audience(&[pending_audience(config)]);
    validation.leeway = 0;

    let key = DecodingKey::from_secret(config.jwt_secret.as_bytes())
        .map_err(|_| NoombatError::Forbidden)?;
    let claims = decode::<PendingClaims>(token, &key, &validation)
        .map_err(|_| NoombatError::Forbidden)?
        .claims;
    let actor_id = Uuid::parse_str(&claims.sub).map_err(|_| NoombatError::Forbidden)?;
    let secret_id = Uuid::parse_str(&claims.sec).map_err(|_| NoombatError::Forbidden)?;
    Ok(PendingSignIn {
        actor_id,
        username: claims.username,
        binding: PendingBinding {
            secret_id,
            last_used_step: claims.lus,
        },
    })
}

/// The bytes in a random token, and in a CSRF token's pad.
const TOKEN_BYTES: usize = 32;

/// A cryptographically random opaque token: 32 bytes, base64url.
fn random_token() -> String {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let mut buf = [0u8; TOKEN_BYTES];
    rand::fill(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

/// A session's CSRF token as a page carries it: a fresh random pad, then
/// the token XORed with it, base64url. No two pages hold the same text, so
/// compressing a page beside text a requester chose cannot give it away.
pub fn mask_csrf_token(token: &str) -> Option<String> {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let token = URL_SAFE_NO_PAD.decode(token).ok()?;
    if token.len() != TOKEN_BYTES {
        return None;
    }
    let mut masked = vec![0u8; TOKEN_BYTES];
    rand::fill(&mut masked[..]);
    let hidden: Vec<u8> = masked.iter().zip(&token).map(|(pad, b)| pad ^ b).collect();
    masked.extend(hidden);
    Some(URL_SAFE_NO_PAD.encode(masked))
}

/// The token a page's masked copy stands for. Only a masked copy is
/// accepted: no page serves the bare token.
pub fn unmask_csrf_token(masked: &str) -> Option<String> {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let masked = URL_SAFE_NO_PAD.decode(masked).ok()?;
    if masked.len() != 2 * TOKEN_BYTES {
        return None;
    }
    let (pad, hidden) = masked.split_at(TOKEN_BYTES);
    let token: Vec<u8> = pad.iter().zip(hidden).map(|(pad, b)| pad ^ b).collect();
    Some(URL_SAFE_NO_PAD.encode(token))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_masked_token_stands_for_the_token_and_differs_each_time() {
        let token = random_token();
        let first = mask_csrf_token(&token).expect("a token masks");
        let second = mask_csrf_token(&token).expect("a token masks");
        assert_ne!(first, second, "two masks of one token must differ");
        assert_eq!(unmask_csrf_token(&first).as_deref(), Some(token.as_str()));
        assert_eq!(unmask_csrf_token(&second).as_deref(), Some(token.as_str()));
    }

    #[test]
    fn only_a_masked_token_unmasks() {
        let token = random_token();
        let masked = mask_csrf_token(&token).expect("a token masks");
        assert_eq!(unmask_csrf_token(&token), None, "the bare token");
        assert_eq!(unmask_csrf_token("not base64url!"), None, "not base64url");
        assert_eq!(unmask_csrf_token(&masked[1..]), None, "a truncated mask");
        let overlong = format!("{masked}AAAA");
        assert_eq!(unmask_csrf_token(&overlong), None, "an overlong mask");
        assert_eq!(
            unmask_csrf_token(&format!("{masked}==")),
            None,
            "a padded mask"
        );
    }

    #[test]
    fn only_a_token_of_the_right_length_masks() {
        assert_eq!(mask_csrf_token("AAAA"), None);
    }

    fn test_config() -> SessionConfig {
        SessionConfig {
            jwt_secret: "test-secret-at-least-32-bytes-long!!".to_owned(),
            domain: "test.noombat.social".to_owned(),
            access_ttl_secs: 60,
            refresh_ttl_secs: 3600,
        }
    }

    #[test]
    fn jwt_roundtrip() {
        let config = test_config();
        let now = Utc::now();
        let claims = AccessClaims {
            sub: Uuid::new_v4().to_string(),
            username: "alice".to_owned(),
            role: "user".to_owned(),
            aud: "test.noombat.social".to_owned(),
            iat: now.timestamp(),
            exp: (now + TimeDelta::seconds(60)).timestamp(),
            sid: None,
        };

        let token = encode(
            &Header::default(),
            &claims,
            &EncodingKey::from_secret(config.jwt_secret.as_bytes()).expect("a non-empty secret"),
        )
        .unwrap();

        let decoded = verify_access_token(&token, &config).unwrap();
        assert_eq!(decoded.username, "alice");
        assert_eq!(decoded.sub, claims.sub);
        assert_eq!(decoded.aud, "test.noombat.social");
    }

    /// With an empty secret, which would be no key at all, nothing verifies.
    #[test]
    fn an_empty_secret_verifies_nothing() {
        let config = test_config();
        let now = Utc::now();
        let claims = AccessClaims {
            sub: Uuid::new_v4().to_string(),
            username: "alice".to_owned(),
            role: "user".to_owned(),
            aud: "test.noombat.social".to_owned(),
            iat: now.timestamp(),
            exp: (now + TimeDelta::seconds(60)).timestamp(),
            sid: None,
        };
        let token = encode(
            &Header::default(),
            &claims,
            &EncodingKey::from_secret(config.jwt_secret.as_bytes()).expect("a non-empty secret"),
        )
        .unwrap();

        let empty = SessionConfig {
            jwt_secret: String::new(),
            ..config
        };
        assert!(matches!(
            verify_access_token(&token, &empty),
            Err(NoombatError::Forbidden)
        ));
    }

    #[test]
    fn invalid_secret_rejects() {
        let config = test_config();
        let now = Utc::now();
        let claims = AccessClaims {
            sub: Uuid::new_v4().to_string(),
            username: "alice".to_owned(),
            role: "user".to_owned(),
            aud: "test.noombat.social".to_owned(),
            iat: now.timestamp(),
            exp: (now + TimeDelta::seconds(60)).timestamp(),
            sid: None,
        };

        let token = encode(
            &Header::default(),
            &claims,
            &EncodingKey::from_secret(b"wrong-secret-wrong-secret-wrong!")
                .expect("a non-empty secret"),
        )
        .unwrap();

        assert!(verify_access_token(&token, &config).is_err());
    }

    #[test]
    fn wrong_audience_rejects() {
        let config = test_config();
        let now = Utc::now();
        let claims = AccessClaims {
            sub: Uuid::new_v4().to_string(),
            username: "alice".to_owned(),
            role: "user".to_owned(),
            aud: "other-instance.example".to_owned(),
            iat: now.timestamp(),
            exp: (now + TimeDelta::seconds(60)).timestamp(),
            sid: None,
        };

        let token = encode(
            &Header::default(),
            &claims,
            &EncodingKey::from_secret(config.jwt_secret.as_bytes()).expect("a non-empty secret"),
        )
        .unwrap();

        assert!(
            verify_access_token(&token, &config).is_err(),
            "token with wrong audience must be rejected"
        );
    }

    #[test]
    fn refresh_token_is_url_safe() {
        let token = random_token();
        assert!(
            token
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        );
        assert!(token.len() >= 40); // 32 bytes → ~43 base64url chars
    }

    // ..... Leeway and pending sign-ins .....

    fn claims_expiring(config: &SessionConfig, secs_ago: i64) -> AccessClaims {
        let now = Utc::now();
        AccessClaims {
            sub: Uuid::new_v4().to_string(),
            username: "alice".to_owned(),
            role: "user".to_owned(),
            aud: config.domain.clone(),
            iat: (now - TimeDelta::seconds(secs_ago + 60)).timestamp(),
            exp: (now - TimeDelta::seconds(secs_ago)).timestamp(),
            sid: Some(Uuid::new_v4().to_string()),
        }
    }

    #[test]
    fn the_leeway_is_the_published_constant() {
        let config = test_config();
        let leeway = i64::try_from(ACCESS_TOKEN_LEEWAY_SECS).unwrap();
        let within = encode_access_token(&claims_expiring(&config, leeway - 5), &config).unwrap();
        let past = encode_access_token(&claims_expiring(&config, leeway + 5), &config).unwrap();
        assert!(
            verify_access_token(&within, &config).is_ok(),
            "a token {} s past its expiry is within the leeway",
            leeway - 5
        );
        assert!(
            verify_access_token(&past, &config).is_err(),
            "a token {} s past its expiry is beyond the leeway",
            leeway + 5
        );
    }

    fn enrolment() -> Enrolment {
        Enrolment {
            secret_id: Uuid::new_v4(),
            last_used_step: Some(42),
        }
    }

    /// The claims of a signed token, read without checking anything.
    fn payload(token: &str) -> serde_json::Value {
        use base64::Engine as _;
        let part = token.split('.').nth(1).expect("a JWT has a payload");
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(part)
            .expect("base64url");
        serde_json::from_slice(&bytes).expect("JSON claims")
    }

    #[test]
    fn a_pending_sign_in_is_no_access_token() {
        let config = test_config();
        let enrolment = enrolment();
        let actor = Uuid::new_v4();
        let pending = issue_pending_sign_in(&config, actor, "alice", &enrolment).unwrap();

        assert_ne!(
            payload(&pending)["aud"],
            serde_json::json!(config.domain),
            "a pending sign-in must not carry the access tokens' audience"
        );
        assert!(verify_access_token(&pending, &config).is_err());
        let found = verify_pending_sign_in(&pending, &config).expect("it verifies as what it is");
        assert_eq!(found.actor_id, actor);
        assert_eq!(found.username, "alice");
        assert_eq!(found.binding, enrolment.binding());
    }

    #[test]
    fn an_access_token_is_no_pending_sign_in() {
        let config = test_config();
        let access = encode_access_token(&claims_expiring(&config, -60), &config).unwrap();
        assert!(verify_pending_sign_in(&access, &config).is_err());

        // Every claim a pending sign-in has, with the access tokens' audience.
        let now = Utc::now();
        let forged = PendingClaims {
            sub: Uuid::new_v4().to_string(),
            username: "alice".to_owned(),
            aud: config.domain.clone(),
            iat: now.timestamp(),
            exp: (now + TimeDelta::seconds(60)).timestamp(),
            sec: Uuid::new_v4().to_string(),
            lus: None,
        };
        let key = EncodingKey::from_secret(config.jwt_secret.as_bytes()).unwrap();
        let forged = encode(&Header::default(), &forged, &key).unwrap();
        assert!(
            verify_pending_sign_in(&forged, &config).is_err(),
            "only the pending audience verifies as a pending sign-in"
        );
    }

    #[test]
    fn a_lapsed_pending_sign_in_is_refused() {
        let config = test_config();
        let now = Utc::now();
        let lapsed = PendingClaims {
            sub: Uuid::new_v4().to_string(),
            username: "alice".to_owned(),
            aud: pending_audience(&config),
            iat: (now - TimeDelta::seconds(PENDING_SIGN_IN_SECS + 2)).timestamp(),
            exp: (now - TimeDelta::seconds(2)).timestamp(),
            sec: Uuid::new_v4().to_string(),
            lus: None,
        };
        let key = EncodingKey::from_secret(config.jwt_secret.as_bytes()).unwrap();
        let lapsed = encode(&Header::default(), &lapsed, &key).unwrap();
        assert!(
            verify_pending_sign_in(&lapsed, &config).is_err(),
            "a pending sign-in two seconds past its expiry has no leeway"
        );
    }

    // ..... The session store .....

    /// A 30-day refresh lifetime, so a limit of days is what caps a row.
    fn long_config() -> SessionConfig {
        SessionConfig {
            refresh_ttl_secs: 2_592_000,
            ..test_config()
        }
    }

    async fn insert_actor(pool: &PgPool, username: &str, status: &str) -> Uuid {
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO actors \
                 (id, actor_type, ap_id, username, domain, public_key_pem, is_local, actor_status) \
             VALUES ($1, 'individual', $2, $3, 'local.test', 'PEM', TRUE, $4)",
        )
        .bind(id)
        .bind(format!("https://local.test/users/{username}"))
        .bind(username)
        .bind(status)
        .execute(pool)
        .await
        .expect("actor fixture");
        id
    }

    async fn sign_in(pool: &PgPool, config: &SessionConfig, actor: Uuid) -> SessionTokens {
        create_session(
            pool,
            config,
            actor,
            "member",
            InstanceRole::User,
            SessionContext::sign_in(),
        )
        .await
        .expect("signed in")
    }

    /// Rows of `actor`'s sessions, and how many are not revoked.
    async fn rows(pool: &PgPool, actor: Uuid) -> (i64, i64) {
        sqlx::query_as(
            "SELECT COUNT(*), COUNT(*) FILTER (WHERE revoked_at IS NULL) \
             FROM sessions WHERE actor_id = $1",
        )
        .bind(actor)
        .fetch_one(pool)
        .await
        .unwrap()
    }

    async fn set_limit(pool: &PgPool, days: i32) {
        sqlx::query("UPDATE instance_settings SET session_max_age_days = $1")
            .bind(days)
            .execute(pool)
            .await
            .unwrap();
    }

    /// Move the sign-in `days` into the past, leaving the expiry ahead.
    async fn signed_in_days_ago(pool: &PgPool, session: Uuid, days: i32) {
        sqlx::query(
            "UPDATE sessions SET created_at = now() - make_interval(days => $2) WHERE id = $1",
        )
        .bind(session)
        .bind(days)
        .execute(pool)
        .await
        .unwrap();
    }

    async fn renews(pool: &PgPool, config: &SessionConfig, token: &str) -> Option<Renewal> {
        renew_session(pool, config, token, false).await.unwrap()
    }

    async fn reads(pool: &PgPool, actor: Uuid, session: Uuid) -> bool {
        resolve_access(pool, actor, session)
            .await
            .unwrap()
            .is_some()
    }

    #[ignore = "requires a database; run with --include-ignored"]
    #[sqlx::test(migrations = "../../migrations")]
    async fn the_stored_refresh_token_is_its_digest(pool: PgPool) {
        let config = test_config();
        let alice = insert_actor(&pool, "alice", "active").await;
        let tokens = sign_in(&pool, &config, alice).await;

        let stored: String = sqlx::query_scalar("SELECT refresh_token FROM sessions WHERE id = $1")
            .bind(tokens.session_id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_ne!(stored, tokens.refresh_token, "stored in the clear");
        assert_eq!(stored, crate::email::hash_token(&tokens.refresh_token));

        assert!(
            renews(&pool, &config, &stored).await.is_none(),
            "the stored digest is no token"
        );
        assert!(
            renews(&pool, &config, &tokens.refresh_token)
                .await
                .is_some(),
            "the token renews"
        );
        assert!(
            standing_by_token(&pool, &tokens.refresh_token)
                .await
                .unwrap()
                .is_some_and(|s| s.stands),
            "the token is found for sign-out"
        );
        refresh_session(&pool, &config, &tokens.refresh_token)
            .await
            .expect("the token refreshes");
    }

    #[ignore = "requires a database; run with --include-ignored"]
    #[sqlx::test(migrations = "../../migrations")]
    async fn an_enrolled_account_is_not_signed_in_without_the_proof(pool: PgPool) {
        let config = test_config();
        let alice = insert_actor(&pool, "alice", "active").await;
        let bob = insert_actor(&pool, "bob", "active").await;
        sqlx::query("INSERT INTO totp_secrets (actor_id, secret, verified) VALUES ($1, 'S', TRUE)")
            .bind(alice)
            .execute(&pool)
            .await
            .unwrap();
        let attempt = |context: SessionContext<'static>| {
            create_session(&pool, &config, alice, "alice", InstanceRole::User, context)
        };

        let without = attempt(SessionContext::sign_in()).await;
        assert!(
            matches!(without, Err(NoombatError::Forbidden)),
            "{without:?}"
        );
        let anothers =
            attempt(SessionContext::sign_in().with_second_factor(SecondFactorMet::new(bob))).await;
        assert!(
            matches!(anothers, Err(NoombatError::Forbidden)),
            "{anothers:?}"
        );
        assert_eq!(rows(&pool, alice).await, (0, 0), "a refusal stores nothing");
        let signed_in: Option<DateTime<Utc>> =
            sqlx::query_scalar("SELECT last_sign_in_at FROM actors WHERE id = $1")
                .bind(alice)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(signed_in, None, "a refusal records no sign-in");

        attempt(SessionContext::sign_in().with_second_factor(SecondFactorMet::new(alice)))
            .await
            .expect("its own proof signs it in");
        assert_eq!(rows(&pool, alice).await, (1, 1));
    }

    #[ignore = "requires a database; run with --include-ignored"]
    #[sqlx::test(migrations = "../../migrations")]
    async fn an_account_that_may_not_sign_in_gets_no_session(pool: PgPool) {
        let config = test_config();
        for status in ["suspended", "pending"] {
            let actor = insert_actor(&pool, status, status).await;
            let made = create_session(
                &pool,
                &config,
                actor,
                status,
                InstanceRole::User,
                SessionContext::sign_in(),
            )
            .await;
            assert!(
                matches!(made, Err(NoombatError::Forbidden)),
                "{status}: {made:?}"
            );
            assert_eq!(rows(&pool, actor).await, (0, 0), "{status}: nothing stored");
        }
        let quiet = insert_actor(&pool, "quiet", "silenced").await;
        sign_in(&pool, &config, quiet).await;
    }

    /// A sign-in that reaches the account while a suspension holds it is
    /// refused once the suspension commits, and stores nothing.
    #[ignore = "requires a database; run with --include-ignored"]
    #[sqlx::test(migrations = "../../migrations")]
    async fn a_sign_in_waiting_on_a_suspension_is_refused(pool: PgPool) {
        let config = test_config();
        let alice = insert_actor(&pool, "alice", "active").await;

        let mut suspension = pool.begin().await.unwrap();
        sqlx::query("SELECT 1 FROM actors WHERE id = $1 FOR UPDATE")
            .bind(alice)
            .execute(&mut *suspension)
            .await
            .unwrap();
        let waiting = {
            let pool = pool.clone();
            let config = config.clone();
            tokio::spawn(async move {
                create_session(
                    &pool,
                    &config,
                    alice,
                    "alice",
                    InstanceRole::User,
                    SessionContext::sign_in(),
                )
                .await
            })
        };
        let mut blocked = false;
        for _ in 0..100 {
            blocked = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
                 WHERE datname = current_database() AND wait_event_type = 'Lock')",
            )
            .fetch_one(&pool)
            .await
            .unwrap();
            if blocked {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert!(blocked, "the sign-in never waited on the suspension's lock");
        sqlx::query("UPDATE actors SET actor_status = 'suspended' WHERE id = $1")
            .bind(alice)
            .execute(&mut *suspension)
            .await
            .unwrap();
        suspension.commit().await.unwrap();

        let made = waiting.await.unwrap();
        assert!(matches!(made, Err(NoombatError::Forbidden)), "{made:?}");
        assert_eq!(rows(&pool, alice).await, (0, 0), "nothing stored");
    }

    /// A renewal slides the same row forward and spends nothing.
    #[ignore = "requires a database; run with --include-ignored"]
    #[sqlx::test(migrations = "../../migrations")]
    async fn a_renewal_slides_the_same_row(pool: PgPool) {
        let config = test_config();
        let alice = insert_actor(&pool, "alice", "active").await;
        let tokens = sign_in(&pool, &config, alice).await;
        sqlx::query("UPDATE sessions SET expires_at = now() + interval '1 minute' WHERE id = $1")
            .bind(tokens.session_id)
            .execute(&pool)
            .await
            .unwrap();

        let renewed = renews(&pool, &config, &tokens.refresh_token)
            .await
            .expect("renews");
        assert_eq!(renewed.session_id, tokens.session_id);
        assert_eq!(renewed.csrf_token, tokens.csrf_token);
        assert!(
            (config.refresh_ttl_secs - 5..=config.refresh_ttl_secs)
                .contains(&renewed.refresh_expires_in),
            "slid to the refresh lifetime, got {}",
            renewed.refresh_expires_in
        );
        let claims = verify_access_token(&renewed.access_token, &config).unwrap();
        assert_eq!(claims.sid, Some(tokens.session_id.to_string()));
        assert_eq!(rows(&pool, alice).await, (1, 1), "one row, still live");

        assert!(
            renews(&pool, &config, &tokens.refresh_token)
                .await
                .is_some(),
            "nothing was spent: the same token renews again"
        );
        assert_eq!(rows(&pool, alice).await, (1, 1));
    }

    /// A session that has ended renews nothing, and its access token reads
    /// nothing, except a suspended account's, which reads until it lapses.
    #[ignore = "requires a database; run with --include-ignored"]
    #[sqlx::test(migrations = "../../migrations")]
    async fn a_session_that_ended_neither_renews_nor_reads(pool: PgPool) {
        let config = long_config();
        let setups: [(&str, &str); 6] = [
            (
                "revoked",
                "UPDATE sessions SET revoked_at = now() WHERE actor_id = $1",
            ),
            (
                "expired",
                "UPDATE sessions SET expires_at = now() - interval '1 second' WHERE actor_id = $1",
            ),
            (
                "over the age limit",
                "UPDATE sessions SET created_at = now() - interval '8 days' WHERE actor_id = $1",
            ),
            (
                "suspended",
                "UPDATE actors SET actor_status = 'suspended' WHERE id = $1",
            ),
            (
                "pending",
                "UPDATE actors SET actor_status = 'pending' WHERE id = $1",
            ),
            (
                "erased",
                "WITH erased AS (UPDATE actors SET actor_status = 'suspended', erased_at = now() \
                 WHERE id = $1) UPDATE sessions SET revoked_at = now() WHERE actor_id = $1",
            ),
        ];
        set_limit(&pool, 7).await;
        for (n, (case, setup)) in setups.into_iter().enumerate() {
            let actor = insert_actor(&pool, &format!("member{n}"), "active").await;
            let tokens = sign_in(&pool, &config, actor).await;
            assert!(
                reads(&pool, actor, tokens.session_id).await,
                "{case}: the control"
            );
            sqlx::query(setup).bind(actor).execute(&pool).await.unwrap();

            assert!(
                renews(&pool, &config, &tokens.refresh_token)
                    .await
                    .is_none(),
                "{case}: renewed"
            );
            let reading = reads(&pool, actor, tokens.session_id).await;
            if matches!(case, "suspended" | "pending") {
                assert!(reading, "{case}: the token reads until it lapses");
            } else {
                assert!(!reading, "{case}: the access token still reads");
                assert_eq!(
                    csrf_token(&pool, tokens.session_id).await.unwrap(),
                    None,
                    "{case}: the pages' token still stands"
                );
            }
            assert!(
                refresh_session(&pool, &config, &tokens.refresh_token)
                    .await
                    .is_err(),
                "{case}: refreshed"
            );
        }
    }

    #[ignore = "requires a database; run with --include-ignored"]
    #[sqlx::test(migrations = "../../migrations")]
    async fn renewal_never_slides_past_the_limit(pool: PgPool) {
        let config = long_config();
        let alice = insert_actor(&pool, "alice", "active").await;
        let tokens = sign_in(&pool, &config, alice).await;
        set_limit(&pool, 7).await;
        signed_in_days_ago(&pool, tokens.session_id, 6).await;

        let renewed = renews(&pool, &config, &tokens.refresh_token)
            .await
            .expect("within the limit");
        assert!(
            (86_390..=86_400).contains(&renewed.refresh_expires_in),
            "a day is left of the limit, got {}",
            renewed.refresh_expires_in
        );
        let capped: bool = sqlx::query_scalar(
            "SELECT abs(EXTRACT(EPOCH FROM expires_at - (created_at + interval '7 days'))) < 5 \
             FROM sessions WHERE id = $1",
        )
        .bind(tokens.session_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(capped, "the expiry is the sign-in plus the limit");
    }

    #[ignore = "requires a database; run with --include-ignored"]
    #[sqlx::test(migrations = "../../migrations")]
    async fn a_sign_in_under_a_short_limit_expires_at_the_limit(pool: PgPool) {
        let config = long_config();
        let alice = insert_actor(&pool, "alice", "active").await;
        set_limit(&pool, 1).await;
        let tokens = sign_in(&pool, &config, alice).await;
        assert!(
            (86_390..=86_400).contains(&tokens.refresh_expires_in),
            "a day, not the refresh lifetime, got {}",
            tokens.refresh_expires_in
        );
    }

    #[ignore = "requires a database; run with --include-ignored"]
    #[sqlx::test(migrations = "../../migrations")]
    async fn with_no_limit_a_session_renews_at_any_age(pool: PgPool) {
        let config = long_config();
        let alice = insert_actor(&pool, "alice", "active").await;
        let tokens = sign_in(&pool, &config, alice).await;
        signed_in_days_ago(&pool, tokens.session_id, 400).await;
        assert!(
            renews(&pool, &config, &tokens.refresh_token)
                .await
                .is_some()
        );

        sqlx::query("DELETE FROM instance_settings")
            .execute(&pool)
            .await
            .unwrap();
        assert!(
            renews(&pool, &config, &tokens.refresh_token)
                .await
                .is_some(),
            "no settings row is no limit"
        );
        assert!(reads(&pool, alice, tokens.session_id).await);
        let bob = insert_actor(&pool, "bob", "active").await;
        let fresh = sign_in(&pool, &config, bob).await;
        assert!(
            (config.refresh_ttl_secs - 5..=config.refresh_ttl_secs)
                .contains(&fresh.refresh_expires_in),
            "a sign-in with no settings row lasts the refresh lifetime"
        );
    }

    /// The API's refresh is single use, and its successor keeps the
    /// sign-in time, so the age limit still counts from the sign-in.
    #[ignore = "requires a database; run with --include-ignored"]
    #[sqlx::test(migrations = "../../migrations")]
    async fn an_api_refresh_is_single_use_and_keeps_the_sign_in_time(pool: PgPool) {
        let config = long_config();
        let alice = insert_actor(&pool, "alice", "active").await;
        let first = sign_in(&pool, &config, alice).await;
        signed_in_days_ago(&pool, first.session_id, 2).await;

        let second = refresh_session(&pool, &config, &first.refresh_token)
            .await
            .expect("refreshes");
        assert_eq!(second.csrf_token, first.csrf_token);
        let same: bool = sqlx::query_scalar(
            "SELECT a.created_at = b.created_at FROM sessions a, sessions b \
             WHERE a.id = $1 AND b.id = $2",
        )
        .bind(first.session_id)
        .bind(second.session_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(same, "the successor carries the sign-in time");

        let replayed = refresh_session(&pool, &config, &first.refresh_token).await;
        assert!(
            matches!(replayed, Err(NoombatError::Forbidden)),
            "{replayed:?}"
        );
        assert_eq!(
            rows(&pool, alice).await,
            (2, 1),
            "a second use mints nothing"
        );

        set_limit(&pool, 1).await;
        let past = refresh_session(&pool, &config, &second.refresh_token).await;
        assert!(
            matches!(past, Err(NoombatError::Forbidden)),
            "past the limit, got {past:?}"
        );
    }

    /// Sign-out ends every row of the sign-in, by token or by id, and
    /// earlier access tokens of it read until then.
    #[ignore = "requires a database; run with --include-ignored"]
    #[sqlx::test(migrations = "../../migrations")]
    async fn signing_out_ends_the_whole_lineage(pool: PgPool) {
        let config = test_config();
        let alice = insert_actor(&pool, "alice", "active").await;

        let first = sign_in(&pool, &config, alice).await;
        let second = refresh_session(&pool, &config, &first.refresh_token)
            .await
            .unwrap();
        assert!(
            reads(&pool, alice, first.session_id).await,
            "an earlier access token of the session still reads"
        );
        assert_eq!(
            csrf_token(&pool, first.session_id).await.unwrap(),
            Some(first.csrf_token.clone()),
            "and its pages keep their token"
        );
        revoke_session(&pool, &first.refresh_token).await.unwrap();
        assert_eq!(rows(&pool, alice).await.1, 0, "by the older token");
        assert!(!reads(&pool, alice, first.session_id).await);
        assert!(!reads(&pool, alice, second.session_id).await);
        assert_eq!(csrf_token(&pool, second.session_id).await.unwrap(), None);
        let ended = standing(&pool, second.session_id).await.unwrap().unwrap();
        assert!(!ended.stands);

        let third = sign_in(&pool, &config, alice).await;
        refresh_session(&pool, &config, &third.refresh_token)
            .await
            .unwrap();
        revoke_session_by_id(&pool, third.session_id).await.unwrap();
        assert_eq!(rows(&pool, alice).await.1, 0, "by the older id");
    }

    /// Two accounts' sessions that share a CSRF token are still two
    /// sessions.
    #[ignore = "requires a database; run with --include-ignored"]
    #[sqlx::test(migrations = "../../migrations")]
    async fn a_lineage_never_crosses_accounts(pool: PgPool) {
        let config = test_config();
        let alice = insert_actor(&pool, "alice", "active").await;
        let bob = insert_actor(&pool, "bob", "active").await;
        let hers = sign_in(&pool, &config, alice).await;
        let his = sign_in(&pool, &config, bob).await;
        sqlx::query("UPDATE sessions SET csrf_token = $1 WHERE id = $2")
            .bind(&hers.csrf_token)
            .bind(his.session_id)
            .execute(&pool)
            .await
            .unwrap();

        revoke_session(&pool, &hers.refresh_token).await.unwrap();
        assert_eq!(rows(&pool, bob).await.1, 1, "his session is not hers");
        assert!(reads(&pool, bob, his.session_id).await);
        assert!(
            !reads(&pool, alice, hers.session_id).await,
            "his live row does not keep hers standing"
        );
        assert_eq!(csrf_token(&pool, hers.session_id).await.unwrap(), None);
        assert!(
            !reads(&pool, bob, hers.session_id).await,
            "her session is not his"
        );
    }

    /// A renewal on a page load records activity at most once a day; one in
    /// the background never does.
    #[ignore = "requires a database; run with --include-ignored"]
    #[sqlx::test(migrations = "../../migrations")]
    async fn a_page_load_counts_as_activity_once_a_day(pool: PgPool) {
        let config = test_config();
        let alice = insert_actor(&pool, "alice", "active").await;
        let tokens = sign_in(&pool, &config, alice).await;
        let set_back = |interval: &'static str| {
            let pool = pool.clone();
            async move {
                sqlx::query(
                    "UPDATE actors SET last_sign_in_at = now() - $2::interval WHERE id = $1",
                )
                .bind(alice)
                .bind(interval)
                .execute(&pool)
                .await
                .unwrap();
            }
        };
        let recent = || async {
            sqlx::query_scalar::<_, bool>(
                "SELECT last_sign_in_at > now() - interval '1 minute' FROM actors WHERE id = $1",
            )
            .bind(alice)
            .fetch_one(&pool)
            .await
            .unwrap()
        };

        set_back("2 days").await;
        renew_session(&pool, &config, &tokens.refresh_token, false)
            .await
            .unwrap()
            .expect("renews");
        assert!(!recent().await, "a background renewal is no activity");
        renew_session(&pool, &config, &tokens.refresh_token, true)
            .await
            .unwrap()
            .expect("renews");
        assert!(recent().await, "the day's first page load is");

        set_back("2 hours").await;
        renew_session(&pool, &config, &tokens.refresh_token, true)
            .await
            .unwrap()
            .expect("renews");
        assert!(
            !recent().await,
            "a second page load that day is not recorded"
        );
    }
}
