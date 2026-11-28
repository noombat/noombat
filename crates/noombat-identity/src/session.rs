// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes
//! Session management: JWT access-token issuance and opaque
//! refresh-token lifecycle.
//!
//! Access tokens are short-lived JWTs (HS256) verified statelessly by
//! the middleware. Refresh tokens are opaque random strings, of which
//! the `sessions` table keeps only the hex SHA-256, enabling explicit
//! revocation.
//!
//! Every issuing transaction admits the account before it writes a row: a
//! sign-in takes the actor row's lock through its `UPDATE`, a rotation
//! through `FOR SHARE`. A suspension sets the status and then revokes in
//! one transaction, so it either waits for an issuance and then revokes
//! its row, or the issuance sees the new status and stores nothing.

use chrono::{DateTime, TimeDelta, Utc};
use jsonwebtoken::{DecodingKey, EncodingKey, Header, Validation, decode, encode};
use noombat_core::actor::InstanceRole;
use noombat_core::error::{NoombatError, Result};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

/// How long past its `exp` an access token still verifies, allowing for
/// clocks that disagree.
pub const ACCESS_TOKEN_LEEWAY_SECS: u64 = 60;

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
    /// The `sessions` row this token was issued with, which ties a write
    /// authenticated by the session cookie to that session's CSRF token.
    /// Optional when read: a token without one still verifies, and is
    /// refused only for those writes.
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
/// Every caller of [`create_session`] has to say which of these it is,
/// rather than the distinction living in a comment that a future call
/// site never reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionOrigin {
    /// The actor presented credentials and they were accepted. This is a
    /// sign-in in the sense NodeInfo means, and it is recorded.
    SignIn,
    /// An existing session's refresh token was rotated. Nothing is
    /// recorded: a refresh proves a client still holds a valid token,
    /// which a background tab can do for the whole thirty-day refresh
    /// lifetime without the person being there. Counting it would
    /// reintroduce the over-count that `updated_at` produced.
    Refresh,
}

/// What is known about the session being issued.
///
/// These three describe the event rather than the actor, and they are
/// grouped rather than passed separately because adding `origin` as a
/// further parameter took `create_session` past clippy's argument limit.
#[derive(Debug, Clone, Copy)]
pub struct SessionContext<'a> {
    /// The client's `User-Agent`, when the caller has one to record.
    pub user_agent: Option<&'a str>,
    /// The client's address, when the caller has one to record.
    pub ip_addr: Option<&'a str>,
    /// Whether this is a fresh sign-in or a rotation of an existing one.
    pub origin: SessionOrigin,
    /// The CSRF token a rotation carries over; a sign-in makes a new one.
    pub csrf_token: Option<&'a str>,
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
        }
    }

    /// A refresh-token rotation, with no client details recorded, keeping
    /// the rotated session's CSRF token.
    pub fn refresh(csrf_token: &'a str) -> Self {
        Self {
            user_agent: None,
            ip_addr: None,
            origin: SessionOrigin::Refresh,
            csrf_token: Some(csrf_token),
        }
    }
}

/// Issue a new access/refresh token pair for the given actor, in one
/// transaction that admits the account before it writes the row.
/// `Forbidden`, with nothing stored, for an account that may not sign in.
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
            " RETURNING a.id"
        ))
        .bind(actor_id)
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

    sqlx::query(
        r#"INSERT INTO sessions
               (id, actor_id, refresh_token, user_agent, ip_addr, expires_at, csrf_token)
           VALUES ($1, $2, $3, $4, $5, $6, $7)"#,
    )
    .bind(session_id)
    .bind(actor_id)
    .bind(crate::email::hash_token(&refresh_token))
    .bind(context.user_agent)
    .bind(context.ip_addr)
    .bind(now + TimeDelta::seconds(config.refresh_ttl_secs))
    .bind(&csrf_token)
    .execute(&mut *conn)
    .await?;

    Ok(SessionTokens {
        access_token,
        refresh_token,
        expires_in: config.access_ttl_secs,
        actor_id,
        username: username.to_owned(),
        csrf_token,
        session_id,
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

/// The CSRF token of the session an access token names, while that session
/// stands: a refresh replaces the cookie with one naming the new session,
/// which carries the same token, so only a session ended by logout or a
/// revocation still names this row, and its writes are refused.
pub async fn csrf_token(pool: &PgPool, session_id: Uuid) -> Result<Option<String>> {
    Ok(
        sqlx::query_scalar("SELECT csrf_token FROM sessions WHERE id = $1 AND revoked_at IS NULL")
            .bind(session_id)
            .fetch_optional(pool)
            .await?,
    )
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
/// rejecting tokens issued for a different instance.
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
/// admits the account, revokes the row and inserts a successor with the
/// same CSRF token; a second use of the token finds it revoked and mints
/// nothing.
pub async fn refresh_session(
    pool: &PgPool,
    config: &SessionConfig,
    old_refresh_token: &str,
) -> Result<SessionTokens> {
    let mut tx = pool.begin().await?;
    let row = sqlx::query_as::<_, (Uuid, Uuid, String, InstanceRole, String)>(concat!(
        "SELECT s.id, s.actor_id, a.username, a.instance_role, s.csrf_token \
         FROM sessions s JOIN actors a ON a.id = s.actor_id \
         WHERE s.refresh_token = $1 AND s.revoked_at IS NULL AND s.expires_at > now() AND ",
        admitted!("a")
    ))
    .bind(crate::email::hash_token(old_refresh_token))
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(NoombatError::Forbidden)?;
    let (session_id, actor_id, username, role, csrf_token) = row;

    let context = SessionContext::refresh(&csrf_token);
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

/// Revoke a session (logout).
pub async fn revoke_session(pool: &PgPool, refresh_token: &str) -> Result<()> {
    sqlx::query("UPDATE sessions SET revoked_at = now() WHERE refresh_token = $1")
        .bind(crate::email::hash_token(refresh_token))
        .execute(pool)
        .await?;
    Ok(())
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

    // ..... Leeway .....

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

    // ..... The session store .....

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

        refresh_session(&pool, &config, &tokens.refresh_token)
            .await
            .expect("the token refreshes");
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
}
