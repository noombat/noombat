// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes
//! "Sign in with ORCID" via OAuth 2.0 / OIDC.
//!
//! Flow:
//! 1. The user clicks "Sign in with ORCID."
//! 2. Noombat sends the browser on to ORCID's `/oauth/authorize`.
//! 3. On callback, Noombat exchanges the code for an access token and
//!    the authenticated ORCID iD.
//! 4. The ORCID iD is stored in the `orcid` column; if no local
//!    account exists, one is created.

use noombat_core::error::{NoombatError, Result};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use tracing::info;
use uuid::Uuid;

/// ORCID OAuth configuration.
#[derive(Debug, Clone)]
pub struct OrcidConfig {
    pub client_id: String,
    pub client_secret: String,
    /// The base URI of the ORCID API (default: `https://orcid.org`).
    pub base_uri: String,
    /// The base URI of the ORCID public API (default: `https://pub.orcid.org`).
    pub pub_api_uri: String,
}

impl Default for OrcidConfig {
    fn default() -> Self {
        Self {
            client_id: String::new(),
            client_secret: String::new(),
            base_uri: "https://orcid.org".to_owned(),
            pub_api_uri: "https://pub.orcid.org".to_owned(),
        }
    }
}

/// Response from `POST /oauth/token` on ORCID.
#[derive(Debug, Deserialize)]
#[allow(dead_code)] // Fields deserialised from the ORCID token response.
struct OrcidTokenResponse {
    access_token: String,
    orcid: String,
    name: Option<String>,
}

/// The result of a successful ORCID OAuth callback.
#[derive(Debug, Serialize)]
pub struct OrcidAuthResult {
    pub actor_id: Uuid,
    pub username: String,
    pub orcid: String,
    pub is_new: bool,
    /// True when the flow linked the iD to the account that started it,
    /// which signs nobody in.
    pub linked: bool,
}

/// Build the ORCID authorisation URL.
///
/// `link_actor_id` is `Some` when an account that already exists is adding
/// ORCID as a second way in, and `None` when this is a sign-in. It is taken
/// from the session that starts the flow and recorded here, never read back
/// from the redirect: a callback that took the account to link from
/// anything it received would let an attacker attach their own ORCID to
/// somebody else's account by handing them a link.
///
/// Returns `(authorise_url, state_token)`.
pub async fn build_authorise_url(
    pool: &PgPool,
    orcid_config: &OrcidConfig,
    our_domain: &str,
    link_actor_id: Option<Uuid>,
) -> Result<(String, String)> {
    let redirect_uri = format!("https://{our_domain}/api/v1/auth/orcid/callback");
    let state = crate::oauth_util::generate_state_token();

    let expires =
        chrono::Utc::now() + chrono::Duration::seconds(crate::oauth_util::STATE_LIFETIME_SECS);
    sqlx::query(
        r#"INSERT INTO oauth_states (state, provider, instance_domain, link_actor_id, expires_at)
           VALUES ($1, 'orcid', NULL, $2, $3)"#,
    )
    .bind(&state)
    .bind(link_actor_id)
    .bind(expires)
    .execute(pool)
    .await?;

    let url = format!(
        "{}/oauth/authorize?client_id={}&response_type=code&scope=/authenticate\
         &redirect_uri={}&state={state}",
        orcid_config.base_uri,
        crate::oauth_util::urlencoding(&orcid_config.client_id),
        crate::oauth_util::urlencoding(&redirect_uri),
    );

    Ok((url, state))
}

/// Handle the OAuth callback from ORCID.
///
/// `browser_actor` is the account whose session the finishing browser
/// still holds: a link flow links only for the account that started it.
#[expect(
    clippy::too_many_arguments,
    reason = "the provider's configuration, the redirect's two values and the browser's session"
)]
pub async fn handle_callback(
    pool: &PgPool,
    http_client: &reqwest::Client,
    orcid_config: &OrcidConfig,
    our_domain: &str,
    code: &str,
    state: &str,
    allow_registration: bool,
    browser_actor: Option<Uuid>,
) -> Result<OrcidAuthResult> {
    // Validate and consume the OAuth state, recovering the account to link
    // to if this flow was started as a link rather than as a sign-in.
    let (link_actor_id,) = sqlx::query_as::<_, (Option<Uuid>,)>(
        r#"DELETE FROM oauth_states
           WHERE state = $1 AND provider = 'orcid' AND expires_at > now()
           RETURNING link_actor_id"#,
    )
    .bind(state)
    .fetch_optional(pool)
    .await?
    .ok_or(NoombatError::Forbidden)?;
    crate::oauth_util::refuse_a_link_without_its_session(link_actor_id, browser_actor)?;

    let redirect_uri = format!("https://{our_domain}/api/v1/auth/orcid/callback");

    // Exchange the code for an access token.
    let token_resp = http_client
        .post(format!("{}/oauth/token", orcid_config.base_uri))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("client_id", orcid_config.client_id.as_str()),
            ("client_secret", orcid_config.client_secret.as_str()),
            ("redirect_uri", redirect_uri.as_str()),
        ])
        .header("Accept", "application/json")
        .send()
        .await
        .map_err(|e| NoombatError::Federation(format!("ORCID token exchange failed: {e}")))?;

    if !token_resp.status().is_success() {
        let status = token_resp.status();
        let body = token_resp.text().await.unwrap_or_default();
        return Err(NoombatError::Federation(format!(
            "ORCID token exchange returned {status}: {body}"
        )));
    }

    let token: OrcidTokenResponse = token_resp
        .json()
        .await
        .map_err(|e| NoombatError::Federation(format!("malformed ORCID token response: {e}")))?;

    // Check whether a local actor with this ORCID iD already exists.
    let existing = crate::oauth_util::find_linked_actor(pool, "orcid", &token.orcid).await?;

    // Linking: attach this ORCID iD to the account that started the flow.
    if let Some(actor_id) = link_actor_id {
        // Started by a session that may have been suspended since.
        crate::login::may_sign_in(pool, actor_id).await?;
        if let Some((owner, _)) = existing {
            // One iD, one account. Silently re-pointing it would take the
            // second way in away from whoever holds it now.
            return Err(if owner == actor_id {
                NoombatError::BadRequest("that ORCID iD is already linked to this account".into())
            } else {
                NoombatError::BadRequest("that ORCID iD is linked to another account".into())
            });
        }

        let username =
            crate::oauth_util::link_identity(pool, actor_id, "orcid", &token.orcid).await?;

        // The iD also lives on the actor, for display and for the profile
        // import. Set after the link, so a refused link leaves nothing.
        sqlx::query("UPDATE actors SET orcid = $1, updated_at = now() WHERE id = $2")
            .bind(&token.orcid)
            .bind(actor_id)
            .execute(pool)
            .await?;

        info!(
            username = %username,
            orcid = %token.orcid,
            "ORCID linked to an existing account"
        );
        return Ok(OrcidAuthResult {
            actor_id,
            username,
            orcid: token.orcid,
            is_new: false,
            linked: true,
        });
    }

    // Sign in if the iD is already linked, otherwise register, which
    // `allow_registration` may refuse.
    let base_username = derive_username_from_orcid(&token.orcid, token.name.as_deref());
    let (actor_id, username, is_new) = crate::oauth_util::sign_in_or_register(
        pool,
        "orcid",
        &token.orcid,
        &base_username,
        token.name.clone(),
        our_domain,
        allow_registration,
    )
    .await?;

    if is_new {
        // The iD also lives on the actor, for display and for the profile
        // import. Only on creation: the linking branch above sets it with
        // its own `updated_at`, and a sign-in must not touch the row.
        sqlx::query("UPDATE actors SET orcid = $1 WHERE id = $2")
            .bind(&token.orcid)
            .bind(actor_id)
            .execute(pool)
            .await?;

        info!(
            username = %username,
            orcid = %token.orcid,
            "ORCID OAuth account created"
        );
    }

    Ok(OrcidAuthResult {
        actor_id,
        username,
        orcid: token.orcid,
        is_new,
        linked: false,
    })
}

// ..... Helpers .....

/// Derive a Noombat-compatible username from an ORCID iD or name.
fn derive_username_from_orcid(orcid: &str, name: Option<&str>) -> String {
    if let Some(name) = name {
        let sanitised: String = name
            .to_lowercase()
            .chars()
            .map(|c| {
                if c.is_ascii_lowercase() || c.is_ascii_digit() {
                    c
                } else {
                    '_'
                }
            })
            .collect::<String>()
            .split('_')
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join("_");

        if !sanitised.is_empty() && sanitised.starts_with(|c: char| c.is_ascii_lowercase()) {
            let truncated: String = sanitised.chars().take(28).collect();
            return truncated;
        }
    }

    // Fallback: use the last four digits of the ORCID iD.
    let suffix: String = orcid
        .chars()
        .rev()
        .filter(|c| c.is_ascii_digit())
        .take(4)
        .collect::<String>()
        .chars()
        .rev()
        .collect();

    format!("orcid_{suffix}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derive_username_from_name() {
        let u = derive_username_from_orcid("0000-0002-1825-0097", Some("Jane Doe"));
        assert_eq!(u, "jane_doe");
    }

    #[test]
    fn derive_username_fallback() {
        let u = derive_username_from_orcid("0000-0002-1825-0097", None);
        assert_eq!(u, "orcid_0097");
    }

    #[test]
    fn derive_username_non_ascii_name() {
        let u = derive_username_from_orcid("0000-0002-1825-0097", Some("José García"));
        // Non-ASCII letters are replaced with underscores and collapsed.
        assert!(u.starts_with("jos"));
    }
}
