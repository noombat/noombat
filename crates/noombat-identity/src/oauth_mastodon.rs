// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes
//! "Sign in with Mastodon" via OAuth 2.0 dynamic client registration.
//!
//! Flow:
//! 1. User enters their Mastodon handle (e.g. `@alice@mastodon.social`).
//! 2. Noombat performs WebFinger: discovers the instance domain.
//! 3. Noombat registers (or reuses a cached) OAuth 2.0 client on that
//!    instance via `POST /api/v1/apps`.
//! 4. The user is redirected to their Mastodon instance to authorise.
//! 5. On callback, Noombat exchanges the code for an access token,
//!    fetches the user's Mastodon profile, and creates or links a
//!    local Noombat account.

use noombat_core::envelope;
use noombat_core::error::{NoombatError, Result};
use noombat_core::net::is_private_ip;
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use tracing::info;
use uuid::Uuid;

// ..... Data types .....

/// Cached OAuth client credentials for a remote Mastodon instance.
#[derive(Debug)]
#[allow(dead_code)] // Fields deserialised from the database; read by the OAuth flow.
struct OAuthClient {
    client_id: String,
    client_secret: String,
    redirect_uri: String,
}

/// Response from `POST /api/v1/apps` on a Mastodon instance.
#[derive(Debug, Deserialize)]
struct MastodonAppRegistration {
    client_id: String,
    client_secret: String,
    redirect_uri: String,
}

/// Response from `POST /oauth/token` on a Mastodon instance.
#[derive(Debug, Deserialize)]
struct MastodonTokenResponse {
    access_token: String,
}

/// Response from `GET /api/v1/accounts/verify_credentials`.
#[derive(Debug, Deserialize)]
struct MastodonAccount {
    /// The account name. For local users this is just the username
    /// (e.g. `"alice"`); for remote users it includes the domain
    /// (e.g. `"alice@other.social"`). The `handle_callback` function
    /// always appends the instance domain, so both cases produce a
    /// fully-qualified identifier.
    acct: String,
    display_name: Option<String>,
}

/// The result of a successful Mastodon OAuth callback.
#[derive(Debug, Serialize)]
pub struct MastodonAuthResult {
    pub actor_id: Uuid,
    pub username: String,
    pub is_new: bool,
    /// True when the flow linked the account to the one that started it,
    /// which signs nobody in.
    pub linked: bool,
}

// ..... WebFinger discovery .....

/// Extract the instance domain from a Mastodon handle.
///
/// Accepts `@user@domain`, `user@domain`, or a bare `domain`.
pub fn parse_mastodon_handle(handle: &str) -> Result<(String, String)> {
    let handle = handle.trim().trim_start_matches('@');
    let parts: Vec<&str> = handle.splitn(2, '@').collect();
    match parts.as_slice() {
        [user, domain] if !user.is_empty() && !domain.is_empty() => {
            Ok(((*user).to_owned(), (*domain).to_owned()))
        }
        _ => Err(NoombatError::BadRequest(
            "handle must be in the form @user@domain or user@domain".into(),
        )),
    }
}

/// Discover the Mastodon instance URL via WebFinger.
///
/// Returns the instance base URL (e.g. `https://mastodon.social`).
///
/// The domain is resolved to IP addresses via [`tokio::net::lookup_host`]
/// and each address is checked against private, loopback, and link-local
/// ranges before issuing an HTTP request. This prevents SSRF attacks
/// where a user-controlled domain resolves to an internal network address.
async fn discover_instance(domain: &str) -> Result<String> {
    // Resolve the domain to IP addresses and reject private ranges
    // to prevent SSRF.
    let addr_str = format!("{domain}:443");
    let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host(&addr_str)
        .await
        .map_err(|e| NoombatError::Federation(format!("DNS resolution failed for {domain}: {e}")))?
        .collect();

    if addrs.is_empty() {
        return Err(NoombatError::Federation(format!(
            "DNS resolution returned no addresses for {domain}"
        )));
    }

    for addr in &addrs {
        if is_private_ip(addr.ip()) {
            return Err(NoombatError::BadRequest(format!(
                "domain {domain} resolves to a private/reserved IP address"
            )));
        }
    }

    // Pin the validated address to a purpose-built client so that a
    // DNS rebinding attack between resolution and connection cannot
    // redirect to an internal address.
    //
    // `reqwest::RequestBuilder` does not support per-request DNS
    // overrides, so a new `Client` is constructed. The user-agent
    // and timeout are replicated from the shared client constructed
    // in `main.rs`. If those defaults change, `pinned_client` must be
    // updated to match.
    let resolved_addr = addrs[0];
    let pinned_client = pinned_client(domain, resolved_addr)?;
    let base = format!("https://{domain}");
    let webfinger_url = format!("{base}/.well-known/webfinger?resource=acct:test@{domain}");
    let resp = pinned_client
        .get(&webfinger_url)
        .send()
        .await
        .map_err(|e| NoombatError::Federation(format!("instance discovery failed: {e}")))?;

    if resp.status().is_server_error() {
        return Err(NoombatError::Federation(format!(
            "instance {domain} returned {}",
            resp.status()
        )));
    }

    Ok(base)
}

/// A client that reaches `domain` at `addr` and nowhere else. A redirect
/// or a proxy named in the environment would reach an address nobody
/// checked, so it follows neither.
fn pinned_client(domain: &str, addr: std::net::SocketAddr) -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .user_agent(format!("Noombat/{}", env!("CARGO_PKG_VERSION")))
        .timeout(std::time::Duration::from_secs(30))
        .resolve(domain, addr)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
        .map_err(|e| NoombatError::Internal(format!("failed to build pinned HTTP client: {e}")))
}

// ..... Client registration .....

/// Retrieve a cached OAuth client for the given instance domain, or
/// register a new one via `POST /api/v1/apps`.
async fn get_or_register_client(
    pool: &PgPool,
    http_client: &reqwest::Client,
    instance_domain: &str,
    instance_base: &str,
    our_domain: &str,
) -> Result<OAuthClient> {
    // Check the cache first.
    if let Some(row) = sqlx::query_as::<_, (String, String, String)>(
        "SELECT client_id, client_secret, redirect_uri FROM oauth_clients \
         WHERE instance_domain = $1",
    )
    .bind(instance_domain)
    .fetch_optional(pool)
    .await?
    {
        return Ok(OAuthClient {
            client_id: row.0,
            client_secret: envelope::open_auto(&row.1)?,
            redirect_uri: row.2,
        });
    }

    // Register a new client.
    let redirect_uri = format!("https://{our_domain}/api/v1/auth/mastodon/callback");

    let resp = http_client
        .post(format!("{instance_base}/api/v1/apps"))
        .form(&[
            ("client_name", "Noombat"),
            ("redirect_uris", redirect_uri.as_str()),
            ("scopes", "read:accounts"),
            ("website", &format!("https://{our_domain}")),
        ])
        .send()
        .await
        .map_err(|e| NoombatError::Federation(format!("client registration failed: {e}")))?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(NoombatError::Federation(format!(
            "client registration on {instance_domain} returned {status}: {body}"
        )));
    }

    let app: MastodonAppRegistration = resp.json().await.map_err(|e| {
        NoombatError::Federation(format!("malformed app registration response: {e}"))
    })?;

    // Cache the client credentials (encrypt the secret at rest).
    let sealed_secret = envelope::seal_auto(&app.client_secret)?;
    sqlx::query(
        r#"INSERT INTO oauth_clients (instance_domain, client_id, client_secret, redirect_uri)
           VALUES ($1, $2, $3, $4)
           ON CONFLICT (instance_domain)
           DO UPDATE SET client_id = $2, client_secret = $3, redirect_uri = $4"#,
    )
    .bind(instance_domain)
    .bind(&app.client_id)
    .bind(&sealed_secret)
    .bind(&app.redirect_uri)
    .execute(pool)
    .await?;

    info!(instance = %instance_domain, "OAuth client registered");

    Ok(OAuthClient {
        client_id: app.client_id,
        client_secret: app.client_secret,
        redirect_uri: app.redirect_uri,
    })
}

// ..... Public interface .....

/// Build the authorisation URL to redirect the user to their Mastodon
/// instance.
///
/// Returns `(authorise_url, state_token)`. The caller must store the
/// state token in the `oauth_states` table for CSRF validation.
///
/// `link_actor_id` is `Some` when an account that already exists is adding
/// Mastodon as a second way in, and `None` when this is a sign-in.
pub async fn build_authorise_url(
    pool: &PgPool,
    http_client: &reqwest::Client,
    handle: &str,
    our_domain: &str,
    link_actor_id: Option<Uuid>,
) -> Result<(String, String)> {
    let (_user, instance_domain) = parse_mastodon_handle(handle)?;
    let instance_base = discover_instance(&instance_domain).await?;
    let client = get_or_register_client(
        pool,
        http_client,
        &instance_domain,
        &instance_base,
        our_domain,
    )
    .await?;

    let state = crate::oauth_util::generate_state_token();

    // Persist the OAuth state for CSRF validation on callback.
    let expires =
        chrono::Utc::now() + chrono::Duration::seconds(crate::oauth_util::STATE_LIFETIME_SECS);
    sqlx::query(
        r#"INSERT INTO oauth_states (state, provider, instance_domain, link_actor_id, expires_at)
           VALUES ($1, 'mastodon', $2, $3, $4)"#,
    )
    .bind(&state)
    .bind(&instance_domain)
    .bind(link_actor_id)
    .bind(expires)
    .execute(pool)
    .await?;

    let url = format!(
        "{instance_base}/oauth/authorize?client_id={}&redirect_uri={}\
         &response_type=code&scope=read:accounts&state={state}",
        crate::oauth_util::urlencoding(&client.client_id),
        crate::oauth_util::urlencoding(&client.redirect_uri),
    );

    Ok((url, state))
}

/// Handle the OAuth callback from a Mastodon instance.
///
/// Exchanges the authorisation code for an access token, fetches the
/// user's Mastodon profile, and creates or links a local Noombat
/// account.
///
/// `browser_actor` is the account whose session the finishing browser
/// still holds: a link flow links only for the account that started it.
pub async fn handle_callback(
    pool: &PgPool,
    http_client: &reqwest::Client,
    our_domain: &str,
    code: &str,
    state: &str,
    allow_registration: bool,
    browser_actor: Option<Uuid>,
) -> Result<MastodonAuthResult> {
    // Validate and consume the OAuth state.
    let row = sqlx::query_as::<_, (String, Option<Uuid>)>(
        r#"DELETE FROM oauth_states
           WHERE state = $1 AND provider = 'mastodon' AND expires_at > now()
           RETURNING instance_domain, link_actor_id"#,
    )
    .bind(state)
    .fetch_optional(pool)
    .await?
    .ok_or(NoombatError::Forbidden)?;

    let instance_domain = row.0;
    // `Some` when this flow was started by a signed-in account adding
    // Mastodon as a second way in. Taken from the session that started it,
    // never from the redirect.
    let link_actor_id = row.1;
    crate::oauth_util::refuse_a_link_without_its_session(link_actor_id, browser_actor)?;
    let instance_base = format!("https://{instance_domain}");

    let client = sqlx::query_as::<_, (String, String, String)>(
        "SELECT client_id, client_secret, redirect_uri FROM oauth_clients \
         WHERE instance_domain = $1",
    )
    .bind(&instance_domain)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| {
        NoombatError::Internal("OAuth client not found after state validation".into())
    })?;

    let decrypted_secret = envelope::open_auto(&client.1)?;

    // Exchange the code for an access token.
    let token_resp = http_client
        .post(format!("{instance_base}/oauth/token"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("client_id", &client.0),
            ("client_secret", &decrypted_secret),
            ("redirect_uri", &client.2),
            ("scope", "read:accounts"),
        ])
        .send()
        .await
        .map_err(|e| NoombatError::Federation(format!("token exchange failed: {e}")))?;

    if !token_resp.status().is_success() {
        let status = token_resp.status();
        let body = token_resp.text().await.unwrap_or_default();
        return Err(NoombatError::Federation(format!(
            "token exchange on {instance_domain} returned {status}: {body}"
        )));
    }

    let token: MastodonTokenResponse = token_resp
        .json()
        .await
        .map_err(|e| NoombatError::Federation(format!("malformed token response: {e}")))?;

    // Fetch the user's Mastodon profile.
    let profile_resp = http_client
        .get(format!(
            "{instance_base}/api/v1/accounts/verify_credentials"
        ))
        .bearer_auth(&token.access_token)
        .send()
        .await
        .map_err(|e| NoombatError::Federation(format!("profile fetch failed: {e}")))?;

    let account: MastodonAccount = profile_resp
        .json()
        .await
        .map_err(|e| NoombatError::Federation(format!("malformed profile response: {e}")))?;

    // Derive a local username from the Mastodon account. Replace
    // characters not valid in Noombat usernames.
    let remote_acct = format!("{}@{}", account.acct, instance_domain);

    // Check whether a local actor already exists for this Mastodon
    // account (linked via the `oauth_identities` table).
    let existing = crate::oauth_util::find_linked_actor(pool, "mastodon", &remote_acct).await?;

    // Linking: attach this Mastodon account to the account that started
    // the flow.
    if let Some(actor_id) = link_actor_id {
        // Started by a session that may have been suspended since.
        crate::login::may_sign_in(pool, actor_id).await?;
        if let Some((owner, _)) = existing {
            // One remote account, one local account. Silently re-pointing
            // it would take the second way in away from whoever holds it.
            return Err(if owner == actor_id {
                NoombatError::BadRequest(
                    "that Mastodon account is already linked to this account".into(),
                )
            } else {
                NoombatError::BadRequest(
                    "that Mastodon account is linked to another account".into(),
                )
            });
        }

        let username =
            crate::oauth_util::link_identity(pool, actor_id, "mastodon", &remote_acct).await?;

        info!(
            username = %username,
            remote = %remote_acct,
            "Mastodon account linked to an existing account"
        );
        return Ok(MastodonAuthResult {
            actor_id,
            username,
            is_new: false,
            linked: true,
        });
    }

    // Sign in if the identity is already linked, otherwise register,
    // which `allow_registration` may refuse. The lookup above is repeated
    // inside, cheaply, so that the linking branch and this one cannot
    // drift apart on the `a.is_local = TRUE` filter.
    let local_username = derive_username(&account.acct, &instance_domain);
    let (actor_id, username, is_new) = crate::oauth_util::sign_in_or_register(
        pool,
        "mastodon",
        &remote_acct,
        &local_username,
        account.display_name,
        our_domain,
        allow_registration,
    )
    .await?;

    if is_new {
        info!(
            username = %username,
            mastodon_acct = %remote_acct,
            "Mastodon OAuth account created"
        );
    }

    Ok(MastodonAuthResult {
        actor_id,
        username,
        is_new,
        linked: false,
    })
}

// ..... Helpers .....

/// Derive a Noombat-compatible username from a Mastodon account.
fn derive_username(acct: &str, instance_domain: &str) -> String {
    // Take the local part and sanitise: lowercase, ASCII letters,
    // digits, and underscores only.
    let base: String = acct
        .split('@')
        .next()
        .unwrap_or(acct)
        .to_lowercase()
        .chars()
        .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '_')
        .collect();

    let base = if base.is_empty() || !base.starts_with(|c: char| c.is_ascii_lowercase()) {
        format!("m_{base}")
    } else {
        base
    };

    // Truncate to 24 characters to leave room for a numeric suffix.
    let truncated: String = base.chars().take(24).collect();

    // Append a short domain discriminator to reduce collisions.
    let domain_short: String = instance_domain
        .split('.')
        .next()
        .unwrap_or("fedi")
        .chars()
        .filter(|c| c.is_ascii_lowercase())
        .take(4)
        .collect();

    format!("{truncated}_{domain_short}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_handle_with_leading_at() {
        let (user, domain) = parse_mastodon_handle("@alice@mastodon.social").unwrap();
        assert_eq!(user, "alice");
        assert_eq!(domain, "mastodon.social");
    }

    #[test]
    fn parse_handle_without_leading_at() {
        let (user, domain) = parse_mastodon_handle("alice@mastodon.social").unwrap();
        assert_eq!(user, "alice");
        assert_eq!(domain, "mastodon.social");
    }

    #[test]
    fn parse_handle_invalid() {
        assert!(parse_mastodon_handle("alice").is_err());
        assert!(parse_mastodon_handle("@alice").is_err());
        assert!(parse_mastodon_handle("").is_err());
    }

    #[test]
    fn derive_username_basic() {
        let u = derive_username("Alice", "mastodon.social");
        assert!(u.starts_with("alice_mast"));
        assert!(u.len() <= 30);
    }

    #[test]
    fn derive_username_numeric_start() {
        let u = derive_username("123test", "example.org");
        assert!(u.starts_with("m_123test"));
    }

    // ..... is_private_ip / is_private_v4 .....

    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    #[test]
    fn rejects_ipv4_loopback() {
        assert!(is_private_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    }

    #[test]
    fn rejects_ipv4_private() {
        assert!(is_private_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
        assert!(is_private_ip(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1))));
        assert!(is_private_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));
    }

    #[test]
    fn rejects_ipv4_link_local() {
        assert!(is_private_ip(IpAddr::V4(Ipv4Addr::new(169, 254, 1, 1))));
    }

    #[test]
    fn rejects_ipv4_documentation() {
        assert!(is_private_ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))));
        assert!(is_private_ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))));
        assert!(is_private_ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))));
    }

    #[test]
    fn rejects_ipv4_cgn() {
        assert!(is_private_ip(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))));
        assert!(is_private_ip(IpAddr::V4(Ipv4Addr::new(100, 127, 255, 254))));
        // 100.128.0.1 is outside 100.64/10.
        assert!(!is_private_ip(IpAddr::V4(Ipv4Addr::new(100, 128, 0, 1))));
    }

    #[test]
    fn accepts_public_ipv4() {
        assert!(!is_private_ip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
        assert!(!is_private_ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
        assert!(!is_private_ip(IpAddr::V4(Ipv4Addr::new(93, 184, 215, 14))));
    }

    #[test]
    fn rejects_ipv6_loopback() {
        assert!(is_private_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    }

    #[test]
    fn rejects_ipv6_ula() {
        assert!(is_private_ip(IpAddr::V6(Ipv6Addr::new(
            0xfc00, 0, 0, 0, 0, 0, 0, 1
        ))));
        assert!(is_private_ip(IpAddr::V6(Ipv6Addr::new(
            0xfd12, 0x3456, 0, 0, 0, 0, 0, 1
        ))));
    }

    #[test]
    fn rejects_ipv6_link_local() {
        assert!(is_private_ip(IpAddr::V6(Ipv6Addr::new(
            0xfe80, 0, 0, 0, 0, 0, 0, 1
        ))));
        // fe80:0001::1 is within fe80::/10.
        assert!(is_private_ip(IpAddr::V6(Ipv6Addr::new(
            0xfe80, 1, 0, 0, 0, 0, 0, 1
        ))));
        // febf::1 is the last address in fe80::/10.
        assert!(is_private_ip(IpAddr::V6(Ipv6Addr::new(
            0xfebf, 0, 0, 0, 0, 0, 0, 1
        ))));
        // fe7f::1 is just below fe80::/10, and in no refused range.
        assert!(!is_private_ip(IpAddr::V6(Ipv6Addr::new(
            0xfe7f, 0, 0, 0, 0, 0, 0, 1
        ))));
        // fec0::1, just above it, is refused as site-local instead.
        assert!(is_private_ip(IpAddr::V6(Ipv6Addr::new(
            0xfec0, 0, 0, 0, 0, 0, 0, 1
        ))));
    }

    #[test]
    fn rejects_ipv4_mapped_ipv6_loopback() {
        // ::ffff:127.0.0.1
        assert!(is_private_ip(IpAddr::V6(Ipv6Addr::new(
            0, 0, 0, 0, 0, 0xffff, 0x7f00, 0x0001
        ))));
    }

    #[test]
    fn rejects_ipv4_mapped_ipv6_documentation() {
        // ::ffff:192.0.2.1
        assert!(is_private_ip(IpAddr::V6(Ipv6Addr::new(
            0, 0, 0, 0, 0, 0xffff, 0xc000, 0x0201
        ))));
    }

    #[test]
    fn rejects_ipv4_mapped_ipv6_cgn() {
        // ::ffff:100.64.0.1
        assert!(is_private_ip(IpAddr::V6(Ipv6Addr::new(
            0, 0, 0, 0, 0, 0xffff, 0x6440, 0x0001
        ))));
    }

    #[test]
    fn accepts_public_ipv6() {
        assert!(!is_private_ip(IpAddr::V6(Ipv6Addr::new(
            0x2001, 0xdb8, 0, 0, 0, 0, 0, 1
        ))));
        assert!(!is_private_ip(IpAddr::V6(Ipv6Addr::new(
            0x2606, 0x4700, 0, 0, 0, 0, 0, 0x1111
        ))));
    }

    // ..... pinned_client .....

    #[tokio::test]
    async fn the_pinned_client_follows_no_redirect() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        // Accepts a connection and never answers, so following the
        // redirect would hang until the timeout below.
        let target = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        target.set_nonblocking(true).unwrap();
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let reply = format!(
            "HTTP/1.1 302 Found\r\nLocation: http://{}/\r\nContent-Length: 0\r\n\r\n",
            target.local_addr().unwrap()
        );
        tokio::spawn(async move {
            let (mut stream, _) = server.accept().await.unwrap();
            let _ = stream.read(&mut [0u8; 1024]).await;
            stream.write_all(reply.as_bytes()).await.unwrap();
        });
        let client = pinned_client("instance.test", addr).unwrap();
        let url = format!("http://instance.test:{}/", addr.port());
        let response =
            tokio::time::timeout(std::time::Duration::from_secs(5), client.get(url).send())
                .await
                .expect("the redirect was followed")
                .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::FOUND);
        assert!(
            target.accept().is_err(),
            "the redirect target was contacted"
        );
    }

    // The environment is process-wide, so the request runs in a child
    // copy of this test binary given a proxy that is a local listener.
    #[tokio::test]
    async fn the_pinned_client_ignores_a_proxy_named_in_the_environment() {
        if std::env::var_os("NOOMBAT_PROXY_PROBE").is_some() {
            // Nothing listens on port 1, so a direct connection fails at once.
            let client =
                pinned_client("proxy-probe.invalid", "127.0.0.1:1".parse().unwrap()).unwrap();
            let request = client.get("https://proxy-probe.invalid:1/").send();
            let _ = tokio::time::timeout(std::time::Duration::from_secs(3), request).await;
            return;
        }
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let proxy = format!("http://{}", listener.local_addr().unwrap());
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "oauth_mastodon::tests::the_pinned_client_ignores_a_proxy_named_in_the_environment",
            ])
            .env("NOOMBAT_PROXY_PROBE", "1")
            .envs(["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"].map(|k| (k, &proxy)))
            .env_remove("NO_PROXY")
            .env_remove("no_proxy")
            .output()
            .unwrap();
        // A filter that matches nothing runs no test and still exits 0.
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("test result: ok. 1 passed"),
            "the child did not run this test, or it failed"
        );
        assert!(
            listener.accept().is_err(),
            "the client connected to the proxy named in the environment"
        );
    }
}
