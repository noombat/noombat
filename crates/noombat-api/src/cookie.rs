// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes
//! The cookies the server sets, and reading them back.
//!
//! - `__Host-noombat_session`: the access token, for as long as it lasts.
//!   Page loads and htmx requests are authenticated by it.
//! - `__Host-noombat_refresh`: the refresh token, for as long as the
//!   session lasts. A request without a usable access token renews from it
//!   ([`crate::middleware::authentication`]).
//! - `__Host-noombat_pending`: a sign-in waiting for its two-factor code.
//! - `__Host-noombat_oauth`: an ORCID or Mastodon flow's state.
//! - `noombat_theme` and `noombat_contrast`: display preferences
//!   ([`crate::theme`]).
//!
//! The session and refresh cookies always travel together: every answer
//! that sets or clears one does the same to the other, so the two always
//! name one session.

use axum::http::header::{CACHE_CONTROL, COOKIE, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue};
use axum::response::Response;
use noombat_identity::oauth_util::STATE_LIFETIME_SECS;
use noombat_identity::session::{PENDING_SIGN_IN_SECS, SessionTokens};

/// Cookie name used for the session JWT.
///
/// The `__Host-` prefix makes the browser refuse the cookie unless it is
/// `Secure`, has `Path=/` and names no `Domain`, so a sibling subdomain
/// cannot set one for this host: no page elsewhere on the site can plant
/// its own session under a longer path for this one to send.
pub const COOKIE_NAME: &str = "__Host-noombat_session";

/// Build a `Set-Cookie` header value that clears the session cookie.
pub fn clear_session_cookie() -> HeaderValue {
    cookie(COOKIE_NAME, "", 0)
}

/// A `Set-Cookie` value with the attributes every cookie here carries,
/// and its lifetime (`Max-Age`):
/// - `HttpOnly`: no script reads it.
/// - `SameSite=Lax`: sent on top-level navigations and same-origin
///   requests, so a provider's redirect back and a link in mail, which
///   are top-level navigations from another site, carry it; forged writes
///   are refused by [`crate::csrf`].
/// - `Secure` and `Path=/`, with no `Domain`: what the `__Host-` prefix
///   requires. Browsers treat `localhost` as secure, so development over
///   plain HTTP keeps the cookie.
fn cookie(name: &str, value: &str, max_age: i64) -> HeaderValue {
    let value =
        format!("{name}={value}; HttpOnly; SameSite=Lax; Secure; Path=/; Max-Age={max_age}");
    HeaderValue::from_str(&value).unwrap_or_else(|_| HeaderValue::from_static(""))
}

/// Cookie name for the refresh token, which outlives the access token: a
/// browser holding only it is renewed on its next request.
pub const REFRESH_COOKIE_NAME: &str = "__Host-noombat_refresh";

/// Append both session cookies to `response`: the access token for its
/// lifetime and the refresh token until the session's expiry.
pub fn set_session_cookies(
    response: &mut Response,
    access_token: &str,
    expires_in: i64,
    refresh_token: &str,
    refresh_expires_in: i64,
) {
    let headers = response.headers_mut();
    headers.append(SET_COOKIE, cookie(COOKIE_NAME, access_token, expires_in));
    headers.append(
        SET_COOKIE,
        cookie(REFRESH_COOKIE_NAME, refresh_token, refresh_expires_in),
    );
}

/// Append both session cookies for a session just issued, and mark the
/// answer for no cache to keep: it carries a new refresh token, in the
/// cookie and, for an API client, in the body too.
pub fn set_issued_cookies(response: &mut Response, tokens: &SessionTokens) {
    set_session_cookies(
        response,
        &tokens.access_token,
        tokens.expires_in,
        &tokens.refresh_token,
        tokens.refresh_expires_in,
    );
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("private, no-store"));
}

/// Append the clearing of both session cookies to `response`.
pub fn clear_session_cookies(response: &mut Response) {
    let headers = response.headers_mut();
    headers.append(SET_COOKIE, clear_session_cookie());
    headers.append(SET_COOKIE, cookie(REFRESH_COOKIE_NAME, "", 0));
}

/// The refresh token the browser's one refresh cookie holds.
pub fn refresh_token(headers: &HeaderMap) -> Option<&str> {
    single(headers, REFRESH_COOKIE_NAME)
}

/// Cookie name for a sign-in waiting for its two-factor code. It grants
/// nothing on its own, and no request renews from it.
pub const PENDING_COOKIE_NAME: &str = "__Host-noombat_pending";

/// Build a `Set-Cookie` header value holding a pending sign-in, for as long
/// as it waits for its code.
pub fn set_pending_cookie(token: &str) -> HeaderValue {
    cookie(PENDING_COOKIE_NAME, token, PENDING_SIGN_IN_SECS)
}

/// Build a `Set-Cookie` header value that clears the pending sign-in.
pub fn clear_pending_cookie() -> HeaderValue {
    cookie(PENDING_COOKIE_NAME, "", 0)
}

/// The pending sign-in the browser's one pending cookie holds.
pub fn pending_sign_in(headers: &HeaderMap) -> Option<&str> {
    single(headers, PENDING_COOKIE_NAME)
}

/// Cookie name tying an OAuth flow to the browser that started it: it
/// holds the flow's state, which the callback must find there. A browser
/// starting a second flow keeps only the newer one.
pub const OAUTH_COOKIE_NAME: &str = "__Host-noombat_oauth";

/// Build a `Set-Cookie` header value holding `state`, for as long as the
/// state lasts.
pub fn set_oauth_cookie(state: &str) -> HeaderValue {
    cookie(OAUTH_COOKIE_NAME, state, STATE_LIFETIME_SECS)
}

/// Build a `Set-Cookie` header value that clears the OAuth flow's cookie.
pub fn clear_oauth_cookie() -> HeaderValue {
    cookie(OAUTH_COOKIE_NAME, "", 0)
}

/// The value of the one cookie named `name`, read from every `Cookie`
/// header, as HTTP/2 may send each cookie in one of its own. None if there
/// is none or more than one: taking the first would let the order the
/// browser sends them in, which a cookie set elsewhere can arrange, decide.
/// A cookie that is not valid text, as one a sibling site sets on the
/// parent domain may be, is skipped alone, not with its whole header.
/// Only the header's own spaces and tabs are trimmed: a name beginning with
/// another kind of space escaped the browser's `__Host-` check and is not
/// this cookie.
pub fn single<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let prefix = format!("{name}=");
    let mut held = headers
        .get_all(COOKIE)
        .iter()
        .flat_map(|v| v.as_bytes().split(|b| *b == b';'))
        .filter_map(|c| std::str::from_utf8(c).ok())
        .filter_map(|c| c.trim_matches([' ', '\t']).strip_prefix(prefix.as_str()));
    match (held.next(), held.next()) {
        (Some(value), None) => Some(value),
        _ => None,
    }
}

/// The OAuth state the browser's cookie holds.
pub fn oauth_state(headers: &HeaderMap) -> Option<&str> {
    single(headers, OAUTH_COOKIE_NAME)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every header meets what the `__Host-` prefix requires, or a browser
    /// drops the cookie (`Secure`, `Path=/`, no `Domain`), and carries its
    /// `SameSite=Lax` and its lifetime.
    #[test]
    fn the_cookie_meets_its_prefixs_rules() {
        let tokens = SessionTokens {
            access_token: "jwt".to_owned(),
            refresh_token: "refresh".to_owned(),
            expires_in: 900,
            actor_id: uuid::Uuid::nil(),
            username: "alice".to_owned(),
            csrf_token: "token".to_owned(),
            session_id: uuid::Uuid::nil(),
            refresh_expires_in: 2_592_000,
        };
        let mut issued = Response::new(axum::body::Body::empty());
        set_issued_cookies(&mut issued, &tokens);
        let mut cleared = Response::new(axum::body::Body::empty());
        clear_session_cookies(&mut cleared);
        let pair = |response: &Response| -> Vec<HeaderValue> {
            response
                .headers()
                .get_all(SET_COOKIE)
                .iter()
                .cloned()
                .collect()
        };
        assert_eq!(
            issued.headers().get(CACHE_CONTROL),
            Some(&HeaderValue::from_static("private, no-store")),
            "no cache may keep an answer that issues a refresh token"
        );
        let (issued, cleared) = (pair(&issued), pair(&cleared));
        assert_eq!((issued.len(), cleared.len()), (2, 2));
        assert!(
            issued[0]
                .to_str()
                .is_ok_and(|v| v.starts_with("__Host-noombat_session=jwt;"))
        );
        assert!(
            issued[1]
                .to_str()
                .is_ok_and(|v| v.starts_with("__Host-noombat_refresh=refresh;"))
        );
        for (header, name, max_age) in [
            (clear_session_cookie(), COOKIE_NAME, "Max-Age=0"),
            (issued[0].clone(), COOKIE_NAME, "Max-Age=900"),
            (issued[1].clone(), REFRESH_COOKIE_NAME, "Max-Age=2592000"),
            (cleared[0].clone(), COOKIE_NAME, "Max-Age=0"),
            (cleared[1].clone(), REFRESH_COOKIE_NAME, "Max-Age=0"),
            (set_pending_cookie("p"), PENDING_COOKIE_NAME, "Max-Age=300"),
            (clear_pending_cookie(), PENDING_COOKIE_NAME, "Max-Age=0"),
            (set_oauth_cookie("state"), OAUTH_COOKIE_NAME, "Max-Age=600"),
            (clear_oauth_cookie(), OAUTH_COOKIE_NAME, "Max-Age=0"),
        ] {
            let header = header.to_str().expect("an ASCII header");
            let attributes: Vec<&str> = header.split("; ").collect();
            assert!(
                header.starts_with(&format!("{name}="))
                    && attributes.contains(&"Secure")
                    && attributes.contains(&"Path=/")
                    && attributes.contains(&"HttpOnly")
                    && attributes.contains(&"SameSite=Lax")
                    && attributes.contains(&max_age)
                    && !header.contains("Domain"),
                "{header}"
            );
        }
    }

    /// The flow's cookie is read when the browser holds exactly one, in one
    /// `Cookie` header or among several; two count as none.
    #[test]
    fn the_flows_cookie_is_read_only_when_single() {
        let headers = |values: &[&str]| {
            let mut headers = HeaderMap::new();
            for value in values {
                headers.append(COOKIE, HeaderValue::from_str(value).expect("a header"));
            }
            headers
        };
        let one = headers(&["a=1; __Host-noombat_oauth=s1; b=2"]);
        let two_in_one = headers(&["__Host-noombat_oauth=s1; __Host-noombat_oauth=s2"]);
        let two_in_two = headers(&["__Host-noombat_oauth=s1", "__Host-noombat_oauth=s2"]);
        let none = headers(&["__Host-noombat_session=jwt"]);
        assert_eq!(oauth_state(&one), Some("s1"));
        assert_eq!(oauth_state(&two_in_one), None);
        assert_eq!(oauth_state(&two_in_two), None);
        assert_eq!(oauth_state(&none), None);
    }

    /// A cookie that is not text, as a sibling site may set on the parent
    /// domain, hides nothing else its header carries.
    #[test]
    fn a_cookie_that_is_not_text_hides_no_other() {
        let mut headers = HeaderMap::new();
        headers.append(
            COOKIE,
            HeaderValue::from_bytes(b"sibling=\xff; __Host-noombat_oauth=s1").expect("a header"),
        );
        assert_eq!(oauth_state(&headers), Some("s1"));
    }

    /// A cookie whose name begins with a space other than the header's own
    /// is not the `__Host-` cookie: the browser saw no prefix on it.
    #[test]
    fn a_name_behind_another_kind_of_space_is_not_the_cookie() {
        for space in ["\u{2000}", "\u{00a0}"] {
            let mut headers = HeaderMap::new();
            let value = format!("{space}__Host-noombat_oauth=planted");
            headers.append(
                COOKIE,
                HeaderValue::from_bytes(value.as_bytes()).expect("a header"),
            );
            assert_eq!(oauth_state(&headers), None, "{space:?}");
        }
    }
}
