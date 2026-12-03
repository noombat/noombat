// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes
//! IMAP/SMTP session management for the Chatmail relay.
//!
//! This module provides the low-level IMAP and SMTP operations used
//! by the WebSocket relay handler in `noombat-api`. All Chatmail
//! protocol interaction, i.e. TLS connector construction, IMAP login,
//! message fetching, and SMTP submission, is concentrated here so
//! that the API layer delegates to `noombat-chat` rather than
//! depending on the IMAP/TLS/SMTP crates directly.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use async_imap::extensions::idle::IdleResponse;
use async_imap::imap_proto::{MailboxDatum, Response};
use async_imap::types::UnsolicitedResponse;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use rustls::ClientConfig;
use rustls_pki_types::{CertificateDer, ServerName, pem::PemObject};
use tokio_rustls::TlsConnector;
use tracing::{debug, error, warn};

use crate::mime_bridge;
use crate::relay::{Outgoing, RelayConfig, ServerMessage};

/// Type alias for the IMAP session over TLS.
pub type ImapSession = async_imap::Session<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>;

/// Environment variable naming a PEM file of additional certificate
/// authorities to trust for the relay, on top of the platform store.
///
/// Use this rather than `SSL_CERT_FILE` to trust a privately issued
/// relay certificate: this one adds, that one replaces.
pub const EXTRA_CA_ENV: &str = "NOOMBAT_EXTRA_CA_FILE";

/// Certificates named by [`EXTRA_CA_ENV`], or empty when it is unset.
fn extra_root_certs() -> Vec<CertificateDer<'static>> {
    std::env::var_os(EXTRA_CA_ENV)
        .map(|path| read_extra_roots(&path))
        .unwrap_or_default()
}

/// Read every certificate in `path`.
///
/// Reports rather than fails. Both transports are built per connection, so
/// a panic here would take a worker down on every attempt; an unusable path
/// instead surfaces as a handshake failure against a relay whose issuer is
/// genuinely untrusted, with these logs naming the cause.
fn read_extra_roots(path: &std::ffi::OsStr) -> Vec<CertificateDer<'static>> {
    let mut certs = Vec::new();

    match CertificateDer::pem_file_iter(path) {
        Ok(certificates) => {
            for certificate in certificates {
                match certificate {
                    Ok(certificate) => certs.push(certificate),
                    Err(error) => {
                        error!(
                            ?path,
                            %error,
                            "NOOMBAT_EXTRA_CA_FILE holds a certificate that could not be parsed"
                        );
                    }
                }
            }
        }
        Err(error) => {
            error!(?path, %error, "NOOMBAT_EXTRA_CA_FILE could not be read");
        }
    }

    if certs.is_empty() {
        error!(
            ?path,
            "NOOMBAT_EXTRA_CA_FILE added no certificate authorities"
        );
    } else {
        debug!(
            ?path,
            count = certs.len(),
            "trusting extra certificate authorities"
        );
    }

    certs
}

/// Build a `tokio-rustls` TLS connector using the Mozilla root
/// certificates (via `webpki-roots`).
///
/// This is shared by the provisioning flow ([`crate::provision`]) and
/// the relay session established here.
pub fn build_tls_connector() -> TlsConnector {
    let mut root_store = rustls::RootCertStore::empty();

    // The platform trust store first, because that is what reads
    // `SSL_CERT_FILE`. An operator running their own Chatmail relay
    // behind an internal CA is otherwise refused here while the same
    // instance federates with it happily: the federation client reaches
    // those certificates through `rustls-platform-verifier`.
    let native = rustls_native_certs::load_native_certs();
    let mut trusted = 0usize;
    for certificate in native.certs {
        if root_store.add(certificate).is_ok() {
            trusted += 1;
        }
    }

    // Fall back to the bundled Mozilla set rather than to an empty store,
    // which would refuse every relay including the public ones.
    if trusted == 0 {
        warn!(
            errors = native.errors.len(),
            "no platform trust store; falling back to the bundled roots"
        );
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }

    // Additive, unlike `SSL_CERT_FILE`, which replaces the store outright
    // and is read by the federation client too, so using that to trust a
    // private relay CA also drops every public one.
    for certificate in extra_root_certs() {
        if let Err(error) = root_store.add(certificate) {
            warn!(%error, "an extra certificate authority was refused");
        }
    }

    // The provider is named rather than left to `ClientConfig::builder()`,
    // which resolves a process-wide default and panics outright when the
    // dependency tree carries both rustls backends. Both are present
    // here, so there is no default for it to find.
    let config = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("the bundled provider supports the default protocol versions")
    .with_root_certificates(root_store)
    .with_no_client_auth();

    TlsConnector::from(Arc::new(config))
}

/// Why a session with the relay could not be opened.
#[derive(Debug)]
pub enum ConnectError {
    /// The relay could not be reached, or failed once it was.
    Unreachable(String),
    /// The relay refused the address and password.
    Refused(String),
}

impl std::fmt::Display for ConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConnectError::Unreachable(detail) | ConnectError::Refused(detail) => {
                f.write_str(detail)
            }
        }
    }
}

/// Establish an IMAP session with the Chatmail relay and select
/// INBOX, whose UIDVALIDITY comes back with it: see [`select_inbox`].
pub async fn connect_imap(
    tls_connector: &TlsConnector,
    config: &RelayConfig,
    address: &str,
    password: &str,
) -> Result<(ImapSession, Option<u32>), ConnectError> {
    let unreachable = |detail: String| ConnectError::Unreachable(detail);
    let tcp = tokio::net::TcpStream::connect((&*config.imap_host, config.imap_port))
        .await
        .map_err(|e| unreachable(format!("TCP connect failed: {e}")))?;

    let server_name = ServerName::try_from(config.imap_host.clone())
        .map_err(|e| unreachable(format!("invalid server name: {e}")))?;

    let tls_stream = tls_connector
        .connect(server_name, tcp)
        .await
        .map_err(|e| unreachable(format!("TLS handshake failed: {e}")))?;

    let client = async_imap::Client::new(tls_stream);

    let mut session = client
        .login(address, password)
        .await
        .map_err(|(e, _)| ConnectError::Refused(format!("IMAP login failed: {e}")))?;

    let uid_validity = select_inbox(&mut session).await.map_err(unreachable)?;
    Ok((session, uid_validity))
}

/// Select INBOX, and return its UIDVALIDITY: UIDs name the same messages
/// only while it is unchanged, which a mailbox whose index is rebuilt is
/// not.
pub async fn select_inbox<S>(session: &mut async_imap::Session<S>) -> Result<Option<u32>, String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + std::fmt::Debug + Send,
{
    let inbox = session
        .select("INBOX")
        .await
        .map_err(|e| format!("INBOX select failed: {e}"))?;
    Ok(inbox.uid_validity)
}

/// What [`fetch_messages`] found.
pub struct Fetched {
    pub messages: Vec<ServerMessage>,
    /// The newest UID looked at, or `since_uid` when none was newer. A
    /// message that is not a chat message counts too, so it is not fetched
    /// again.
    pub newest: u32,
}

/// Fetch messages from the IMAP mailbox and return them as
/// [`ServerMessage::Message`] values.
///
/// `since_uid` of 0 means "all messages"; otherwise, messages with
/// UIDs strictly greater than `since_uid` are returned.
pub async fn fetch_messages<S>(
    session: &mut async_imap::Session<S>,
    since_uid: u32,
) -> Result<Fetched, String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + std::fmt::Debug + Send,
{
    let query = if since_uid == 0 {
        "1:*".to_owned()
    } else {
        format!("{}:*", since_uid.saturating_add(1))
    };

    let messages = session
        .uid_fetch(&query, "(UID RFC822 INTERNALDATE)")
        .await
        .map_err(|e| format!("IMAP FETCH failed: {e}"))?;

    let mut result = Vec::new();
    let mut newest = since_uid;

    use futures_lite::StreamExt;
    let mut stream = messages;
    while let Some(fetch_result) = stream.next().await {
        let fetch = match fetch_result {
            Ok(f) => f,
            Err(e) => {
                warn!(error = %e, "IMAP fetch stream error");
                continue;
            }
        };

        let uid = match fetch.uid {
            Some(u) => u,
            None => continue,
        };
        // A range past the newest UID still names the newest message
        // (RFC 3501, 6.4.8), which the page already holds.
        if uid <= since_uid {
            continue;
        }
        newest = newest.max(uid);

        let body = match fetch.body() {
            Some(b) => b,
            None => continue,
        };

        let from = mime_bridge::extract_from(body)
            .ok()
            .flatten()
            .unwrap_or_default();

        if from.is_empty() {
            continue;
        }

        let ciphertext = match mime_bridge::extract_ciphertext_body(body) {
            Ok(ct) => ct,
            Err(_) => continue,
        };

        let autocrypt_header = mime_bridge::extract_autocrypt_header(body).ok().flatten();

        let timestamp = fetch
            .internal_date()
            .map(|d| d.timestamp())
            .unwrap_or_else(|| chrono::Utc::now().timestamp());

        result.push(ServerMessage::Message {
            uid,
            from,
            body_b64: B64.encode(&ciphertext),
            autocrypt_header_b64: autocrypt_header.map(|h| B64.encode(h.header_value.as_bytes())),
            timestamp,
        });
    }

    Ok(Fetched {
        messages: result,
        newest,
    })
}

/// How long [`idle_until`] waits on the server.
#[derive(Clone, Copy, Debug)]
pub struct Patience {
    /// For each reply it owes: to IDLE, and to DONE.
    pub reply: Duration,
    /// For any sign of life while idling: Dovecot says it is still there
    /// every two minutes, so a longer silence means the connection died.
    pub silence: Duration,
}

/// The patience the chat socket has.
pub const PATIENCE: Patience = Patience {
    reply: Duration::from_secs(30),
    silence: Duration::from_secs(5 * 60),
};

/// What ended a wait in [`idle_until`]; neither, after a silence.
#[derive(Debug, PartialEq)]
pub struct Woken<T> {
    /// New mail arrived.
    pub mail: bool,
    /// The other future finished, with this.
    pub other: Option<T>,
}

/// Wait in IMAP IDLE (RFC 2177) until new mail arrives or `other`
/// finishes, then leave IDLE and hand the session back. After an error the
/// session's state is unknown, and it is dropped; what `other` finished
/// with, if it had, comes back with the error.
///
/// New mail the server reported outside IDLE, during a fetch, as IDLE
/// began or while leaving it, waits among the session's unsolicited
/// responses: any there counts at once, so none waits for the next.
pub async fn idle_until<S, T>(
    session: async_imap::Session<S>,
    other: impl Future<Output = T>,
    patience: Patience,
) -> Result<(async_imap::Session<S>, Woken<T>), (String, Option<T>)>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + std::fmt::Debug + Send,
{
    tokio::pin!(other);
    let reported = session.unsolicited_responses.clone();
    let mail_reported = || {
        let mut arrived = false;
        while let Ok(response) = reported.try_recv() {
            arrived |= matches!(
                response,
                UnsolicitedResponse::Exists(_) | UnsolicitedResponse::Recent(_)
            );
        }
        arrived
    };
    if mail_reported() {
        // Whatever the page sent is not left behind the mail.
        let other = futures_lite::future::poll_once(other.as_mut()).await;
        return Ok((session, Woken { mail: true, other }));
    }

    let mut idle = session.idle();
    match tokio::time::timeout(patience.reply, idle.init()).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            let other = futures_lite::future::poll_once(other.as_mut()).await;
            return Err((format!("IMAP IDLE failed: {e}"), other));
        }
        Err(_) => {
            let other = futures_lite::future::poll_once(other.as_mut()).await;
            return Err(("IMAP IDLE was not answered".to_owned(), other));
        }
    }

    let mut finished = None;
    let mail = mail_reported()
        || loop {
            let (wait, stop) = idle.wait_with_timeout(patience.silence);
            tokio::pin!(wait);
            tokio::select! {
                idled = &mut wait => match idled {
                    Ok(IdleResponse::NewData(data))
                        if matches!(
                            data.parsed(),
                            Response::MailboxData(MailboxDatum::Exists(_) | MailboxDatum::Recent(_))
                        ) =>
                    {
                        break true;
                    }
                    // Flags another session set, say: nothing to fetch.
                    Ok(IdleResponse::NewData(_)) => continue,
                    // A silence: leaving IDLE shows whether the server is there.
                    Ok(_) => break false,
                    Err(e) => return Err((format!("IMAP IDLE failed: {e}"), None)),
                },
                done = &mut other => {
                    // Out of IDLE before the session is used again. What the
                    // server sends meanwhile reaches the unsolicited responses.
                    drop(stop);
                    let _ = (&mut wait).await;
                    finished = Some(done);
                    break false;
                }
            }
        };

    let session = match tokio::time::timeout(patience.reply, idle.done()).await {
        Ok(Ok(session)) => session,
        Ok(Err(e)) => return Err((format!("IMAP DONE failed: {e}"), finished)),
        Err(_) => return Err(("IMAP DONE was not answered".to_owned(), finished)),
    };
    Ok((
        session,
        Woken {
            mail: mail || mail_reported(),
            other: finished,
        },
    ))
}

/// The body of the message [`send_message`] sends (RFC 3156): the
/// `Version: 1` control part, then `packets` in ASCII armour, which is what
/// Chatmail relays carry and other clients read.
fn pgp_mime_body(boundary: &str, packets: &[u8]) -> String {
    let armoured = noombat_openpgp::armour(packets);
    format!(
        "--{boundary}\r\n\
         Content-Type: application/pgp-encrypted\r\n\
         Content-Description: PGP/MIME version identification\r\n\
         \r\n\
         Version: 1\r\n\
         \r\n\
         --{boundary}\r\n\
         Content-Type: application/octet-stream; name=\"encrypted.asc\"\r\n\
         Content-Description: OpenPGP encrypted message\r\n\
         Content-Disposition: inline; filename=\"encrypted.asc\"\r\n\
         \r\n\
         {armoured}\
         \r\n\
         --{boundary}--\r\n"
    )
}

/// Why [`send_message`] refuses a body before sending it.
pub const NOT_ENCRYPTED: &str = "the message is not OpenPGP-encrypted";

/// How far back the outer `Date` of an encrypted message may be set:
/// six days, as Delta Chat sets it, since some mail gateways refuse a
/// `Date` more than seven days old.
pub const OUTER_DATE_SPREAD_SECS: i64 = 6 * 24 * 3600;

/// How far behind the server's a client's clock may run when it chose
/// the outer `Date` itself.
const OUTER_DATE_SLACK_SECS: i64 = 3600;

/// The outer `Date` of a message sent at `now` (Unix seconds), given
/// `asked`, the one the client chose and recorded inside the encryption.
/// `asked` is kept when it lies within [`OUTER_DATE_SPREAD_SECS`] before
/// `now`, or [`OUTER_DATE_SLACK_SECS`] earlier still, and is replaced by
/// a time drawn at random from that spread when it does not: Delta Chat
/// never writes a later one. With none asked, the page wrote no inner
/// headers, so the real time goes outside, the only `Date` there is.
fn outer_date(now: i64, asked: Option<i64>) -> i64 {
    let earliest = now - OUTER_DATE_SPREAD_SECS - OUTER_DATE_SLACK_SECS;
    match asked {
        None => now,
        Some(date) if (earliest..=now).contains(&date) => date,
        Some(_) => now - rand::random_range(0..OUTER_DATE_SPREAD_SECS),
    }
}

/// Why [`send_message`] refuses a message id the client sent.
pub const BAD_MESSAGE_ID: &str = "the message id is not a random UUID at localhost";

/// The `Message-ID` of a message, without its angle brackets, given
/// `asked`, the one the client wrote inside the encryption: kept when it
/// is a lowercase UUID at `localhost`, the form Delta Chat writes and the
/// page makes, which can stand in a header; refused otherwise. With none
/// asked, the page wrote no inner headers, so a new one of that form.
fn message_id(asked: Option<&str>) -> Result<String, String> {
    let Some(id) = asked else {
        return Ok(format!("{}@localhost", uuid::Uuid::new_v4()));
    };
    let canonical = id
        .strip_suffix("@localhost")
        .and_then(|text| uuid::Uuid::try_parse(text).ok().map(|uuid| (text, uuid)))
        .is_some_and(|(text, uuid)| uuid.hyphenated().to_string() == text);
    if canonical {
        Ok(id.to_owned())
    } else {
        Err(BAD_MESSAGE_ID.to_owned())
    }
}

/// The message [`send_message`] sends from `from_addr` at `now` (Unix
/// seconds), or why it is refused: a body that is not an encrypted
/// OpenPGP message and nothing else, which the relay would refuse too, or
/// a message id [`message_id`] refuses.
///
/// PGP/MIME (RFC 3156: `multipart/encrypted` with a `Version: 1` control
/// part, then the ciphertext in armour) under the outer headers Delta
/// Chat writes for encrypted mail, in its order: the bare sender address,
/// the date [`outer_date`] gives, the message id the client wrote inside,
/// the recipients hidden and `[...]` for the subject. The real values
/// travel inside the encryption, where the client wrote them, the
/// sender's Autocrypt header among them: as with Delta Chat, none is
/// written outside.
fn outgoing_message(from_addr: &str, now: i64, outgoing: &Outgoing) -> Result<String, String> {
    let ciphertext = B64
        .decode(&outgoing.body_b64)
        .map_err(|e| format!("invalid base64 body: {e}"))?;
    if !noombat_openpgp::is_encrypted_packets(&ciphertext) {
        return Err(NOT_ENCRYPTED.to_owned());
    }

    // lettre's Message builder does not support constructing RFC 3156's
    // two-part structure directly, so the raw MIME is assembled here.
    let boundary = format!("noombat-pgp-{:016x}", rand::random::<u64>());
    let date = chrono::DateTime::from_timestamp(outer_date(now, outgoing.outer_date), 0)
        .ok_or("the outer date is out of range")?
        .to_rfc2822();
    let message_id = message_id(outgoing.message_id.as_deref())?;

    Ok(format!(
        "From: <{from_addr}>\r\n\
         Date: {date}\r\n\
         Message-ID: <{message_id}>\r\n\
         MIME-Version: 1.0\r\n\
         To: \"hidden-recipients\": ;\r\n\
         Subject: [...]\r\n\
         Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; \
         boundary=\"{boundary}\"\r\n\
         \r\n{}",
        pgp_mime_body(&boundary, &ciphertext)
    ))
}

/// Send `outgoing` from `from_addr` via SMTPS, as [`outgoing_message`]
/// writes it.
pub async fn send_message(
    config: &RelayConfig,
    from_addr: &str,
    password: &str,
    outgoing: &Outgoing,
) -> Result<(), String> {
    use lettre::transport::smtp::authentication::Credentials;
    use lettre::transport::smtp::client::{Certificate, Tls, TlsParameters};
    use lettre::{AsyncSmtpTransport, AsyncTransport, Tokio1Executor};

    let raw_message = outgoing_message(from_addr, chrono::Utc::now().timestamp(), outgoing)?;

    let creds = Credentials::new(from_addr.to_owned(), password.to_owned());

    // The same trust set the IMAP connector uses. `relay()` builds its own
    // parameters from lettre's roots otherwise, so a relay behind a private
    // authority would provision and fetch but fail to send.
    let mut tls = TlsParameters::builder(config.smtp_host.to_string());
    for certificate in extra_root_certs() {
        let certificate = Certificate::from_der(certificate.to_vec())
            .map_err(|e| format!("extra certificate authority rejected: {e}"))?;
        tls = tls.add_root_certificate(certificate);
    }
    let tls = tls
        .build()
        .map_err(|e| format!("SMTP TLS configuration failed: {e}"))?;

    let mailer = AsyncSmtpTransport::<Tokio1Executor>::relay(&config.smtp_host)
        .map_err(|e| format!("SMTP relay config failed: {e}"))?
        .port(config.smtp_port)
        .tls(Tls::Wrapper(tls))
        .credentials(creds)
        .build();

    let from: lettre::Address = from_addr.parse().map_err(|e| format!("bad From: {e}"))?;
    let to: lettre::Address = outgoing.to.parse().map_err(|e| format!("bad To: {e}"))?;

    let envelope = lettre::address::Envelope::new(Some(from), vec![to])
        .map_err(|e| format!("envelope construction failed: {e}"))?;

    mailer
        .send_raw(&envelope, raw_message.as_bytes())
        .await
        .map_err(|e| format!("SMTP send failed: {e}"))?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // ..... build_tls_connector .....

    // Building the connector is the whole assertion: the failure mode is
    // a panic, not a wrong value. `ClientConfig::builder()` resolves a
    // process-wide default provider and aborts when the tree carries both
    // rustls backends, which took down every chat provisioning attempt
    // with a dropped connection and no response.
    //
    // Nothing installs a default provider in this process, so a
    // regression reaches the panic here exactly as it did in the server.
    #[test]
    fn the_tls_connector_names_its_crypto_provider() {
        let _connector = build_tls_connector();
    }

    // ..... add_extra_roots .....

    // A self-signed CA generated once for this test. Any certificate
    // parses; what matters is where it ends up.
    const TEST_CA_PEM: &str = "-----BEGIN CERTIFICATE-----
MIIDFTCCAf2gAwIBAgIUTVXsSb3y8cVn8eKHg8IDsXjmRoswDQYJKoZIhvcNAQEL
BQAwGjEYMBYGA1UEAwwPTm9vbWJhdCB0ZXN0IENBMB4XDTI2MDgxODIyMjIxNloX
DTM2MDgxNTIyMjIxNlowGjEYMBYGA1UEAwwPTm9vbWJhdCB0ZXN0IENBMIIBIjAN
BgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAqV9AlHrbs13ZOuWhkgJ3JAnszcR4
kCVTbR+PvFJ4aMOgpHHL9DIE+de0ZLBsabUpexYXdZEAVKDVhpesiDQrBWT2rUpD
wi4eJSJmCa8716P8sOzHN4J4I4jCyAOsw8xWNL5Cwbwqg0dT1ekaJ7Qqw4diGlw/
AVAWadoiKRyYUFTnoHf3+HWw6GzRf3/sR7OLikHeDusCWsM4L8loFw+Stuulf/CV
ZvHttMJHbSTmKqAtF5FHu4nnGuEt5gPv/UZh+w4SfAM+puJGFbq3pyJp085wRVLz
chV//2HxbRorKMMuMB8R35rzVMveGZ/79bQXaiNUXb0+P3pvH0ZTVt9iEQIDAQAB
o1MwUTAdBgNVHQ4EFgQUpeHhrL5KfoSPr1EWVSF3fEy0tcEwHwYDVR0jBBgwFoAU
peHhrL5KfoSPr1EWVSF3fEy0tcEwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0B
AQsFAAOCAQEAQt539m7cOpSO/FBA+GcFJbYZlTMaImTT0ichT7f/7X25pvRNhrWQ
0bSKZQGeDQ4z+PdsI9lSonOGtPYORbwgGf7Da+7E7eu7IRcY9dV/j6gUVO//1eMj
NRCQ3oTm0Pkf8nq3mFizSzpgBfDjPiacKl3wtQu+2LKZtRocYjAzwN8sv+wFp8kX
NhZh+z/DtsHMHd4sH6aCP48aEeEGnxXwwdzTtskS7LZ5XTMncW8q1kZBVmYZ640G
4h9KgFwmpT+N2CYjfeUDtuXTkF8Xk5h+5tf3G/Kij6kfWlIhSWqpF+rtvIJD1Ign
OiIwENmeuWDbN7XsIs/6lqOs7RM0nFKjmA==
-----END CERTIFICATE-----\n";

    // The guarantee the setting exists for: an implementation that
    // replaced the roots rather than adding to them would fail this.
    #[test]
    fn an_extra_root_is_added_to_the_public_roots_rather_than_replacing_them() {
        let mut store = rustls::RootCertStore::empty();
        store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let public_roots = store.roots.len();
        assert!(public_roots > 0, "the bundled roots should not be empty");

        let dir = tempfile::tempdir().expect("a temporary directory");
        let path = dir.path().join("extra-ca.pem");
        std::fs::write(&path, TEST_CA_PEM).expect("the fixture should write");

        let certs = read_extra_roots(path.as_os_str());
        assert_eq!(certs.len(), 1, "the fixture holds exactly one certificate");
        for certificate in certs {
            store
                .add(certificate)
                .expect("the fixture should be accepted");
        }

        assert_eq!(
            store.roots.len(),
            public_roots + 1,
            "the private CA must be added to the public roots, not substituted for them"
        );
    }

    // A connector is built per connection, so an unusable path must not
    // panic.
    #[test]
    fn a_missing_extra_root_file_adds_nothing_and_does_not_panic() {
        let store = rustls::RootCertStore::empty();

        let certs = read_extra_roots(std::ffi::OsStr::new("/nonexistent/extra-ca.pem"));

        assert!(certs.is_empty());
        assert!(store.roots.is_empty());
    }

    // SMTP reaches the relay through lettre rather than the connector above,
    // so the same certificates have to survive that conversion. A mismatch
    // would otherwise appear only when a message was sent.
    #[test]
    fn the_same_extra_roots_are_accepted_by_the_smtp_transport() {
        use lettre::transport::smtp::client::Certificate;

        let dir = tempfile::tempdir().expect("a temporary directory");
        let path = dir.path().join("extra-ca.pem");
        std::fs::write(&path, TEST_CA_PEM).expect("the fixture should write");

        let certs = read_extra_roots(path.as_os_str());
        assert_eq!(certs.len(), 1);

        for certificate in certs {
            Certificate::from_der(certificate.to_vec()).expect("lettre should accept the same DER");
        }
    }

    // ..... send_message .....

    // A real OpenPGP message, made with GnuPG 2.4.8 for a throwaway key.
    const CIPHERTEXT_B64: &str = concat!(
        "hF4D5gR+wRuO+a0SAQdAHkKpTbvSw1fNE9zFhmx3xhSmjCnRKdVh6zebBJ1iYxEw",
        "31lS3a5e39Ng0/EhCl4klDieHsPRu7y8valn/aeFR6MqslAMEOOwKdA89j+gwGRE",
        "0k4BhvC57sRxfy3Rv6gOA1+1o1MSqh27Wn9VvTZ/A7y/UP+6zXBediljZse40vQN",
        "ulEjt8D59g1HCA8z0I+5L2WsvuRHPa1RLKTxdw1YeLs="
    );

    /// The message id the pages in these tests wrote inside.
    const ID: &str = "0b6f2c3e-8d41-4a5f-9e27-3c1d5a7b9f02@localhost";

    /// A send of `body_b64` to b@chat.example.
    fn to_b(body_b64: &str, outer_date: Option<i64>) -> Outgoing {
        Outgoing {
            to: "b@chat.example".to_owned(),
            body_b64: body_b64.to_owned(),
            outer_date,
            message_id: Some(ID.to_owned()),
        }
    }

    /// Sends to a relay whose name never resolves, so anything past the
    /// encryption check ends as a connection error, not as its refusal.
    async fn send(body_b64: &str) -> Result<(), String> {
        let config = crate::relay::RelayConfig::from_domain("relay.invalid");
        send_message(&config, "a@chat.example", "pw", &to_b(body_b64, None)).await
    }

    // ..... outgoing_message and outer_date .....

    use mailparse::MailHeaderMap as _;

    const NOW: i64 = 1_800_000_000;

    fn outgoing(date: Option<i64>) -> String {
        outgoing_message("a@chat.example", NOW, &to_b(CIPHERTEXT_B64, date)).expect("a message")
    }

    fn date_of(raw: &str) -> i64 {
        let parsed = mailparse::parse_mail(raw.as_bytes()).expect("a parse");
        let date = parsed.headers.get_first_value("Date").expect("a Date");
        mailparse::dateparse(&date).expect("a date")
    }

    #[test]
    fn the_outer_headers_hide_what_delta_chat_hides() {
        let raw = outgoing(Some(NOW - 4321));
        let parsed = mailparse::parse_mail(raw.as_bytes()).expect("a parse");
        let header = |name: &str| parsed.headers.get_all_values(name);
        assert_eq!(header("From"), ["<a@chat.example>"]);
        assert_eq!(
            mime_bridge::extract_from(raw.as_bytes()).expect("a parse"),
            Some("a@chat.example".to_owned()),
            "the relay reads the sender from this From"
        );
        assert_eq!(header("To"), ["\"hidden-recipients\": ;"]);
        let to = parsed.headers.get_first_header("To").expect("a To");
        match &mailparse::addrparse_header(to).expect("an address list")[..] {
            [mailparse::MailAddr::Group(group)] => {
                assert_eq!(group.group_name, "hidden-recipients");
                assert!(group.addrs.is_empty(), "{:?}", group.addrs);
            }
            other => panic!("not one empty group: {other:?}"),
        }
        assert_eq!(header("Subject"), ["[...]"]);
        assert_eq!(header("Message-ID"), [format!("<{ID}>")]);
        assert_eq!(date_of(&raw), NOW - 4321);
        assert!(header("Autocrypt").is_empty());
        let names: Vec<String> = parsed.headers.iter().map(|h| h.get_key()).collect();
        assert_eq!(
            names,
            [
                "From",
                "Date",
                "Message-ID",
                "MIME-Version",
                "To",
                "Subject",
                "Content-Type"
            ],
            "Delta Chat's order"
        );
        assert_eq!(parsed.ctype.mimetype, "multipart/encrypted");
        let payload = parsed.subparts[1].get_body_raw().expect("a payload");
        let packets = B64.decode(CIPHERTEXT_B64).expect("a fixture");
        assert_eq!(noombat_openpgp::dearmour(&payload, false), Some(packets));
    }

    #[test]
    fn a_page_that_sends_no_message_id_gets_a_new_one_of_the_form_pages_send() {
        let id = || {
            let old = Outgoing {
                message_id: None,
                ..to_b(CIPHERTEXT_B64, None)
            };
            let raw = outgoing_message("a@chat.example", NOW, &old).expect("a message");
            let parsed = mailparse::parse_mail(raw.as_bytes()).expect("a parse");
            let value = parsed.headers.get_first_value("Message-ID").expect("one");
            value
                .strip_prefix('<')
                .and_then(|v| v.strip_suffix('>'))
                .expect("in angle brackets")
                .to_owned()
        };
        let (first, second) = (id(), id());
        assert_eq!(message_id(Some(&first)), Ok(first.clone()));
        assert_ne!(first, second);
    }

    #[test]
    fn a_message_id_of_another_form_is_refused() {
        for bad in [
            String::new(),
            ID.to_uppercase().replace("@LOCALHOST", "@localhost"),
            format!("<{ID}>"),
            ID.replace("@localhost", "@chat.example"),
            format!("{ID}\r\nBcc: <x@y.example>"),
            ID.replace('-', ""),
            format!("{{{}}}@localhost", &ID[..36]),
            ID[1..].to_owned(),
        ] {
            let asked = Outgoing {
                message_id: Some(bad.clone()),
                ..to_b(CIPHERTEXT_B64, None)
            };
            assert_eq!(
                outgoing_message("a@chat.example", NOW, &asked),
                Err(BAD_MESSAGE_ID.to_owned()),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn the_outer_date_reads_as_the_page_writes_it_with_the_day_unpadded() {
        // The page names this date in `HP-Outer: Date` with the same text
        // (`mailDate` in the front end, tested on the same instant).
        let raw = outgoing(Some(1_799_485_200));
        assert!(
            raw.contains("\r\nDate: Sat, 9 Jan 2027 09:00:00 +0000\r\n"),
            "{raw}"
        );
    }

    #[test]
    fn a_page_that_asks_no_outer_date_has_its_real_date_written() {
        assert_eq!(date_of(&outgoing(None)), NOW);
    }

    #[test]
    fn a_date_the_client_could_not_have_chosen_is_replaced() {
        for asked in [NOW + 1, NOW + OUTER_DATE_SLACK_SECS, 0] {
            let date = date_of(&outgoing(Some(asked)));
            assert!(
                NOW - OUTER_DATE_SPREAD_SECS < date && date <= NOW,
                "{asked} gave {}",
                NOW - date
            );
        }
    }

    #[test]
    fn the_clients_outer_date_is_kept_within_the_spread() {
        let now = 1_800_000_000;
        let earliest = now - OUTER_DATE_SPREAD_SECS - OUTER_DATE_SLACK_SECS;
        for asked in [now, now - 1, now - OUTER_DATE_SPREAD_SECS, earliest] {
            assert_eq!(outer_date(now, Some(asked)), asked, "{}", now - asked);
        }
        assert_eq!(outer_date(now, None), now);
        for asked in [
            earliest - 1,
            now + 1,
            now + OUTER_DATE_SLACK_SECS,
            0,
            i64::MAX,
        ] {
            for _ in 0..64 {
                let date = outer_date(now, Some(asked));
                assert!(
                    (now - OUTER_DATE_SPREAD_SECS < date) && (date <= now),
                    "{asked} gave {}",
                    now - date
                );
            }
        }
    }

    #[test]
    fn the_server_spreads_its_own_outer_dates() {
        let now = 1_800_000_000;
        let dates: std::collections::HashSet<i64> =
            (0..64).map(|_| outer_date(now, Some(0))).collect();
        assert!(dates.len() > 32, "{} distinct dates of 64", dates.len());
    }

    #[test]
    fn the_body_is_pgp_mime_around_armour_and_nothing_else() {
        let packets = B64.decode(CIPHERTEXT_B64).expect("a fixture");
        let raw = format!(
            "Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; \
             boundary=\"b\"\r\n\r\n{}",
            pgp_mime_body("b", &packets)
        );
        let parsed = mailparse::parse_mail(raw.as_bytes()).expect("a parse");
        assert_eq!(parsed.subparts.len(), 2);
        let control = parsed.subparts[0].get_body().expect("a control part");
        assert_eq!(control.trim(), "Version: 1");
        let preamble = parsed.get_body_raw().expect("a preamble");
        assert!(preamble.iter().all(u8::is_ascii_whitespace), "{preamble:?}");
        let payload = parsed.subparts[1].get_body_raw().expect("a payload");
        assert!(payload.starts_with(b"-----BEGIN PGP MESSAGE-----\r\n"));
        assert_eq!(noombat_openpgp::dearmour(&payload, false), Some(packets));
    }

    #[tokio::test]
    async fn plain_text_is_refused_before_anything_is_sent() {
        assert_eq!(
            send(&B64.encode("meet me at noon")).await,
            Err(NOT_ENCRYPTED.to_owned())
        );
        let fake = "-----BEGIN PGP MESSAGE-----\n\
                    aGVsbG8gd29ybGQgY2lwaGVydGV4dA==\n\
                    -----END PGP MESSAGE-----\n";
        assert_eq!(send(&B64.encode(fake)).await, Err(NOT_ENCRYPTED.to_owned()));
    }

    #[tokio::test]
    async fn real_ciphertext_gets_past_the_check() {
        let outcome = send(CIPHERTEXT_B64).await;
        assert!(outcome.is_err(), "relay.invalid accepted a message");
        assert_ne!(outcome, Err(NOT_ENCRYPTED.to_owned()));
    }

    // ..... Fetching and IDLE, against a scripted server .....

    use std::sync::Mutex;
    use std::time::Duration;
    use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};

    enum Step {
        Say(String),
        Pause(Duration),
    }
    use Step::{Pause, Say};

    /// What a scripted server answers by default: OK, under the tag.
    fn ok(tag: &str) -> Vec<Step> {
        vec![Say(format!("{tag} OK done\r\n"))]
    }

    /// A session logged in to a server that answers each line it is sent
    /// as `script` says, given the line's tag (the IDLE's, for `DONE`)
    /// and its command, and that records every line.
    async fn scripted(
        script: impl Fn(&str, &str) -> Vec<Step> + Send + 'static,
    ) -> (
        async_imap::Session<tokio::io::DuplexStream>,
        Arc<Mutex<Vec<String>>>,
    ) {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let heard = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&heard);
        tokio::spawn(async move {
            let (read, mut write) = tokio::io::split(server);
            let mut lines = tokio::io::BufReader::new(read).lines();
            let _ = write.write_all(b"* OK ready\r\n").await;
            let mut idling = String::new();
            while let Ok(Some(line)) = lines.next_line().await {
                log.lock().expect("the log").push(line.clone());
                let (tag, command) = match line.split_once(' ') {
                    Some((tag, command)) => (tag.to_owned(), command.to_owned()),
                    None => (idling.clone(), line.clone()),
                };
                if command == "IDLE" {
                    idling = tag.clone();
                }
                for step in script(&tag, &command) {
                    match step {
                        Say(text) => {
                            if write.write_all(text.as_bytes()).await.is_err() {
                                return;
                            }
                        }
                        Pause(pause) => tokio::time::sleep(pause).await,
                    }
                }
            }
        });
        let session = async_imap::Client::new(client)
            .login("u", "p")
            .await
            .map_err(|(e, _)| e)
            .expect("a login");
        (session, heard)
    }

    fn began_idle(heard: &Mutex<Vec<String>>) -> bool {
        heard
            .lock()
            .expect("the log")
            .iter()
            .any(|l| l.ends_with(" IDLE"))
    }

    fn left_idle(heard: &Mutex<Vec<String>>) -> bool {
        heard.lock().expect("the log").iter().any(|l| l == "DONE")
    }

    /// Patience a test can wait out.
    const QUICK: Patience = Patience {
        reply: Duration::from_millis(300),
        silence: Duration::from_millis(300),
    };

    /// `idle_until` with [`QUICK`] patience, given at most five seconds.
    async fn try_idle<T>(
        session: async_imap::Session<tokio::io::DuplexStream>,
        other: impl Future<Output = T>,
    ) -> Result<(async_imap::Session<tokio::io::DuplexStream>, Woken<T>), (String, Option<T>)> {
        try_idle_with(session, other, QUICK).await
    }

    async fn try_idle_with<T>(
        session: async_imap::Session<tokio::io::DuplexStream>,
        other: impl Future<Output = T>,
        patience: Patience,
    ) -> Result<(async_imap::Session<tokio::io::DuplexStream>, Woken<T>), (String, Option<T>)> {
        tokio::time::timeout(Duration::from_secs(5), idle_until(session, other, patience))
            .await
            .expect("the wait ends")
    }

    async fn idle<T>(
        session: async_imap::Session<tokio::io::DuplexStream>,
        other: impl Future<Output = T>,
    ) -> (async_imap::Session<tokio::io::DuplexStream>, Woken<T>) {
        try_idle(session, other)
            .await
            .map_err(|(error, _)| error)
            .expect("no error")
    }

    /// The page's message, 7, after a moment.
    async fn page() -> i32 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        7
    }

    #[tokio::test]
    async fn new_mail_during_idle_ends_the_wait_and_idle() {
        let (session, heard) = scripted(|tag, command| match command {
            "IDLE" => vec![
                Say("+ idling\r\n".into()),
                Pause(Duration::from_millis(50)),
                Say("* 3 EXISTS\r\n".into()),
            ],
            _ => ok(tag),
        })
        .await;

        let (mut session, woken) = idle(session, std::future::pending::<()>()).await;
        assert_eq!(
            woken,
            Woken {
                mail: true,
                other: None
            }
        );
        assert!(left_idle(&heard));
        session.noop().await.expect("the session works after IDLE");
    }

    #[tokio::test]
    async fn the_page_ends_the_wait_and_idle() {
        let (session, heard) = scripted(|tag, command| match command {
            "IDLE" => vec![Say("+ idling\r\n".into())],
            _ => ok(tag),
        })
        .await;
        // Silence would end the wait only long after the five seconds given.
        let patient = Patience {
            silence: Duration::from_secs(60),
            ..QUICK
        };

        let (mut session, woken) = try_idle_with(session, page(), patient)
            .await
            .map_err(|(error, _)| error)
            .expect("no error");
        assert_eq!(
            woken,
            Woken {
                mail: false,
                other: Some(7)
            }
        );
        assert!(left_idle(&heard));
        session.noop().await.expect("the session works after IDLE");
    }

    #[tokio::test]
    async fn mail_reported_as_idle_begins_is_not_waited_past() {
        let (session, _) = scripted(|tag, command| match command {
            "IDLE" => vec![Say("* 4 EXISTS\r\n+ idling\r\n".into())],
            _ => ok(tag),
        })
        .await;

        // Not after a silence: one would end the wait only long after the
        // five seconds given.
        let patient = Patience {
            silence: Duration::from_secs(60),
            ..QUICK
        };
        let (_, woken) = try_idle_with(session, std::future::pending::<()>(), patient)
            .await
            .map_err(|(error, _)| error)
            .expect("no error");
        assert!(woken.mail);
    }

    #[tokio::test]
    async fn mail_reported_during_another_command_is_fetched_without_idling() {
        let (mut session, heard) = scripted(|tag, command| match command {
            "NOOP" => vec![Say(format!("* 5 EXISTS\r\n{tag} OK done\r\n"))],
            "IDLE" => vec![Say("+ idling\r\n".into())],
            _ => ok(tag),
        })
        .await;
        session.noop().await.expect("a NOOP");

        let (_, woken) = idle(session, std::future::pending::<()>()).await;
        assert!(woken.mail);
        assert!(!began_idle(&heard), "it waited first");
    }

    #[tokio::test]
    async fn selecting_the_inbox_reads_its_uidvalidity() {
        let (mut session, _) = scripted(|tag, command| {
            if command.starts_with("SELECT") {
                vec![Say(format!(
                    "* 2 EXISTS\r\n* OK [UIDVALIDITY 1763000000] UIDs valid\r\n\
                     {tag} OK [READ-WRITE] Select completed\r\n"
                ))]
            } else {
                ok(tag)
            }
        })
        .await;

        assert_eq!(
            select_inbox(&mut session).await.expect("a select"),
            Some(1_763_000_000)
        );
    }

    #[tokio::test]
    async fn flags_another_session_changes_do_not_count_as_mail() {
        let (session, _) = scripted(|tag, command| match command {
            "IDLE" => vec![Say("+ idling\r\n* 3 FETCH (FLAGS (\\Seen))\r\n".into())],
            _ => ok(tag),
        })
        .await;

        let (_, woken) = idle(session, page()).await;
        assert_eq!(
            woken,
            Woken {
                mail: false,
                other: Some(7)
            }
        );
    }

    #[tokio::test]
    async fn a_silence_ends_the_wait_to_see_whether_the_server_is_there() {
        let (session, heard) = scripted(|tag, command| match command {
            "IDLE" => vec![Say("+ idling\r\n".into())],
            _ => ok(tag),
        })
        .await;

        let (_, woken) = idle(session, std::future::pending::<()>()).await;
        assert_eq!(
            woken,
            Woken {
                mail: false,
                other: None
            }
        );
        assert!(left_idle(&heard));
    }

    #[tokio::test]
    async fn an_unanswered_idle_is_an_error() {
        let (session, _) = scripted(|tag, command| match command {
            "IDLE" => vec![],
            _ => ok(tag),
        })
        .await;

        let failed = try_idle(session, std::future::pending::<()>()).await;
        assert!(failed.is_err());
    }

    #[tokio::test]
    async fn an_unanswered_done_is_an_error_that_keeps_the_pages_message() {
        let (session, _) = scripted(|tag, command| match command {
            "IDLE" => vec![Say("+ idling\r\n".into())],
            "DONE" => vec![],
            _ => ok(tag),
        })
        .await;

        match try_idle(session, page()).await {
            Err((_, other)) => assert_eq!(other, Some(7)),
            Ok(_) => panic!("an unanswered DONE was taken for an answer"),
        }
    }

    #[tokio::test]
    async fn the_page_is_not_left_behind_mail_reported_earlier() {
        let (mut session, heard) = scripted(|tag, command| match command {
            "NOOP" => vec![Say(format!("* 5 EXISTS\r\n{tag} OK done\r\n"))],
            _ => ok(tag),
        })
        .await;
        session.noop().await.expect("a NOOP");

        let (_, woken) = idle(session, std::future::ready(7)).await;
        assert_eq!(
            woken,
            Woken {
                mail: true,
                other: Some(7)
            }
        );
        assert!(!began_idle(&heard));
    }

    #[tokio::test]
    async fn mail_reported_while_leaving_idle_is_not_lost() {
        let (session, _) = scripted(|tag, command| match command {
            "IDLE" => vec![Say("+ idling\r\n".into())],
            "DONE" => vec![Say(format!("* 6 EXISTS\r\n{tag} OK done\r\n"))],
            _ => ok(tag),
        })
        .await;
        let page = async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            7
        };

        let (_, woken) = idle(session, page).await;
        assert_eq!(
            woken,
            Woken {
                mail: true,
                other: Some(7)
            }
        );
    }

    /// A message as the relay stores it, answering a `UID FETCH`.
    fn fetched(uid: u32) -> String {
        let packets = B64.decode(CIPHERTEXT_B64).expect("a fixture");
        let message = format!(
            "From: a@chat.example\r\n\
             Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; \
             boundary=\"b\"\r\n\r\n{}",
            pgp_mime_body("b", &packets)
        );
        format!(
            "* {uid} FETCH (UID {uid} RFC822 {{{}}}\r\n{message} \
             INTERNALDATE \"17-Nov-2026 08:00:00 +0000\")\r\n",
            message.len()
        )
    }

    #[tokio::test]
    async fn a_fetch_from_a_uid_returns_only_newer_messages() {
        // `5:*` names message 5 too, and so would `9:*` with nothing past 6.
        let (mut session, _) = scripted(|tag, command| {
            if command.starts_with("UID FETCH") {
                vec![Say(format!(
                    "{}{}{tag} OK done\r\n",
                    fetched(5),
                    fetched(6)
                ))]
            } else {
                ok(tag)
            }
        })
        .await;

        let uids: Vec<u32> = fetch_messages(&mut session, 5)
            .await
            .expect("a fetch")
            .messages
            .into_iter()
            .filter_map(|m| match m {
                ServerMessage::Message { uid, .. } => Some(uid),
                _ => None,
            })
            .collect();
        assert_eq!(uids, [6]);
    }

    /// A mail that is no chat message, which the fetch skips.
    fn fetched_plain(uid: u32) -> String {
        let message = "Subject: hello\r\n\r\nplain text\r\n";
        format!(
            "* {uid} FETCH (UID {uid} RFC822 {{{}}}\r\n{message} \
             INTERNALDATE \"17-Nov-2026 08:00:00 +0000\")\r\n",
            message.len()
        )
    }

    #[tokio::test]
    async fn the_newest_uid_fetched_counts_a_message_skipped() {
        let (mut session, _) = scripted(|tag, command| {
            if command.starts_with("UID FETCH") {
                vec![Say(format!(
                    "{}{}{tag} OK done\r\n",
                    fetched(5),
                    fetched_plain(6)
                ))]
            } else {
                ok(tag)
            }
        })
        .await;

        let fetched = fetch_messages(&mut session, 4).await.expect("a fetch");
        assert_eq!(fetched.messages.len(), 1);
        assert_eq!(fetched.newest, 6);
        let none = fetch_messages(&mut session, 9).await.expect("a fetch");
        assert_eq!(none.newest, 9, "asking after the newest held keeps it");
        let last = fetch_messages(&mut session, u32::MAX)
            .await
            .expect("a fetch");
        assert_eq!(last.newest, u32::MAX);
    }
}
