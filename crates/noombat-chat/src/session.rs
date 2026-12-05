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

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use async_imap::extensions::idle::IdleResponse;
use async_imap::imap_proto::{AttributeValue, MailboxDatum, Response, Status};
use async_imap::types::UnsolicitedResponse;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use rustls::ClientConfig;
use rustls_pki_types::{CertificateDer, ServerName, pem::PemObject};
use tokio_rustls::TlsConnector;
use tracing::{debug, error, warn};

use crate::mime_bridge;
use crate::relay::{Outgoing, RelayConfig, ServerMessage};

/// A connection an IMAP session can run over.
pub trait MailStream:
    tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + std::fmt::Debug + Send
{
}

impl<S> MailStream for S where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + std::fmt::Debug + Send
{
}

/// An IMAP session, over TLS unless said otherwise.
pub type ImapSession<S = tokio_rustls::client::TlsStream<tokio::net::TcpStream>> =
    async_imap::Session<S>;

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

/// What selecting INBOX says of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Inbox {
    /// Its UIDVALIDITY: UIDs name the same messages only while it is
    /// unchanged, which a mailbox whose index is rebuilt is not.
    pub uid_validity: Option<u32>,
    /// Its UIDNEXT, above every UID it has given out.
    pub uid_next: Option<u32>,
}

/// Establish an IMAP session with the Chatmail relay and select INBOX.
pub async fn connect_imap(
    tls_connector: &TlsConnector,
    config: &RelayConfig,
    address: &str,
    password: &str,
) -> Result<(ImapSession, Inbox), ConnectError> {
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

    open_inbox(tls_stream, address, password).await
}

/// Log in over `stream` and select INBOX.
pub async fn open_inbox<S: MailStream>(
    stream: S,
    address: &str,
    password: &str,
) -> Result<(ImapSession<S>, Inbox), ConnectError> {
    let mut session = async_imap::Client::new(stream)
        .login(address, password)
        .await
        .map_err(|(e, _)| ConnectError::Refused(format!("IMAP login failed: {e}")))?;

    let inbox = session
        .select("INBOX")
        .await
        .map_err(|e| ConnectError::Unreachable(format!("INBOX select failed: {e}")))?;
    let inbox = Inbox {
        uid_validity: inbox.uid_validity,
        uid_next: inbox.uid_next,
    };
    Ok((session, inbox))
}

/// The most messages a batch holds.
const BATCH_MAX_COUNT: u64 = 50;
/// The most bytes of mail a batch holds, by the sizes the mailbox gives,
/// unless its one message is larger.
const BATCH_MAX_BYTES: u64 = 8 * 1024 * 1024;

/// How much [`fetch_batch`] fetches at once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BatchLimits {
    count: u64,
    bytes: u64,
}

impl BatchLimits {
    /// What the page asked for, no more than a batch holds; a 0 asks for
    /// that much.
    pub fn asked(max_count: u64, max_bytes: u64) -> Self {
        let within = |asked: u64, most: u64| if asked == 0 { most } else { asked.min(most) };
        Self {
            count: within(max_count, BATCH_MAX_COUNT),
            bytes: within(max_bytes, BATCH_MAX_BYTES),
        }
    }

    /// The UIDs to fetch of `sizes`, every UID there is with its message's
    /// size: the lowest, within both limits, and always one.
    fn of(self, sizes: &BTreeMap<u32, u32>) -> Vec<u32> {
        let mut taken = Vec::new();
        let mut bytes = 0;
        for (&uid, &size) in sizes {
            bytes += u64::from(size);
            let over = taken.len() as u64 >= self.count || bytes > self.bytes;
            if over && !taken.is_empty() {
                break;
            }
            taken.push(uid);
        }
        taken
    }
}

/// What [`fetch_batch`] found.
#[derive(Debug)]
pub struct Batch {
    /// The chat messages, as [`ServerMessage::Message`], in UID order.
    pub messages: Vec<ServerMessage>,
    /// The newest UID looked at, or the one asked after when none was
    /// newer. Mail that is not a chat message counts too, so it is not
    /// fetched again.
    pub through_uid: u32,
    /// Whether the mailbox holds any message past it.
    pub more: bool,
    /// Whether the server reported new mail meanwhile, which it does once:
    /// [`idle_until`] is told, so that mail is not left to wait for more.
    pub arrived: bool,
}

/// Fetch the oldest messages with a UID above `since_uid`, as many as
/// `limits` allow. Their sizes are read first, so no more is fetched than
/// is sent; and reading a message does not mark it as seen, which
/// [`mark_seen`] does once the page has shown it.
pub async fn fetch_batch<S: MailStream>(
    session: &mut ImapSession<S>,
    since_uid: u32,
    limits: BatchLimits,
) -> Result<Batch, String> {
    let mut arrived = false;
    let newer = format!("{}:*", since_uid.saturating_add(1));
    let size = |_, attributes: &[AttributeValue<'_>]| {
        attributes.iter().find_map(|attribute| match attribute {
            AttributeValue::Rfc822Size(size) => Some(*size),
            _ => None,
        })
    };
    let mut sizes = uid_fetch(session, &newer, "(UID RFC822.SIZE)", &mut arrived, size).await?;
    // A range past the newest UID still names the newest message
    // (RFC 3501, 6.4.8), which the page already holds.
    sizes.retain(|uid, _| *uid > since_uid);

    let wanted = limits.of(&sizes);
    let mut messages = BTreeMap::new();
    if !wanted.is_empty() {
        let uids = uid_set(wanted.iter().copied());
        let query = "(UID INTERNALDATE BODY.PEEK[])";
        messages = uid_fetch(session, &uids, query, &mut arrived, chat_message).await?;
    }

    Ok(Batch {
        messages: messages.into_values().collect(),
        // A message the answer left out has been expunged meanwhile.
        through_uid: wanted.last().copied().unwrap_or(since_uid),
        more: wanted.len() < sizes.len(),
        arrived,
    })
}

/// What `read` makes of each message a `UID FETCH` answers with, by UID,
/// leaving out those it makes nothing of, such as a flag another session
/// changed meanwhile; and whether new mail was reported, in `arrived`.
///
/// An error unless the server says that this is the whole answer: one that
/// it refuses or that is cut off may have left out any message. async-imap's
/// own `uid_fetch` tells neither from a whole one.
async fn uid_fetch<S: MailStream, T>(
    session: &mut ImapSession<S>,
    uids: &str,
    query: &str,
    arrived: &mut bool,
    read: impl Fn(u32, &[AttributeValue<'_>]) -> Option<T>,
) -> Result<BTreeMap<u32, T>, String> {
    let failed = |e: &dyn std::fmt::Display| format!("IMAP FETCH failed: {e}");
    let tag = session
        .run_command(format!("UID FETCH {uids} {query}"))
        .await
        .map_err(|e| failed(&e))?;
    let mut found = BTreeMap::new();
    loop {
        let response = session.read_response().await.map_err(|e| failed(&e))?;
        let Some(response) = response else {
            return Err(failed(&"the connection was lost"));
        };
        match response.parsed() {
            Response::Fetch(_, attributes) => {
                let uid = attributes.iter().find_map(|attribute| match attribute {
                    AttributeValue::Uid(uid) => Some(*uid),
                    _ => None,
                });
                found.extend(uid.and_then(|uid| Some((uid, read(uid, attributes)?))));
            }
            Response::Done {
                tag: done,
                status,
                outcome,
            } if *done == tag => {
                return match status {
                    Status::Ok => Ok(found),
                    _ => Err(failed(&format!("{status:?}, {outcome:?}"))),
                };
            }
            other => *arrived |= reports_mail(other),
        }
    }
}

/// Whether the server says in `response` that new mail has arrived.
fn reports_mail(response: &Response<'_>) -> bool {
    matches!(
        response,
        Response::MailboxData(MailboxDatum::Exists(_) | MailboxDatum::Recent(_))
    )
}

/// The chat message `uid`, whose `attributes` hold the mail and when it
/// arrived, or `None` for mail that names no one sender, does not parse, or
/// is empty where a chat message has its ciphertext, such as a SecureJoin
/// request, which Delta Chat sends in plain text.
fn chat_message(uid: u32, attributes: &[AttributeValue<'_>]) -> Option<ServerMessage> {
    let mail = attributes.iter().find_map(|attribute| match attribute {
        AttributeValue::BodySection {
            section: None,
            data,
            ..
        } => data.as_deref(),
        _ => None,
    })?;
    let from = mime_bridge::extract_from(mail).ok().flatten()?;
    let ciphertext = mime_bridge::extract_ciphertext_body(mail).ok()?;
    if ciphertext.is_empty() {
        return None;
    }
    let autocrypt_header = mime_bridge::extract_autocrypt_header(mail).ok().flatten();
    let timestamp = attributes
        .iter()
        .find_map(|attribute| match attribute {
            AttributeValue::InternalDate(date) => {
                chrono::DateTime::parse_from_str(date, "%d-%b-%Y %H:%M:%S %z").ok()
            }
            _ => None,
        })
        .map_or_else(|| chrono::Utc::now().timestamp(), |date| date.timestamp());

    Some(ServerMessage::Message {
        uid,
        from,
        body_b64: B64.encode(&ciphertext),
        autocrypt_header_b64: autocrypt_header.map(|h| B64.encode(h.header_value.as_bytes())),
        timestamp,
    })
}

/// `uids` as an IMAP UID set, in order, runs written as ranges. It is made
/// from numbers alone, so nothing else can reach a command through it.
fn uid_set(uids: impl IntoIterator<Item = u32>) -> String {
    let mut runs: Vec<(u32, u32)> = Vec::new();
    for uid in uids.into_iter().collect::<BTreeSet<u32>>() {
        match runs.last_mut() {
            Some((_, last)) if uid - *last == 1 => *last = uid,
            _ => runs.push((uid, uid)),
        }
    }
    let run = |(first, last): &(u32, u32)| {
        if first == last {
            first.to_string()
        } else {
            format!("{first}:{last}")
        }
    };
    runs.iter().map(run).collect::<Vec<_>>().join(",")
}

/// Mark the messages `uids` name, at least one, as seen. Done once the
/// server says so; a message that is gone counts as marked.
pub async fn mark_seen<S: MailStream>(
    session: &mut ImapSession<S>,
    uids: &[NonZeroU32],
) -> Result<(), String> {
    let uids = uid_set(uids.iter().map(|uid| uid.get()));
    // Silent: the answer names each message otherwise, and these would
    // fill the queue that new mail is reported through.
    session
        .run_command_and_check_ok(format!("UID STORE {uids} +FLAGS.SILENT (\\Seen)"))
        .await
        .map_err(|e| format!("IMAP STORE failed: {e}"))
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
/// New mail the server reported outside IDLE counts at once, so none waits
/// for the next: what it reported during a batch, which `arrived` says, and
/// what waits among the session's unsolicited responses, reported during
/// another command, as IDLE began or while leaving it.
pub async fn idle_until<S: MailStream, T>(
    session: ImapSession<S>,
    arrived: bool,
    other: impl Future<Output = T>,
    patience: Patience,
) -> Result<(ImapSession<S>, Woken<T>), (String, Option<T>)> {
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
    if mail_reported() || arrived {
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
                    Ok(IdleResponse::NewData(data)) if reports_mail(data.parsed()) => {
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
/// never writes a later one.
fn outer_date(now: i64, asked: i64) -> i64 {
    let earliest = now - OUTER_DATE_SPREAD_SECS - OUTER_DATE_SLACK_SECS;
    if (earliest..=now).contains(&asked) {
        asked
    } else {
        now - rand::random_range(0..OUTER_DATE_SPREAD_SECS)
    }
}

/// Why [`send_message`] refuses a message id the client sent.
pub const BAD_MESSAGE_ID: &str = "the message id is not a random UUID at localhost";

/// Whether `id`, the `Message-ID` the client wrote inside the encryption,
/// without its angle brackets, is a lowercase UUID at `localhost`: the form
/// Delta Chat writes and the page makes, which can stand in a header.
fn is_message_id(id: &str) -> bool {
    id.strip_suffix("@localhost")
        .and_then(|text| uuid::Uuid::try_parse(text).ok().map(|uuid| (text, uuid)))
        .is_some_and(|(text, uuid)| uuid.hyphenated().to_string() == text)
}

/// The message [`send_message`] sends from `from_addr` at `now` (Unix
/// seconds), or why it is refused: a body that is not an encrypted
/// OpenPGP message and nothing else, which the relay would refuse too, or
/// a message id that [`is_message_id`] does not know.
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
    if !is_message_id(&outgoing.message_id) {
        return Err(BAD_MESSAGE_ID.to_owned());
    }

    Ok(format!(
        "From: <{from_addr}>\r\n\
         Date: {date}\r\n\
         Message-ID: <{}>\r\n\
         MIME-Version: 1.0\r\n\
         To: \"hidden-recipients\": ;\r\n\
         Subject: [...]\r\n\
         Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; \
         boundary=\"{boundary}\"\r\n\
         \r\n{}",
        outgoing.message_id,
        pgp_mime_body(&boundary, &ciphertext)
    ))
}

/// Why [`send_message`] did not see a message sent.
#[derive(Debug, PartialEq, Eq)]
pub enum SendError {
    /// It was not sent.
    NotSent(String),
    /// The connection was lost while the relay was handed the message,
    /// which it may have taken or not.
    Unanswered(String),
}

/// What stops a message before it is handed over.
impl From<String> for SendError {
    fn from(detail: String) -> Self {
        Self::NotSent(detail)
    }
}

impl std::fmt::Display for SendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotSent(detail) | Self::Unanswered(detail) => f.write_str(detail),
        }
    }
}

/// How long connecting to the relay to send may take.
const SMTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(60);

/// Send `outgoing` from `from_addr` via SMTPS, as [`outgoing_message`]
/// writes it.
pub async fn send_message(
    config: &RelayConfig,
    from_addr: &str,
    password: &str,
    outgoing: &Outgoing,
) -> Result<(), SendError> {
    use lettre::transport::smtp::authentication::{Credentials, DEFAULT_MECHANISMS};
    use lettre::transport::smtp::client::{AsyncSmtpConnection, Certificate, TlsParameters};
    use lettre::transport::smtp::extension::ClientId;

    let raw_message = outgoing_message(from_addr, chrono::Utc::now().timestamp(), outgoing)?;

    // The same trust set the IMAP connector uses. lettre reads only its own
    // roots otherwise, so a relay behind a private authority would provision
    // and fetch but fail to send.
    let mut tls = TlsParameters::builder(config.smtp_host.to_string());
    for certificate in extra_root_certs() {
        let certificate = Certificate::from_der(certificate.to_vec())
            .map_err(|e| format!("extra certificate authority rejected: {e}"))?;
        tls = tls.add_root_certificate(certificate);
    }
    let tls = tls
        .build()
        .map_err(|e| format!("SMTP TLS configuration failed: {e}"))?;

    let from: lettre::Address = from_addr.parse().map_err(|e| format!("bad From: {e}"))?;
    let to: lettre::Address = outgoing.to.parse().map_err(|e| format!("bad To: {e}"))?;
    let envelope = lettre::address::Envelope::new(Some(from), vec![to])
        .map_err(|e| format!("envelope construction failed: {e}"))?;

    // Connected here rather than by lettre's transport, which does not tell
    // a relay it could not reach from one lost with the message in hand.
    let mut relay = AsyncSmtpConnection::connect_tokio1(
        (&*config.smtp_host, config.smtp_port),
        Some(SMTP_CONNECT_TIMEOUT),
        &ClientId::default(),
        Some(tls),
        None,
    )
    .await
    .map_err(|e| format!("SMTP connection failed: {e}"))?;
    let credentials = Credentials::new(from_addr.to_owned(), password.to_owned());
    relay
        .auth(DEFAULT_MECHANISMS, &credentials)
        .await
        .map_err(|e| format!("SMTP login failed: {e}"))?;
    hand_over(relay, &envelope, raw_message.as_bytes()).await
}

/// Hand `message` to `relay`, then leave it. Only a refusal, the relay's or
/// lettre's own, says that the message was not sent.
async fn hand_over(
    mut relay: lettre::transport::smtp::client::AsyncSmtpConnection,
    envelope: &lettre::address::Envelope,
    message: &[u8],
) -> Result<(), SendError> {
    match relay.send(envelope, message).await {
        Ok(_) => {
            relay.abort().await;
            Ok(())
        }
        Err(e) if e.is_permanent() || e.is_transient() || e.is_client() => {
            Err(SendError::NotSent(format!("SMTP send failed: {e}")))
        }
        Err(e) => Err(SendError::Unanswered(format!("SMTP send cut off: {e}"))),
    }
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
    fn to_b(body_b64: &str, outer_date: i64) -> Outgoing {
        Outgoing {
            client_id: uuid::Uuid::nil(),
            to: "b@chat.example".to_owned(),
            body_b64: body_b64.to_owned(),
            outer_date,
            message_id: ID.to_owned(),
        }
    }

    /// Sends to a relay whose name never resolves, so anything past the
    /// encryption check ends as a connection error, not as its refusal.
    async fn send(body_b64: &str) -> Result<(), SendError> {
        let config = crate::relay::RelayConfig::from_domain("relay.invalid");
        send_message(&config, "a@chat.example", "pw", &to_b(body_b64, NOW)).await
    }

    // ..... outgoing_message and outer_date .....

    use mailparse::MailHeaderMap as _;

    const NOW: i64 = 1_800_000_000;

    fn outgoing(date: i64) -> String {
        outgoing_message("a@chat.example", NOW, &to_b(CIPHERTEXT_B64, date)).expect("a message")
    }

    fn date_of(raw: &str) -> i64 {
        let parsed = mailparse::parse_mail(raw.as_bytes()).expect("a parse");
        let date = parsed.headers.get_first_value("Date").expect("a Date");
        mailparse::dateparse(&date).expect("a date")
    }

    #[test]
    fn the_outer_headers_hide_what_delta_chat_hides() {
        let raw = outgoing(NOW - 4321);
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
                message_id: bad.clone(),
                ..to_b(CIPHERTEXT_B64, NOW)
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
        let raw = outgoing(1_799_485_200);
        assert!(
            raw.contains("\r\nDate: Sat, 9 Jan 2027 09:00:00 +0000\r\n"),
            "{raw}"
        );
    }

    #[test]
    fn a_date_the_client_could_not_have_chosen_is_replaced() {
        for asked in [NOW + 1, NOW + OUTER_DATE_SLACK_SECS, 0] {
            let date = date_of(&outgoing(asked));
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
            assert_eq!(outer_date(now, asked), asked, "{}", now - asked);
        }
        for asked in [
            earliest - 1,
            now + 1,
            now + OUTER_DATE_SLACK_SECS,
            0,
            i64::MAX,
        ] {
            for _ in 0..64 {
                let date = outer_date(now, asked);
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
        let dates: std::collections::HashSet<i64> = (0..64).map(|_| outer_date(now, 0)).collect();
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
            Err(SendError::NotSent(NOT_ENCRYPTED.to_owned()))
        );
        let fake = "-----BEGIN PGP MESSAGE-----\n\
                    aGVsbG8gd29ybGQgY2lwaGVydGV4dA==\n\
                    -----END PGP MESSAGE-----\n";
        assert_eq!(
            send(&B64.encode(fake)).await,
            Err(SendError::NotSent(NOT_ENCRYPTED.to_owned()))
        );
    }

    #[tokio::test]
    async fn real_ciphertext_gets_past_the_check_and_not_to_a_relay_out_of_reach() {
        match send(CIPHERTEXT_B64).await {
            Err(SendError::NotSent(why)) => {
                assert!(why.starts_with("SMTP connection failed"), "{why}");
            }
            other => panic!("{other:?}"),
        }
    }

    /// What comes of a message handed to a relay that answers its MAIL,
    /// RCPT, DATA and the message itself with `replies`, in turn, and hangs
    /// up instead of the next.
    async fn handed_over(replies: &'static [&'static str]) -> Result<(), SendError> {
        use lettre::transport::smtp::client::AsyncSmtpConnection;
        use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a port");
        let port = listener.local_addr().expect("an address").port();
        let relay = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("a connection");
            let (read, mut write) = tokio::io::split(stream);
            let mut lines = tokio::io::BufReader::new(read).lines();
            let mut say = async |reply: &str| {
                let line = format!("{reply}\r\n");
                write.write_all(line.as_bytes()).await.expect("an answer");
            };
            say("220 relay.example").await;
            lines.next_line().await.expect("EHLO");
            say("250 relay.example").await;
            let mut heard = Vec::new();
            for reply in replies.iter().map(Some).chain([None]) {
                let in_message = heard.last().is_some_and(|line| line == "DATA");
                loop {
                    let line = lines.next_line().await.expect("a line").expect("a line");
                    let ended = !in_message || line == ".";
                    heard.push(line);
                    if ended {
                        break;
                    }
                }
                match reply {
                    Some(reply) => say(reply).await,
                    None => break,
                }
            }
            heard
        });

        let connection = AsyncSmtpConnection::connect_tokio1(
            ("127.0.0.1", port),
            None,
            &lettre::transport::smtp::extension::ClientId::default(),
            None,
            None,
        )
        .await
        .expect("a connection");
        let address = |text: &str| text.parse::<lettre::Address>().expect("an address");
        let to = vec![address("b@chat.example")];
        let envelope = lettre::address::Envelope::new(Some(address("a@chat.example")), to)
            .expect("an envelope");
        let outcome = hand_over(connection, &envelope, b"Subject: hello\r\n\r\nhello\r\n").await;
        let heard = relay.await.expect("the relay's lines");
        assert!(heard[0].starts_with("MAIL"), "{heard:?}");
        if replies.len() > 2 {
            assert!(heard.contains(&".".to_owned()), "no message: {heard:?}");
        }
        outcome
    }

    #[tokio::test]
    async fn a_message_is_not_sent_only_if_the_relay_refused_it() {
        assert_eq!(
            handed_over(&["250 ok", "250 ok", "354 go", "250 ok"]).await,
            Ok(())
        );
        for refused in [
            &["250 ok", "550 no such user"][..],
            &["250 ok", "250 ok", "354 go", "451 later"],
            &["250 ok", "250 ok", "354 go", "554 no"],
        ] {
            let outcome = handed_over(refused).await;
            assert!(
                matches!(outcome, Err(SendError::NotSent(_))),
                "{refused:?}: {outcome:?}"
            );
        }
        // It has the whole message, and is gone before it says what became
        // of it.
        let outcome = handed_over(&["250 ok", "250 ok", "354 go"]).await;
        assert!(
            matches!(outcome, Err(SendError::Unanswered(_))),
            "{outcome:?}"
        );
    }

    // ..... Fetching and IDLE, against a scripted server .....

    use crate::scripted::Step::{self, HangUp, Pause, Say};
    use crate::scripted::{self, Heard, Held, ok};
    use tokio::io::DuplexStream;

    /// A session logged in to a server that answers as `script` says, and
    /// the lines it is sent.
    async fn scripted(
        script: impl Fn(&str, &str) -> Vec<Step> + Send + 'static,
    ) -> (ImapSession<DuplexStream>, Heard) {
        let (client, heard) = scripted::serve(script);
        let (session, _) = open_inbox(client, "u", "p").await.expect("a login");
        (session, heard)
    }

    fn began_idle(heard: &Heard) -> bool {
        heard.contains("IDLE")
    }

    fn left_idle(heard: &Heard) -> bool {
        heard.contains("DONE")
    }

    /// Patience a test can wait out.
    const QUICK: Patience = Patience {
        reply: Duration::from_millis(300),
        silence: Duration::from_millis(300),
    };

    /// `idle_until` with [`QUICK`] patience, given at most five seconds.
    async fn try_idle<T>(
        session: ImapSession<DuplexStream>,
        other: impl Future<Output = T>,
    ) -> Result<(ImapSession<DuplexStream>, Woken<T>), (String, Option<T>)> {
        try_idle_with(session, other, QUICK).await
    }

    async fn try_idle_with<T>(
        session: ImapSession<DuplexStream>,
        other: impl Future<Output = T>,
        patience: Patience,
    ) -> Result<(ImapSession<DuplexStream>, Woken<T>), (String, Option<T>)> {
        let wait = idle_until(session, false, other, patience);
        tokio::time::timeout(Duration::from_secs(5), wait)
            .await
            .expect("the wait ends")
    }

    async fn idle<T>(
        session: ImapSession<DuplexStream>,
        other: impl Future<Output = T>,
    ) -> (ImapSession<DuplexStream>, Woken<T>) {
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
    async fn mail_reported_during_a_batch_is_fetched_without_idling() {
        for during in ["RFC822.SIZE", "BODY"] {
            let held = mailbox(chats([5], 10));
            let (mut session, heard) = scripted(move |tag, command| {
                let mut steps = held(tag, command);
                if command.contains(during) {
                    steps.insert(0, Say("* 2 EXISTS\r\n".to_owned()));
                }
                steps
            })
            .await;
            let batch = fetch_batch(&mut session, 0, most()).await.expect("a fetch");
            assert_eq!((uids_of(&batch), batch.more), (vec![5], false));
            assert!(batch.arrived, "{during}");

            let forever = std::future::pending::<()>();
            let waited = idle_until(session, batch.arrived, forever, QUICK).await;
            let (_, woken) = waited.map_err(|(error, _)| error).expect("no error");
            assert!(woken.mail, "{during}");
            assert!(!began_idle(&heard), "{during}: it waited first");
        }
        let (mut session, _) = scripted(mailbox(chats([5], 10))).await;
        let batch = fetch_batch(&mut session, 0, most()).await.expect("a fetch");
        assert!(!batch.arrived, "none was reported");
    }

    #[tokio::test]
    async fn opening_the_inbox_reads_its_uidvalidity_and_uidnext() {
        let opened = |select: &'static str| async move {
            let (client, _) = scripted::serve(move |tag, command| {
                if command.starts_with("SELECT") {
                    vec![Say(format!(
                        "{select}{tag} OK [READ-WRITE] Select completed\r\n"
                    ))]
                } else {
                    ok(tag)
                }
            });
            let (_, inbox) = open_inbox(client, "u", "p").await.expect("an inbox");
            (inbox.uid_validity, inbox.uid_next)
        };
        assert_eq!(
            opened(
                "* 2 EXISTS\r\n* OK [UIDVALIDITY 1763000000] UIDs valid\r\n\
                 * OK [UIDNEXT 412] Predicted next UID\r\n"
            )
            .await,
            (Some(1_763_000_000), Some(412))
        );
        assert_eq!(opened("* 2 EXISTS\r\n").await, (None, None));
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

    /// Mail that is no chat message.
    fn plain(uid: u32) -> Held {
        Held {
            mail: "Subject: hello\r\n\r\nplain text\r\n".to_owned(),
            ..Held::new(uid, 10)
        }
    }

    /// A SecureJoin request as Delta Chat sends it, in plain text, when
    /// someone scans a member's invitation.
    fn securejoin_request(uid: u32) -> Held {
        let mail = "From: <c@chat.example>\r\nSecure-Join: vc-request\r\n\
                    Content-Type: multipart/mixed; boundary=b\r\n\
                    \r\n\r\n\
                    --b\r\nContent-Type: text/plain\r\n\r\nSecure-Join: vc-request\r\n--b--\r\n";
        Held {
            mail: mail.to_owned(),
            ..Held::new(uid, 10)
        }
    }

    fn mailbox(held: Vec<Held>) -> impl Fn(&str, &str) -> Vec<Step> + Send + 'static {
        move |tag, command| scripted::mailbox(&held, tag, command)
    }

    /// Messages of `size` bytes each, as the server tells it.
    fn chats(uids: impl IntoIterator<Item = u32>, size: u32) -> Vec<Held> {
        uids.into_iter().map(|uid| Held::new(uid, size)).collect()
    }

    /// As much as a batch holds.
    fn most() -> BatchLimits {
        BatchLimits::asked(0, 0)
    }

    fn uids_of(batch: &Batch) -> Vec<u32> {
        batch
            .messages
            .iter()
            .map(|message| match message {
                ServerMessage::Message { uid, .. } => *uid,
                other => panic!("not a message: {other:?}"),
            })
            .collect()
    }

    /// The batch after `since_uid`: its messages, `through_uid` and `more`.
    async fn batch(held: Vec<Held>, since_uid: u32, limits: BatchLimits) -> (Vec<u32>, u32, bool) {
        let (mut session, _) = scripted(mailbox(held)).await;
        let batch = fetch_batch(&mut session, since_uid, limits)
            .await
            .expect("a fetch");
        (uids_of(&batch), batch.through_uid, batch.more)
    }

    #[test]
    fn a_batch_is_as_large_as_asked_up_to_the_servers_most() {
        let limits = |count, bytes| BatchLimits { count, bytes };
        assert_eq!(BatchLimits::asked(0, 0), limits(50, 8 * 1024 * 1024));
        assert_eq!(BatchLimits::asked(3, 1000), limits(3, 1000));
        assert_eq!(
            BatchLimits::asked(51, 8 * 1024 * 1024 + 1),
            limits(50, 8 * 1024 * 1024)
        );
        assert_eq!(
            BatchLimits::asked(u64::MAX, u64::MAX),
            limits(50, 8 * 1024 * 1024)
        );
    }

    #[tokio::test]
    async fn a_batch_holds_the_oldest_messages_up_to_the_count() {
        let held = || chats((1..=120).map(|n| n * 2), 1000);
        let (uids, through, more) = batch(held(), 0, most()).await;
        assert_eq!(uids, (1..=50).map(|n| n * 2).collect::<Vec<_>>());
        assert_eq!((through, more), (100, true));

        let (uids, through, more) = batch(held(), 200, most()).await;
        assert_eq!(uids, (101..=120).map(|n| n * 2).collect::<Vec<_>>());
        assert_eq!((through, more), (240, false), "the last batch is short");

        let (uids, through, more) = batch(held(), 4, BatchLimits::asked(2, 0)).await;
        assert_eq!((uids, through, more), (vec![6, 8], 8, true));
        let exactly = batch(held(), 140, most()).await;
        assert_eq!((exactly.0.len(), exactly.1, exactly.2), (50, 240, false));
    }

    #[tokio::test]
    async fn a_batch_holds_the_oldest_messages_up_to_the_bytes() {
        const MIB: u32 = 1024 * 1024;
        let (uids, through, more) = batch(chats(1..=5, 4 * MIB), 0, most()).await;
        assert_eq!((uids, through, more), (vec![1, 2], 2, true));

        let held = vec![Held::new(1, 300), Held::new(2, 701), Held::new(3, 1)];
        let asked = BatchLimits::asked(0, 1000);
        assert_eq!(
            batch(held.clone(), 0, asked).await,
            (vec![1], 1, true),
            "a smaller message past one that does not fit waits for its turn"
        );
        assert_eq!(batch(held, 1, asked).await, (vec![2, 3], 3, false));
    }

    #[tokio::test]
    async fn a_batch_always_holds_one_message() {
        let held = || chats([7, 9], 30 * 1024 * 1024);
        assert_eq!(batch(held(), 0, most()).await, (vec![7], 7, true));
        assert_eq!(batch(held(), 7, most()).await, (vec![9], 9, false));
        let asked = BatchLimits::asked(0, 1);
        assert_eq!(batch(held(), 0, asked).await, (vec![7], 7, true));
    }

    #[tokio::test]
    async fn only_the_bodies_a_batch_holds_are_fetched_and_none_is_marked_seen() {
        let (mut session, heard) = scripted(mailbox(chats([3, 4, 5, 8, 9], 10))).await;
        fetch_batch(&mut session, 2, BatchLimits::asked(4, 0))
            .await
            .expect("a fetch");
        let fetches: Vec<String> = heard
            .commands()
            .into_iter()
            .filter(|c| c.contains("FETCH"))
            .collect();
        assert_eq!(
            fetches,
            [
                "UID FETCH 3:* (UID RFC822.SIZE)",
                "UID FETCH 3:5,8 (UID INTERNALDATE BODY.PEEK[])",
            ]
        );
    }

    #[tokio::test]
    async fn mail_that_is_no_chat_message_is_looked_at_and_not_sent() {
        let held = || vec![Held::new(5, 10), plain(6), plain(7)];
        assert_eq!(batch(held(), 4, most()).await, (vec![5], 7, false));
        let two = BatchLimits::asked(2, 0);
        assert_eq!(
            batch(held(), 4, two).await,
            (vec![5], 6, true),
            "it counts towards the batch"
        );
        assert_eq!(batch(held(), 5, two).await, (vec![], 7, false));

        let request = vec![securejoin_request(5), Held::new(6, 10)];
        assert_eq!(batch(request, 4, most()).await, (vec![6], 6, false));
    }

    #[tokio::test]
    async fn a_chat_message_is_dated_as_the_mailbox_has_it() {
        for (date, timestamp) in [
            ("17-Nov-2026 08:00:00 +0000", 1_794_902_400),
            // RFC 3501 pads the day with a space, and gives the zone.
            (" 7-Nov-2026 18:30:00 +1030", 1_794_038_400),
        ] {
            let held = mailbox(chats([5], 10));
            let (mut session, _) = scripted(move |tag, command| {
                let mut steps = held(tag, command);
                if let Some(Say(answer)) = steps.first_mut() {
                    *answer = answer.replace("17-Nov-2026 08:00:00 +0000", date);
                }
                steps
            })
            .await;
            let batch = fetch_batch(&mut session, 0, most()).await.expect("a fetch");
            match &batch.messages[..] {
                [ServerMessage::Message { timestamp: at, .. }] => {
                    assert_eq!(*at, timestamp, "{date}")
                }
                other => panic!("not one message: {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn a_batch_after_the_newest_message_is_empty_and_stays_there() {
        for since in [9, 4000, u32::MAX] {
            assert_eq!(
                batch(chats([5, 9], 10), since, most()).await,
                (vec![], since, false)
            );
        }
        assert_eq!(batch(vec![], 0, most()).await, (vec![], 0, false));
    }

    #[tokio::test]
    async fn a_batch_is_in_uid_order_whatever_order_the_server_answers_in() {
        let held = vec![Held::new(9, 10), Held::new(4, 10), Held::new(6, 10)];
        assert_eq!(
            batch(held, 3, BatchLimits::asked(2, 0)).await,
            (vec![4, 6], 6, true)
        );
    }

    /// Flags another session changes are reported in the middle of an
    /// answer, with a UID but neither a size nor a body; so is a message it
    /// expunges.
    #[tokio::test]
    async fn what_another_session_does_during_a_fetch_is_no_message() {
        let held = mailbox(chats([5, 6], 10));
        let (mut session, _) = scripted(move |tag, command| {
            let mut steps = held(tag, command);
            if command.starts_with("UID FETCH") {
                let flags = "* 1 FETCH (UID 5 FLAGS (\\Seen))\r\n* 9 FETCH (UID 90 FLAGS ())\r\n";
                steps.insert(0, Say(format!("{flags}* 3 EXPUNGE\r\n")));
            }
            steps
        })
        .await;
        let batch = fetch_batch(&mut session, 0, most()).await.expect("a fetch");
        assert_eq!(uids_of(&batch), [5, 6]);
        assert_eq!((batch.through_uid, batch.more), (6, false));
        assert!(!batch.arrived, "none of it is new mail");
    }

    /// A connection lost between two messages ends the answer without an
    /// error: what had not come must not count as looked at.
    #[tokio::test]
    async fn a_connection_lost_during_a_fetch_is_an_error() {
        for during in ["RFC822.SIZE", "BODY"] {
            let held = mailbox(chats([5, 6], 10));
            let (mut session, heard) = scripted(move |tag, command| {
                let mut steps = held(tag, command);
                if command.contains(during) {
                    let Some(Say(answer)) = steps.first_mut() else {
                        panic!("no answer")
                    };
                    answer.truncate(answer.find("* 2 FETCH").expect("two messages"));
                    steps.push(HangUp);
                }
                steps
            })
            .await;
            let cut_off = fetch_batch(&mut session, 0, most()).await;
            assert!(cut_off.is_err(), "{during}: {cut_off:?}");
            let last = heard.commands().pop().expect("a command");
            assert!(last.contains(during), "it failed at {last}");
        }
    }

    /// A fetch the server refuses has not answered for what it left out,
    /// nothing or a part: that must not count as looked at.
    #[tokio::test]
    async fn a_refused_fetch_is_an_error() {
        for (during, answered) in [
            ("RFC822.SIZE", 0),
            ("RFC822.SIZE", 1),
            ("BODY", 0),
            ("BODY", 1),
        ] {
            for refusal in ["NO [SERVERBUG] not this one", "BAD what"] {
                let held = mailbox(chats([5, 6], 10));
                let (mut session, _) = scripted(move |tag, command| {
                    let mut steps = held(tag, command);
                    if command.contains(during) {
                        let Some(Say(answer)) = steps.first_mut() else {
                            panic!("no answer")
                        };
                        let left = ["* 1 FETCH", "* 2 FETCH"][answered];
                        answer.truncate(answer.find(left).expect("two messages"));
                        *answer += &format!("{tag} {refusal}\r\n");
                    }
                    steps
                })
                .await;
                let refused = fetch_batch(&mut session, 0, most()).await;
                assert!(refused.is_err(), "{during}, {refusal}: {refused:?}");
            }
        }
    }

    // ..... Marking messages as seen .....

    fn uids(uids: &[u32]) -> Vec<NonZeroU32> {
        uids.iter()
            .map(|uid| NonZeroU32::new(*uid).expect("a UID"))
            .collect()
    }

    #[test]
    fn a_uid_set_writes_runs_as_ranges_in_order() {
        for (uids, set) in [
            (vec![7], "7"),
            (vec![3, 4, 5], "3:5"),
            (vec![9, 3, 5, 4, 12, 11, 3], "3:5,9,11:12"),
            (vec![1, 3, 5], "1,3,5"),
            (vec![u32::MAX, u32::MAX - 1, 1], "1,4294967294:4294967295"),
        ] {
            assert_eq!(uid_set(uids), set);
        }
    }

    #[tokio::test]
    async fn marking_messages_seen_stores_the_flag_for_them_all_at_once() {
        let (mut session, heard) = scripted(|tag, _| ok(tag)).await;
        mark_seen(&mut session, &uids(&[8, 3, 4, 5]))
            .await
            .expect("a store");
        assert_eq!(
            heard.commands().last().expect("a command"),
            "UID STORE 3:5,8 +FLAGS.SILENT (\\Seen)"
        );
    }

    #[tokio::test]
    async fn a_refused_store_is_an_error_and_the_session_goes_on() {
        let (mut session, _) = scripted(|tag, command| {
            if command.starts_with("UID STORE") {
                vec![Say(format!("{tag} NO [NOPERM] not today\r\n"))]
            } else {
                ok(tag)
            }
        })
        .await;
        let refused = mark_seen(&mut session, &uids(&[3])).await;
        assert!(refused.is_err_and(|e| e.contains("not today")));
        session.noop().await.expect("the session works after it");
    }
}
