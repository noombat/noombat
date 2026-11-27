// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes
//! Chatmail closed-federation allowlist synchronisation.
//!
//! Polls the published allowlist JSON document at a configurable URL
//! (default: `https://noombat.org/chatmail-allowlist.json`) and
//! regenerates the Postfix `transport_maps` file on change.

use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use tracing::{info, warn};

use crate::AppState;

/// Shape of the published allowlist JSON document.
///
/// Expected at `https://noombat.org/chatmail-allowlist.json`:
///
/// ```json
/// {
///   "domains": [
///     "chat.noombat.social",
///     "chat.careers.acme.com"
///   ]
/// }
/// ```
#[derive(Debug, Deserialize)]
struct AllowlistDocument {
    domains: Vec<String>,
}

/// Start the allowlist polling loop in a background thread.
///
/// The loop runs indefinitely, polling the allowlist URL at the
/// configured interval. On each successful fetch, if the domain set
/// has changed, the `transport_maps` file is regenerated and Postfix
/// is reloaded.
pub fn start_polling(state: Arc<AppState>) {
    let url = state.config.allowlist_url.clone();
    let interval = Duration::from_secs(state.config.allowlist_poll_interval_secs);
    let transport_maps_path = state.config.transport_maps_path.clone();
    let sender_domains_path = state.config.sender_domains_path.clone();

    if url.is_empty() {
        info!("allowlist URL not configured; synchronisation disabled");
        return;
    }

    std::thread::spawn(move || {
        info!(
            url = %url,
            interval_secs = interval.as_secs(),
            "allowlist polling started"
        );

        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(30)))
            .build()
            .into();
        let mut last_domains: BTreeSet<String> = BTreeSet::new();
        let mut etag: Option<String> = None;

        loop {
            match fetch_allowlist(&agent, &url, etag.as_deref()) {
                Ok(FetchOutcome::Unchanged) => {}
                Ok(FetchOutcome::Fetched { domains, etag: new }) => {
                    etag = new;
                    if domains != last_domains {
                        info!(
                            count = domains.len(),
                            "allowlist changed; regenerating transport_maps"
                        );
                        let outbound = write_transport_maps(&transport_maps_path, &domains);
                        let inbound = write_sender_domains(&sender_domains_path, &domains);

                        // Both or neither. Regenerating only the outbound map
                        // would leave the relay accepting from domains it
                        // refuses to answer, which is the asymmetry this pair
                        // exists to remove.
                        match (outbound, inbound) {
                            (Ok(()), Ok(())) => {
                                for path in [&transport_maps_path, &sender_domains_path] {
                                    let _ =
                                        std::process::Command::new("postmap").arg(path).status();
                                }
                                let _ =
                                    std::process::Command::new("postfix").arg("reload").status();
                                info!("allowlist maps regenerated and postfix reloaded");
                            }
                            (a, b) => {
                                if let Err(e) = a {
                                    warn!(error = %e, "failed to write transport_maps");
                                }
                                if let Err(e) = b {
                                    warn!(error = %e, "failed to write sender domains");
                                }
                            }
                        }
                        last_domains = domains;
                    }
                }
                Err(e) => {
                    warn!(url = %url, error = %e, "allowlist fetch failed");
                }
            }

            // Jitter up to a tenth of the interval, so that relays
            // started from the same image do not poll in lockstep and
            // the sequence reveals a little less about this one's uptime.
            let jitter = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.subsec_nanos() as u64 % (interval.as_secs() / 10 + 1))
                .unwrap_or(0);
            std::thread::sleep(interval + Duration::from_secs(jitter));
        }
    });
}

/// The result of one allowlist poll.
enum FetchOutcome {
    /// The server answered `304 Not Modified`; the cached set stands.
    Unchanged,
    /// A body was returned, with its `ETag` if the server supplied one.
    Fetched {
        domains: BTreeSet<String>,
        etag: Option<String>,
    },
}

/// Fetch the allowlist JSON document from the given URL.
///
/// Uses a blocking HTTP GET via `ureq`. The caller provides
/// a pre-configured [`ureq::Agent`] with the desired timeout.
///
/// When `etag` is supplied it is sent as `If-None-Match`, so an
/// unchanged list costs a `304` and no body. Note what this does and
/// does not buy: it saves bandwidth for whoever hosts the list, and it
/// does **not** reduce disclosure, because the request is still made and
/// still reveals this relay's address and the time it was made.
fn fetch_allowlist(
    agent: &ureq::Agent,
    url: &str,
    etag: Option<&str>,
) -> Result<FetchOutcome, Box<dyn std::error::Error>> {
    let mut request = agent.get(url);
    if let Some(tag) = etag {
        request = request.header("If-None-Match", tag);
    }

    let mut response = request.call()?;
    if response.status() == 304 {
        return Ok(FetchOutcome::Unchanged);
    }

    let new_etag = response
        .headers()
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    let body: String = response.body_mut().read_to_string()?;
    let doc: AllowlistDocument = serde_json::from_str(&body)?;
    Ok(FetchOutcome::Fetched {
        domains: doc.domains.into_iter().collect(),
        etag: new_etag,
    })
}

/// Write the Postfix `transport_maps` file.
///
/// Each allowlisted domain gets a line `domain smtp:[domain]`,
/// directing Postfix to deliver to that domain via SMTP. Domains
/// not in the map receive no transport entry, causing Postfix to
/// reject delivery attempts (the default transport is not configured
/// for external delivery).
fn write_transport_maps(path: &str, domains: &BTreeSet<String>) -> std::io::Result<()> {
    let mut f = fs::File::create(path)?;
    writeln!(
        f,
        "# Generated by noombat-chatmail-admin allowlist sync. Do not edit."
    )?;
    for domain in domains {
        writeln!(f, "{domain} smtp:[{domain}]")?;
    }
    info!(path = %path, entries = domains.len(), "wrote transport_maps");
    Ok(())
}

/// The domains in a `transport_maps` file: the domains this relay sends
/// to. A missing file is an empty list, as Postfix reads it before the
/// first synchronisation.
pub fn read_transport_maps(path: &str) -> std::io::Result<BTreeSet<String>> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeSet::new()),
        Err(error) => return Err(error),
    };
    Ok(text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .filter_map(|line| line.split_whitespace().next())
        .map(str::to_ascii_lowercase)
        .collect())
}

/// Write the inbound sender-domain allowlist.
///
/// `transport_maps` decides where this relay will send; this decides who it
/// will accept from: Postfix checks the envelope sender against it, and
/// filtermail the `From` domain of every incoming message. Without it the
/// policy is outbound-only: a message from an unlisted domain is delivered
/// and the reply is refused.
///
/// Written beside the old file and renamed over it: filtermail reads this
/// file for every incoming message, and a list read half written would
/// refuse the peers not yet in it. Readable by all, as filtermail runs as
/// its own user.
fn write_sender_domains(path: &str, domains: &BTreeSet<String>) -> std::io::Result<()> {
    let partial = format!("{path}.new");
    fs::write(&partial, crate::sender_domains::render(domains))?;
    fs::set_permissions(&partial, fs::Permissions::from_mode(0o644))?;
    fs::rename(&partial, path)?;
    info!(path = %path, entries = domains.len(), "wrote sender domains");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::io::Read as _;

    #[test]
    fn the_domains_written_to_the_transport_map_are_read_back() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let path = dir.path().join("transport_maps");
        let path = path.to_str().expect("a UTF-8 path");
        let domains: BTreeSet<String> = ["chat.other.example", "chat.third.example"]
            .map(String::from)
            .into();
        write_transport_maps(path, &domains).expect("written");
        assert_eq!(read_transport_maps(path).expect("read"), domains);
    }

    #[test]
    fn comments_blank_lines_and_case_are_set_aside() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let path = dir.path().join("transport_maps");
        fs::write(
            &path,
            "# a comment\n\n  Chat.Other.Example   smtp:[chat.other.example]\n",
        )
        .expect("written");
        let read = read_transport_maps(path.to_str().expect("UTF-8")).expect("read");
        assert_eq!(read, BTreeSet::from(["chat.other.example".to_owned()]));
    }

    #[test]
    fn the_sender_domains_are_replaced_whole() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let path = dir.path().join("sender_domains");
        let path = path.to_str().expect("a UTF-8 path");
        let old: BTreeSet<String> = ["chat.old.example"].map(String::from).into();
        let new: BTreeSet<String> = ["chat.new.example"].map(String::from).into();
        write_sender_domains(path, &old).expect("written");
        let mut reader = fs::File::open(path).expect("opened");
        write_sender_domains(path, &new).expect("written");

        // A reader that opened the old list still reads all of it, because
        // the new one was renamed into place rather than written over it.
        let mut seen = String::new();
        reader.read_to_string(&mut seen).expect("read");
        assert!(seen.ends_with("chat.old.example OK\n"), "{seen}");
        assert_eq!(
            fs::read_to_string(path).expect("read"),
            "# Generated by noombat-chatmail-admin allowlist sync. Do not edit.\n\
             <> OK\nchat.new.example OK\n"
        );
        assert_eq!(fs::read_dir(dir.path()).expect("listed").count(), 1);
        let mode = fs::metadata(path).expect("stat").permissions().mode();
        assert_eq!(
            mode & 0o777,
            0o644,
            "filtermail's user must be able to read it"
        );
    }

    #[test]
    fn a_missing_transport_map_is_an_empty_list() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let path = dir.path().join("never-written");
        let read = read_transport_maps(path.to_str().expect("UTF-8")).expect("read");
        assert!(read.is_empty());
    }
}
