// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes
//! An IMAP server that answers as a script says, for tests: this crate's
//! own, and with the `test-support` feature, other crates'.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, DuplexStream};
use tokio::sync::Notify;

/// One thing the server does in answer to a line.
pub enum Step {
    Say(String),
    Pause(Duration),
    /// Hold until the test notifies it.
    Await(Arc<Notify>),
    /// Close the connection.
    HangUp,
}

/// The lines a server was sent.
#[derive(Clone, Default)]
pub struct Heard(Arc<Mutex<Vec<String>>>);

impl Heard {
    fn lines(&self) -> std::sync::MutexGuard<'_, Vec<String>> {
        self.0.lock().expect("the lines")
    }

    /// The commands among them, without their tags.
    pub fn commands(&self) -> Vec<String> {
        self.lines()
            .iter()
            .map(|line| line.split_once(' ').map_or(&**line, |(_, c)| c).to_owned())
            .collect()
    }

    /// Whether any command starts with `start`.
    pub fn contains(&self, start: &str) -> bool {
        self.commands().iter().any(|c| c.starts_with(start))
    }
}

/// The answer OK, under `tag`.
pub fn ok(tag: &str) -> Vec<Step> {
    vec![Step::Say(format!("{tag} OK done\r\n"))]
}

/// A connection to a server that answers each line it is sent as `script`
/// says, given the line's tag (the IDLE's, for `DONE`) and its command,
/// and that records every line.
pub fn serve(script: impl Fn(&str, &str) -> Vec<Step> + Send + 'static) -> (DuplexStream, Heard) {
    let (client, server) = tokio::io::duplex(64 * 1024);
    let heard = Heard::default();
    let log = heard.clone();
    tokio::spawn(async move {
        let (read, mut write) = tokio::io::split(server);
        let mut lines = tokio::io::BufReader::new(read).lines();
        let _ = write.write_all(b"* OK ready\r\n").await;
        let mut idling = String::new();
        while let Ok(Some(line)) = lines.next_line().await {
            log.lines().push(line.clone());
            let (tag, command) = match line.split_once(' ') {
                Some((tag, command)) => (tag.to_owned(), command.to_owned()),
                None => (idling.clone(), line.clone()),
            };
            if command == "IDLE" {
                idling = tag.clone();
            }
            for step in script(&tag, &command) {
                match step {
                    Step::Say(text) => {
                        if write.write_all(text.as_bytes()).await.is_err() {
                            return;
                        }
                    }
                    Step::Pause(pause) => tokio::time::sleep(pause).await,
                    Step::Await(told) => told.notified().await,
                    Step::HangUp => return,
                }
            }
        }
    });
    (client, heard)
}

/// A message a mailbox holds.
#[derive(Clone)]
pub struct Held {
    pub uid: u32,
    /// Its size in bytes, as the server tells it.
    pub size: u32,
    pub mail: String,
}

impl Held {
    /// A chat message from a@chat.example, as the relay stores one.
    pub fn new(uid: u32, size: u32) -> Self {
        let mail = format!(
            "From: a@chat.example\r\n\
             Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; \
             boundary=b\r\n\
             \r\n\
             --b\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n\
             --b\r\nContent-Type: application/octet-stream\r\n\r\n{}\r\n--b--\r\n",
            noombat_openpgp::armour(b"ciphertext")
        );
        Self { uid, size, mail }
    }
}

/// What a server whose mailbox holds `held` answers: to a `UID FETCH` of
/// sizes or of bodies, the messages it names, the newest for a range past
/// it (RFC 3501, 6.4.8), and OK to anything else.
pub fn mailbox(held: &[Held], tag: &str, command: &str) -> Vec<Step> {
    let Some((set, query)) = command
        .strip_prefix("UID FETCH ")
        .and_then(|rest| rest.split_once(' '))
    else {
        return ok(tag);
    };
    let newest = held.iter().map(|held| held.uid).max().unwrap_or(0);
    let bound = |end: &str| match end {
        "*" => newest,
        end => end.parse().expect("a UID"),
    };
    let named = |uid: u32| {
        set.split(',').any(|run| {
            let (first, last) = run.split_once(':').unwrap_or((run, run));
            let (first, last) = (bound(first), bound(last));
            (first.min(last)..=first.max(last)).contains(&uid)
        })
    };
    let mut answer = String::new();
    for (at, Held { uid, size, mail }) in held.iter().enumerate() {
        if !named(*uid) {
            continue;
        }
        let seq = at + 1;
        answer += &match query {
            "(UID RFC822.SIZE)" => format!("* {seq} FETCH (UID {uid} RFC822.SIZE {size})\r\n"),
            _ => format!(
                "* {seq} FETCH (UID {uid} INTERNALDATE \"17-Nov-2026 08:00:00 +0000\" \
                 BODY[] {{{}}}\r\n{mail})\r\n",
                mail.len()
            ),
        };
    }
    vec![Step::Say(format!("{answer}{tag} OK done\r\n"))]
}
