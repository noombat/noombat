// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

//! The interop suite's sign-in credential still works.
//!
//! `tests/interop/seed.sh` stores an Argon2id hash and `tests/interop/run.sh`
//! sends the key it hashes; neither script can run Argon2, so the hash is
//! committed rather than computed. That leaves one way for it to rot: a
//! change to the hashing that stops the committed string verifying. This
//! catches that here, in seconds, rather than in a Docker-based federation
//! suite that runs rarely and would report it as a sign-in failure three
//! hundred lines from the cause.
//!
//! The constants are read from the shell file rather than repeated, so the
//! thing under test is the pair the harness actually uses.
//!
//! To regenerate after an intentional change, run this with `--nocapture`
//! and copy the printed hash into `fixture-credential.sh`.

use argon2::password_hash::phc::PasswordHash;
use argon2::{Argon2, PasswordHasher, PasswordVerifier};

/// Read a `NAME="value"` or `NAME='value'` assignment from the shell file.
fn shell_const(source: &str, name: &str) -> String {
    let line = source
        .lines()
        .find(|l| l.starts_with(&format!("{name}=")))
        .unwrap_or_else(|| panic!("{name} is not assigned in the file read"));
    let value = &line[name.len() + 1..];
    value
        .trim_matches(|c| c == '"' || c == '\'')
        .trim()
        .to_owned()
}

/// Every committed (key, hash) pair, with the file it came from.
///
/// Three harnesses seed a sign-in credential in SQL, for the same reason:
/// none can run Argon2, and `POST /api/v1/auth/register` refuses without
/// an SMTP relay. The e2e stack's code-step accounts each have a key of
/// their own, derived from one password. All of them are pinned here so that one cannot rot
/// unnoticed while the others are exercised.
fn fixtures() -> Vec<(&'static str, String, String)> {
    let files = [
        (
            "tests/interop/fixture-credential.sh",
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../tests/interop/fixture-credential.sh"
            ),
            "FIXTURE_AUTH_KEY",
            "FIXTURE_AUTH_KEY_HASH",
        ),
        (
            "scripts/e2e-stack.sh",
            concat!(env!("CARGO_MANIFEST_DIR"), "/../../scripts/e2e-stack.sh"),
            "E2E_AUTH_KEY",
            "E2E_AUTH_KEY_HASH",
        ),
        (
            "scripts/e2e-stack.sh (e2e_code_firefox)",
            concat!(env!("CARGO_MANIFEST_DIR"), "/../../scripts/e2e-stack.sh"),
            "E2E_CODE_FIREFOX_AUTH_KEY",
            "E2E_CODE_FIREFOX_AUTH_KEY_HASH",
        ),
        (
            "scripts/e2e-stack.sh (e2e_code_chromium)",
            concat!(env!("CARGO_MANIFEST_DIR"), "/../../scripts/e2e-stack.sh"),
            "E2E_CODE_CHROMIUM_AUTH_KEY",
            "E2E_CODE_CHROMIUM_AUTH_KEY_HASH",
        ),
        (
            "scripts/e2e-stack.sh (e2e_code_webkit)",
            concat!(env!("CARGO_MANIFEST_DIR"), "/../../scripts/e2e-stack.sh"),
            "E2E_CODE_WEBKIT_AUTH_KEY",
            "E2E_CODE_WEBKIT_AUTH_KEY_HASH",
        ),
        (
            "scripts/e2e-stack.sh (e2e_code_firefox_mobile)",
            concat!(env!("CARGO_MANIFEST_DIR"), "/../../scripts/e2e-stack.sh"),
            "E2E_CODE_FIREFOX_MOBILE_AUTH_KEY",
            "E2E_CODE_FIREFOX_MOBILE_AUTH_KEY_HASH",
        ),
        (
            "scripts/e2e-stack.sh (e2e_code_chromium_mobile)",
            concat!(env!("CARGO_MANIFEST_DIR"), "/../../scripts/e2e-stack.sh"),
            "E2E_CODE_CHROMIUM_MOBILE_AUTH_KEY",
            "E2E_CODE_CHROMIUM_MOBILE_AUTH_KEY_HASH",
        ),
        (
            "scripts/e2e-stack.sh (e2e_code_webkit_mobile)",
            concat!(env!("CARGO_MANIFEST_DIR"), "/../../scripts/e2e-stack.sh"),
            "E2E_CODE_WEBKIT_MOBILE_AUTH_KEY",
            "E2E_CODE_WEBKIT_MOBILE_AUTH_KEY_HASH",
        ),
        (
            "tests/chat-interop/fixture-credential.sh (alice)",
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../tests/chat-interop/fixture-credential.sh"
            ),
            "CHAT_ALICE_AUTH_KEY",
            "CHAT_ALICE_AUTH_KEY_HASH",
        ),
        (
            "tests/chat-interop/fixture-credential.sh (bob)",
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../tests/chat-interop/fixture-credential.sh"
            ),
            "CHAT_BOB_AUTH_KEY",
            "CHAT_BOB_AUTH_KEY_HASH",
        ),
        (
            "tests/chat-interop/fixture-credential.sh (carol)",
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../tests/chat-interop/fixture-credential.sh"
            ),
            "CHAT_CAROL_AUTH_KEY",
            "CHAT_CAROL_AUTH_KEY_HASH",
        ),
        (
            "tests/chat-interop/fixture-credential.sh (dave)",
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../tests/chat-interop/fixture-credential.sh"
            ),
            "CHAT_DAVE_AUTH_KEY",
            "CHAT_DAVE_AUTH_KEY_HASH",
        ),
        (
            "tests/chat-interop/fixture-credential.sh (frank)",
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../tests/chat-interop/fixture-credential.sh"
            ),
            "CHAT_FRANK_AUTH_KEY",
            "CHAT_FRANK_AUTH_KEY_HASH",
        ),
        (
            "tests/chat-interop/fixture-credential.sh (grace)",
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../tests/chat-interop/fixture-credential.sh"
            ),
            "CHAT_GRACE_AUTH_KEY",
            "CHAT_GRACE_AUTH_KEY_HASH",
        ),
    ];

    files
        .iter()
        .map(|(label, path, key_name, hash_name)| {
            let source = std::fs::read_to_string(path)
                .unwrap_or_else(|e| panic!("cannot read the fixture at {path}: {e}"));
            (
                *label,
                shell_const(&source, key_name),
                shell_const(&source, hash_name),
            )
        })
        .collect()
}

#[test]
fn every_committed_hash_verifies_against_its_committed_key() {
    for (label, key, hash) in fixtures() {
        // Printed so that a regeneration needs no second command.
        let fresh = Argon2::default()
            .hash_password(key.as_bytes())
            .expect("hashing the fixture key");
        println!("{label}: {fresh}");

        let parsed = PasswordHash::new(&hash)
            .unwrap_or_else(|e| panic!("{label} holds an invalid PHC string: {e}"));
        Argon2::default()
            .verify_password(key.as_bytes(), &parsed)
            .unwrap_or_else(|_| panic!("{label}: the committed hash does not verify its key"));
    }
}

#[test]
fn every_committed_key_is_a_well_formed_auth_key() {
    // The server refuses anything else, so a malformed key would fail at
    // login with a message about the field rather than about the fixture.
    for (label, key, _) in fixtures() {
        assert_eq!(key.len(), 64, "{label}: auth_key is 32 bytes, hex-encoded");
        assert!(key.chars().all(|c| c.is_ascii_hexdigit()), "{label}: {key}");
    }
}

#[test]
fn another_key_does_not_verify() {
    // Guards the guard: a verify that accepted anything would make the
    // test above pass whatever the committed hashes said.
    for (label, _, hash) in fixtures() {
        let parsed = PasswordHash::new(&hash).expect("valid PHC string");
        assert!(
            Argon2::default()
                .verify_password(b"not the fixture key", &parsed)
                .is_err(),
            "{label}"
        );
    }
}

#[test]
fn no_two_fixtures_share_a_key() {
    // They authenticate different accounts, several of them on one
    // stack. Sharing a key would make a change to one silently rebind
    // another, and on one stack it would also make two accounts the same
    // account for the purpose of signing in.
    let all = fixtures();
    for (i, a) in all.iter().enumerate() {
        for b in all.iter().skip(i + 1) {
            assert_ne!(a.1, b.1, "{} and {} share a key", a.0, b.0);
        }
    }
}

#[test]
fn the_e2e_workflow_seeds_the_stacks_hashes() {
    // ci-e2e.yml seeds the same accounts as scripts/e2e-stack.sh, with each
    // hash written out again; one changed without the other signs that
    // account in on one and not on the other.
    let read = |path: &str| {
        std::fs::read_to_string(path).unwrap_or_else(|e| panic!("cannot read {path}: {e}"))
    };
    let stack = read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../scripts/e2e-stack.sh"
    ));
    let workflow = read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../.github/workflows/ci-e2e.yml"
    ));
    let pairs = [
        ("E2E_AUTH_KEY_HASH", "AUTH_KEY_HASH"),
        ("E2E_CODE_FIREFOX_AUTH_KEY_HASH", "CODE_FIREFOX_HASH"),
        ("E2E_CODE_CHROMIUM_AUTH_KEY_HASH", "CODE_CHROMIUM_HASH"),
        ("E2E_CODE_WEBKIT_AUTH_KEY_HASH", "CODE_WEBKIT_HASH"),
        (
            "E2E_CODE_FIREFOX_MOBILE_AUTH_KEY_HASH",
            "CODE_FIREFOX_MOBILE_HASH",
        ),
        (
            "E2E_CODE_CHROMIUM_MOBILE_AUTH_KEY_HASH",
            "CODE_CHROMIUM_MOBILE_HASH",
        ),
        (
            "E2E_CODE_WEBKIT_MOBILE_AUTH_KEY_HASH",
            "CODE_WEBKIT_MOBILE_HASH",
        ),
    ];
    let unindented: String = workflow
        .lines()
        .map(str::trim_start)
        .collect::<Vec<_>>()
        .join("\n");
    for (in_stack, in_workflow) in pairs {
        assert_eq!(
            shell_const(&unindented, in_workflow),
            shell_const(&stack, in_stack),
            "ci-e2e.yml's {in_workflow} differs from scripts/e2e-stack.sh's {in_stack}"
        );
    }
}
