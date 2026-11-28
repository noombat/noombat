// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes
//! Telling a member by email that something changed how their account is
//! signed in to: a link, two-factor switched on or off or removed by an
//! administrator, new recovery codes, and repeated wrong codes.
//!
//! A notice goes only to a verified address on an instance with a mailer,
//! and is sent in the background: it never fails, or delays, the action it
//! reports.

use uuid::Uuid;

use crate::state::AppState;

/// What a member is told about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Notice<'a> {
    /// A provider's account was linked as a way in (`"ORCID"`, `"Mastodon"`).
    Linked(&'a str),
    TwoFactorOn,
    TwoFactorOff,
    /// An administrator removed the member's second factor.
    TwoFactorRemoved,
    RecoveryCodesRenewed,
    /// Wrong codes started the waits between tries.
    WrongCodes,
    /// Code entry stopped after too many wrong codes.
    CodesStopped,
}

impl Notice<'_> {
    /// The subject and the body of the message, in English, as the address
    /// verification mail is.
    pub fn message(self, domain: &str) -> (String, String) {
        let unexpected = "If this was not you, sign in, check your account's settings, \
                          and ask this instance's administrators for help.";
        let (subject, said) = match self {
            Notice::Linked(provider) => (
                format!("A {provider} account was linked to your account"),
                format!("A {provider} account can now sign in to your account on {domain}."),
            ),
            Notice::TwoFactorOn => (
                "Two-factor sign-in is on".to_owned(),
                format!("Two-factor sign-in was switched on for your account on {domain}."),
            ),
            Notice::TwoFactorOff => (
                "Two-factor sign-in is off".to_owned(),
                format!("Two-factor sign-in was switched off for your account on {domain}."),
            ),
            Notice::TwoFactorRemoved => (
                "An administrator removed your two-factor sign-in".to_owned(),
                format!(
                    "An administrator of {domain} removed two-factor sign-in from your \
                     account. You can sign in with your password or a linked account alone \
                     until you switch it on again."
                ),
            ),
            Notice::RecoveryCodesRenewed => (
                "Your recovery codes were replaced".to_owned(),
                format!(
                    "New two-factor recovery codes were made for your account on {domain}, \
                     and the old ones no longer work."
                ),
            ),
            Notice::WrongCodes => (
                "Wrong two-factor codes were entered".to_owned(),
                format!(
                    "Several wrong two-factor codes were entered for your account on {domain}, \
                     so each further try now waits longer. Someone who knows your password, \
                     or controls a linked account, may be trying to sign in."
                ),
            ),
            Notice::CodesStopped => (
                "Two-factor code entry stopped".to_owned(),
                format!(
                    "Too many wrong two-factor codes were entered for your account on {domain}, \
                     so authenticator codes are no longer accepted. Sign in with one of your \
                     recovery codes, or ask this instance's administrators to remove your \
                     second factor."
                ),
            ),
        };
        (subject, format!("{said}\n\n{unexpected}\n"))
    }
}

/// Send `notice` to `actor_id`'s verified address, if there is one and the
/// instance can send mail. A failure is logged, never returned.
pub async fn notify_member(state: &AppState, actor_id: Uuid, notice: Notice<'_>) {
    let Some(mailer) = state.mailer.clone() else {
        return;
    };
    let address = match noombat_identity::email::verified_address(&state.pool, actor_id).await {
        Ok(Some(address)) => address,
        Ok(None) => return,
        Err(e) => {
            tracing::warn!(%actor_id, error = %e, "notice not sent: no address read");
            return;
        }
    };
    let (subject, body) = notice.message(&state.domain);
    tokio::spawn(async move {
        if let Err(e) = mailer.send(&address, &subject, &body).await {
            tracing::warn!(%actor_id, error = %e, "notice not sent");
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_notice_names_the_instance_and_says_what_to_do_if_unexpected() {
        for notice in [
            Notice::Linked("ORCID"),
            Notice::TwoFactorOn,
            Notice::TwoFactorOff,
            Notice::TwoFactorRemoved,
            Notice::RecoveryCodesRenewed,
            Notice::WrongCodes,
            Notice::CodesStopped,
        ] {
            let (subject, body) = notice.message("noombat.example");
            assert!(!subject.is_empty() && !subject.contains('\n'), "{notice:?}");
            assert!(body.contains("noombat.example"), "{notice:?}");
            assert!(body.contains("If this was not you"), "{notice:?}");
        }
        let (subject, body) = Notice::Linked("Mastodon").message("noombat.example");
        assert!(subject.contains("Mastodon") && body.contains("Mastodon"));
        let (_, body) = Notice::CodesStopped.message("noombat.example");
        assert!(body.contains("recovery codes"));
    }
}
