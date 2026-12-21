// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes
//! Two-factor sign-in: TOTP codes (RFC 6238) and recovery codes.
//!
//! Enrolment generates a secret and returns an `otpauth://` URI for
//! rendering as a QR code. The enrolment check ([`verify_totp`]) turns the
//! secret on with the first code the member's authenticator shows, and
//! issues the recovery codes. From then on every code goes through the
//! sign-in check ([`verify_sign_in_code`]), the only check on an enabled
//! secret:
//!
//! - a code is accepted once: the secret records the step of the last code
//!   accepted, and no code of that step or an earlier one is accepted
//!   again;
//! - every try is counted before it is checked, and only an accepted code
//!   resets the count: after [`FREE_CODES`] in a row each try waits, from
//!   [`FIRST_WAIT_SECS`] doubling up to [`MAX_WAIT_SECS`], and after
//!   [`STOP_AFTER`] the authenticator's codes are refused;
//! - a recovery code is any code that is not six digits: each is accepted
//!   once, whatever the wait or the stop, so it is the member's own way in
//!   that nobody else's wrong codes can hold shut, and accepting it ends
//!   the stop; a wrong one counts and waits like any other code.
//!
//! An accepted code yields the proof ([`SecondFactorMet`]) without which
//! the account gets no session.

use noombat_core::envelope;
use noombat_core::error::{NoombatError, Result};
use serde::Serialize;
use sqlx::{PgConnection, PgPool};
use totp_rs::{Algorithm, Builder, Secret, Totp};
use uuid::Uuid;

use crate::session::SecondFactorMet;

/// Codes not accepted in a row before tries start to wait.
pub const FREE_CODES: i32 = 3;
/// The first wait, which doubles with each further code not accepted.
pub const FIRST_WAIT_SECS: i64 = 60;
/// The longest wait.
pub const MAX_WAIT_SECS: i64 = 3600;
/// Codes not accepted in a row after which the authenticator's codes are
/// refused, until a recovery code is accepted or an administrator removes
/// the second factor.
pub const STOP_AFTER: i32 = 20;
/// Recovery codes issued at a time.
pub const RECOVERY_CODES: usize = 10;

/// The TOTP time step.
const STEP_SECS: u64 = 30;

/// When the wait after `failed_codes` codes not accepted ends, from the
/// placeholders bound to [`FREE_CODES`], [`FIRST_WAIT_SECS`] and
/// [`MAX_WAIT_SECS`]: the one formula both the claim and the answer use.
macro_rules! wait_ends {
    ($free:literal, $first:literal, $max:literal) => {
        concat!(
            "failed_at + make_interval(secs => LEAST(",
            $first,
            "::double precision * power(2::double precision, LEAST(failed_codes - ",
            $free,
            ", 30)), ",
            $max,
            "::double precision))"
        )
    };
}

/// Response body for TOTP enrolment initiation.
#[derive(Debug, Serialize)]
pub struct TotpEnrolment {
    /// The `otpauth://` URI for QR code generation.
    pub otpauth_uri: String,
    /// The base32-encoded secret (for manual entry).
    pub secret_base32: String,
}

/// An account's enabled second factor: what a pending sign-in is bound to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Enrolment {
    pub secret_id: Uuid,
    /// The step of the last code accepted, if any.
    pub last_used_step: Option<i64>,
}

impl Enrolment {
    /// What a pending sign-in made now is checked against.
    pub fn binding(&self) -> PendingBinding {
        PendingBinding {
            secret_id: self.secret_id,
            last_used_step: self.last_used_step,
        }
    }
}

/// The secret and last accepted step a pending sign-in was made against.
/// Once a code is accepted for the account, or the secret is replaced, it
/// no longer matches, so a pending sign-in finishes once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingBinding {
    pub secret_id: Uuid,
    pub last_used_step: Option<i64>,
}

/// What became of a code given at sign-in.
#[derive(Debug)]
pub enum CodeOutcome {
    Accepted(SecondFactorMet),
    /// Not a code the secret or a recovery code accepts; `failed` codes in
    /// a row now.
    Wrong {
        failed: i32,
    },
    /// A code already accepted, or of an earlier step than one that was;
    /// counted like a wrong one, `failed` codes in a row now.
    Used {
        failed: i32,
    },
    /// Too many codes not accepted in a row: no try before this many
    /// seconds.
    Wait {
        retry_after_secs: i64,
    },
    /// [`STOP_AFTER`] codes not accepted in a row: the authenticator's
    /// codes are refused.
    Stopped,
    /// No enabled second factor, or not the one the pending sign-in was
    /// made against.
    Stale,
}

/// The account's enabled second factor, if it has one. Errors propagate:
/// a caller that cannot tell must refuse, never assume there is none.
pub async fn enrolment(pool: &PgPool, actor_id: Uuid) -> Result<Option<Enrolment>> {
    let row: Option<(Uuid, Option<i64>)> = sqlx::query_as(
        "SELECT id, last_used_step FROM totp_secrets WHERE actor_id = $1 AND verified",
    )
    .bind(actor_id)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|(secret_id, last_used_step)| Enrolment {
        secret_id,
        last_used_step,
    }))
}

/// Begin TOTP enrolment for the given actor.
///
/// If the actor already has a verified TOTP secret, this returns an
/// error. If a prior unverified secret exists, it is replaced.
pub async fn enrol_totp(
    pool: &PgPool,
    actor_id: Uuid,
    username: &str,
    issuer: &str,
) -> Result<TotpEnrolment> {
    let secret = Secret::generate();
    let secret_base32 = secret.to_base32();

    let totp = build_totp(&secret_base32, username, issuer)?;
    let otpauth_uri = totp
        .to_url()
        .map_err(|e| NoombatError::Internal(format!("TOTP URL construction failed: {e}")))?;

    let sealed_secret = envelope::seal_auto(&secret_base32)?;

    // Replace an unverified secret, never a verified one: one statement, so
    // a set-up racing a verification cannot switch two-factor off.
    let stored = sqlx::query(
        r#"INSERT INTO totp_secrets (actor_id, secret, verified)
           VALUES ($1, $2, FALSE)
           ON CONFLICT (actor_id)
           DO UPDATE SET secret = $2, verified = FALSE, created_at = now()
           WHERE totp_secrets.verified = FALSE"#,
    )
    .bind(actor_id)
    .bind(&sealed_secret)
    .execute(pool)
    .await?;
    if stored.rows_affected() == 0 {
        return Err(NoombatError::BadRequest(
            "TOTP is already enrolled; disable it first".into(),
        ));
    }

    Ok(TotpEnrolment {
        otpauth_uri,
        secret_base32,
    })
}

/// The enrolment an unverified secret stands for, if the actor has one:
/// what the TOTP page shows, read without writing, so loading the page
/// changes nothing.
pub async fn pending_totp(
    pool: &PgPool,
    actor_id: Uuid,
    username: &str,
    issuer: &str,
) -> Result<Option<TotpEnrolment>> {
    let sealed: Option<String> = sqlx::query_scalar(
        "SELECT secret FROM totp_secrets WHERE actor_id = $1 AND verified = FALSE",
    )
    .bind(actor_id)
    .fetch_optional(pool)
    .await?;
    let Some(sealed) = sealed else {
        return Ok(None);
    };

    let secret_base32 = envelope::open_auto(&sealed)?;
    let otpauth_uri = build_totp(&secret_base32, username, issuer)?
        .to_url()
        .map_err(|e| NoombatError::Internal(format!("TOTP URL construction failed: {e}")))?;
    Ok(Some(TotpEnrolment {
        otpauth_uri,
        secret_base32,
    }))
}

/// The enrolment check: turn an unverified secret on with a code its
/// authenticator shows, spending that code, and return the recovery codes,
/// which are shown once and never stored. An enabled secret is refused:
/// its codes go through [`verify_sign_in_code`] alone. A code the secret
/// does not take is `BadRequest`, never `Forbidden`, so a page can tell it
/// from the password check that comes before.
pub async fn verify_totp(pool: &PgPool, actor_id: Uuid, code: &str) -> Result<Vec<String>> {
    let (sealed_secret, verified) = sqlx::query_as::<_, (String, bool)>(
        "SELECT secret, verified FROM totp_secrets WHERE actor_id = $1",
    )
    .bind(actor_id)
    .fetch_optional(pool)
    .await?
    .ok_or(NoombatError::Forbidden)?;
    if verified {
        return Err(NoombatError::BadRequest(
            "two-factor is already enabled".into(),
        ));
    }

    let totp = build_totp(&envelope::open_auto(&sealed_secret)?, "user", "noombat")?;
    let step = totp.check_current(&without_spaces(code)).ok_or_else(|| {
        NoombatError::BadRequest(
            "That code is not right. Enter the code your authenticator app shows now.".into(),
        )
    })?;

    let mut tx = pool.begin().await?;
    mark_verified(&mut tx, actor_id, &sealed_secret, as_step(step)?).await?;
    let codes = store_recovery_codes(&mut tx, actor_id).await?;
    tx.commit().await?;
    Ok(codes)
}

/// Mark `sealed_secret` verified, recording the step its code matched, if
/// it is still the member's unverified secret. Refused if a set-up since
/// the code was checked against it has put a new secret in its place,
/// which the member's authenticator does not hold.
async fn mark_verified(
    conn: &mut PgConnection,
    actor_id: Uuid,
    sealed_secret: &str,
    step: i64,
) -> Result<()> {
    let marked = sqlx::query(
        "UPDATE totp_secrets SET verified = TRUE, last_used_step = $3 \
         WHERE actor_id = $1 AND secret = $2 AND NOT verified",
    )
    .bind(actor_id)
    .bind(sealed_secret)
    .bind(step)
    .execute(&mut *conn)
    .await?;
    if marked.rows_affected() == 1 {
        Ok(())
    } else {
        Err(NoombatError::Forbidden)
    }
}

/// A fresh set of recovery codes for the account a code was just accepted
/// for, replacing every earlier one, spent or not.
pub async fn regenerate_recovery_codes(
    pool: &PgPool,
    met: &SecondFactorMet,
) -> Result<Vec<String>> {
    let mut tx = pool.begin().await?;
    let enabled: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM totp_secrets WHERE actor_id = $1 AND verified FOR UPDATE",
    )
    .bind(met.actor_id())
    .fetch_optional(&mut *tx)
    .await?;
    if enabled.is_none() {
        return Err(NoombatError::Forbidden);
    }
    let codes = store_recovery_codes(&mut tx, met.actor_id()).await?;
    tx.commit().await?;
    Ok(codes)
}

/// Replace the account's recovery codes with [`RECOVERY_CODES`] new ones,
/// storing only their hashes, and return them.
async fn store_recovery_codes(conn: &mut PgConnection, actor_id: Uuid) -> Result<Vec<String>> {
    sqlx::query("DELETE FROM totp_recovery_codes WHERE actor_id = $1")
        .bind(actor_id)
        .execute(&mut *conn)
        .await?;
    let codes: Vec<String> = (0..RECOVERY_CODES).map(|_| new_recovery_code()).collect();
    let hashes: Vec<String> = codes
        .iter()
        .map(|code| crate::email::hash_token(&normal_recovery_code(code)))
        .collect();
    sqlx::query(
        "INSERT INTO totp_recovery_codes (actor_id, code_hash) \
         SELECT $1, h FROM unnest($2::text[]) AS h",
    )
    .bind(actor_id)
    .bind(&hashes)
    .execute(&mut *conn)
    .await?;
    Ok(codes)
}

/// The symbols of a recovery code: Crockford's base32, lower case, which
/// leaves out `i`, `l`, `o` and `u`.
const RECOVERY_ALPHABET: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";

/// A recovery code of 80 random bits, as four groups of four symbols.
fn new_recovery_code() -> String {
    let mut buf = [0u8; 16];
    rand::fill(&mut buf);
    let symbols: Vec<char> = buf
        .iter()
        .map(|b| char::from(RECOVERY_ALPHABET[usize::from(b & 31)]))
        .collect();
    symbols
        .chunks(4)
        .map(|group| group.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join("-")
}

/// A recovery code as stored: without spaces or hyphens, in lower case.
/// Crockford's base32 reads `o` as `0`, and `i` and `l` as `1`.
fn normal_recovery_code(code: &str) -> String {
    code.chars()
        .filter(|c| !matches!(c, ' ' | '-'))
        .map(|c| match c.to_ascii_lowercase() {
            'o' => '0',
            'i' | 'l' => '1',
            c => c,
        })
        .collect()
}

/// `code` without ASCII spaces, as authenticators often show it.
fn without_spaces(code: &str) -> String {
    code.chars().filter(|c| *c != ' ').collect()
}

/// Whether `code` is an authenticator's: six ASCII digits.
fn is_authenticator_code(code: &str) -> bool {
    code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit())
}

fn as_step(step: u64) -> Result<i64> {
    i64::try_from(step).map_err(|_| NoombatError::Internal("TOTP step out of range".into()))
}

/// The sign-in check: whether `code`, an authenticator's code or a
/// recovery code, is accepted for `actor_id`. With a `binding`, only for
/// the secret and last accepted step a pending sign-in was made against.
/// Never turns a secret on.
pub async fn verify_sign_in_code(
    pool: &PgPool,
    actor_id: Uuid,
    code: &str,
    binding: Option<PendingBinding>,
) -> Result<CodeOutcome> {
    let code = without_spaces(code);
    let recovery = !is_authenticator_code(&code);
    let bound_secret = binding.map(|b| b.secret_id);
    let bound_step = binding.and_then(|b| b.last_used_step);

    // A right recovery code is taken before the count and its waits: its
    // 80 bits need no limit on tries, and a wait someone else's wrong codes
    // keep running must not shut the member out.
    if recovery && let Some(met) = spend_recovery_code(pool, actor_id, &code, binding).await? {
        return Ok(CodeOutcome::Accepted(met));
    }

    // Count the try before checking it, in one statement that also refuses
    // it while a wait runs or, for the authenticator, after the stop.
    let claimed: Option<(Uuid, String, i32)> = sqlx::query_as(concat!(
        "UPDATE totp_secrets SET failed_codes = failed_codes + 1, failed_at = now() \
         WHERE actor_id = $1 AND verified \
           AND ($2::uuid IS NULL OR (id = $2 AND last_used_step IS NOT DISTINCT FROM $3::bigint)) \
           AND ($4 OR failed_codes < $5) \
           AND (failed_codes < $6 OR ",
        wait_ends!("$6", "$7", "$8"),
        " <= now()) RETURNING id, secret, failed_codes"
    ))
    .bind(actor_id)
    .bind(bound_secret)
    .bind(bound_step)
    .bind(recovery)
    .bind(STOP_AFTER)
    .bind(FREE_CODES)
    .bind(FIRST_WAIT_SECS)
    .bind(MAX_WAIT_SECS)
    .fetch_optional(pool)
    .await?;
    let Some((secret_id, sealed_secret, failed)) = claimed else {
        return refused(pool, actor_id, binding, recovery).await;
    };

    if recovery {
        return Ok(CodeOutcome::Wrong { failed });
    }

    let totp = build_totp(&envelope::open_auto(&sealed_secret)?, "user", "noombat")?;
    let Some(step) = totp.check_current(&code) else {
        return Ok(CodeOutcome::Wrong { failed });
    };
    if accept_code(
        pool,
        actor_id,
        secret_id,
        &sealed_secret,
        as_step(step)?,
        binding,
    )
    .await?
    {
        Ok(CodeOutcome::Accepted(SecondFactorMet::new(actor_id)))
    } else {
        Ok(CodeOutcome::Used { failed })
    }
}

/// Why a try was not claimed: read once, after the claim refused it.
async fn refused(
    pool: &PgPool,
    actor_id: Uuid,
    binding: Option<PendingBinding>,
    recovery: bool,
) -> Result<CodeOutcome> {
    let row: Option<(Uuid, Option<i64>, i32, i64)> = sqlx::query_as(concat!(
        "SELECT id, last_used_step, failed_codes, GREATEST(1, ceil(EXTRACT(EPOCH FROM ",
        wait_ends!("$3", "$2", "$4"),
        " - now())))::bigint FROM totp_secrets WHERE actor_id = $1 AND verified"
    ))
    .bind(actor_id)
    .bind(FIRST_WAIT_SECS)
    .bind(FREE_CODES)
    .bind(MAX_WAIT_SECS)
    .fetch_optional(pool)
    .await?;
    let Some((secret_id, last_used_step, failed, retry_after_secs)) = row else {
        return Ok(CodeOutcome::Stale);
    };
    if binding.is_some_and(|b| b.secret_id != secret_id || b.last_used_step != last_used_step) {
        return Ok(CodeOutcome::Stale);
    }
    if !recovery && failed >= STOP_AFTER {
        return Ok(CodeOutcome::Stopped);
    }
    Ok(CodeOutcome::Wait { retry_after_secs })
}

/// Accept a code of `step` checked against `sealed_secret`: one statement,
/// pinned to that secret, to a step later than any accepted, and to the
/// binding when there is one, which resets the count. False when it
/// matched nothing: the code, or a later one, was already accepted.
async fn accept_code(
    pool: &PgPool,
    actor_id: Uuid,
    secret_id: Uuid,
    sealed_secret: &str,
    step: i64,
    binding: Option<PendingBinding>,
) -> Result<bool> {
    let accepted = sqlx::query(
        "UPDATE totp_secrets SET last_used_step = $4, failed_codes = 0, failed_at = NULL \
         WHERE actor_id = $1 AND verified AND id = $2 AND secret = $3 \
           AND (last_used_step IS NULL OR last_used_step < $4) \
           AND ($5::uuid IS NULL OR (id = $5 AND last_used_step IS NOT DISTINCT FROM $6::bigint))",
    )
    .bind(actor_id)
    .bind(secret_id)
    .bind(sealed_secret)
    .bind(step)
    .bind(binding.map(|b| b.secret_id))
    .bind(binding.and_then(|b| b.last_used_step))
    .execute(pool)
    .await?;
    Ok(accepted.rows_affected() == 1)
}

/// Spend a recovery code, if it is one of the account's unspent ones, and
/// reset the count, in one transaction that takes the secret's row before
/// the code's, as every change to both does. The accepted code also moves
/// the last accepted step on, so every older pending sign-in is spent.
/// `None`, with nothing written, for any other code, and for a secret that
/// is not the one `binding` names.
async fn spend_recovery_code(
    pool: &PgPool,
    actor_id: Uuid,
    code: &str,
    binding: Option<PendingBinding>,
) -> Result<Option<SecondFactorMet>> {
    let mut tx = pool.begin().await?;
    let secret_id: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM totp_secrets WHERE actor_id = $1 AND verified \
           AND ($2::uuid IS NULL OR (id = $2 AND last_used_step IS NOT DISTINCT FROM $3::bigint)) \
         FOR UPDATE",
    )
    .bind(actor_id)
    .bind(binding.map(|b| b.secret_id))
    .bind(binding.and_then(|b| b.last_used_step))
    .fetch_optional(&mut *tx)
    .await?;
    let Some(secret_id) = secret_id else {
        return Ok(None);
    };
    let spent: Option<Uuid> = sqlx::query_scalar(
        "UPDATE totp_recovery_codes SET used_at = now() \
         WHERE actor_id = $1 AND code_hash = $2 AND used_at IS NULL RETURNING id",
    )
    .bind(actor_id)
    .bind(crate::email::hash_token(&normal_recovery_code(code)))
    .fetch_optional(&mut *tx)
    .await?;
    if spent.is_none() {
        return Ok(None);
    }
    let now_step =
        as_step(u64::try_from(chrono::Utc::now().timestamp()).unwrap_or_default() / STEP_SECS)?;
    sqlx::query(
        "UPDATE totp_secrets SET failed_codes = 0, failed_at = NULL, \
                last_used_step = GREATEST(COALESCE(last_used_step + 1, $3), $3) \
         WHERE id = $2 AND actor_id = $1",
    )
    .bind(actor_id)
    .bind(secret_id)
    .bind(now_step)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Some(SecondFactorMet::new(actor_id)))
}

/// Disable (remove) TOTP for the given actor, with its recovery codes.
pub async fn disable_totp(pool: &PgPool, actor_id: Uuid) -> Result<()> {
    sqlx::query("DELETE FROM totp_secrets WHERE actor_id = $1")
        .bind(actor_id)
        .execute(pool)
        .await?;
    Ok(())
}

/// Construct a [`Totp`] instance from a base32 secret.
///
/// The parameters match what was issued before, so an authenticator
/// enrolled against an earlier release keeps working.
fn build_totp(secret_base32: &str, account_name: &str, issuer: &str) -> Result<Totp> {
    let secret = Secret::try_from_base32(secret_base32)
        .map_err(|e| NoombatError::Internal(format!("invalid TOTP secret: {e}")))?;

    Builder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(STEP_SECS)
        .with_secret(secret)
        .with_issuer(Some(issuer))
        .with_account_name(account_name)
        .build()
        .map_err(|e| NoombatError::Internal(format!("TOTP construction failed: {e}")))
}

/// Render an `otpauth://` URI as an SVG QR code and return a
/// `data:image/svg+xml;base64,...` URI suitable for `<img src>`.
pub fn otpauth_to_qr_data_uri(otpauth_uri: &str) -> Result<String> {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as B64;
    use qrcode::QrCode;
    use qrcode::render::svg;

    let code = QrCode::new(otpauth_uri.as_bytes())
        .map_err(|e| NoombatError::Internal(format!("QR code generation failed: {e}")))?;

    let svg_string = code
        .render::<svg::Color>()
        .min_dimensions(200, 200)
        .quiet_zone(true)
        .build();

    let b64 = B64.encode(svg_string.as_bytes());
    Ok(format!("data:image/svg+xml;base64,{b64}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    // The RFC 6238 test secret, ASCII "12345678901234567890" in base32.
    // Its published codes pin the algorithm, the digit count and the step
    // together: an authenticator enrolled against an earlier release
    // stops working if any of the three moves.
    const RFC6238_SECRET_BASE32: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    #[test]
    fn the_rfc6238_vectors_still_produce_the_documented_codes() {
        let totp =
            build_totp(RFC6238_SECRET_BASE32, "alice", "noombat").expect("the secret should build");

        // The published values are eight digits; this instance issues six.
        for (time, expected) in [
            (59_u64, "287082"),
            (1_111_111_109, "081804"),
            (1_234_567_890, "005924"),
        ] {
            assert_eq!(totp.generate(time).to_string(), expected, "at t={time}");
        }
    }

    /// A misread zero or one is read back as the digit; `u`, which looks
    /// like no digit, is left to be refused.
    #[test]
    fn a_misread_recovery_code_is_the_same_code() {
        assert_eq!(
            normal_recovery_code("Oil0-LI1o 7kqZ-u2bV"),
            "011011107kqzu2bv"
        );
    }

    #[test]
    fn a_code_this_instance_issues_is_one_it_accepts() {
        let totp = build_totp(RFC6238_SECRET_BASE32, "alice", "noombat").expect("build");

        let code = totp.generate_current().to_string();

        assert!(totp.check_current(&code).is_some());
    }

    #[test]
    fn a_secret_that_is_not_base32_is_rejected_rather_than_panicking() {
        assert!(build_totp("not base32!", "alice", "noombat").is_err());
    }

    /// A set-up between a verification's read and its update leaves the
    /// new secret unverified: the code was checked against the old one.
    #[ignore = "requires a database; run with --include-ignored"]
    #[sqlx::test(migrations = "../../migrations")]
    async fn verification_marks_only_the_secret_it_checked(pool: PgPool) {
        let actor = insert_actor(&pool, "alice").await;
        let sealed = || async {
            sqlx::query_scalar::<_, String>("SELECT secret FROM totp_secrets WHERE actor_id = $1")
                .bind(actor)
                .fetch_one(&pool)
                .await
                .unwrap()
        };

        enrol_totp(&pool, actor, "alice", "local.test")
            .await
            .unwrap();
        let checked = sealed().await;
        enrol_totp(&pool, actor, "alice", "local.test")
            .await
            .unwrap();
        let replacing = sealed().await;
        assert_ne!(
            checked, replacing,
            "a second set-up must replace the secret"
        );

        let mut conn = pool.acquire().await.unwrap();
        let stale = mark_verified(&mut conn, actor, &checked, 1).await;
        let verified_after_stale: bool =
            sqlx::query_scalar("SELECT verified FROM totp_secrets WHERE actor_id = $1")
                .bind(actor)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert!(
            matches!(stale, Err(NoombatError::Forbidden)) && !verified_after_stale,
            "the secret a set-up replaced must be refused, leaving the new one unverified"
        );
        assert!(mark_verified(&mut conn, actor, &replacing, 1).await.is_ok());
    }

    // ..... The sign-in check .....

    async fn insert_actor(pool: &PgPool, username: &str) -> Uuid {
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO actors \
                 (id, actor_type, ap_id, username, domain, public_key_pem, is_local) \
             VALUES ($1, 'individual', $2, $3, 'local.test', 'PEM', TRUE)",
        )
        .bind(id)
        .bind(format!("https://local.test/users/{username}"))
        .bind(username)
        .execute(pool)
        .await
        .expect("actor fixture");
        id
    }

    /// Wait out the end of a time step, so the codes a test computes stay
    /// those of the step it runs in.
    async fn steady() {
        let into = now() % STEP_SECS;
        if into >= STEP_SECS - 4 {
            tokio::time::sleep(std::time::Duration::from_secs(STEP_SECS - into + 1)).await;
        }
    }

    fn now() -> u64 {
        u64::try_from(chrono::Utc::now().timestamp()).expect("after the epoch")
    }

    /// The account's secret as its authenticator holds it.
    async fn authenticator(pool: &PgPool, actor: Uuid) -> Totp {
        let sealed: String =
            sqlx::query_scalar("SELECT secret FROM totp_secrets WHERE actor_id = $1")
                .bind(actor)
                .fetch_one(pool)
                .await
                .expect("a secret");
        build_totp(&envelope::open_auto(&sealed).unwrap(), "user", "noombat").unwrap()
    }

    /// The code `steps` steps from now.
    fn code(totp: &Totp, steps: i64) -> String {
        let at = now().saturating_add_signed(steps * 30);
        totp.generate(at).to_string()
    }

    /// Six digits no step around now accepts.
    fn wrong_code(totp: &Totp) -> String {
        let near: Vec<String> = (-2..=2).map(|s| code(totp, s)).collect();
        (0..)
            .map(|n: u32| format!("{n:06}"))
            .find(|c| !near.contains(c))
            .unwrap()
    }

    /// Two-factor turned on with the previous step's code, leaving the
    /// current step's and the next one's unspent, and the recovery codes.
    async fn enabled(pool: &PgPool, actor: Uuid) -> (Totp, Vec<String>) {
        steady().await;
        enrol_totp(pool, actor, "alice", "local.test")
            .await
            .expect("enrolment");
        let totp = authenticator(pool, actor).await;
        let codes = verify_totp(pool, actor, &code(&totp, -1))
            .await
            .expect("the enrolment check");
        (totp, codes)
    }

    async fn count(pool: &PgPool, actor: Uuid) -> (i32, bool) {
        sqlx::query_as(
            "SELECT failed_codes, failed_at IS NOT NULL FROM totp_secrets WHERE actor_id = $1",
        )
        .bind(actor)
        .fetch_one(pool)
        .await
        .expect("the count")
    }

    /// Move the last failure back by `secs`, as if that much time passed.
    async fn age_failure(pool: &PgPool, actor: Uuid, secs: i64) {
        sqlx::query(
            "UPDATE totp_secrets \
             SET failed_at = failed_at - make_interval(secs => $2::double precision) \
             WHERE actor_id = $1",
        )
        .bind(actor)
        .bind(secs)
        .execute(pool)
        .await
        .unwrap();
    }

    /// Whether `outcome` is a wait of a number of seconds within `secs`.
    fn waits(outcome: &CodeOutcome, secs: std::ops::RangeInclusive<i64>) -> bool {
        matches!(outcome, CodeOutcome::Wait { retry_after_secs } if secs.contains(retry_after_secs))
    }

    async fn check(pool: &PgPool, actor: Uuid, code: &str) -> CodeOutcome {
        verify_sign_in_code(pool, actor, code, None)
            .await
            .expect("the check runs")
    }

    #[ignore = "requires a database; run with --include-ignored"]
    #[sqlx::test(migrations = "../../migrations")]
    async fn a_sign_in_code_is_accepted_once(pool: PgPool) {
        let alice = insert_actor(&pool, "alice").await;
        let (totp, _) = enabled(&pool, alice).await;

        let first = check(&pool, alice, &code(&totp, 0)).await;
        assert!(
            matches!(&first, CodeOutcome::Accepted(met) if met.actor_id() == alice),
            "the current code, got {first:?}"
        );
        let again = check(&pool, alice, &code(&totp, 0)).await;
        assert!(
            matches!(again, CodeOutcome::Used { .. }),
            "reused, got {again:?}"
        );
        let earlier = check(&pool, alice, &code(&totp, -1)).await;
        assert!(
            matches!(earlier, CodeOutcome::Used { .. }),
            "an earlier step's code, got {earlier:?}"
        );
        let next = check(&pool, alice, &code(&totp, 1)).await;
        assert!(
            matches!(next, CodeOutcome::Accepted(_)),
            "the next step's code, got {next:?}"
        );
        let next_again = check(&pool, alice, &code(&totp, 1)).await;
        assert!(
            matches!(next_again, CodeOutcome::Used { .. }),
            "the next step's code reused, got {next_again:?}"
        );
    }

    /// The enrolment check spends its code, and refuses once two-factor is
    /// on: an enabled secret's codes are counted and single use.
    #[ignore = "requires a database; run with --include-ignored"]
    #[sqlx::test(migrations = "../../migrations")]
    async fn enrolment_spends_its_code_and_answers_once(pool: PgPool) {
        let alice = insert_actor(&pool, "alice").await;
        steady().await;
        enrol_totp(&pool, alice, "alice", "local.test")
            .await
            .unwrap();
        let totp = authenticator(&pool, alice).await;
        verify_totp(&pool, alice, &code(&totp, 0))
            .await
            .expect("enrolment");

        let spent = check(&pool, alice, &code(&totp, 0)).await;
        assert!(
            matches!(spent, CodeOutcome::Used { .. }),
            "the enrolment's code, got {spent:?}"
        );
        let after = verify_totp(&pool, alice, &code(&totp, 1)).await;
        assert!(
            matches!(after, Err(NoombatError::BadRequest(_))),
            "an enabled secret answers no enrolment check, got {after:?}"
        );
        let next = check(&pool, alice, &code(&totp, 1)).await;
        assert!(
            matches!(next, CodeOutcome::Accepted(_)),
            "the code that check was refused stays unspent, got {next:?}"
        );
    }

    #[ignore = "requires a database; run with --include-ignored"]
    #[sqlx::test(migrations = "../../migrations")]
    async fn an_unverified_secret_signs_nobody_in(pool: PgPool) {
        let alice = insert_actor(&pool, "alice").await;
        steady().await;
        enrol_totp(&pool, alice, "alice", "local.test")
            .await
            .unwrap();
        let totp = authenticator(&pool, alice).await;

        let outcome = check(&pool, alice, &code(&totp, 0)).await;
        assert!(matches!(outcome, CodeOutcome::Stale), "got {outcome:?}");
        let verified: bool =
            sqlx::query_scalar("SELECT verified FROM totp_secrets WHERE actor_id = $1")
                .bind(alice)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert!(!verified, "the sign-in check never turns a secret on");
    }

    /// A secret replaced between the check and the acceptance is not the
    /// one the code was checked against, and nothing is accepted.
    #[ignore = "requires a database; run with --include-ignored"]
    #[sqlx::test(migrations = "../../migrations")]
    async fn a_code_checked_against_a_replaced_secret_is_not_accepted(pool: PgPool) {
        let alice = insert_actor(&pool, "alice").await;
        enabled(&pool, alice).await;
        let (secret_id, checked): (Uuid, String) =
            sqlx::query_as("SELECT id, secret FROM totp_secrets WHERE actor_id = $1")
                .bind(alice)
                .fetch_one(&pool)
                .await
                .unwrap();
        let step = i64::try_from(now() / STEP_SECS).unwrap();

        sqlx::query("UPDATE totp_secrets SET secret = 'REPLACED' WHERE actor_id = $1")
            .bind(alice)
            .execute(&pool)
            .await
            .unwrap();
        assert!(
            !accept_code(&pool, alice, secret_id, &checked, step, None)
                .await
                .unwrap(),
            "a code checked against the secret replaced must not be accepted"
        );
        assert!(
            accept_code(&pool, alice, secret_id, "REPLACED", step, None)
                .await
                .unwrap(),
            "the control: the secret in place accepts the same step"
        );
    }

    /// Three codes not accepted are free; the fourth try waits a minute, and
    /// each further one twice as long.
    #[ignore = "requires a database; run with --include-ignored"]
    #[sqlx::test(migrations = "../../migrations")]
    async fn wrong_codes_make_the_next_try_wait(pool: PgPool) {
        let alice = insert_actor(&pool, "alice").await;
        let bob = insert_actor(&pool, "bob").await;
        let (totp, _) = enabled(&pool, alice).await;
        let (bob_totp, _) = enabled(&pool, bob).await;
        let wrong = wrong_code(&totp);

        for n in 1..=FREE_CODES {
            let outcome = check(&pool, alice, &wrong).await;
            assert!(
                matches!(outcome, CodeOutcome::Wrong { failed } if failed == n),
                "wrong code {n}, got {outcome:?}"
            );
        }
        let fourth = check(&pool, alice, &code(&totp, 0)).await;
        assert!(
            waits(&fourth, 55..=60),
            "the fourth try, even with the right code, waits a minute, got {fourth:?}"
        );
        assert_eq!(
            count(&pool, alice).await.0,
            FREE_CODES,
            "a refused try is not counted"
        );
        let other = check(&pool, bob, &code(&bob_totp, 0)).await;
        assert!(
            matches!(other, CodeOutcome::Accepted(_)),
            "another account is unaffected, got {other:?}"
        );

        age_failure(&pool, alice, 61).await;
        let allowed = check(&pool, alice, &wrong).await;
        assert!(
            matches!(allowed, CodeOutcome::Wrong { failed } if failed == FREE_CODES + 1),
            "after the wait, one try, got {allowed:?}"
        );
        let doubled = check(&pool, alice, &wrong).await;
        assert!(
            waits(&doubled, 115..=120),
            "the next wait doubles, got {doubled:?}"
        );
        age_failure(&pool, alice, 61).await;
        let still = check(&pool, alice, &wrong).await;
        assert!(
            waits(&still, 55..=60),
            "a minute into the doubled wait, a try still waits, got {still:?}"
        );
        age_failure(&pool, alice, 60).await;
        let after = check(&pool, alice, &wrong).await;
        assert!(
            matches!(after, CodeOutcome::Wrong { failed } if failed == FREE_CODES + 2),
            "after the doubled wait, one try, got {after:?}"
        );
    }

    #[ignore = "requires a database; run with --include-ignored"]
    #[sqlx::test(migrations = "../../migrations")]
    async fn a_right_code_resets_the_count(pool: PgPool) {
        let alice = insert_actor(&pool, "alice").await;
        let (totp, _) = enabled(&pool, alice).await;
        let wrong = wrong_code(&totp);
        for _ in 0..FREE_CODES {
            check(&pool, alice, &wrong).await;
        }
        age_failure(&pool, alice, 61).await;

        let right = check(&pool, alice, &code(&totp, 0)).await;
        assert!(matches!(right, CodeOutcome::Accepted(_)), "got {right:?}");
        assert_eq!(
            count(&pool, alice).await,
            (0, false),
            "an accepted code resets the count"
        );
        let free_again = check(&pool, alice, &wrong).await;
        assert!(
            matches!(free_again, CodeOutcome::Wrong { failed: 1 }),
            "the next wrong code is free again, got {free_again:?}"
        );
    }

    /// After twenty codes not accepted in a row the authenticator's codes are
    /// refused, the right one too, and a recovery code ends the stop.
    #[ignore = "requires a database; run with --include-ignored"]
    #[sqlx::test(migrations = "../../migrations")]
    async fn code_entry_stops_after_twenty_wrong_codes(pool: PgPool) {
        let alice = insert_actor(&pool, "alice").await;
        let (totp, recovery) = enabled(&pool, alice).await;
        sqlx::query(
            "UPDATE totp_secrets SET failed_codes = $2 - 1, failed_at = now() - interval '2 hours' \
             WHERE actor_id = $1",
        )
        .bind(alice)
        .bind(STOP_AFTER)
        .execute(&pool)
        .await
        .unwrap();

        let last = check(&pool, alice, &wrong_code(&totp)).await;
        assert!(
            matches!(last, CodeOutcome::Wrong { failed } if failed == STOP_AFTER),
            "got {last:?}"
        );
        age_failure(&pool, alice, 7200).await;
        let refused = check(&pool, alice, &code(&totp, 0)).await;
        assert!(
            matches!(refused, CodeOutcome::Stopped),
            "the right code after the stop, got {refused:?}"
        );
        assert_eq!(count(&pool, alice).await.0, STOP_AFTER);

        let way_in = check(&pool, alice, &recovery[0]).await;
        assert!(
            matches!(way_in, CodeOutcome::Accepted(_)),
            "a recovery code still works, got {way_in:?}"
        );
        assert_eq!(count(&pool, alice).await, (0, false), "and ends the stop");
    }

    /// Straight after the stop, while its hour's wait runs, a wrong
    /// recovery code waits uncounted, and the member's right one is taken.
    #[ignore = "requires a database; run with --include-ignored"]
    #[sqlx::test(migrations = "../../migrations")]
    async fn a_recovery_code_is_taken_while_the_wait_runs(pool: PgPool) {
        let alice = insert_actor(&pool, "alice").await;
        let (totp, recovery) = enabled(&pool, alice).await;
        sqlx::query(
            "UPDATE totp_secrets SET failed_codes = $2 - 1, failed_at = now() - interval '2 hours' \
             WHERE actor_id = $1",
        )
        .bind(alice)
        .bind(STOP_AFTER)
        .execute(&pool)
        .await
        .unwrap();
        let last = check(&pool, alice, &wrong_code(&totp)).await;
        assert!(
            matches!(last, CodeOutcome::Wrong { failed } if failed == STOP_AFTER),
            "got {last:?}"
        );

        let guessed = check(&pool, alice, "0000-0000-0000-0000").await;
        assert!(
            waits(&guessed, MAX_WAIT_SECS - 60..=MAX_WAIT_SECS),
            "a wrong recovery code waits, got {guessed:?}"
        );
        assert_eq!(count(&pool, alice).await.0, STOP_AFTER);
        // Once the wait is over, a wrong recovery code still counts, where
        // an authenticator's code is refused.
        age_failure(&pool, alice, 7200).await;
        let counted = check(&pool, alice, "0000-0000-0000-0000").await;
        assert!(
            matches!(counted, CodeOutcome::Wrong { failed } if failed == STOP_AFTER + 1),
            "a wrong recovery code after the stop, got {counted:?}"
        );

        let way_in = check(&pool, alice, &recovery[0]).await;
        assert!(
            matches!(way_in, CodeOutcome::Accepted(_)),
            "the right recovery code is taken during the wait, got {way_in:?}"
        );
        assert_eq!(count(&pool, alice).await, (0, false), "and ends the stop");
    }

    /// Recovery codes are stored as hashes only, and each is accepted once.
    #[ignore = "requires a database; run with --include-ignored"]
    #[sqlx::test(migrations = "../../migrations")]
    async fn a_recovery_code_is_accepted_once_and_stored_hashed(pool: PgPool) {
        let alice = insert_actor(&pool, "alice").await;
        let (_, recovery) = enabled(&pool, alice).await;
        assert_eq!(recovery.len(), RECOVERY_CODES);
        let distinct: std::collections::HashSet<&String> = recovery.iter().collect();
        assert_eq!(distinct.len(), RECOVERY_CODES, "the codes are distinct");

        let stored: Vec<String> =
            sqlx::query_scalar("SELECT code_hash FROM totp_recovery_codes WHERE actor_id = $1")
                .bind(alice)
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(stored.len(), RECOVERY_CODES);
        for code in &recovery {
            assert!(
                !stored.contains(code) && !stored.contains(&normal_recovery_code(code)),
                "a recovery code is stored in the clear"
            );
            assert!(
                stored.contains(&crate::email::hash_token(&normal_recovery_code(code))),
                "each code's hash is stored"
            );
        }

        let first = check(&pool, alice, &recovery[0]).await;
        assert!(matches!(first, CodeOutcome::Accepted(_)), "got {first:?}");
        let again = check(&pool, alice, &recovery[0]).await;
        assert!(
            matches!(again, CodeOutcome::Wrong { failed: 1 }),
            "a spent recovery code is a wrong code, got {again:?}"
        );
        let typed = recovery[1].to_ascii_uppercase().replace('-', " ");
        let other = check(&pool, alice, &typed).await;
        assert!(
            matches!(other, CodeOutcome::Accepted(_)),
            "another, typed in capitals with spaces, got {other:?}"
        );
    }

    /// A pending sign-in's binding is spent by any code accepted after it.
    #[ignore = "requires a database; run with --include-ignored"]
    #[sqlx::test(migrations = "../../migrations")]
    async fn a_binding_finishes_one_sign_in(pool: PgPool) {
        let alice = insert_actor(&pool, "alice").await;
        let (totp, recovery) = enabled(&pool, alice).await;
        let binding = || async {
            enrolment(&pool, alice)
                .await
                .unwrap()
                .expect("enabled")
                .binding()
        };

        let first = binding().await;
        let accepted = verify_sign_in_code(&pool, alice, &code(&totp, 0), Some(first))
            .await
            .unwrap();
        assert!(
            matches!(accepted, CodeOutcome::Accepted(_)),
            "got {accepted:?}"
        );
        let replayed = verify_sign_in_code(&pool, alice, &code(&totp, 1), Some(first))
            .await
            .unwrap();
        assert!(
            matches!(replayed, CodeOutcome::Stale),
            "the binding a code was accepted for, got {replayed:?}"
        );

        let second = binding().await;
        let by_recovery = verify_sign_in_code(&pool, alice, &recovery[0], Some(second))
            .await
            .unwrap();
        assert!(
            matches!(by_recovery, CodeOutcome::Accepted(_)),
            "got {by_recovery:?}"
        );
        let replayed = verify_sign_in_code(&pool, alice, &recovery[1], Some(second))
            .await
            .unwrap();
        assert!(
            matches!(replayed, CodeOutcome::Stale),
            "the binding a recovery code was accepted for, got {replayed:?}"
        );
    }

    #[ignore = "requires a database; run with --include-ignored"]
    #[sqlx::test(migrations = "../../migrations")]
    async fn a_code_with_a_space_is_accepted(pool: PgPool) {
        let alice = insert_actor(&pool, "alice").await;
        let (totp, _) = enabled(&pool, alice).await;
        let current = code(&totp, 0);
        let spaced = format!("{} {}", &current[..3], &current[3..]);
        let outcome = check(&pool, alice, &spaced).await;
        assert!(
            matches!(outcome, CodeOutcome::Accepted(_)),
            "got {outcome:?}"
        );
    }

    #[ignore = "requires a database; run with --include-ignored"]
    #[sqlx::test(migrations = "../../migrations")]
    async fn regenerating_replaces_every_recovery_code(pool: PgPool) {
        let alice = insert_actor(&pool, "alice").await;
        let (totp, old) = enabled(&pool, alice).await;
        let CodeOutcome::Accepted(met) = check(&pool, alice, &code(&totp, 0)).await else {
            panic!("the current code");
        };
        let new = regenerate_recovery_codes(&pool, &met)
            .await
            .expect("regenerated");
        assert_eq!(new.len(), RECOVERY_CODES);

        let stale = check(&pool, alice, &old[0]).await;
        assert!(matches!(stale, CodeOutcome::Wrong { .. }), "got {stale:?}");
        let fresh = check(&pool, alice, &new[0]).await;
        assert!(matches!(fresh, CodeOutcome::Accepted(_)), "got {fresh:?}");
    }

    /// Turning two-factor off takes the recovery codes with the secret.
    #[ignore = "requires a database; run with --include-ignored"]
    #[sqlx::test(migrations = "../../migrations")]
    async fn disabling_removes_the_recovery_codes(pool: PgPool) {
        let alice = insert_actor(&pool, "alice").await;
        enabled(&pool, alice).await;
        disable_totp(&pool, alice).await.unwrap();
        let left: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM totp_recovery_codes WHERE actor_id = $1")
                .bind(alice)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(left, 0);
    }

    #[test]
    fn a_recovery_code_is_four_groups_of_unambiguous_symbols() {
        let code = new_recovery_code();
        let groups: Vec<&str> = code.split('-').collect();
        assert_eq!(groups.len(), 4, "{code}");
        assert!(groups.iter().all(|g| g.len() == 4), "{code}");
        assert!(
            groups
                .concat()
                .bytes()
                .all(|b| RECOVERY_ALPHABET.contains(&b)),
            "{code}"
        );
        assert!(!is_authenticator_code(&without_spaces(&code)));
        assert!(is_authenticator_code(&without_spaces("123 456")));
    }
}
