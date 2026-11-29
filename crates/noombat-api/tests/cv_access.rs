// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

//! The CV download gate, through the assembled router.
//!
//! The unit tests beside `resolve_cv_access` cover the decision itself,
//! for every requester against every `cv_download` value. They cannot
//! cover the part that actually failed here: the rule, the domain
//! method, and a follower-status helper naming this very handler all
//! existed and were correct, and the route called none of them. A test
//! at any level below the router would have passed throughout.
//!
//! So what is asserted here is narrow and deliberate: that a request
//! reaching the real route through the real middleware stack is refused,
//! and refused as `404` carrying the same body a missing username
//! produces. The body matters. An unmatched route also answers `404`,
//! and a test that only compared status codes would keep passing if the
//! path were renamed out from under it.
//!
//! Permitted downloads are driven end to end too, through the `typst` CLI
//! and back out with `pdftotext`, which CI's integration job installs, as
//! is the CV a job application stores, typeset from the same configured
//! folder. Without the tools those two tests skip and the known-defect
//! test, which cannot skip, fails.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use noombat_api::build_router;
use noombat_api::rate_limit::FallbackRateLimiter;
use noombat_api::state::AppState;
use noombat_core::privacy::{ActorPrivacy, CvDownload, SectionVisibility};
use noombat_federation::nodeinfo::NodeInfoFeatures;
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

#[path = "common/media.rs"]
mod media;
use media::MediaRoot;

const DOMAIN: &str = "noombat.example";
const OWNER: &str = "owner";
/// The repository's Typst templates, the ones the image ships.
const TEMPLATES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../templates");

/// An `AppState` over the test pool, every optional subsystem disabled.
///
/// `redis: None` sends the rate limiter to its in-process fallback, and
/// the ceilings are high because throttling is not what these probe.
fn test_state(pool: PgPool) -> (AppState, MediaRoot) {
    let media = MediaRoot::new("noombat-test-media");
    let state = AppState {
        pool,
        domain: DOMAIN.to_owned(),
        public_port: 8443,
        public_origin: None,
        http_client: reqwest::Client::new(),
        open_registrations: true,
        search: None,
        nodeinfo_features: NodeInfoFeatures::default(),
        redis: None,
        session_config: None,
        orcid_config: None,
        mailer: None,
        chatmail_domain: None,
        chatmail_admin_url: None,
        chatmail_admin_client: None,
        contact_email: format!("admin@{DOMAIN}"),
        trending_cache: None,
        analytics: None,
        fallback_rate_limiter: FallbackRateLimiter::new(),
        rate_limit: 100_000,
        rate_limit_window_secs: 60,
        fed_rate_limit: 100_000,
        fed_rate_limit_window_secs: 60,
        cv_download_limit: 100_000,
        cv_download_window_secs: 60,
        cv_template_dir: TEMPLATES.into(),
        deletion_grace_days: 30,
        allow_unsigned_fetch: false,
        // A per-test directory: these tests never serve media, and a
        // shared path would let one test's objects outlive it.
        media: media.store(),
    };
    (state, media)
}

async fn insert_actor(pool: &PgPool, username: &str, cv_download: CvDownload) -> Uuid {
    let privacy = ActorPrivacy {
        cv_download,
        ..ActorPrivacy::default()
    };
    let id = Uuid::new_v4();

    sqlx::query(
        r#"INSERT INTO actors
               (id, actor_type, ap_id, username, domain, public_key_pem, is_local, actor_privacy)
           VALUES ($1, 'individual', $2, $3, $4, 'PEM', TRUE, $5)"#,
    )
    .bind(id)
    .bind(format!("https://{DOMAIN}/users/{username}"))
    .bind(username)
    .bind(DOMAIN)
    .bind(serde_json::to_value(&privacy).expect("privacy serialises"))
    .execute(pool)
    .await
    .expect("actor fixture inserted");
    id
}

/// Anonymous `GET /users/{username}/cv` through the whole stack.
async fn get_cv(pool: PgPool, username: &str) -> (StatusCode, String) {
    let request = Request::builder()
        .uri(format!("/users/{username}/cv"))
        .body(Body::empty())
        .expect("request construction");

    let (state, _media) = test_state(pool);
    let response = build_router(state)
        .oneshot(request)
        .await
        .expect("the router is infallible");

    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .expect("body within limit");

    (status, String::from_utf8_lossy(&body).into_owned())
}

#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn anonymous_download_of_a_self_only_cv_is_not_found(pool: PgPool) {
    insert_actor(&pool, OWNER, CvDownload::SelfOnly).await;

    let (status, body) = get_cv(pool, OWNER).await;

    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "a `self` CV must not be downloadable anonymously, got {status} with {body}"
    );
    assert!(
        body.contains("ACTOR_NOT_FOUND"),
        "the refusal must come from the handler, not from an unmatched route; body was {body}"
    );
}

/// The refusal is indistinguishable from a profile that does not exist.
///
/// This is the reason the denial is `404` and not `403`: a `403` would
/// confirm that the username is taken.
#[ignore = "requires a database; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn a_refused_cv_looks_exactly_like_a_missing_one(pool: PgPool) {
    insert_actor(&pool, OWNER, CvDownload::SelfOnly).await;

    let (refused_status, refused_body) = get_cv(pool.clone(), OWNER).await;
    let (missing_status, missing_body) = get_cv(pool, "nobody").await;

    assert_eq!(refused_status, missing_status);
    assert_eq!(
        refused_body.replace(OWNER, "_"),
        missing_body.replace("nobody", "_"),
        "the two responses must differ only in the echoed username"
    );
}

/// The tools a typeset CV needs that are not on PATH.
fn missing_tools() -> Vec<&'static str> {
    [("typst", "--version"), ("pdftotext", "-v")]
        .into_iter()
        .filter(|(command, flag)| Command::new(command).arg(flag).output().is_err())
        .map(|(command, _)| command)
        .collect()
}

/// Whether `test` can run, or skips: where NOOMBAT_REQUIRE_TYPST is set,
/// as CI sets it after installing the tools, a missing one fails it.
fn tools_present(test: &str) -> bool {
    let missing = missing_tools();
    if missing.is_empty() {
        return true;
    }
    assert!(
        std::env::var_os("NOOMBAT_REQUIRE_TYPST").is_none(),
        "{missing:?} missing, but NOOMBAT_REQUIRE_TYPST is set: {test} did not run"
    );
    eprintln!("SKIPPED {test}: {missing:?} missing. CI's integration job runs it.");
    false
}

/// Anonymous `GET /users/{username}/cv`: the status, the content type and
/// the bytes.
async fn download_cv(pool: PgPool, username: &str) -> (StatusCode, Option<String>, Vec<u8>) {
    let request = Request::builder()
        .uri(format!("/users/{username}/cv"))
        .body(Body::empty())
        .expect("request construction");
    let (state, _media) = test_state(pool);
    let response = build_router(state)
        .oneshot(request)
        .await
        .expect("the router is infallible");
    let status = response.status();
    let content_type = response
        .headers()
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let body = axum::body::to_bytes(response.into_body(), 16 * 1024 * 1024)
        .await
        .expect("body within limit");
    (status, content_type, body.to_vec())
}

/// Why `owner`'s CV could not be typeset, asked of `generate_cv_pdf`
/// directly: the route's own answer to a failure says only that one
/// happened.
async fn why_no_cv(pool: &PgPool, owner: Uuid) -> String {
    let typeset = noombat_identity::cv::generate_cv_pdf(
        pool,
        owner,
        &SectionVisibility::Public,
        Path::new(TEMPLATES),
        "default",
        "apa",
    )
    .await;
    match typeset {
        Ok(_) => "it typesets when asked directly, so the fault is in the route".to_owned(),
        Err(error) => error.to_string(),
    }
}

/// A PDF's text as `pdftotext` reads it.
fn text_of(pdf: &[u8]) -> String {
    let mut child = Command::new("pdftotext")
        .args(["-", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("pdftotext runs");
    child
        .stdin
        .take()
        .expect("pdftotext's stdin")
        .write_all(pdf)
        .expect("the PDF reaches pdftotext");
    let output = child.wait_with_output().expect("pdftotext finishes");
    assert!(output.status.success(), "pdftotext failed on the CV");
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// A permitted download is the owner's CV, typeset: the path every
/// refusal above stops short of.
#[ignore = "requires a database, typst and pdftotext; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn a_public_cv_downloads_as_the_owners_pdf(pool: PgPool) {
    if !tools_present("a_public_cv_downloads_as_the_owners_pdf") {
        return;
    }
    let owner = insert_actor(&pool, OWNER, CvDownload::Public).await;

    let (status, content_type, pdf) = download_cv(pool.clone(), OWNER).await;

    if status != StatusCode::OK {
        panic!(
            "the CV did not download ({status}): {}",
            why_no_cv(&pool, owner).await
        );
    }
    assert_eq!(content_type.as_deref(), Some("application/pdf"));
    assert!(
        text_of(&pdf).contains(OWNER),
        "the PDF must be the owner's CV"
    );
}

/// An application sent with its CV stores the applicant's CV, typeset
/// from the configured folder like a download.
#[ignore = "requires a database, typst and pdftotext; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
async fn an_application_sent_with_its_cv_stores_the_applicants_pdf(pool: PgPool) {
    if !tools_present("an_application_sent_with_its_cv_stores_the_applicants_pdf") {
        return;
    }
    let applicant = insert_actor(&pool, OWNER, CvDownload::default()).await;
    let organization: Uuid = sqlx::query_scalar(
        "INSERT INTO actors (actor_type, ap_id, username, domain, public_key_pem, is_local) \
         VALUES ('organization', $1, 'acme', $2, 'PEM', TRUE) RETURNING id",
    )
    .bind(format!("https://{DOMAIN}/users/acme"))
    .bind(DOMAIN)
    .fetch_one(&pool)
    .await
    .expect("organization fixture");
    let posting = noombat_jobs::NewJobPosting {
        title: "Rust Engineer".to_owned(),
        description_md: "Write Rust.".to_owned(),
        location: None,
        remote: None,
        salary_min: None,
        salary_max: None,
        currency: None,
        requirements: None,
        expires_at: None,
        publish: true,
    };
    let job = noombat_jobs::create_job(&pool, organization, None, DOMAIN, &posting)
        .await
        .expect("posting created");
    let sessions = noombat_identity::session::SessionConfig {
        jwt_secret: "test-secret-that-is-at-least-32-bytes-long".to_owned(),
        domain: DOMAIN.to_owned(),
        access_ttl_secs: 900,
        refresh_ttl_secs: 2_592_000,
    };
    let token = noombat_identity::session::create_session(
        &pool,
        &sessions,
        applicant,
        OWNER,
        noombat_core::actor::InstanceRole::User,
        noombat_identity::session::SessionContext::sign_in(),
    )
    .await
    .expect("session created")
    .access_token;
    let (mut state, _media) = test_state(pool.clone());
    state.session_config = Some(sessions);

    let request = Request::builder()
        .method("POST")
        .uri(format!("/jobs/{}/apply", job.id))
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {token}"))
        .body(Body::from(r#"{"include_cv":true}"#))
        .expect("request construction");
    let response = build_router(state)
        .oneshot(request)
        .await
        .expect("the router is infallible");
    assert_eq!(response.status(), StatusCode::CREATED);

    let snapshot: Option<Vec<u8>> = sqlx::query_scalar("SELECT cv_snapshot FROM job_applications")
        .fetch_one(&pool)
        .await
        .expect("the application is stored");
    let Some(pdf) = snapshot else {
        panic!(
            "the application was stored without its CV: {}",
            why_no_cv(&pool, applicant).await
        );
    };
    assert!(
        text_of(&pdf).contains(OWNER),
        "the stored PDF must be the applicant's CV"
    );
}

// Each link is printed as its URL; the host is the part that tells the
// tiers apart.
const PUBLIC_HOST: &str = "public.owner.example";
const RESTRICTED_HOSTS: [&str; 3] = [
    "followers.owner.example",
    "connections.owner.example",
    "private.owner.example",
];

// Known defect: the CV lists every verified link whatever its visibility;
// remove `should_panic` once fixed.
#[ignore = "requires a database, typst and pdftotext; run with --include-ignored"]
#[sqlx::test(migrations = "../../migrations")]
#[should_panic(
    expected = "known defect: a CV downloaded anonymously lists links its owner restricted"
)]
async fn a_cv_downloaded_anonymously_lists_only_public_links(pool: PgPool) {
    let missing = missing_tools();
    assert!(
        missing.is_empty(),
        "{missing:?} missing: this test reads a typeset CV"
    );
    let owner = insert_actor(&pool, OWNER, CvDownload::Public).await;
    let tiers = ["followers", "connections", "private"];
    for (host, visibility) in
        std::iter::once((PUBLIC_HOST, "public")).chain(RESTRICTED_HOSTS.into_iter().zip(tiers))
    {
        sqlx::query(
            "INSERT INTO verified_links (actor_id, url, verified_at, visibility) \
             VALUES ($1, $2, now(), $3)",
        )
        .bind(owner)
        .bind(format!("https://{host}/"))
        .bind(visibility)
        .execute(&pool)
        .await
        .expect("link fixture");
    }

    let (status, _, pdf) = download_cv(pool.clone(), OWNER).await;
    if status != StatusCode::OK {
        panic!(
            "the CV did not download ({status}): {}",
            why_no_cv(&pool, owner).await
        );
    }
    let text = text_of(&pdf);

    assert!(
        text.contains(PUBLIC_HOST),
        "the CV must list the public link, or the others' absence proves nothing: {text}"
    );
    assert!(
        !RESTRICTED_HOSTS.iter().any(|host| text.contains(host)),
        "known defect: a CV downloaded anonymously lists links its owner restricted"
    );
}
