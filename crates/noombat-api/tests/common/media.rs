// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Gabriel Henrique Lopes Gomes Alves Nunes

//! A media root per test, for the test binaries that declare this module.

use std::ops::Deref;
use std::path::{Path, PathBuf};

use noombat_api::media::MediaStore;

/// A new folder in the temporary directory, removed with everything in it
/// when this is dropped: when the test holding it ends, passing or failing.
pub struct MediaRoot(PathBuf);

impl MediaRoot {
    /// A folder named `prefix` and a random suffix, so that no two tests
    /// share one.
    pub fn new(prefix: &str) -> Self {
        Self(std::env::temp_dir().join(format!("{prefix}-{}", uuid::Uuid::new_v4())))
    }

    /// A local media store over the folder, which it creates.
    pub fn store(&self) -> MediaStore {
        MediaStore::local(&self.0).expect("temp media root")
    }
}

impl Deref for MediaRoot {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.0
    }
}

impl Drop for MediaRoot {
    fn drop(&mut self) {
        if let Err(error) = std::fs::remove_dir_all(&self.0)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            eprintln!(
                "the media root {} was left behind: {error}",
                self.0.display()
            );
        }
    }
}

/// Checked in the target directory's scratch folder rather than the
/// temporary one, so that a guard that stops removing leaves nothing there.
#[test]
fn a_media_root_is_removed_when_its_test_ends_passing_or_failing() {
    let checked = || {
        MediaRoot(
            Path::new(env!("CARGO_TARGET_TMPDIR"))
                .join(format!("noombat-media-root-check-{}", uuid::Uuid::new_v4())),
        )
    };

    let passing = checked();
    passing.store();
    std::fs::write(passing.join("object"), b"bytes").expect("an object written");
    let kept = passing.to_path_buf();
    drop(passing);
    assert!(
        !kept.exists(),
        "a passing test's media root was left behind"
    );

    let failing = std::panic::catch_unwind(|| {
        let root = checked();
        root.store();
        std::fs::write(root.join("object"), b"bytes").expect("an object written");
        std::panic::panic_any(root.to_path_buf());
    });
    let kept = *failing
        .expect_err("the closure panics")
        .downcast::<PathBuf>()
        .expect("the panic carries the root's path");
    assert!(
        !kept.exists(),
        "a failing test's media root was left behind"
    );
}
