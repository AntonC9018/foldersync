//! Review grants: while a grant names a repository, `fetch-guard-review-git` runs read-only git in
//! it. Provider allow rules pre-approve that wrapper for every thread, so the grant is what limits
//! it to the reviewer of one repository for the length of one review.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use uuid::Uuid;

use crate::diff_view::{ensure_private_dir, review_dir};
use crate::error::GuardError;

/// The review timeout when the configuration names none, as in `fetch-guard t3-review`.
pub const DEFAULT_TIMEOUT_MINUTES: u64 = 30;
/// How long a grant outlives the review timeout, should the guard die before removing it.
const SLACK_MINUTES: u64 = 5;

/// A grant file, removed when dropped.
#[derive(Debug)]
pub struct ReviewGrant {
    path: PathBuf,
}

impl ReviewGrant {
    /// Grants `repo` for one review of at most `timeout_minutes`.
    pub fn for_review(repo: &Path, timeout_minutes: Option<u64>) -> Result<Self, GuardError> {
        let minutes = timeout_minutes.unwrap_or(DEFAULT_TIMEOUT_MINUTES) + SLACK_MINUTES;
        Self::issue(repo, Duration::from_secs(minutes * 60))
    }

    /// Grants `repo` (canonicalised) until `ttl` from now.
    pub fn issue(repo: &Path, ttl: Duration) -> Result<Self, GuardError> {
        let dir = review_dir()?.join("review-grants");
        Self::issue_in(&dir, repo, ttl)
    }

    fn issue_in(dir: &Path, repo: &Path, ttl: Duration) -> Result<Self, GuardError> {
        ensure_private_dir(dir)?;
        let repo = fs::canonicalize(repo)?;
        let expiry = (SystemTime::now() + ttl)
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let path = dir.join(Uuid::new_v4().to_string());
        let tmp = dir.join(format!(".{}", Uuid::new_v4()));
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        writeln!(file, "{}\n{expiry}", repo.display())?;
        drop(file);
        fs::rename(&tmp, &path)?;
        Ok(Self { path })
    }
}

impl Drop for ReviewGrant {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grant_names_canonical_repo_and_future_expiry_then_disappears() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("grants");
        let repo = tmp.path().join("repo");
        fs::create_dir(&repo).unwrap();
        let link = tmp.path().join("link");
        std::os::unix::fs::symlink(&repo, &link).unwrap();

        let grant = ReviewGrant::issue_in(&dir, &link, Duration::from_secs(60)).unwrap();
        let text = fs::read_to_string(&grant.path).unwrap();
        let mut lines = text.lines();
        assert_eq!(
            lines.next().unwrap(),
            fs::canonicalize(&repo).unwrap().to_str().unwrap()
        );
        let expiry: u64 = lines.next().unwrap().parse().unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert!(expiry > now && expiry <= now + 61);

        let path = grant.path.clone();
        drop(grant);
        assert!(!path.exists());
    }
}
