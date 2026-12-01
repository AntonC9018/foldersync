//! Review grants: while a grant names a repository, `fetch-guard-review-git` runs read-only git in
//! it. Provider allow rules pre-approve that wrapper for every thread, so the grant limits it to
//! one repository for the duration of an active review.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use uuid::Uuid;

use crate::diff_view::review_dir;
use crate::error::GuardError;

/// The review timeout when the configuration names none, as in `fetch-guard t3-review`.
pub const DEFAULT_TIMEOUT_MINUTES: u64 = 30;
/// The longest review timeout accepted (a day), so deadlines and grant expiries stay
/// representable.
pub const MAX_TIMEOUT_MINUTES: u64 = 24 * 60;
/// How long a grant outlives the review timeout, should the guard die before removing it.
const SLACK: Duration = Duration::from_secs(5 * 60);

/// The review timeout for `minutes` (default [`DEFAULT_TIMEOUT_MINUTES`]), refusing values
/// outside `1..=MAX_TIMEOUT_MINUTES`.
pub fn review_timeout(minutes: Option<u64>) -> Result<Duration, GuardError> {
    let minutes = minutes.unwrap_or(DEFAULT_TIMEOUT_MINUTES);
    if !(1..=MAX_TIMEOUT_MINUTES).contains(&minutes) {
        return Err(GuardError::refused(format!(
            "reviewer.timeoutMinutes must be between 1 and {MAX_TIMEOUT_MINUTES}, not {minutes}"
        )));
    }
    Ok(Duration::from_secs(minutes * 60))
}

/// A grant file, removed when dropped.
#[derive(Debug)]
pub struct ReviewGrant {
    path: PathBuf,
}

impl ReviewGrant {
    /// Grants `repo` for one review of at most `timeout` (see [`review_timeout`]).
    pub fn for_review(repo: &Path, timeout: Duration) -> Result<Self, GuardError> {
        Self::issue(repo, timeout + SLACK)
    }

    /// Grants `repo` (canonicalised) until `ttl` from now.
    pub fn issue(repo: &Path, ttl: Duration) -> Result<Self, GuardError> {
        let dir = review_dir()?.join("review-grants");
        Self::issue_in(&dir, repo, ttl)
    }

    fn issue_in(dir: &Path, repo: &Path, ttl: Duration) -> Result<Self, GuardError> {
        review_view::ensure_private_dir(dir)?;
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
    #[test]
    fn review_timeout_defaults_and_refuses_unrepresentable_values() {
        assert_eq!(review_timeout(None).unwrap(), Duration::from_secs(30 * 60));
        assert_eq!(review_timeout(Some(1)).unwrap(), Duration::from_secs(60));
        for bad in [0, MAX_TIMEOUT_MINUTES + 1, u64::MAX] {
            assert!(
                review_timeout(Some(bad)).is_err(),
                "{bad} should be refused"
            );
        }
    }
}
