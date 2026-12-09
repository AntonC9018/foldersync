//! Helpers shared by unit tests.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

/// Makes a directory unreadable for the guard's lifetime and restores it on drop, so a failed
/// assertion does not leave a tempdir that cannot be cleaned up.
pub(crate) struct LockedDir(PathBuf);

impl LockedDir {
    /// Returns `None` when permission bits are not enforced (for example when running as root),
    /// so callers can skip assertions that depend on them.
    pub(crate) fn lock(dir: &Path) -> Option<Self> {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o000)).unwrap();
        let guard = Self(dir.to_path_buf());
        fs::read_dir(dir).is_err().then_some(guard)
    }
}

impl Drop for LockedDir {
    fn drop(&mut self) {
        let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
    }
}
