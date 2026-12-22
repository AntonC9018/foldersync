//! Top-level error types for `foldersync`.

use std::path::PathBuf;

use thiserror::Error;

/// Details of a tie between two overlapping `[[secret]]` rules.
#[derive(Debug)]
pub struct SecretOverlapError {
    pub path: String,
    pub first_rule: String,
    pub first_pattern: String,
    pub second_rule: String,
    pub second_pattern: String,
    pub depth: usize,
    pub witness: String,
}

impl std::fmt::Display for SecretOverlapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "manifest {}: secret rules '{}' ({}) and '{}' ({}) overlap with equal fixed-prefix depth {} (e.g. '{}')",
            self.path,
            self.first_rule,
            self.first_pattern,
            self.second_rule,
            self.second_pattern,
            self.depth,
            self.witness
        )
    }
}

/// Errors returned by `foldersync` operations.
#[derive(Debug, Error)]
pub enum SyncError {
    /// Invalid or unreadable `foldersync` configuration.
    #[error("configuration error: {0}")]
    Config(String),

    /// Invalid `.sync.toml` manifest.
    #[error("invalid manifest {}: {message}", path.display())]
    Manifest { path: PathBuf, message: String },

    /// Two `[[secret]]` rules overlap with the same fixed-prefix depth.
    #[error("{0}")]
    SecretOverlap(Box<SecretOverlapError>),

    /// A `.sync.toml` manifest was found nested beneath another manifest.
    #[error("nested manifest {} inside folder {}", inner.display(), outer.display())]
    NestedManifest { outer: PathBuf, inner: PathBuf },

    /// Invalid gitignore-style glob pattern.
    #[error("invalid glob pattern '{pattern}': {reason}")]
    InvalidGlob { pattern: String, reason: String },

    /// Operation deliberately refused (e.g. unaccepted manifest, folder outside home).
    #[error("{0}")]
    Refused(String),

    /// Sync stopped before propagation because it would delete most of a folder.
    #[error(
        "mass deletion blocked for {folder}: would delete {delete_count} of {total_count} files on {side}"
    )]
    MassDeleteBlocked {
        folder: String,
        side: String,
        delete_count: usize,
        total_count: usize,
    },

    /// The folder's app is using it, so the folder waits for a later sync.
    #[error("skipped because the folder is in use on {host}: {reason}")]
    FolderBusy { host: String, reason: String },

    /// Remote host is unreachable.
    #[error("remote host unreachable: {0}")]
    HostOffline(String),

    /// External subprocess (`unison`, `ssh`) failed.
    #[error("command failed: {command} exited with {}{}", code.map_or_else(|| "signal".to_owned(), |c| c.to_string()), stderr_tail.as_deref().map_or_else(String::new, |s| format!(": {}", review_view::sanitize_line(s, false))))]
    CommandFailed {
        command: String,
        code: Option<i32>,
        stderr_tail: Option<String>,
    },

    /// External subprocess exceeded its execution deadline and was killed.
    #[error("command timed out: {command} was terminated after {seconds}s{}", if *may_have_applied_changes { "; some changes may already have been applied" } else { "" })]
    CommandTimedOut {
        command: String,
        seconds: u64,
        may_have_applied_changes: bool,
    },

    /// Local filesystem or process I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON serialization/deserialization error.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// TOML deserialization error.
    #[error("TOML error: {0}")]
    Toml(#[from] toml::de::Error),

    /// Error from `review-view` helpers.
    #[error("{0}")]
    ReviewView(#[from] review_view::ReviewViewError),
}

impl SyncError {
    pub fn config(message: impl Into<String>) -> Self {
        Self::Config(message.into())
    }

    pub fn refused(message: impl Into<String>) -> Self {
        Self::Refused(message.into())
    }

    pub fn manifest(path: impl Into<PathBuf>, message: impl Into<String>) -> Self {
        Self::Manifest {
            path: path.into(),
            message: message.into(),
        }
    }

    /// Concise single-line detail suitable for status files and notifications.
    ///
    /// Every variant can carry text the control center controls (remote paths, Unison output,
    /// manifest contents), so the result always has terminal controls and line breaks escaped.
    #[must_use]
    pub fn detail(&self) -> String {
        let raw = match self {
            Self::CommandFailed {
                command,
                code,
                stderr_tail,
            } => stderr_tail.as_deref().map_or_else(
                || match code {
                    Some(c) => format!("{command} exited with {c}"),
                    None => format!("{command} terminated by signal"),
                },
                str::to_owned,
            ),
            other => other.to_string(),
        };
        review_view::sanitize_line(&raw, false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detail_escapes_terminal_controls_in_stderr_tail() {
        let err = SyncError::CommandFailed {
            command: "unison".to_owned(),
            code: Some(1),
            stderr_tail: Some("fatal: \x1b[31mred\x1b[0m\nnext line".to_owned()),
        };
        let detail = err.detail();
        assert!(detail.contains("fatal: \\u001b[31mred\\u001b[0m\\u000anext line"));
        assert!(!detail.contains('\x1b'));
        assert!(!detail.contains('\n'));
    }

    #[test]
    fn detail_escapes_terminal_controls_in_every_variant() {
        let cases = [
            SyncError::Io(std::io::Error::other("remote/\x1b]52;c;evil\x07path")),
            SyncError::refused("plan line\n\x1b[2Jcleared"),
            SyncError::HostOffline("host\u{202e}reversed".to_owned()),
        ];
        for err in cases {
            let detail = err.detail();
            assert!(
                !detail.chars().any(|c| c.is_control() || c == '\u{202e}'),
                "unescaped control in {detail:?}"
            );
            assert!(detail.contains("\\u"), "expected escapes in {detail:?}");
        }
    }

    #[test]
    fn detail_falls_back_to_exit_status_without_stderr() {
        let err = SyncError::CommandFailed {
            command: "ssh".to_owned(),
            code: Some(255),
            stderr_tail: None,
        };
        assert_eq!(err.detail(), "ssh exited with 255");
    }
}
